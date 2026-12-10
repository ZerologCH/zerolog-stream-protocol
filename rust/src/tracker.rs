//! Per-stream FIFO sequence tracking, bounded stream cap (T-17), snapshot recovery (B3),
//! strict epoch reset checks, checked arithmetic, and RFC 8785 canonical content digests.

use crate::limits::{CONN_SCOPE_ID, MAX_TOTAL_TRACKED_STREAMS};
use crate::types::{
    canonical_json_string, event_lane, is_known_event_type, DecimalU64, Envelope, EventLane,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Unsequenced,
    Apply,
    ApplyUnknownOptional,
    ApplyReset,
    ApplySnapshot,
    Duplicate,
    StaleEpoch,
    Gap { expected: u64, got: u64 },
    SeqExhausted,
    StreamLimitExceeded,
}

#[derive(Debug, Clone)]
pub struct StreamCursorState {
    pub epoch: u64,
    pub last_applied_seq: u64,
    pub applied_count: u64,
    pub duplicate_count: u64,
    hasher: Sha256,
}

impl StreamCursorState {
    fn new(epoch: u64, last_applied_seq: u64) -> Self {
        Self {
            epoch,
            last_applied_seq,
            applied_count: 0,
            duplicate_count: 0,
            hasher: Sha256::new(),
        }
    }

    pub fn content_digest_hex(&self) -> String {
        let digest = self.hasher.clone().finalize();
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

#[derive(Debug)]
pub struct StreamTracker {
    max_streams: usize,
    streams: HashMap<String, StreamCursorState>,
}

impl Default for StreamTracker {
    fn default() -> Self {
        Self::with_max_streams(MAX_TOTAL_TRACKED_STREAMS)
    }
}

impl StreamTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_streams(max_streams: usize) -> Self {
        Self {
            max_streams,
            streams: HashMap::new(),
        }
    }

    pub fn tracked_count(&self) -> usize {
        self.streams.len()
    }

    pub fn cursor(&self, stream_id: &str) -> Option<(u64, u64)> {
        self.streams
            .get(stream_id)
            .map(|s| (s.epoch, s.last_applied_seq))
    }

    pub fn digest_hex(&self, stream_id: &str) -> Option<String> {
        self.streams.get(stream_id).map(|s| s.content_digest_hex())
    }

    /// Seed or fast-forward a stream cursor explicitly (e.g. from `resume.result` `from_seq`).
    pub fn seed_cursor(
        &mut self,
        stream_id: &str,
        epoch: u64,
        last_applied_seq: u64,
    ) -> Result<(), ApplyOutcome> {
        if !self.streams.contains_key(stream_id) && self.streams.len() >= self.max_streams {
            return Err(ApplyOutcome::StreamLimitExceeded);
        }
        self.streams.insert(
            stream_id.to_string(),
            StreamCursorState::new(epoch, last_applied_seq),
        );
        Ok(())
    }

    pub fn observe(&mut self, env: &Envelope) -> ApplyOutcome {
        let lane = event_lane(&env.event_type);
        if env.stream_id == CONN_SCOPE_ID
            || matches!(
                lane,
                EventLane::ConnControl | EventLane::StreamClientUnsequenced
            )
        {
            return ApplyOutcome::Unsequenced;
        }

        let epoch = env.epoch.as_u64();
        let seq = env.seq.as_u64();

        // Check existing stream WITHOUT inserting on rejected Gap/Stale frames (T-17)!
        if let Some(state) = self.streams.get_mut(&env.stream_id) {
            if epoch < state.epoch {
                return ApplyOutcome::StaleEpoch;
            }

            // Authoritative snapshot recovery in same OR newer epoch (B3)
            if env.event_type == "state.snapshot" {
                let snap_seq = env
                    .payload
                    .get("snapshot_seq")
                    .and_then(|v| v.as_str())
                    .and_then(|s| DecimalU64::parse_canonical(s).ok())
                    .map(|d| d.as_u64())
                    .unwrap_or(seq);
                if epoch > state.epoch || snap_seq >= state.last_applied_seq {
                    state.epoch = epoch;
                    state.last_applied_seq = snap_seq;
                    state.applied_count += 1;
                    Self::hash_envelope(&mut state.hasher, env);
                    return ApplyOutcome::ApplySnapshot;
                }
                state.duplicate_count += 1;
                return ApplyOutcome::Duplicate;
            }

            if epoch > state.epoch {
                if env.event_type == "stream.reset" && seq == 1 {
                    let prev_ok = env
                        .payload
                        .get("previous_epoch")
                        .and_then(|v| v.as_str())
                        .and_then(|s| DecimalU64::parse_canonical(s).ok())
                        .map(|d| d.as_u64() == state.epoch)
                        .unwrap_or(false);
                    let next_ok = state
                        .epoch
                        .checked_add(1)
                        .map(|e| e == epoch)
                        .unwrap_or(false)
                        && env
                            .payload
                            .get("new_epoch")
                            .and_then(|v| v.as_str())
                            .and_then(|s| DecimalU64::parse_canonical(s).ok())
                            .map(|d| d.as_u64() == epoch)
                            .unwrap_or(false);
                    if prev_ok && next_ok {
                        state.epoch = epoch;
                        state.last_applied_seq = 1;
                        state.applied_count += 1;
                        Self::hash_envelope(&mut state.hasher, env);
                        return ApplyOutcome::ApplyReset;
                    }
                }
                return ApplyOutcome::Gap {
                    expected: 1,
                    got: seq,
                };
            }

            if seq <= state.last_applied_seq {
                state.duplicate_count += 1;
                return ApplyOutcome::Duplicate;
            }

            let Some(expected) = state.last_applied_seq.checked_add(1) else {
                return ApplyOutcome::SeqExhausted;
            };
            if seq > expected {
                return ApplyOutcome::Gap { expected, got: seq };
            }

            state.last_applied_seq = seq;
            state.applied_count += 1;
            Self::hash_envelope(&mut state.hasher, env);
            return if is_known_event_type(&env.event_type) {
                ApplyOutcome::Apply
            } else {
                ApplyOutcome::ApplyUnknownOptional
            };
        }

        // Brand-new stream: ONLY allocate entry if initial frame is valid seq==1 or state.snapshot
        if env.event_type == "state.snapshot" {
            if self.streams.len() >= self.max_streams {
                return ApplyOutcome::StreamLimitExceeded;
            }
            let snap_seq = env
                .payload
                .get("snapshot_seq")
                .and_then(|v| v.as_str())
                .and_then(|s| DecimalU64::parse_canonical(s).ok())
                .map(|d| d.as_u64())
                .unwrap_or(seq);
            let mut state = StreamCursorState::new(epoch, snap_seq);
            state.applied_count = 1;
            Self::hash_envelope(&mut state.hasher, env);
            self.streams.insert(env.stream_id.clone(), state);
            return ApplyOutcome::ApplySnapshot;
        }

        if seq != 1 {
            return ApplyOutcome::Gap {
                expected: 1,
                got: seq,
            };
        }
        if self.streams.len() >= self.max_streams {
            return ApplyOutcome::StreamLimitExceeded;
        }

        let mut state = StreamCursorState::new(epoch, 1);
        state.applied_count = 1;
        Self::hash_envelope(&mut state.hasher, env);
        self.streams.insert(env.stream_id.clone(), state);
        if is_known_event_type(&env.event_type) {
            ApplyOutcome::Apply
        } else {
            ApplyOutcome::ApplyUnknownOptional
        }
    }

    fn hash_envelope(hasher: &mut Sha256, env: &Envelope) {
        hasher.update(env.stream_id.as_bytes());
        hasher.update(b"|");
        hasher.update(env.epoch.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(env.seq.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(env.event_type.as_bytes());
        hasher.update(b"|");
        hasher.update(canonical_json_string(&env.payload).as_bytes());
        hasher.update(b"\n");
    }
}
