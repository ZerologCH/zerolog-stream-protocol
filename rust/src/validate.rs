//! Bounded JSON pre-scanner (frame size, BOM rejection, depth, encoded & decoded string size,
//! duplicate keys) and complete normative ZSP v1 envelope/lane/payload validation.

use crate::limits::{
    ProtocolLimits, CONN_SCOPE_ID, MAX_PATCH_OPS, MAX_TOTAL_RESUME_PAGES, PROTOCOL_VERSION_V1,
};
use crate::types::{
    event_lane, is_valid_event_type_syntax, is_valid_opaque_id, is_valid_sha256_hex,
    is_valid_traceparent, requires_idempotency_key, AuthAckPayload, AuthChallengePayload,
    AuthRefreshPayload, ControlAbortAllPayload, ControlCancelPayload, ControlSteerPayload,
    ControlTogglePayload, DecimalU64, Envelope, ErrorPayload, EventLane, FileDiffPayload,
    FlowCreditPayload, InteractionRequestPayload, InteractionResolvedPayload,
    InteractionResponsePayload, MediaRefPayload, ReasoningDeltaPayload, ResumeRequestPayload,
    StatePatchPayload, StateSnapshotPayload, StreamResetPayload, TerminalDeltaPayload,
    TerminalResizePayload, TextDeltaPayload, UsagePayload,
};
use serde_json::Value;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("frame exceeds max_frame_bytes ({len} > {max})")]
    FrameTooLarge { len: usize, max: usize },
    #[error("invalid utf-8 sequence")]
    InvalidUtf8,
    #[error("malformed json: {0}")]
    MalformedJson(String),
    #[error("json nesting depth exceeds limit ({max})")]
    DepthExceeded { max: usize },
    #[error("string byte length exceeds limit ({len} > {max})")]
    StringTooLarge { len: usize, max: usize },
    #[error("duplicate json object key: {key}")]
    DuplicateKey { key: String },
    #[error("unsupported protocol major version: {0}")]
    UnsupportedVersion(u32),
    #[error("invalid canonical decimal u64")]
    InvalidDecimalU64,
    #[error("invalid lane binding for {0}")]
    InvalidLane(String),
    #[error("stream-scoped event requires epoch >= 1")]
    InvalidStreamEpoch,
    #[error("stream-scoped sequenced event requires seq >= 1")]
    InvalidStreamSeq,
    #[error("missing required idempotency_key for {0}")]
    MissingIdempotencyKey(String),
    #[error("invalid opaque identifier in field {0}")]
    InvalidIdentifier(&'static str),
    #[error("invalid event type syntax: {0}")]
    InvalidEventType(String),
    #[error("invalid W3C traceparent header")]
    InvalidTraceparent,
    #[error("invalid payload for {event_type}: {detail}")]
    InvalidPayload { event_type: String, detail: String },
    #[error("batch limit exceeded: {0}")]
    BatchLimitExceeded(String),
}

impl ProtocolError {
    pub fn golden_tag(&self) -> &'static str {
        match self {
            Self::FrameTooLarge { .. } => "frame_too_large",
            Self::InvalidUtf8 => "invalid_utf8",
            Self::MalformedJson(_) => "malformed_json",
            Self::DepthExceeded { .. } => "depth_exceeded",
            Self::StringTooLarge { .. } => "string_too_large",
            Self::DuplicateKey { .. } => "duplicate_key",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::InvalidDecimalU64 => "invalid_decimal_u64",
            Self::InvalidLane(_) => "invalid_lane",
            Self::InvalidStreamEpoch => "invalid_stream_epoch",
            Self::InvalidStreamSeq => "invalid_stream_seq",
            Self::MissingIdempotencyKey(_) => "missing_idempotency_key",
            Self::InvalidIdentifier(_) => "invalid_identifier",
            Self::InvalidEventType(_) => "invalid_event_type",
            Self::InvalidTraceparent => "invalid_traceparent",
            Self::InvalidPayload { .. } => "invalid_payload",
            Self::BatchLimitExceeded(_) => "batch_limit_exceeded",
        }
    }
}

/// Single-pass O(n) structural JSON pre-validator enforcing:
/// - max_frame_bytes
/// - no leading UTF-8 BOM
/// - max_json_depth
/// - BOTH encoded wire bytes AND decoded UTF-8 bytes <= max_string_bytes
/// - duplicate key rejection across root and all nested objects
pub fn prescan_json(raw: &str, limits: ProtocolLimits) -> Result<(), ProtocolError> {
    if raw.len() > limits.max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge {
            len: raw.len(),
            max: limits.max_frame_bytes,
        });
    }
    if raw.starts_with('\u{feff}') {
        return Err(ProtocolError::MalformedJson(
            "UTF-8 BOM is forbidden".into(),
        ));
    }

    #[derive(Debug)]
    enum Container {
        Object {
            keys: HashSet<String>,
            expect_key: bool,
            expect_colon: bool,
            expect_value: bool,
            first: bool,
        },
        Array {
            expect_value: bool,
            first: bool,
        },
    }

    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<Container> = Vec::with_capacity(16);

    let skip_ws = |idx: &mut usize| {
        while *idx < bytes.len() && matches!(bytes[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };

    let parse_string = |idx: &mut usize| -> Result<String, ProtocolError> {
        if *idx >= bytes.len() || bytes[*idx] != b'"' {
            return Err(ProtocolError::MalformedJson("expected string".into()));
        }
        let start = *idx;
        *idx += 1;
        let mut escaped = false;
        while *idx < bytes.len() {
            let b = bytes[*idx];
            if escaped {
                escaped = false;
                *idx += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                *idx += 1;
                continue;
            }
            if b == b'"' {
                let encoded_inner_len = *idx - start - 1;
                if encoded_inner_len > limits.max_string_bytes {
                    return Err(ProtocolError::StringTooLarge {
                        len: encoded_inner_len,
                        max: limits.max_string_bytes,
                    });
                }
                let slice = &raw[start..=*idx];
                *idx += 1;
                let decoded: String = serde_json::from_str(slice)
                    .map_err(|e| ProtocolError::MalformedJson(e.to_string()))?;
                if decoded.len() > limits.max_string_bytes {
                    return Err(ProtocolError::StringTooLarge {
                        len: decoded.len(),
                        max: limits.max_string_bytes,
                    });
                }
                return Ok(decoded);
            }
            if b < 0x20 {
                return Err(ProtocolError::MalformedJson(
                    "unescaped control char".into(),
                ));
            }
            *idx += 1;
        }
        Err(ProtocolError::MalformedJson("unterminated string".into()))
    };

    skip_ws(&mut i);
    if i >= bytes.len() {
        return Err(ProtocolError::MalformedJson("empty input".into()));
    }

    let mut root_done = false;
    while i < bytes.len() {
        skip_ws(&mut i);
        if i >= bytes.len() {
            break;
        }
        if root_done && stack.is_empty() {
            return Err(ProtocolError::MalformedJson("trailing characters".into()));
        }

        if let Some(Container::Object {
            keys,
            expect_key,
            expect_colon,
            expect_value,
            first,
        }) = stack.last_mut()
        {
            if *expect_key {
                if bytes[i] == b'}' && *first {
                    i += 1;
                    stack.pop();
                    if stack.is_empty() {
                        root_done = true;
                    }
                    continue;
                }
                let key = parse_string(&mut i)?;
                if !keys.insert(key.clone()) {
                    return Err(ProtocolError::DuplicateKey { key });
                }
                *expect_key = false;
                *expect_colon = true;
                *first = false;
                continue;
            }
            if *expect_colon {
                if bytes[i] != b':' {
                    return Err(ProtocolError::MalformedJson("expected ':'".into()));
                }
                i += 1;
                *expect_colon = false;
                *expect_value = true;
                continue;
            }
            if !*expect_value {
                if bytes[i] == b',' {
                    i += 1;
                    *expect_key = true;
                    continue;
                } else if bytes[i] == b'}' {
                    i += 1;
                    stack.pop();
                    if stack.is_empty() {
                        root_done = true;
                    }
                    continue;
                } else {
                    return Err(ProtocolError::MalformedJson(
                        "expected ',' or '}' in object".into(),
                    ));
                }
            }
            *expect_value = false;
        } else if let Some(Container::Array {
            expect_value,
            first,
        }) = stack.last_mut()
        {
            if *expect_value {
                if bytes[i] == b']' && *first {
                    i += 1;
                    stack.pop();
                    if stack.is_empty() {
                        root_done = true;
                    }
                    continue;
                }
                *expect_value = false;
                *first = false;
            } else if bytes[i] == b',' {
                i += 1;
                *expect_value = true;
                continue;
            } else if bytes[i] == b']' {
                i += 1;
                stack.pop();
                if stack.is_empty() {
                    root_done = true;
                }
                continue;
            } else {
                return Err(ProtocolError::MalformedJson(
                    "expected ',' or ']' in array".into(),
                ));
            }
        }

        match bytes[i] {
            b'{' => {
                if stack.len() + 1 > limits.max_json_depth {
                    return Err(ProtocolError::DepthExceeded {
                        max: limits.max_json_depth,
                    });
                }
                i += 1;
                stack.push(Container::Object {
                    keys: HashSet::new(),
                    expect_key: true,
                    expect_colon: false,
                    expect_value: false,
                    first: true,
                });
            }
            b'[' => {
                if stack.len() + 1 > limits.max_json_depth {
                    return Err(ProtocolError::DepthExceeded {
                        max: limits.max_json_depth,
                    });
                }
                i += 1;
                stack.push(Container::Array {
                    expect_value: true,
                    first: true,
                });
            }
            b'"' => {
                let _ = parse_string(&mut i)?;
                if stack.is_empty() {
                    root_done = true;
                }
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}')
                {
                    i += 1;
                }
                if i == start {
                    return Err(ProtocolError::MalformedJson("unexpected token".into()));
                }
                if stack.is_empty() {
                    root_done = true;
                }
            }
        }
    }

    if !stack.is_empty() || !root_done {
        return Err(ProtocolError::MalformedJson("incomplete json".into()));
    }
    Ok(())
}

pub fn decode_envelope_bytes(
    raw: &[u8],
    limits: ProtocolLimits,
) -> Result<Envelope, ProtocolError> {
    if raw.len() > limits.max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge {
            len: raw.len(),
            max: limits.max_frame_bytes,
        });
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProtocolError::MalformedJson(
            "UTF-8 BOM is forbidden".into(),
        ));
    }
    let text = std::str::from_utf8(raw).map_err(|_| ProtocolError::InvalidUtf8)?;
    decode_envelope_str(text, limits)
}

pub fn decode_envelope_str(raw: &str, limits: ProtocolLimits) -> Result<Envelope, ProtocolError> {
    prescan_json(raw, limits)?;

    let val: Value =
        serde_json::from_str(raw).map_err(|e| ProtocolError::MalformedJson(e.to_string()))?;
    let obj = val
        .as_object()
        .ok_or_else(|| ProtocolError::MalformedJson("envelope must be a JSON object".into()))?;

    // Strict integer check on 'v' (rejects 1.0 floats)
    match obj.get("v") {
        Some(Value::Number(n)) => {
            if let Some(v) = n.as_u64() {
                if v != u64::from(PROTOCOL_VERSION_V1) {
                    return Err(ProtocolError::UnsupportedVersion(
                        v.min(u32::MAX as u64) as u32
                    ));
                }
            } else {
                return Err(ProtocolError::MalformedJson(
                    "'v' must be an unsigned integer".into(),
                ));
            }
        }
        _ => {
            return Err(ProtocolError::MalformedJson(
                "missing or non-integer 'v'".into(),
            ))
        }
    }

    for field in ["epoch", "seq"] {
        match obj.get(field) {
            Some(Value::String(s)) => {
                DecimalU64::parse_canonical(s).map_err(|_| ProtocolError::InvalidDecimalU64)?;
            }
            _ => return Err(ProtocolError::InvalidDecimalU64),
        }
    }

    for opt_field in [
        "root_run_id",
        "parent_stream_id",
        "agent_id",
        "message_id",
        "tool_call_id",
        "ts_ms",
        "traceparent",
        "idempotency_key",
    ] {
        if matches!(obj.get(opt_field), Some(Value::Null)) {
            return Err(ProtocolError::MalformedJson(format!(
                "optional envelope field '{opt_field}' must be omitted rather than null"
            )));
        }
    }

    let env: Envelope =
        serde_json::from_value(val).map_err(|e| ProtocolError::MalformedJson(e.to_string()))?;
    validate_envelope(&env, limits)?;
    Ok(env)
}

pub const MAX_SAFE_JSON_INT: u64 = 9_007_199_254_740_991;

pub fn validate_envelope(env: &Envelope, limits: ProtocolLimits) -> Result<(), ProtocolError> {
    if env.v != PROTOCOL_VERSION_V1 {
        return Err(ProtocolError::UnsupportedVersion(env.v));
    }
    if let Some(ts) = env.ts_ms {
        if ts > MAX_SAFE_JSON_INT {
            return Err(ProtocolError::MalformedJson(
                "ts_ms exceeds JS safe integer 2^53-1".into(),
            ));
        }
    }
    if !is_valid_opaque_id(&env.stream_id) {
        return Err(ProtocolError::InvalidIdentifier("stream_id"));
    }
    if !is_valid_opaque_id(&env.run_id) {
        return Err(ProtocolError::InvalidIdentifier("run_id"));
    }
    if !is_valid_event_type_syntax(&env.event_type) {
        return Err(ProtocolError::InvalidEventType(env.event_type.clone()));
    }
    if !env.payload.is_object() {
        return Err(ProtocolError::InvalidPayload {
            event_type: env.event_type.clone(),
            detail: "payload must be a JSON object".into(),
        });
    }

    for (name, opt) in [
        ("root_run_id", &env.root_run_id),
        ("parent_stream_id", &env.parent_stream_id),
        ("agent_id", &env.agent_id),
        ("message_id", &env.message_id),
        ("tool_call_id", &env.tool_call_id),
        ("idempotency_key", &env.idempotency_key),
    ] {
        if let Some(id) = opt {
            if !is_valid_opaque_id(id) {
                return Err(ProtocolError::InvalidIdentifier(name));
            }
        }
    }

    if let Some(tp) = &env.traceparent {
        if !is_valid_traceparent(tp) {
            return Err(ProtocolError::InvalidTraceparent);
        }
    }

    if requires_idempotency_key(&env.event_type) && env.idempotency_key.is_none() {
        return Err(ProtocolError::MissingIdempotencyKey(env.event_type.clone()));
    }

    // Normative Lane Table Enforcement (ADR-0001 / Spec §3)
    let is_conn = env.stream_id == CONN_SCOPE_ID;
    match event_lane(&env.event_type) {
        EventLane::ConnControl => {
            if !is_conn || env.epoch.as_u64() != 0 || env.seq.as_u64() != 0 {
                return Err(ProtocolError::InvalidLane(env.event_type.clone()));
            }
        }
        EventLane::DualError => {
            if is_conn {
                if env.epoch.as_u64() != 0 || env.seq.as_u64() != 0 {
                    return Err(ProtocolError::InvalidLane(env.event_type.clone()));
                }
            } else {
                if env.epoch.as_u64() == 0 {
                    return Err(ProtocolError::InvalidStreamEpoch);
                }
                if env.seq.as_u64() == 0 {
                    return Err(ProtocolError::InvalidStreamSeq);
                }
            }
        }
        EventLane::StreamClientUnsequenced => {
            if is_conn {
                return Err(ProtocolError::InvalidLane(env.event_type.clone()));
            }
            if env.epoch.as_u64() == 0 {
                return Err(ProtocolError::InvalidStreamEpoch);
            }
            if env.seq.as_u64() != 0 {
                return Err(ProtocolError::InvalidLane(env.event_type.clone()));
            }
        }
        EventLane::StreamFifo => {
            if is_conn {
                return Err(ProtocolError::InvalidLane(env.event_type.clone()));
            }
            if env.epoch.as_u64() == 0 {
                return Err(ProtocolError::InvalidStreamEpoch);
            }
            if env.seq.as_u64() == 0 {
                return Err(ProtocolError::InvalidStreamSeq);
            }
        }
    }

    validate_payload(&env.event_type, &env.payload, limits)?;
    Ok(())
}

fn validate_payload(
    event_type: &str,
    payload: &Value,
    limits: ProtocolLimits,
) -> Result<(), ProtocolError> {
    let err = |detail: String| ProtocolError::InvalidPayload {
        event_type: event_type.to_string(),
        detail,
    };

    match event_type {
        "text.delta" => {
            let p: TextDeltaPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.message_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.message_id"));
            }
            if p.text.len() > limits.max_string_bytes {
                return Err(ProtocolError::StringTooLarge {
                    len: p.text.len(),
                    max: limits.max_string_bytes,
                });
            }
        }
        "reasoning.summary.delta" => {
            let p: ReasoningDeltaPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.message_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.message_id"));
            }
            if let Some(src) = &p.source {
                if !matches!(src.as_str(), "provider_native" | "opt_in_tag") {
                    return Err(err("invalid reasoning source".into()));
                }
            }
        }
        "error" | "run.error" => {
            let p: ErrorPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.code.is_empty()
                || p.code.len() > 64
                || !p
                    .code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                return Err(err("invalid error code syntax".into()));
            }
            if !p.class.is_retryable_allowed(p.retryable) {
                return Err(err("contradictory error class and retryable flag".into()));
            }
            if p.message.len() > 2048 {
                return Err(err("error message exceeds 2048 bytes".into()));
            }
            if let Some(ms) = p.retry_after_ms {
                if ms > MAX_SAFE_JSON_INT {
                    return Err(err("retry_after_ms exceeds safe integer 2^53-1".into()));
                }
            }
        }
        "usage.update" => {
            let p: UsagePayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            for (field, val) in [
                ("input_tokens", p.input_tokens),
                ("output_tokens", p.output_tokens),
                ("cached_input_tokens", p.cached_input_tokens),
                ("cache_creation_tokens", p.cache_creation_tokens),
                ("reasoning_tokens", p.reasoning_tokens),
            ] {
                if val > MAX_SAFE_JSON_INT {
                    return Err(err(format!("{field} exceeds safe integer 2^53-1")));
                }
            }
        }
        "terminal.delta" => {
            let p: TerminalDeltaPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.data.len() > limits.max_string_bytes {
                return Err(ProtocolError::StringTooLarge {
                    len: p.data.len(),
                    max: limits.max_string_bytes,
                });
            }
        }
        "terminal.resize" => {
            let p: TerminalResizePayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !(1..=1000).contains(&p.cols) || !(1..=1000).contains(&p.rows) {
                return Err(err("terminal.resize cols/rows must be 1..=1000".into()));
            }
        }
        "file.diff" => {
            let p: FileDiffPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.path.is_empty() || p.path.len() > 1024 {
                return Err(err("invalid file.diff path".into()));
            }
        }
        "media.ref" => {
            let p: MediaRefPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.ref_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.ref_id"));
            }
            if p.mime_type.len() < 3 || p.mime_type.len() > 128 {
                return Err(err("invalid mime_type length".into()));
            }
            if !is_valid_sha256_hex(&p.sha256) {
                return Err(err("invalid sha256 hex".into()));
            }
            if p.size_bytes > MAX_SAFE_JSON_INT || p.expires_at_ms > MAX_SAFE_JSON_INT {
                return Err(err(
                    "media.ref integer field exceeds safe integer 2^53-1".into()
                ));
            }
            if let Some(u) = &p.url {
                if u.len() > 2048 {
                    return Err(err("media.ref url > 2048 bytes".into()));
                }
            }
        }
        "state.snapshot" => {
            let p: StateSnapshotPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !p.state.is_object() {
                return Err(err("state.snapshot state must be an object".into()));
            }
            if let Some(idx) = p.part_index {
                if idx > 63 {
                    return Err(err("invalid snapshot part_index".into()));
                }
            }
            if let Some(total) = p.total_parts {
                if total == 0 || total > 64 {
                    return Err(err("invalid snapshot total_parts".into()));
                }
            }
            if let (Some(idx), Some(total)) = (p.part_index, p.total_parts) {
                if idx >= total {
                    return Err(err("invalid snapshot pagination".into()));
                }
            }
            if let Some(sum) = &p.checksum_sha256 {
                if !is_valid_sha256_hex(sum) {
                    return Err(err("invalid snapshot checksum_sha256".into()));
                }
            }
        }
        "state.patch" => {
            let p: StatePatchPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.ops.len() > MAX_PATCH_OPS {
                return Err(err("state.patch ops exceeds cap".into()));
            }
            for op in &p.ops {
                if !matches!(
                    op.op.as_str(),
                    "add" | "remove" | "replace" | "move" | "copy" | "test"
                ) {
                    return Err(err(format!("invalid RFC 6902 op: {}", op.op)));
                }
                if op.path.len() > 1024 {
                    return Err(err("state.patch path > 1024 bytes".into()));
                }
            }
        }
        "stream.reset" => {
            let p: StreamResetPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !matches!(
                p.reason.as_str(),
                "handover" | "replay_evicted" | "client_requested"
            ) {
                return Err(err("invalid stream.reset reason".into()));
            }
            if p.new_epoch.as_u64() <= p.previous_epoch.as_u64() {
                return Err(err(
                    "stream.reset new_epoch must exceed previous_epoch".into()
                ));
            }
        }
        "control.cancel" => {
            let p: ControlCancelPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.target_stream_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.target_stream_id"));
            }
            if let Some(cid) = &p.connection_id {
                if !is_valid_opaque_id(cid) {
                    return Err(ProtocolError::InvalidIdentifier("payload.connection_id"));
                }
            }
        }
        "control.abort_all" => {
            let p: ControlAbortAllPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if let Some(rid) = &p.root_run_id {
                if !is_valid_opaque_id(rid) {
                    return Err(ProtocolError::InvalidIdentifier("payload.root_run_id"));
                }
            }
            if let Some(cid) = &p.connection_id {
                if !is_valid_opaque_id(cid) {
                    return Err(ProtocolError::InvalidIdentifier("payload.connection_id"));
                }
            }
        }
        "control.pause" | "control.resume" => {
            let p: ControlTogglePayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.target_stream_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.target_stream_id"));
            }
            if let Some(cid) = &p.connection_id {
                if !is_valid_opaque_id(cid) {
                    return Err(ProtocolError::InvalidIdentifier("payload.connection_id"));
                }
            }
        }
        "control.steer" => {
            let p: ControlSteerPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.target_stream_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.target_stream_id"));
            }
            if p.instruction.is_empty() || p.instruction.len() > 16_384 {
                return Err(err(
                    "control.steer instruction must be 1..=16384 bytes".into()
                ));
            }
        }
        "flow.credit" => {
            let p: FlowCreditPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.credits.is_empty() || p.credits.len() > 128 {
                return Err(err("flow.credit credits must be 1..=128".into()));
            }
            for item in &p.credits {
                if !is_valid_opaque_id(&item.stream_id) {
                    return Err(ProtocolError::InvalidIdentifier("credits[].stream_id"));
                }
                if item.add_events == 0 || item.add_events > 10_000 {
                    return Err(err("flow.credit add_events must be 1..=10000".into()));
                }
                if let Some(ab) = item.add_bytes {
                    if ab > 1_048_576 {
                        return Err(err("flow.credit add_bytes > 1048576".into()));
                    }
                }
            }
        }
        "interaction.request" => {
            let p: InteractionRequestPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.interaction_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.interaction_id"));
            }
            if !is_valid_opaque_id(&p.interaction_nonce) {
                return Err(ProtocolError::InvalidIdentifier(
                    "payload.interaction_nonce",
                ));
            }
            if !matches!(p.kind.as_str(), "approval" | "question" | "form") {
                return Err(err("invalid interaction.request kind".into()));
            }
            if !matches!(p.timeout_action.as_str(), "deny" | "cancel") {
                return Err(err("invalid interaction.request timeout_action".into()));
            }
            if p.expires_in_ms == 0 || p.expires_in_ms > 3_600_000 {
                return Err(err("expires_in_ms must be 1..=3600000".into()));
            }
            if let Some(h) = &p.args_sha256 {
                if !is_valid_sha256_hex(h) {
                    return Err(err("invalid args_sha256".into()));
                }
            }
        }
        "interaction.response" => {
            let p: InteractionResponsePayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.interaction_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.interaction_id"));
            }
            if !is_valid_opaque_id(&p.interaction_nonce) {
                return Err(ProtocolError::InvalidIdentifier(
                    "payload.interaction_nonce",
                ));
            }
            if !matches!(
                p.decision.as_str(),
                "approve" | "deny" | "answer" | "cancel"
            ) {
                return Err(err("invalid interaction.response decision".into()));
            }
            if let Some(h) = &p.args_sha256 {
                if !is_valid_sha256_hex(h) {
                    return Err(err("invalid args_sha256".into()));
                }
            }
            if let Some(cid) = &p.connection_id {
                if !is_valid_opaque_id(cid) {
                    return Err(ProtocolError::InvalidIdentifier("payload.connection_id"));
                }
            }
        }
        "interaction.resolved" => {
            let p: InteractionResolvedPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.interaction_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.interaction_id"));
            }
            if !matches!(
                p.outcome.as_str(),
                "approved" | "denied" | "answered" | "expired" | "cancelled"
            ) {
                return Err(err("invalid interaction.resolved outcome".into()));
            }
            if !matches!(p.source.as_str(), "user" | "timeout" | "cancel") {
                return Err(err("invalid interaction.resolved source".into()));
            }
        }
        "auth.challenge" => {
            let p: AuthChallengePayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if !is_valid_opaque_id(&p.challenge_id) {
                return Err(ProtocolError::InvalidIdentifier("payload.challenge_id"));
            }
            if p.expires_at_ms > MAX_SAFE_JSON_INT {
                return Err(err(
                    "auth.challenge expires_at_ms exceeds safe integer 2^53-1".into(),
                ));
            }
            if !matches!(p.reason.as_str(), "expiring_soon" | "reverify") {
                return Err(err("invalid auth.challenge reason".into()));
            }
        }
        "auth.refresh" => {
            let p: AuthRefreshPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if let Some(ch) = &p.challenge_id {
                if !is_valid_opaque_id(ch) {
                    return Err(ProtocolError::InvalidIdentifier("payload.challenge_id"));
                }
            }
            if p.token.len() < 16 || p.token.len() > 4096 {
                return Err(err("auth.refresh token must be 16..=4096 bytes".into()));
            }
            if let Some(cid) = &p.connection_id {
                if !is_valid_opaque_id(cid) {
                    return Err(ProtocolError::InvalidIdentifier("payload.connection_id"));
                }
            }
        }
        "auth.ack" => {
            let p: AuthAckPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.expires_at_ms > MAX_SAFE_JSON_INT {
                return Err(err(
                    "auth.ack expires_at_ms exceeds safe integer 2^53-1".into()
                ));
            }
        }
        "resume.request" => {
            let p: ResumeRequestPayload =
                serde_json::from_value(payload.clone()).map_err(|e| err(e.to_string()))?;
            if p.resume_token.len() < 16 || p.resume_token.len() > 1024 {
                return Err(err("invalid resume_token length".into()));
            }
            if p.total_pages == 0
                || p.total_pages > MAX_TOTAL_RESUME_PAGES
                || p.page_index >= p.total_pages
            {
                return Err(err("invalid resume page_index/total_pages".into()));
            }
            if p.cursors.len() > limits.max_cursors_per_resume_page {
                return Err(err(format!(
                    "resume page cursors {} exceeds cap {}",
                    p.cursors.len(),
                    limits.max_cursors_per_resume_page
                )));
            }
            for c in &p.cursors {
                if !is_valid_opaque_id(&c.stream_id) {
                    return Err(ProtocolError::InvalidIdentifier("cursors[].stream_id"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

pub fn encode_envelope(env: &Envelope, limits: ProtocolLimits) -> Result<Vec<u8>, ProtocolError> {
    validate_envelope(env, limits)?;
    let bytes = serde_json::to_vec(env).map_err(|e| ProtocolError::MalformedJson(e.to_string()))?;
    if bytes.len() > limits.max_frame_bytes {
        return Err(ProtocolError::FrameTooLarge {
            len: bytes.len(),
            max: limits.max_frame_bytes,
        });
    }
    Ok(bytes)
}

/// Encodes `1..=limits.max_batch_events` validated envelopes into a compact JSON array batch
/// frame bounded by `limits.max_batch_bytes`. Every envelope is validated and frame-capped.
pub fn encode_batch(
    envelopes: &[Envelope],
    limits: ProtocolLimits,
) -> Result<Vec<u8>, ProtocolError> {
    if envelopes.is_empty() || envelopes.len() > limits.max_batch_events {
        return Err(ProtocolError::InvalidPayload {
            event_type: "batch".into(),
            detail: format!(
                "batch size {} must be in 1..={}",
                envelopes.len(),
                limits.max_batch_events
            ),
        });
    }
    let mut out = Vec::with_capacity(
        envelopes
            .len()
            .saturating_mul(256)
            .min(limits.max_batch_bytes),
    );
    out.push(b'[');
    for (idx, env) in envelopes.iter().enumerate() {
        let item = encode_envelope(env, limits)?;
        let extra = if idx > 0 { 1 } else { 0 };
        let projected = out.len() + extra + item.len() + 1; // +1 for closing ']'
        if projected > limits.max_batch_bytes {
            return Err(ProtocolError::FrameTooLarge {
                len: projected,
                max: limits.max_batch_bytes,
            });
        }
        if idx > 0 {
            out.push(b',');
        }
        out.extend_from_slice(&item);
    }
    out.push(b']');
    Ok(out)
}

fn split_batch_slices(raw: &str, limits: ProtocolLimits) -> Result<Vec<&str>, ProtocolError> {
    if raw.len() > limits.max_batch_bytes {
        return Err(ProtocolError::FrameTooLarge {
            len: raw.len(),
            max: limits.max_batch_bytes,
        });
    }
    let b = raw.as_bytes();
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProtocolError::MalformedJson(
            "UTF-8 BOM is forbidden".into(),
        ));
    }
    let n = b.len();
    let mut i = 0usize;
    let skip_ws = |pos: &mut usize| {
        while *pos < n && matches!(b[*pos], b' ' | b'\t' | b'\n' | b'\r') {
            *pos += 1;
        }
    };
    skip_ws(&mut i);
    if i >= n || b[i] != b'[' {
        return Err(ProtocolError::MalformedJson(
            "Batch frame must be a JSON array".into(),
        ));
    }
    i += 1;
    skip_ws(&mut i);
    if i < n && b[i] == b']' {
        return Err(ProtocolError::InvalidPayload {
            event_type: "batch".into(),
            detail: "batch must contain at least 1 envelope".into(),
        });
    }

    let mut items = Vec::new();
    while i < n {
        skip_ws(&mut i);
        if i >= n || b[i] != b'{' {
            return Err(ProtocolError::MalformedJson(
                "Batch elements must be JSON objects".into(),
            ));
        }
        if items.len() >= limits.max_batch_events {
            return Err(ProtocolError::InvalidPayload {
                event_type: "batch".into(),
                detail: format!(
                    "batch exceeds max_batch_events ({})",
                    limits.max_batch_events
                ),
            });
        }
        let start = i;
        let mut obj_depth = 0usize;
        let mut in_str = false;
        let mut closed = false;
        while i < n {
            let c = b[i];
            if in_str {
                if c == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                if c == b'"' {
                    in_str = false;
                }
                i += 1;
            } else {
                match c {
                    b'"' => in_str = true,
                    b'{' => obj_depth += 1,
                    b'}' => {
                        obj_depth -= 1;
                        if obj_depth == 0 {
                            i += 1;
                            items.push(&raw[start..i]);
                            closed = true;
                            break;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
        }
        if !closed {
            return Err(ProtocolError::MalformedJson(
                "Unterminated object in batch frame".into(),
            ));
        }
        skip_ws(&mut i);
        if i >= n {
            return Err(ProtocolError::MalformedJson(
                "Unterminated batch array".into(),
            ));
        }
        match b[i] {
            b',' => {
                i += 1;
                continue;
            }
            b']' => {
                i += 1;
                skip_ws(&mut i);
                if i < n {
                    return Err(ProtocolError::MalformedJson(
                        "Trailing characters after batch array".into(),
                    ));
                }
                return Ok(items);
            }
            _ => {
                return Err(ProtocolError::MalformedJson(
                    "Expected ',' or ']' in batch array".into(),
                ));
            }
        }
    }
    Err(ProtocolError::MalformedJson(
        "Unterminated batch array".into(),
    ))
}

/// Decodes and strictly validates every envelope inside a normative ZSP JSON batch array string.
pub fn decode_batch_str(raw: &str, limits: ProtocolLimits) -> Result<Vec<Envelope>, ProtocolError> {
    let slices = split_batch_slices(raw, limits)?;
    let mut out = Vec::with_capacity(slices.len());
    for s in slices {
        out.push(decode_envelope_str(s, limits)?);
    }
    Ok(out)
}

/// Decodes and strictly validates every envelope inside a normative ZSP UTF-8 batch byte buffer.
pub fn decode_batch_bytes(
    raw: &[u8],
    limits: ProtocolLimits,
) -> Result<Vec<Envelope>, ProtocolError> {
    if raw.len() > limits.max_batch_bytes {
        return Err(ProtocolError::FrameTooLarge {
            len: raw.len(),
            max: limits.max_batch_bytes,
        });
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProtocolError::MalformedJson(
            "UTF-8 BOM is forbidden".into(),
        ));
    }
    let s = std::str::from_utf8(raw).map_err(|_| ProtocolError::InvalidUtf8)?;
    decode_batch_str(s, limits)
}

/// Decodes either a single ZSP envelope object or a ZSP batch array from a JSON string.
pub fn decode_frame_or_batch_str(
    raw: &str,
    limits: ProtocolLimits,
) -> Result<Vec<Envelope>, ProtocolError> {
    let b = raw.as_bytes();
    if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProtocolError::MalformedJson(
            "UTF-8 BOM is forbidden".into(),
        ));
    }
    if let Some(&first) = b
        .iter()
        .find(|&&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
    {
        if first == b'[' {
            return decode_batch_str(raw, limits);
        }
    }
    Ok(vec![decode_envelope_str(raw, limits)?])
}

/// Decodes either a single ZSP envelope object or a ZSP batch array from UTF-8 bytes.
pub fn decode_frame_or_batch_bytes(
    raw: &[u8],
    limits: ProtocolLimits,
) -> Result<Vec<Envelope>, ProtocolError> {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProtocolError::MalformedJson(
            "UTF-8 BOM is forbidden".into(),
        ));
    }
    if let Some(&first) = raw
        .iter()
        .find(|&&c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r'))
    {
        if first == b'[' {
            return decode_batch_bytes(raw, limits);
        }
    }
    Ok(vec![decode_envelope_bytes(raw, limits)?])
}
