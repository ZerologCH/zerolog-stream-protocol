//! Core normative ZSP v1 types, decimal-string u64 representation, lane table, and error taxonomy.

use crate::limits::{MAX_EVENT_TYPE_BYTES, MAX_ID_BYTES};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// Unsigned 64-bit integer serialized strictly as a canonical base-10 ASCII decimal string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DecimalU64(pub u64);

impl DecimalU64 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub fn parse_canonical(s: &str) -> Result<Self, &'static str> {
        if s.is_empty() || s.len() > 20 {
            return Err("invalid_decimal_u64");
        }
        let bytes = s.as_bytes();
        if bytes.len() > 1 && bytes[0] == b'0' {
            return Err("invalid_decimal_u64");
        }
        if !bytes.iter().all(|b| b.is_ascii_digit()) {
            return Err("invalid_decimal_u64");
        }
        s.parse::<u64>()
            .map(DecimalU64)
            .map_err(|_| "invalid_decimal_u64")
    }
}

impl fmt::Display for DecimalU64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for DecimalU64 {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

impl FromStr for DecimalU64 {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_canonical(s)
    }
}

impl Serialize for DecimalU64 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for DecimalU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DecimalVisitor;
        impl<'de> serde::de::Visitor<'de> for DecimalVisitor {
            type Value = DecimalU64;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a canonical base-10 ASCII decimal string representing u64")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                DecimalU64::parse_canonical(value).map_err(serde::de::Error::custom)
            }
        }
        deserializer.deserialize_str(DecimalVisitor)
    }
}

/// Normative ZSP v1 closed error classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Retryable,
    FatalStream,
    FatalSession,
    AuthExpired,
    AuthRevoked,
    BudgetExhausted,
    RateLimited,
    ProviderError,
    PolicyBlocked,
    GapUnrecoverable,
    StalledUpstream,
}

impl ErrorClass {
    /// Normative `class -> retryable` compatibility rule (Spec §5 / ADR-0001).
    pub fn is_retryable_allowed(self, retryable: bool) -> bool {
        match self {
            Self::Retryable | Self::RateLimited => retryable,
            Self::FatalStream
            | Self::FatalSession
            | Self::AuthExpired
            | Self::AuthRevoked
            | Self::BudgetExhausted
            | Self::PolicyBlocked
            | Self::GapUnrecoverable => !retryable,
            Self::ProviderError | Self::StalledUpstream => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorScope {
    Stream,
    Session,
    Connection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    pub code: String,
    pub class: ErrorClass,
    pub retryable: bool,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ErrorScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reauth_required: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageKind {
    Estimated,
    Final,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsagePayload {
    pub kind: UsageKind,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default)]
    pub cached_input_tokens: u64,
    #[serde(default)]
    pub cache_creation_tokens: u64,
    #[serde(default)]
    pub reasoning_tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeCursor {
    pub stream_id: String,
    pub epoch: DecimalU64,
    pub last_seq: DecimalU64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeRequestPayload {
    pub resume_token: String,
    pub page_index: u32,
    pub total_pages: u32,
    pub cursors: Vec<ResumeCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalChannel {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalDeltaPayload {
    pub channel: TerminalChannel,
    pub data: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coalesced: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalResizePayload {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextDeltaPayload {
    pub message_id: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningDeltaPayload {
    pub message_id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRefPayload {
    pub ref_id: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub expires_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileDiffPayload {
    pub path: String,
    pub unified_diff: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rfc6902Op {
    pub op: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatePatchPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_seq: Option<DecimalU64>,
    pub ops: Vec<Rfc6902Op>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateSnapshotPayload {
    pub snapshot_seq: DecimalU64,
    pub state: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_parts: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamResetPayload {
    pub previous_epoch: DecimalU64,
    pub new_epoch: DecimalU64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlCancelPayload {
    pub target_stream_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel_children: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_gen: Option<DecimalU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlAbortAllPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_gen: Option<DecimalU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlTogglePayload {
    pub target_stream_id: String,
    pub control_seq: DecimalU64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_gen: Option<DecimalU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlSteerPayload {
    pub target_stream_id: String,
    pub instruction: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_gen: Option<DecimalU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowCreditItem {
    pub stream_id: String,
    pub add_events: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add_bytes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowCreditPayload {
    pub credits: Vec<FlowCreditItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionRequestPayload {
    pub interaction_id: String,
    pub interaction_nonce: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_canonical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale_untrusted: Option<String>,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<InteractionOption>>,
    pub expires_in_ms: u64,
    pub timeout_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionResponsePayload {
    pub interaction_id: String,
    pub interaction_nonce: String,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub args_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_gen: Option<DecimalU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractionResolvedPayload {
    pub interaction_id: String,
    pub outcome: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_subject: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthChallengePayload {
    pub challenge_id: String,
    pub auth_gen: DecimalU64,
    pub expires_at_ms: u64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthRefreshPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    pub expected_auth_gen: DecimalU64,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_gen: Option<DecimalU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthAckPayload {
    pub auth_gen: DecimalU64,
    pub expires_at_ms: u64,
}

/// Normative ZSP v1 Event Envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub v: u32,
    pub stream_id: String,
    pub run_id: String,
    pub epoch: DecimalU64,
    pub seq: DecimalU64,
    #[serde(rename = "type")]
    pub event_type: String,
    pub payload: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_stream_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLane {
    ConnControl,
    DualError,
    StreamClientUnsequenced,
    StreamFifo,
}

pub const KNOWN_EVENT_TYPES: &[&str] = &[
    "run.start",
    "run.end",
    "run.error",
    "stream.open",
    "stream.close",
    "stream.reset",
    "agent.start",
    "agent.status",
    "agent.end",
    "message.start",
    "message.end",
    "text.delta",
    "reasoning.summary.delta",
    "tool.start",
    "tool.args.delta",
    "tool.result",
    "tool.end",
    "tool.error",
    "state.snapshot",
    "state.patch",
    "terminal.delta",
    "terminal.resize",
    "terminal.exit",
    "file.diff",
    "progress.update",
    "media.ref",
    "interaction.request",
    "interaction.response",
    "interaction.resolved",
    "control.cancel",
    "control.abort_all",
    "control.pause",
    "control.resume",
    "control.steer",
    "control.ack",
    "usage.update",
    "hello",
    "hello.ack",
    "flow.credit",
    "heartbeat",
    "resume.request",
    "resume.result",
    "auth.challenge",
    "auth.refresh",
    "auth.ack",
    "error",
];

pub fn event_lane(event_type: &str) -> EventLane {
    match event_type {
        "hello" | "hello.ack" | "heartbeat" | "flow.credit" | "resume.request"
        | "resume.result" | "auth.challenge" | "auth.refresh" | "auth.ack" | "control.cancel"
        | "control.abort_all" | "control.pause" | "control.resume" | "control.steer"
        | "control.ack" => EventLane::ConnControl,
        "error" => EventLane::DualError,
        "interaction.response" => EventLane::StreamClientUnsequenced,
        _ => EventLane::StreamFifo,
    }
}

pub fn is_known_event_type(event_type: &str) -> bool {
    KNOWN_EVENT_TYPES.contains(&event_type)
}

pub fn requires_idempotency_key(event_type: &str) -> bool {
    matches!(
        event_type,
        "control.cancel"
            | "control.abort_all"
            | "control.pause"
            | "control.resume"
            | "control.steer"
            | "interaction.response"
            | "resume.request"
            | "auth.refresh"
    )
}

pub fn is_valid_opaque_id(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_ID_BYTES {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn is_valid_event_type_syntax(s: &str) -> bool {
    if s.len() < 5 || s.len() > MAX_EVENT_TYPE_BYTES {
        return false;
    }
    if matches!(s, "hello" | "heartbeat" | "error") {
        return true;
    }
    let mut count = 0usize;
    for part in s.split('.') {
        count += 1;
        let bytes = part.as_bytes();
        if bytes.is_empty() || !bytes[0].is_ascii_lowercase() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        {
            return false;
        }
    }
    count >= 2
}

pub fn is_valid_traceparent(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 4 {
        return false;
    }
    let is_lower_hex = |p: &str, len: usize| {
        p.len() == len
            && p.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    is_lower_hex(parts[0], 2)
        && parts[0] != "ff"
        && is_lower_hex(parts[1], 32)
        && parts[1].bytes().any(|b| b != b'0')
        && is_lower_hex(parts[2], 16)
        && parts[2].bytes().any(|b| b != b'0')
        && is_lower_hex(parts[3], 2)
}

/// Deterministic sorted-key canonical JSON (RFC 8785 / JCS object-key ordering)
/// shared identically between Rust and TypeScript SDKs for idempotency and digest hashing.
pub fn canonical_json_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(arr) => {
            let mut out = String::from("[");
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json_string(item));
            }
            out.push(']');
            out
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = String::from("{");
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                out.push_str(&canonical_json_string(v));
            }
            out.push('}');
            out
        }
    }
}
