#![forbid(unsafe_code)]
#![deny(clippy::all)]

//! ZeroLog Stream Protocol (ZSP) v1 — Normative Rust SDK.

pub mod framing;
pub mod limits;
pub mod negotiation;
pub mod tracker;
pub mod types;
pub mod validate;

pub use framing::{format_sse_frame, DecodedSseEvent, LineFrameDecoder, SseFrameDecoder};
pub use limits::ProtocolLimits;
pub use negotiation::{negotiate, ClientHello, NegotiatedSession, ServerCapabilities};
pub use tracker::{ApplyOutcome, StreamCursorState, StreamTracker};
pub use types::{
    canonical_json_string, event_lane, DecimalU64, Envelope, ErrorClass, ErrorPayload, ErrorScope,
    EventLane, FileDiffPayload, MediaRefPayload, ReasoningDeltaPayload, ResumeCursor,
    ResumeRequestPayload, Rfc6902Op, StatePatchPayload, StateSnapshotPayload, StreamResetPayload,
    TerminalChannel, TerminalDeltaPayload, TerminalResizePayload, TextDeltaPayload, UsageKind,
    UsagePayload,
};
pub use validate::{
    decode_batch_bytes, decode_batch_str, decode_envelope_bytes, decode_envelope_str,
    decode_frame_or_batch_bytes, decode_frame_or_batch_str, encode_batch, encode_envelope,
    prescan_json, validate_envelope, ProtocolError,
};
