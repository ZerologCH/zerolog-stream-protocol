//! Normative protocol bounds for ZSP v1.

pub const PROTOCOL_VERSION_V1: u32 = 1;
pub const CONN_SCOPE_ID: &str = "_conn";

pub const MIN_NEGOTIATED_FRAME_BYTES: usize = 16_384;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 65_536;
pub const RECOMMENDED_SEGMENT_BYTES: usize = 16_384;
pub const DEFAULT_MAX_STRING_BYTES: usize = 49_152;
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;
pub const DEFAULT_MAX_BATCH_EVENTS: usize = 64;
pub const DEFAULT_MAX_BATCH_BYTES: usize = 262_144;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_EVENT_TYPE_BYTES: usize = 64;
pub const MAX_CURSORS_PER_RESUME_PAGE: usize = 128;
pub const MAX_TOTAL_RESUME_PAGES: u32 = 64;
pub const MAX_TOTAL_TRACKED_STREAMS: usize = 1_024;
pub const MAX_PATCH_OPS: usize = 128;
pub const DEFAULT_HEARTBEAT_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolLimits {
    pub max_frame_bytes: usize,
    pub max_string_bytes: usize,
    pub max_json_depth: usize,
    pub max_batch_events: usize,
    pub max_batch_bytes: usize,
    pub max_cursors_per_resume_page: usize,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_string_bytes: DEFAULT_MAX_STRING_BYTES,
            max_json_depth: DEFAULT_MAX_JSON_DEPTH,
            max_batch_events: DEFAULT_MAX_BATCH_EVENTS,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_cursors_per_resume_page: MAX_CURSORS_PER_RESUME_PAGE,
        }
    }
}
