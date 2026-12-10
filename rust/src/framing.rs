//! Bounded incremental UTF-8 frame decoders for NDJSON and Server-Sent Events (SSE).
//! Rejects UTF-8 BOM explicitly (matching TS `ignoreBOM: true`) and enforces `max_frame_bytes`
//! before unbounded buffering. Decode errors are `fatal_session` per ZSP Spec §6.

use crate::limits::ProtocolLimits;
use crate::types::Envelope;
use crate::validate::{decode_envelope_bytes, ProtocolError};
use bytes::BytesMut;

#[derive(Debug)]
pub struct LineFrameDecoder {
    limits: ProtocolLimits,
    buf: BytesMut,
    seen_any: bool,
}

impl LineFrameDecoder {
    pub fn new(limits: ProtocolLimits) -> Self {
        Self {
            limits,
            buf: BytesMut::with_capacity(4096),
            seen_any: false,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Envelope>, ProtocolError> {
        let mut out = Vec::new();
        let mut slice = chunk;
        while !slice.is_empty() {
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                let needed = self.buf.len() + pos;
                if needed > self.limits.max_frame_bytes + 1 {
                    self.buf.clear();
                    return Err(ProtocolError::FrameTooLarge {
                        len: needed,
                        max: self.limits.max_frame_bytes,
                    });
                }
                self.buf.extend_from_slice(&slice[..pos]);
                slice = &slice[pos + 1..];

                if self.buf.ends_with(b"\r") {
                    self.buf.truncate(self.buf.len() - 1);
                }
                if !self.seen_any {
                    self.seen_any = true;
                    if self.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                        self.buf.clear();
                        return Err(ProtocolError::MalformedJson(
                            "UTF-8 BOM is forbidden".into(),
                        ));
                    }
                }
                if !self.buf.is_empty() {
                    let frame = self.buf.split().freeze();
                    out.push(decode_envelope_bytes(&frame, self.limits)?);
                }
            } else {
                let needed = self.buf.len() + slice.len();
                if needed > self.limits.max_frame_bytes + 1 {
                    self.buf.clear();
                    return Err(ProtocolError::FrameTooLarge {
                        len: needed,
                        max: self.limits.max_frame_bytes,
                    });
                }
                self.buf.extend_from_slice(slice);
                if !self.seen_any && self.buf.len() >= 3 {
                    self.seen_any = true;
                    if self.buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
                        self.buf.clear();
                        return Err(ProtocolError::MalformedJson(
                            "UTF-8 BOM is forbidden".into(),
                        ));
                    }
                }
                break;
            }
        }
        Ok(out)
    }
}

#[derive(Debug)]
pub struct SseFrameDecoder {
    limits: ProtocolLimits,
    line_buf: BytesMut,
    event_name: Option<String>,
    event_id: Option<String>,
    data_buf: BytesMut,
    has_data: bool,
    seen_first_line: bool,
}

#[derive(Debug, Clone)]
pub struct DecodedSseEvent {
    pub event_name: String,
    pub event_id: Option<String>,
    pub envelope: Envelope,
}

impl SseFrameDecoder {
    pub fn new(limits: ProtocolLimits) -> Self {
        Self {
            limits,
            line_buf: BytesMut::with_capacity(1024),
            event_name: None,
            event_id: None,
            data_buf: BytesMut::with_capacity(4096),
            has_data: false,
            seen_first_line: false,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<DecodedSseEvent>, ProtocolError> {
        let mut out = Vec::new();
        let max_line = self.limits.max_frame_bytes + 64;
        let mut slice = chunk;

        while !slice.is_empty() {
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                let total_len = self.line_buf.len() + pos;
                if total_len > max_line {
                    self.reset_event();
                    self.line_buf.clear();
                    return Err(ProtocolError::FrameTooLarge {
                        len: total_len,
                        max: self.limits.max_frame_bytes,
                    });
                }
                self.line_buf.extend_from_slice(&slice[..pos]);
                slice = &slice[pos + 1..];

                if self.line_buf.ends_with(b"\r") {
                    self.line_buf.truncate(self.line_buf.len() - 1);
                }

                let line_bytes = self.line_buf.split().freeze();
                if !self.seen_first_line {
                    self.seen_first_line = true;
                    if line_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
                        self.reset_event();
                        return Err(ProtocolError::MalformedJson(
                            "UTF-8 BOM is forbidden on SSE stream".into(),
                        ));
                    }
                }
                if line_bytes.is_empty() {
                    if let Some(ev) = self.flush_event()? {
                        out.push(ev);
                    }
                    continue;
                }

                if line_bytes[0] == b':' {
                    continue;
                }

                let (field, value) = match line_bytes.iter().position(|&b| b == b':') {
                    Some(colon) => {
                        let f = &line_bytes[..colon];
                        let mut v = &line_bytes[colon + 1..];
                        if v.first() == Some(&b' ') {
                            v = &v[1..];
                        }
                        (f, v)
                    }
                    None => (&line_bytes[..], &[][..]),
                };

                // Strict UTF-8 on SSE field name (parity with TS decoder)
                let _ = std::str::from_utf8(field).map_err(|_| ProtocolError::InvalidUtf8)?;

                match field {
                    b"event" => {
                        let s =
                            std::str::from_utf8(value).map_err(|_| ProtocolError::InvalidUtf8)?;
                        if s.len() > 64 {
                            return Err(ProtocolError::FrameTooLarge {
                                len: s.len(),
                                max: 64,
                            });
                        }
                        self.event_name = Some(s.to_string());
                    }
                    b"id" => {
                        let s =
                            std::str::from_utf8(value).map_err(|_| ProtocolError::InvalidUtf8)?;
                        if s.len() > 128 {
                            return Err(ProtocolError::FrameTooLarge {
                                len: s.len(),
                                max: 128,
                            });
                        }
                        self.event_id = Some(s.to_string());
                    }
                    b"data" => {
                        let extra = if self.has_data { 1 } else { 0 };
                        let total_data = self.data_buf.len() + extra + value.len();
                        if total_data > self.limits.max_frame_bytes {
                            self.reset_event();
                            return Err(ProtocolError::FrameTooLarge {
                                len: total_data,
                                max: self.limits.max_frame_bytes,
                            });
                        }
                        if extra == 1 {
                            self.data_buf.extend_from_slice(b"\n");
                        }
                        self.data_buf.extend_from_slice(value);
                        self.has_data = true;
                    }
                    _ => {}
                }
            } else {
                let total_len = self.line_buf.len() + slice.len();
                if total_len > max_line {
                    self.reset_event();
                    self.line_buf.clear();
                    return Err(ProtocolError::FrameTooLarge {
                        len: total_len,
                        max: self.limits.max_frame_bytes,
                    });
                }
                self.line_buf.extend_from_slice(slice);
                break;
            }
        }
        Ok(out)
    }

    fn flush_event(&mut self) -> Result<Option<DecodedSseEvent>, ProtocolError> {
        if !self.has_data {
            self.reset_event();
            return Ok(None);
        }
        let data = self.data_buf.split().freeze();
        self.has_data = false;
        let event_name = self
            .event_name
            .take()
            .unwrap_or_else(|| "message".to_string());
        let event_id = self.event_id.take();
        let envelope = decode_envelope_bytes(&data, self.limits)?;
        Ok(Some(DecodedSseEvent {
            event_name,
            event_id,
            envelope,
        }))
    }

    fn reset_event(&mut self) {
        self.event_name = None;
        self.event_id = None;
        self.data_buf.clear();
        self.has_data = false;
    }
}

pub fn format_sse_frame(
    envelope: &Envelope,
    short_id: Option<&str>,
    limits: ProtocolLimits,
) -> Result<String, ProtocolError> {
    if let Some(id) = short_id {
        if id.len() > 128 {
            return Err(ProtocolError::FrameTooLarge {
                len: id.len(),
                max: 128,
            });
        }
        if id.bytes().any(|b| b == b'\n' || b == b'\r' || b == 0) {
            return Err(ProtocolError::InvalidIdentifier("sse_id"));
        }
    }
    let encoded = crate::validate::encode_envelope(envelope, limits)?;
    let json = String::from_utf8(encoded).map_err(|_| ProtocolError::InvalidUtf8)?;
    let mut out = String::with_capacity(json.len() + 48);
    out.push_str("event: zsp\n");
    if let Some(id) = short_id {
        out.push_str("id: ");
        out.push_str(id);
        out.push('\n');
    }
    out.push_str("data: ");
    out.push_str(&json);
    out.push_str("\n\n");
    Ok(out)
}
