//! Fail-closed capability negotiation for ZSP v1 (ADR-0002 hardened).

use crate::limits::{DEFAULT_HEARTBEAT_MS, MIN_NEGOTIATED_FRAME_BYTES};
use crate::types::{ErrorClass, ErrorPayload, ErrorScope};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCapabilities {
    pub versions: Vec<u32>,
    pub codecs: Vec<String>,
    pub supported_features: Vec<String>,
    pub max_frame_bytes: usize,
    pub min_heartbeat_ms: u64,
    pub max_heartbeat_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientHello {
    pub versions: Vec<u32>,
    pub codecs: Vec<String>,
    #[serde(default)]
    pub required_features: Vec<String>,
    #[serde(default)]
    pub optional_features: Vec<String>,
    #[serde(default)]
    pub max_frame_bytes: Option<usize>,
    #[serde(default)]
    pub heartbeat_ms: Option<u64>,
    #[serde(default)]
    pub auth_refresh_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiatedSession {
    pub version: u32,
    pub codec: String,
    pub accepted_features: Vec<String>,
    pub max_frame_bytes: usize,
    pub heartbeat_ms: u64,
    pub auth_refresh_mode: String,
}

pub fn negotiate(
    server: &ServerCapabilities,
    client: &ClientHello,
) -> Result<NegotiatedSession, ErrorPayload> {
    let version = client
        .versions
        .iter()
        .copied()
        .filter(|v| server.versions.contains(v))
        .max()
        .ok_or_else(|| ErrorPayload {
            code: "ZSP_E_UNSUPPORTED_VERSION".into(),
            class: ErrorClass::FatalSession,
            retryable: false,
            message: "No mutually supported ZSP major version.".into(),
            retry_after_ms: None,
            scope: Some(ErrorScope::Connection),
            reauth_required: None,
        })?;

    let codec = client
        .codecs
        .iter()
        .find(|c| server.codecs.contains(c))
        .cloned()
        .ok_or_else(|| ErrorPayload {
            code: "ZSP_E_UNSUPPORTED_CODEC".into(),
            class: ErrorClass::FatalSession,
            retryable: false,
            message: "No mutually supported codec.".into(),
            retry_after_ms: None,
            scope: Some(ErrorScope::Connection),
            reauth_required: None,
        })?;

    let supported: HashSet<&str> = server
        .supported_features
        .iter()
        .map(String::as_str)
        .collect();

    for req in &client.required_features {
        if !supported.contains(req.as_str()) {
            return Err(ErrorPayload {
                code: "ZSP_E_UNSUPPORTED_REQUIRED_FEATURE".into(),
                class: ErrorClass::PolicyBlocked,
                retryable: false,
                message: format!("Required feature '{}' is not supported by server.", req),
                retry_after_ms: None,
                scope: Some(ErrorScope::Connection),
                reauth_required: None,
            });
        }
    }

    let mut accepted_features = Vec::new();
    let mut seen = HashSet::new();
    for feat in client
        .required_features
        .iter()
        .chain(client.optional_features.iter())
    {
        if supported.contains(feat.as_str()) && seen.insert(feat.as_str()) {
            accepted_features.push(feat.clone());
        }
    }

    let requested_frame = client.max_frame_bytes.unwrap_or(server.max_frame_bytes);
    if requested_frame < MIN_NEGOTIATED_FRAME_BYTES {
        return Err(ErrorPayload {
            code: "ZSP_E_INVALID_LIMIT".into(),
            class: ErrorClass::PolicyBlocked,
            retryable: false,
            message: format!(
                "max_frame_bytes must be at least {} bytes.",
                MIN_NEGOTIATED_FRAME_BYTES
            ),
            retry_after_ms: None,
            scope: Some(ErrorScope::Connection),
            reauth_required: None,
        });
    }
    let max_frame_bytes = requested_frame.min(server.max_frame_bytes);

    let default_hb = DEFAULT_HEARTBEAT_MS.clamp(server.min_heartbeat_ms, server.max_heartbeat_ms);
    let heartbeat_ms = client
        .heartbeat_ms
        .unwrap_or(default_hb)
        .clamp(server.min_heartbeat_ms, server.max_heartbeat_ms);

    let auth_refresh_mode = match client.auth_refresh_mode.as_deref() {
        Some("reconnect") => "reconnect".to_string(),
        Some("in_band") | None => {
            if supported.contains("in_band_auth_refresh") {
                "in_band".to_string()
            } else {
                "reconnect".to_string()
            }
        }
        Some(_) => {
            return Err(ErrorPayload {
                code: "ZSP_E_INVALID_AUTH_MODE".into(),
                class: ErrorClass::PolicyBlocked,
                retryable: false,
                message: "Unknown auth_refresh_mode.".into(),
                retry_after_ms: None,
                scope: Some(ErrorScope::Connection),
                reauth_required: None,
            });
        }
    };

    Ok(NegotiatedSession {
        version,
        codec,
        accepted_features,
        max_frame_bytes,
        heartbeat_ms,
        auth_refresh_mode,
    })
}
