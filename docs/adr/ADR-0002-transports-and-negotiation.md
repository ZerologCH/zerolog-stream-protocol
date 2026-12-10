# ADR-0002: Transport Bindings, Capability Negotiation, Paginated Resume & Snapshot Contract

- **Status:** Accepted (frozen for v0.1 after Wave 0 Independent Council review)
- **Date:** 2026-12-10
- **Scope:** ZSP, ZSE, ZSR

## Context

Real-world AI deployments span Cloudflare Edge (100 s WebSocket idle timeout), Nginx, Caddy, Traefik, and flaky mobile networks. Council analysis highlighted three arithmetic constraints that MUST hold simultaneously: (1) a flat 1,024-stream resume map exceeds 200 KiB (> 64 KiB frame cap), (2) heartbeat + watchdog detection time must align with replay TTL or `state.snapshot` must be formally specified as the primary recovery path, and (3) authenticated streaming paths must disable compression by default (CRIME/BREACH) and enforce strict Origin + CSRF + pre-auth bounds.

## Decision

1. **Primary Transport & Degraded SSE Profile:**
   - **WebSocket (`GET /v1/ws`):** Normative bidirectional multiplexed transport. Auth via `Authorization` header (non-browser) or HttpOnly cookie + **exact `Origin` allowlist** (browser). Access tokens NEVER in URL query strings. **`permessage-deflate` disabled by default** on authenticated streams (CRIME/BREACH defense).
   - **SSE (`POST /v1/stream` + paired `POST /v1/control` & `POST /v1/auth/refresh`; read-only `GET /v1/stream`):**
     - Documented explicitly as a unidirectional stream profile paired with sticky/routed HTTP control endpoints.
     - Headers: `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: private, no-store, no-transform`, `X-Accel-Buffering: no`, no `Content-Length`, compression disabled by default.
     - `GET /v1/stream` is strictly read-only (zero business mutations).
     - Cookie-authenticated `POST` endpoints require exact `Origin` allowlist + custom header (`X-ZSP-Client: 1` / CSRF token).
     - Control/refresh POSTs carry HMAC-authenticated `(connection_id, connection_gen)`. In multi-node/Blue-Green deployments, routing MUST be sticky on `connection_id` or forwarded over a control bus; otherwise the endpoint fails closed with an explicit routing error (never silent 404). Over SSE, `POST /v1/control` returns `control.ack` directly in the HTTP response body as well.
     - SSE `id:` is a short non-authorizing opaque marker (`c_<gen>_<n>`); native `EventSource` scalar `Last-Event-ID` auto-resume is NOT relied on for multiplexed streams.

2. **Pre-Auth Limits & Fail-Closed Handshake (`hello` / `hello.ack`):**
   - Pre-auth limits: `hello` deadline `<= 5 s`, pre-auth frame cap `<= 4 KiB`, per-IP pre-auth connection cap.
   - Negotiated `max_frame_bytes` has a **normative floor of `16384` (16 KiB)** and server ceiling `65536` (64 KiB); below floor → reject (`policy_blocked`).
   - Incompatible major version or unknown `required_features` → immediate deterministic error + close. Client aborts if `hello.ack` omits any `required_features`.

3. **Aligned Heartbeat, Paginated Resume & Normative `state.snapshot` Contract (Resolving Council X1, X3, X4):**
   - **Heartbeat & Watchdog Alignment:** Default heartbeat `10 s` (configurable `5 s`–`25 s`, always `< 100 s` Cloudflare idle limit); client watchdog `2.0 × heartbeat_ms` (`20 s` default, `10 s` on mobile profile). Replay ring retains up to `30 s` TTL (configurable; `0 s` in strict no-replay privacy mode) subject to per-stream (`128 KiB`) and per-tenant/global byte caps.
   - **Normative Chunked `state.snapshot`:** Whenever a reconnect exceeds the bounded replay ring (e.g., high-throughput 100 eps bursts or long mobile sleep), `state.snapshot` is the first-class deterministic recovery path:
     - Carries `snapshot_seq` (the exact `seq` watermark covered by the snapshot), `part_index`, `total_parts`, `checksum_sha256` (when chunked across `<= 48 KiB` parts to stay under `64 KiB` frames), and canonical stream state.
     - Live tail resumes atomically at `snapshot_seq + 1` under the stream's sequence lock.
   - **Paginated `resume.request`:** Max `128` cursors per frame (`page_index`, `total_pages`, server cap `1024` total streams).
   - **Unified `resume_token` Contract:** Short-lived (`<= 60 s`) HMAC-SHA256 token binding `(tenant_id, session_id, subject_id, run_scope_hash, jti, exp)`. Must ALWAYS be presented alongside a valid session credential (never bearer-only), rotated on every resume, with bounded single-use `jti` replay protection and per-stream AuthZ re-verification.

## Council Counter-Positions (Independent Wave 0 Challenge)

- **Claude Opus 5.5 (`claude-opus-5-5`, Independent Council):**
  - *Counter-position:* Argued WebSocket should be the sole primary bidirectional transport and SSE explicitly documented as a degraded unidirectional profile with split-brain POST control risks during deploys; proved X1 (25s × 2.5 = 62.5s watchdog vs 15s TTL / 32 KiB ring = 1.3s at 100 eps), X3 (200 KiB resume map > 64 KiB cap), X4 (inconsistent `resume_token` bindings), pre-auth slowloris, `max_frame_bytes` floor attack (`256` B), and CRIME/BREACH via `permessage-deflate`/edge brotli.
  - *Resolution:* Adopted in full. Documented SSE explicitly with sticky/fail-closed control routing, aligned heartbeat/watchdog/TTL + normative chunked `state.snapshot`, paginated `<= 128`-cursor resume, unified non-bearer rotating `resume_token`, pre-auth limits, `16 KiB` negotiation floor, and compression disabled by default.
