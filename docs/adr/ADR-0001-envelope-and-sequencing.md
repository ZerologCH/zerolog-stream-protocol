# ADR-0001: ZSP v1 Event Envelope, Sequencing, Hierarchy, and Bounds

- **Status:** Accepted (frozen for v0.1 after Wave 0 Independent Council review)
- **Date:** 2026-12-10
- **Scope:** `zerolog-stream-protocol` (ZSP), consumed by ZSE and ZSR

## Context

AI agent workloads require multiplexing hierarchical sub-agents, interleaved tool calls, PTY terminal output, diffs, HITL interactions, and `estimated`/`final` usage accounting over a single connection without silent data loss, parser differentials across Rust/TS/mobile SDKs, or JavaScript 53-bit integer precision issues.

## Priority Override Rule (Resolving Council X7)

Normative priority order: **Correctness → Security & Privacy → Latency → Resource Efficiency → Ergonomics**, with one explicit invariant: **Security & Privacy termination (`auth_revoked`, `auth_expired`, `policy_blocked`) ALWAYS overrides reliable-event delivery.** A revoked session terminates immediately and never continues delivering queued frames.

## Decision

1. **Codec-Neutral Logical Model & JSON Wire Binding:**
   - Logically, `seq` and `epoch` are unsigned 64-bit integers (`u64`).
   - In JSON UTF-8 wire encoding, `seq` and `epoch` are encoded as canonical base-10 ASCII decimal strings (`^(0|[1-9][0-9]{0,19})$`, range `0..=2^64-1`). Hot-path JS consumers may compare canonical decimal strings via `(a.length - b.length) || (a < b ? -1 : a > b ? 1 : 0)` without per-event `BigInt` allocations, while preserving exact `BigInt` round-tripping.
   - `epoch` is **REQUIRED** on every frame (`>= "1"` for stream-scoped events; `"0"` exclusively for connection-scoped `_conn` frames). Decreasing `epoch` for a known stream is a fatal stream error / stale-epoch drop.
   - **Strict Lane Partitioning (Resolving Council X6):**
     - **Connection-scoped unsequenced lane (`stream_id: "_conn"`, `epoch: "0"`, `seq: "0"`):** `hello`, `hello.ack`, `heartbeat`, `flow.credit`, `resume.request`, `resume.result`, `auth.challenge`, `auth.refresh`, `auth.ack`, `control.cancel`, `control.abort_all`, `control.ack`, connection-level `error`.
     - **Stream-scoped FIFO lane (`stream_id != "_conn"`, `epoch >= "1"`, `seq >= "1"`):** `run.*`, `stream.*`, `agent.*`, `message.*`, `text.delta`, `reasoning.summary.delta`, `tool.*`, `state.snapshot`, `state.patch`, `terminal.*`, `file.diff`, `progress.update`, `media.ref`, `interaction.request`, `interaction.resolved`, `usage.update`, stream-level `error`.
     - In-stream events are NEVER reordered ahead of lower `seq` values by priority lanes.

2. **Strict JSON Security Profile & Bounds:**
   - All byte limits count **encoded UTF-8 wire bytes** (preventing `\u001b` 6× escape inflation from breaching frame caps).
   - `max_frame_bytes`: `65536` (64 KiB) hard cap; negotiation floor `16384` (16 KiB); typical producer segment `<= 16384` (16 KiB) split strictly on UTF-8 code-point boundaries (never splitting surrogate pairs).
   - `max_string_bytes`: `49152` (48 KiB) decoded & encoded bound per string.
   - `max_json_depth`: `32`; `max_batch_events`: `64` (`<= 262144` bytes total, atomic all-or-nothing drop).
   - **Reject across ALL SDKs:** duplicate JSON object keys, UTF-8 BOM (`0xEF 0xBB 0xBF`), lone UTF-16 surrogates (`\ud800`..`\udfff`), invalid UTF-8, inconsistent `error.class → retryable` combinations (e.g., `fatal_session` or `gap_unrecoverable` with `retryable: true`).
   - **Pre-sequence coalescing invariant:** Permitted coalescing (`progress.update`, bounded PTY `\r` `terminal.delta`) MUST happen at ingest *before* `seq` assignment, never per-subscriber post-sequence.
   - **Unknown optional event types:** Validated for envelope bounds and **advance `last_applied_seq`** while ignoring unknown payloads (unknown `required_features` fail closed at handshake).
   - **Hierarchy safety:** `parent_stream_id` is server-authored; consumers enforce acyclicity and max tree depth `64`.
   - **Untrusted client `traceparent`:** Edge/Engine re-roots external client traceparent and ignores client-forced `sampled=1` flags to prevent trace sampling DoS.

3. **Normative Error Taxonomy (`class → retryable` Matrix):**
   - Closed `class` set: `retryable`, `fatal_stream`, `fatal_session`, `auth_expired`, `auth_revoked`, `budget_exhausted`, `rate_limited`, `provider_error`, `policy_blocked`, `gap_unrecoverable`, `stalled_upstream`.
   - Mandatory `retryable: false`: `fatal_stream`, `fatal_session`, `auth_expired`, `auth_revoked`, `budget_exhausted`, `policy_blocked`, `gap_unrecoverable`.
   - Mandatory `retryable: true`: `retryable`, `rate_limited`.
   - Context-dependent (`true` only before first visible output): `provider_error`, `stalled_upstream`.
   - Optional `scope`: `"stream" | "session" | "connection"`.

## Council Counter-Positions (Independent Wave 0 Challenge)

- **Claude Opus 5.5 (`claude-opus-5-5`, Independent Council):**
  - *Counter-position on decimal `seq` & envelope overhead:* Argued that `u64` decimal strings pay per-event `BigInt` allocation overhead for a 2,850-year counter while full 128-byte `stream_id`/`run_id` strings cost 15–40 MB/s at 100k eps; proposed bounding `seq <= 2^53 - 1` (with epoch bump) and connection-local integer stream handles (HPACK style), or specifying `(length, lexicographic)` canonical string comparison so JS hot paths avoid `BigInt`.
  - *Concrete blockers raised:* X6 (priority vs FIFO lane ambiguity), X7 (security vs correctness priority), optional `epoch` silent-blank bug, parser differentials (duplicate keys, lone surrogates, BOM), `\u001b` escape inflation, post-seq coalescing gaps, contradictory `fatal_session + retryable: true` errors, unknown optional types stalling cursors, client `traceparent` sampling DoS, and cyclic `parent_stream_id` graphs.
  - *Resolution:* Kept canonical decimal-string `u64` in JSON for cross-language `u64` safety while explicitly adopting `(length, lexicographic)` zero-allocation comparison for JS hot paths and deferring connection-local integer handles to the Wave 4 codec/wire benchmark (ADR-0007). Adopted ALL concrete blockers above into ZSP v0.1.
