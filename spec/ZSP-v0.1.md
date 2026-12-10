# ZeroLog Stream Protocol (ZSP) — Normative Specification v0.1

- **Status:** Frozen v0.1 (Council & Independent Review Hardened)
- **License:** MIT (`SPDX-License-Identifier: MIT`)
- **Keywords:** "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" follow RFC 2119 and RFC 8174.

---

## 1. Purpose and Priority Invariant

ZSP is a transport-agnostic, provider-independent streaming protocol for concurrent AI agent runs, multi-agent hierarchies, tool calls, PTY terminals, diffs, human-in-the-loop (HITL) interactions, and usage accounting.

Normative priority order: **Correctness → Security & Privacy → Latency → Resource Efficiency → Ergonomics**, with one mandatory override:
- **Security & Privacy termination (`auth_revoked`, `auth_expired`, `policy_blocked`) ALWAYS overrides reliable-event delivery.**

---

## 2. Protocol Limits & Strict JSON Profile

| Limit | Default | Normative Rule |
|---|---|---|
| `max_frame_bytes` | `65536` (64 KiB) | Encoded UTF-8 wire bytes MUST NOT exceed this cap. Handshake floor: **`16384` (16 KiB)**. |
| `recommended_segment_bytes` | `16384` (16 KiB) | Producers SHOULD segment large text/terminal/diff outputs on UTF-8 code-point boundaries. |
| `max_string_bytes` | `49152` (48 KiB) | Both **encoded** and **decoded** UTF-8 byte lengths of any single JSON string MUST NOT exceed `49152`. |
| `max_json_depth` | `32` | Maximum JSON object/array nesting depth. |
| `max_batch_events` | `64` | Maximum events in one batch frame (`<= 262144` bytes total, atomic all-or-nothing drop). |
| `max_id_bytes` | `128` | Maximum ASCII length of opaque IDs (`^[A-Za-z0-9._:-]{1,128}$`). |
| `max_cursors_per_resume_page` | `128` | Maximum cursors per `resume.request` frame. |
| `max_total_resume_streams` | `1024` | Default per-connection cap on tracked/resumed streams. |
| `default_heartbeat_ms` | `10000` (10 s) | Default server heartbeat (`5000..=60000 ms`, always `< 100 s` Cloudflare idle drop). |

### 2.1 Strict JSON & UTF-8 Security Profile (Identical Across All SDKs)
Every compliant decoder MUST reject:
- Invalid UTF-8 byte sequences (valid UTF-8 split across chunk boundaries MUST decode cleanly).
- Leading UTF-8 BOM (`0xEF 0xBB 0xBF` / `U+FEFF`).
- Duplicate keys within any JSON object (at root or any nested object).
- Lone UTF-16 surrogates (`\ud800`..`\udfff` without a matching surrogate pair).
- Non-integer / float / exponent syntax (e.g. `1.0`, `1e20`) in integer fields (`v`, `ts_ms`, token counts, `page_index`, `total_pages`, `cols`, `rows`, `expires_in_ms`, `size_bytes`, `exit_code`, `retry_after_ms`).
- Unknown fields on normative known-event payloads (`additionalProperties: false`).

### 2.2 Canonical Decimal `u64` & RFC 8785 Canonical JSON
- Logical 64-bit unsigned counters (`seq`, `epoch`, `last_seq`, `snapshot_seq`, `previous_epoch`, `new_epoch`, `connection_gen`, `auth_gen`, `expected_auth_gen`, `control_seq`) are serialized in JSON as canonical base-10 ASCII strings (`^(0|[1-9][0-9]{0,19})$`, range `0..=18446744073709551615`).
- JS hot paths MAY compare canonical decimal strings via `(a.length - b.length) || (a < b ? -1 : a > b ? 1 : 0)` without allocating `BigInt`.
- Idempotency payload hashing and stream tracker content digests MUST use deterministic sorted-key canonical JSON (RFC 8785 / JCS object-key lexicographical ordering).

---

## 3. Normative Lane Table & Envelope

| Lane | Event Types | Allowed `stream_id` | `epoch` | `seq` | Requires `idempotency_key` |
|---|---|---|---|---|---|
| **Connection Control (`_conn`)** | `hello`, `hello.ack`, `heartbeat`, `flow.credit`, `resume.request`, `resume.result`, `auth.challenge`, `auth.refresh`, `auth.ack`, `control.cancel`, `control.abort_all`, `control.pause`, `control.resume`, `control.steer`, `control.ack` | MUST be `"_conn"` | MUST be `"0"` | MUST be `"0"` | Yes for `control.*` (except `control.ack`), `resume.request`, `auth.refresh` |
| **Dual-Scope Error** | `error` | `"_conn"` OR stream ID | `"0"` if `"_conn"`, else `>= "1"` | `"0"` if `"_conn"`, else `>= "1"` | No |
| **Stream Unsequenced Client Input** | `interaction.response` | MUST NOT be `"_conn"` | MUST be `>= "1"` | MUST be `"0"` | Yes |
| **Stream FIFO Reliable/Data** | `run.*`, `stream.*`, `agent.*`, `message.*`, `text.delta`, `reasoning.summary.delta`, `tool.*`, `state.snapshot`, `state.patch`, `terminal.*`, `file.diff`, `progress.update`, `media.ref`, `interaction.request`, `interaction.resolved`, `usage.update`, unknown optional types | MUST NOT be `"_conn"` | MUST be `>= "1"` | MUST be `>= "1"` | No |

Optional envelope correlation fields: `root_run_id`, `parent_stream_id` (server-authored acyclic graph, max depth `64`), `agent_id`, `message_id`, `tool_call_id`, `ts_ms` (informational only), `traceparent` (W3C Trace Context, re-rooted at edge), `idempotency_key`.

---

## 4. Normative Event Payloads

### 4.1 Lifecycle & Hierarchy
- `run.start`: `{ model?, provider?, metadata? }`
- `run.end`: `{ reason: "completed" | "cancelled" | "failed" | "budget_exhausted" | "timeout", summary? }`
- `run.error`: Normative `ErrorPayload` (Section 5)
- `stream.open`: `{ role?: "primary" | "subagent" | "terminal" | "observer", title? }`
- `stream.close`: `{ reason: "completed" | "cancelled" | "error" | "detached" }`
- `stream.reset`: `{ previous_epoch: DecimalU64, new_epoch: DecimalU64, reason: "handover" | "replay_evicted" | "client_requested" }` (`new_epoch` MUST equal `env.epoch` and `previous_epoch + 1`)
- `agent.start`: `{ agent_id, name?, role? }`
- `agent.status`: `{ agent_id, state: "queued" | "running" | "waiting_for_input" | "paused" | "completed" | "failed" | "cancelled", detail? }`
- `agent.end`: `{ agent_id, outcome: "completed" | "failed" | "cancelled" }`

### 4.2 Content & Reasoning
- `message.start`: `{ message_id, role: "assistant" | "system" | "tool" }`
- `message.end`: `{ message_id, finish_reason?: "stop" | "length" | "tool_calls" | "content_filter" | "cancelled" | "error" }`
- `text.delta`: `{ message_id, text }`
- `reasoning.summary.delta`: `{ message_id, text, source?: "provider_native" | "opt_in_tag" }`

### 4.3 Tools & Structured State (Chunked Snapshot Contract)
- `tool.start`: `{ tool_call_id, name, message_id? }`
- `tool.args.delta`: `{ tool_call_id, delta }`
- `tool.result`: `{ tool_call_id, ok: boolean, output?, error_code? }`
- `tool.end`: `{ tool_call_id, status: "completed" | "failed" | "denied" | "cancelled" }`
- `tool.error`: `{ tool_call_id, code, message, retryable: boolean }`
- `state.snapshot`: `{ snapshot_seq: DecimalU64, state: object, part_index?: integer (>=0), total_parts?: integer (1..64), checksum_sha256?: 64-hex }` — Authoritative checkpoint; live tail resumes atomically at `snapshot_seq + 1` in the same or newer epoch.
- `state.patch`: `{ base_seq?: DecimalU64, ops: RFC6902Op[] (max 128) }`

### 4.4 Execution & Artifacts
- `terminal.delta`: `{ channel: "stdout" | "stderr", data: string, coalesced?: boolean }` (coalescing MUST occur pre-sequence at ingest)
- `terminal.resize`: `{ cols: integer (1..1000), rows: integer (1..1000) }`
- `terminal.exit`: `{ exit_code: integer, signal?: string }`
- `file.diff`: `{ path: string (1..1024), unified_diff: string, truncated?: boolean }`
- `progress.update`: `{ stage: string (1..128), current?: number, total?: number, message?: string }`
- `media.ref`: `{ ref_id, mime_type, size_bytes, sha256 (64-hex), expires_at_ms, url? }`

### 4.5 HITL Integrity & Three-Class Controls
- `interaction.request` *(in-stream FIFO)*:
  `{ interaction_id, interaction_nonce, kind: "approval" | "question" | "form", tool_name?, args_canonical?, args_sha256 (64-hex)?, rationale_untrusted?, prompt, options?: [{ id, label }], expires_in_ms (1..3600000), timeout_action: "deny" | "cancel" }`
- `interaction.response` *(Client→Server, requires `idempotency_key` + `interaction:respond` scope)*:
  `{ interaction_id, interaction_nonce, decision: "approve" | "deny" | "answer" | "cancel", args_sha256?, answer?, connection_id?, connection_gen? }`
- `interaction.resolved` *(Server→Client authoritative in-stream FIFO)*:
  `{ interaction_id, outcome: "approved" | "denied" | "answered" | "expired" | "cancelled", source: "user" | "timeout" | "cancel", by_subject? }`
- `control.cancel` *(Emergency lane, `_conn`, requires `idempotency_key`)*:
  `{ target_stream_id, cancel_children?: boolean, reason?, connection_id?, connection_gen? }`
- `control.abort_all` *(Emergency lane, `_conn`, requires `idempotency_key`)*:
  `{ root_run_id?, reason?, connection_id?, connection_gen? }`
- `control.pause` / `control.resume` *(Ordered stateful, `_conn`, requires `idempotency_key`)*:
  `{ target_stream_id, control_seq: DecimalU64, connection_id?, connection_gen? }`
- `control.steer` *(Routine/data lane, `_conn`, requires `idempotency_key`)*:
  `{ target_stream_id, instruction: string (1..16384), connection_id?, connection_gen? }`
- `control.ack` *(Server→Client, `_conn`)*:
  `{ idempotency_key, command_type, accepted: boolean, fence_committed_ms?, reason? }`

### 4.6 Accounting
- `usage.update`: `{ kind: "estimated" | "final", input_tokens, output_tokens, cached_input_tokens?, cache_creation_tokens?, reasoning_tokens? }`

### 4.7 Handshake, Flow, Paginated Resume & Auth
- `hello`: `{ versions, codecs, required_features?, optional_features?, max_frame_bytes?, heartbeat_ms?, auth_refresh_mode? }`
- `hello.ack`: `{ version, codec, accepted_features, max_frame_bytes, heartbeat_ms, auth_refresh_mode, connection_id, connection_gen, auth_gen, server_time_ms, resume_supported }`
- `flow.credit`: `{ credits: [{ stream_id, add_events (1..10000), add_bytes? (0..1048576) }] (max 128) }`
- `heartbeat`: `{ nonce?, server_time_ms? }`
- `resume.request`: `{ resume_token (16..1024), page_index (0..63), total_pages (1..64), cursors: [{ stream_id, epoch, last_seq }] (max 128) }` — Multi-page resume binds one rotating `resume_token` to `(tenant, session, subject, total_pages, idempotency_group)` and rotates on completion.
- `resume.result`: `{ page_index, next_resume_token?, results: [{ stream_id, status: "replayed" | "snapshot" | "gap_unrecoverable" | "policy_blocked", epoch?, from_seq?, to_seq?, reason? }] }` (uniform `policy_blocked` prevents existence oracle).
- `auth.challenge`: `{ challenge_id, auth_gen, expires_at_ms, reason: "expiring_soon" | "reverify" }`
- `auth.refresh`: `{ challenge_id?, expected_auth_gen, token, connection_id?, connection_gen? }`
- `auth.ack`: `{ auth_gen, expires_at_ms }`

---

## 5. Normative Error Taxonomy & `class → retryable` Matrix

`ErrorPayload`: `{ code (^[A-Z0-9_]{1,64}$), class, retryable, message (<=2048 bytes), retry_after_ms?, scope?: "stream" | "session" | "connection", reauth_required?: boolean }`.

| `class` | Allowed `retryable` | Semantics |
|---|---|---|
| `retryable` | **MUST be `true`** | Transient error safe to retry with jittered backoff |
| `rate_limited` | **MUST be `true`** | Quota/rate limit exceeded (`retry_after_ms` SHOULD be set) |
| `fatal_stream` | **MUST be `false`** | Unrecoverable single-stream failure |
| `fatal_session` | **MUST be `false`** | Unrecoverable connection/protocol failure |
| `auth_expired` | **MUST be `false`** | Token expired; transport closes, runs remain resumable during grace period |
| `auth_revoked` | **MUST be `false`** | Session revoked; transport closes AND session-owned runs cancel immediately |
| `budget_exhausted` | **MUST be `false`** | Hard output-byte / token / duration / loop cap reached |
| `policy_blocked` | **MUST be `false`** | AuthZ, Origin/CSRF, SSRF, idempotency conflict, or unsupported required feature |
| `gap_unrecoverable` | **MUST be `false`** | Cursor predates replay ring and no snapshot available; NEVER silently restart LLM generation |
| `provider_error` | `true` or `false` | Upstream error (`true` only if no visible output was delivered) |
| `stalled_upstream` | `true` or `false` | Upstream TTFT or inter-token stall (`true` only before first visible output) |

---

## 6. Sequence & Decode-Error Semantics

- A wire decode error (`FrameTooLarge`, `InvalidUtf8`, `MalformedJson`, `DuplicateKey`, `DepthExceeded`, etc.) is a **`fatal_session`** event: the transport MUST immediately fail closed and close the connection after emitting a best-effort `error` frame. Partial frames preceding a corrupted frame in the same TCP read are therefore not silently skipped — the entire connection terminates cleanly and the client resumes via `resume.request` from its last applied cursor.
- `StreamTracker` enforces a bounded stream cap (`max_streams`, default `1024`), does NOT allocate stream entries on Gap/Stale rejection, uses `checked_add(1)` returning `SeqExhausted` on `u64::MAX`, verifies `stream.reset` (`new_epoch == previous_epoch + 1 == env.epoch`), supports same-epoch and newer-epoch `state.snapshot` fast-forwarding (`last_applied_seq = snapshot_seq`), and provides `seed_cursor(stream_id, epoch, last_seq)` for `resume.result`.
