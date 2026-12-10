# ADR-0003: Human-in-the-Loop (HITL) Integrity, Run Cancellation Fence, and Control Lane

- **Status:** Accepted (frozen for v0.1 after Wave 0 Independent Council review)
- **Date:** 2026-12-10
- **Scope:** ZSP, ZSE, ZSR

## Context

Interactive agent sessions require safe tool approvals, reliable pause/resume toggles, user steering, and fast emergency stop (`Cancel` / `Abort All`) even under 1,024-stream saturation. Council analysis identified critical vulnerabilities if pause/resume lack ordering, if approvals aren't bound to canonical argument hashes, if read-only fan-out observers can approve tools, or if `control.steer` competes with kill switches.

## Decision

1. **Three-Class Control Separation (Kill Switches vs. Ordered Toggles vs. Steer Content):**
   - **Emergency Kill-Switch Lane (strict priority, dedicated admission):** `control.cancel`, `control.abort_all`, `auth.refresh`. Idempotent and monotonic — always admitted even when routine control is saturated.
   - **Ordered Stateful Controls (`control.pause`, `control.resume`):** Carry per-session monotonic `control_seq` (desired state, last-writer-wins: server ignores `control_seq <= last_applied_for_target`), eliminating out-of-order retry stuck-pause bugs.
   - **User Steering (`control.steer`):** Routed through the routine/data lane with its own size and rate cap (cannot abuse emergency priority budget).

2. **Atomic `RunFence` & Cancel Generation Number:**
   - Every root run owns an atomic `RunFence` with a monotonic `cancel_gen` across shards.
   - Every sub-agent spawn / child stream attach checks `cancel_gen` at registration and aborts immediately if cancelled (eliminating `abort_all` sweep vs. concurrent child-spawn escapes).
   - Cancel fence defines the final sequence: `run.end` (`reason: "cancelled"`) is the final in-stream `seq`, and no higher `seq` is emitted.
   - `cancel_children: false` explicitly detaches/re-parents surviving child streams to root with a `stream.status` notice.

3. **Cryptographically Bound HITL Approval Integrity (`interaction.*`):**
   - `interaction.request` carries **server-authored canonical fields**: `interaction_id`, `interaction_nonce`, `tool_name`, `args_canonical`, `args_sha256`, `expires_in_ms` (relative duration + server clock from `hello.ack`, immune to client clock skew), and `timeout_action` (`deny | cancel`). Any model-generated explanation is isolated in `rationale_untrusted` and rendered with clear untrusted attribution.
   - `interaction.response` MUST echo `args_sha256` and `interaction_nonce` AND requires the explicit `interaction:respond` authorization scope (read-only fan-out observers are rejected with `policy_blocked`).
   - Any mutation of pending tool args invalidates the old `interaction_id` and issues a new request.
   - **Authoritative resolution:** Server emits in-stream `interaction.resolved { interaction_id, outcome, source: "user" | "timeout" | "cancel", by_subject }`. Clients show local clicks as *pending* until `interaction.resolved` arrives.
   - Waiting-for-input streams pause upstream stall timers up to capped `max_expires_in_ms` (default 10 min) and bounded concurrent waiting streams per session.

4. **Strict Time-Based Idempotency Store & Kernel Send-Queue Sizing:**
   - Idempotency keys are scoped to `(tenant_id, session_id)`, bound to `(idempotency_key, type, sha256(canonical_payload))`, and retained for the retry window (`>= 10 min`) with a per-session cap; past cap the server rejects new controls with `rate_limited` rather than evicting live keys. Same key + different body → `ZSP_E_IDEMPOTENCY_CONFLICT` (`policy_blocked`).
   - Engine configures `TCP_NOTSENT_LOWAT` (where supported by Linux sockets, 16–64 KiB) so kernel send buffers do not hide megabytes of terminal output ahead of `control.ack`. Benchmarks report both local engine ACK p95 AND client-observed cancel latency.

## Council Counter-Positions (Independent Wave 0 Challenge)

- **Claude Opus 5.5 (`claude-opus-5-5`, Independent Council):**
  - *Counter-position:* Argued against lumping kill switches, stateful toggles, and `steer` content into one 25% priority lane; demonstrated stuck-pause out-of-order retry bugs, approval TOCTOU when tool args mutate before response, model-authored approval text spoofing, read-only observer approval escalation, client clock skew on `expires_at_ms`, cross-shard `abort_all` escape, and 4 MiB kernel `SO_SNDBUF` delaying `control.ack` to the client.
  - *Resolution:* Adopted in full: emergency kill-switch lane only for `cancel`/`abort_all`/`auth.refresh`, monotonic `control_seq` for pause/resume, `steer` on data lane, `args_sha256` + `interaction_nonce` + `interaction:respond` scope + `interaction.resolved` + `expires_in_ms`, cancel generation fence, time-based non-evicting idempotency cap, and `TCP_NOTSENT_LOWAT` + client-observed cancel benchmarks.
