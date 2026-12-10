# ADR-0004: In-Band Authentication Refresh, Fail-Closed Revocation, and Lifecycle Separation

- **Status:** Accepted (frozen for v0.1 after Wave 0 Independent Council review)
- **Date:** 2026-12-10
- **Scope:** ZSP, ZSE, ZSR, ZeroLog Integration

## Context

Long-running AI agent sessions outlive short-lived access tokens (5–15 min). In-band token refresh avoids reconnect storms, while forced session revocation must terminate data delivery immediately and deterministically. Council analysis stressed four invariants: (1) re-evaluating scopes for all attached streams on refresh, (2) separating connection expiry from session revocation (`auth_expired` vs. `auth_revoked`), (3) failing closed if the revocation feed stalls, and (4) redacting `auth.*` tokens from all trace recorders and isolating multi-tab SharedWorkers by `subject_id`.

## Decision

1. **Single Atomic Commit Point (`ConnectionAuthState`) & Scope Re-Evaluation:**
   - Every connection maintains `(tenant_id, subject_id, session_id, connection_id, auth_gen, scopes, expires_at_ms, revoked)`.
   - `auth.refresh` requires `(tenant_id, subject_id, session_id, connection_id, expected_auth_gen)` match and single-use rotated refresh credentials.
   - Inside the single commit lock, after token verification: (a) re-check `RevocationStore` (revocation ALWAYS wins over in-flight refresh), (b) verify `auth_gen` matches and `revoked == false`, (c) **re-evaluate authorization scopes for every attached stream** — any subscription whose scope was removed is immediately detached with per-stream `policy_blocked`, (d) advance `auth_gen`, extend `expires_at_ms`, cancel stale expiry timers, and emit `auth.ack`.
   - Transport writer checks the atomic `revoked` flag immediately before socket writes so already-dequeued frames are never flushed post-revocation.

2. **Distinct Lifecycles (`auth_expired` vs. `auth_revoked`):**
   - **`auth_revoked` (`retryable: false`, `reauth_required: true`):** Explicit logout, compromised session, or admin kick. Immediately terminates the transport AND cancels active runs owned by that revoked session.
   - **`auth_expired` (`retryable: false`, `reauth_required: true`):** Token expired without refresh (e.g., laptop lid closed). Immediately terminates the transport, but active runs remain resumable during a bounded grace period when the user re-authenticates.
   - **Revocation Feed Fail-Closed SLO:** Target revocation-to-close p99 `<= 2 s` (in-process immediate). If an external revocation feed is unreachable for `> 30 s`, ZSE fails closed: rejects new attaches/resumes and terminates connections older than the staleness bound.

3. **Clock-Skew Resilience, Max Connection Age, and Zero-Leak Redaction:**
   - Expiry is evaluated on ZSE's clock with `<= 30 s` skew tolerance; `auth.challenge` fires at `exp - lead_time` (`>= 90 s`) with randomized jitter (`±15 s`) to avoid synchronized mobile refresh storms.
   - Optional maximum connection age (`max_connection_age_s`, e.g., 3600 s + jitter) triggers graceful reconnect + resume so the resume path stays continuously exercised and role drift resets periodically. Clients supporting only reconnect negotiate `auth_refresh_mode: "reconnect"`.
   - **Strict Redaction & Multi-Tab Isolation:** All `auth.*` payloads are redacted/omitted from ZSE/ZSR trace recorders, DevTools inspector logs, and bug exports (verified by token-pattern canary test). Sensitive token buffers are zeroized after verification. Browser `SharedWorker`/`BroadcastChannel` transport is strictly partitioned by `subject_id` and tears down immediately on logout/account switch.

## Council Counter-Positions (Independent Wave 0 Challenge)

- **Claude Opus 5.5 (`claude-opus-5-5`, Independent Council):**
  - *Counter-position:* Proposed a bounded max connection age with jittered forced reconnect-via-resume as the primary freshness mechanism so resume never rots and AuthZ drift resets cleanly, treating in-band refresh as an optimization rather than endless connection lifetime. Identified concrete failures: scope shrinkage not revoked on refresh, fail-open revocation feed partition, conflating expiry vs. revocation run lifecycle, clock skew refresh storm, `auth.refresh` tokens captured in ZSR trace replay, and SharedWorker Alice→Bob identity bleed.
  - *Resolution:* Adopted all blockers and the max-connection-age + reconnect-mode safeguard into ZSP/ZSE/ZSR.
