# ADR-0007: Codec-Neutral Model and Wave 4 Extension Evaluation Gate (Binary Codec, Stream Handles, WebTransport, WASM, UniFFI)

- **Status:** Accepted (frozen for v0.1; evaluated empirically in Wave 4)
- **Date:** 2026-12-10
- **Scope:** ZSP, ZSE, ZSR

## Context

JSON UTF-8 over WebSocket/SSE is the normative v0.1 wire binding. Before adopting any binary codec (CBOR/MessagePack), wire handle compression, WebTransport, browser WASM, or native UniFFI bindings, Wave 4 must run fair, pre-registered controlled benchmarks over the exact same codec-neutral logical data model and negative security corpus.

## Decision

1. **Codec-Neutral Abstract Data Model:**
   - ZSP Golden Vectors represent abstract logical values (`u64` sequences/epochs, opaque ASCII IDs, typed event payloads) mapped cleanly to JSON UTF-8 in v0.1, and mapped to any candidate Wave 4 binary codec without breaking logical equivalence.
   - Negative security vectors (duplicate keys, invalid UTF-8, depth `> 32`, string `> 48 KiB`, frame `> 64 KiB`, non-canonical integers, unsupported tags, indefinite-length encodings, declared-size allocation bombs) MUST be rejected identically across all codecs and SDK languages.
2. **Pre-Registered Wave 4 Acceptance Thresholds (Preventing Motivated Benchmarking):**
   - Candidate set evaluated in Wave 4:
     1. Baseline JSON UTF-8 (v0.1 normative)
     2. Compact JSON + connection-local integer stream handles + batch header (Council suggestion — tests whether envelope shrinkage beats binary codecs at zero interop cost!)
     3. Deterministic RFC 8949 §4.2 CBOR (definite lengths only, no tags, no floats in envelope, duplicate-key rejection, strict UTF-8)
   - **Pre-registered adoption bar:** `>= 20%` wire-byte reduction OR `>= 20%` end-to-end encode+decode p95 CPU reduction at 100k eps (including browser decode cost and replay-ring dual-encoding memory impact), with 0 correctness or fuzz regressions. JSON always remains mandatory fallback.
3. **WebTransport, Browser WASM & Native UniFFI Gates:**
   - **WebTransport:** Reliable QUIC streams ONLY for reliable ZSP families (unreliable datagrams strictly forbidden for reliable events); evaluated under 0.1%/1%/3% packet loss; never assumes Cloudflare Origin WebTransport support; not a 1.0 blocker.
   - **Browser WASM & UniFFI:** Evaluated end-to-end including JS↔WASM/FFI boundary copies, startup/instantiation latency, and bundle size; native reimplementations must pass the shared negative corpus + differential fuzzing against the Rust reference.

## Council Counter-Positions (Independent Wave 0 Challenge)

- **Claude Opus 5.5 (`claude-opus-5-5`, Independent Council):**
  - *Counter-position:* Warned that deferring binary codecs without a codec-neutral abstract model bakes JSON string `seq` and 128-byte IDs into the logical layer, and argued that "JSON + stream handles + batch header" may outperform CBOR at lower interop cost; flagged CBOR nondeterminism (indefinite lengths, duplicate keys, tags, NaN), dual-codec replay-ring memory doubling, and unreliable WebTransport datagrams breaking reliable-event guarantees.
  - *Resolution:* Adopted codec-neutral logical model, added JSON+stream-handles to the Wave 4 benchmark matrix, pre-registered exact thresholds and deterministic CBOR §4.2 security profile, and banned WebTransport datagrams for reliable ZSP event families.
