# zerolog-stream-protocol (ZSP)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

**ZeroLog Stream Protocol (ZSP) v0.1** is a transport-agnostic, provider-independent streaming protocol for concurrent AI agent runs, multi-agent hierarchies, tool invocations, PTY terminals, diffs, human-in-the-loop (HITL) interactions, and usage accounting.

ZSP works completely standalone outside ZeroLog. It defines a single JSON Schema + Golden Vector contract shared across Rust (`zerolog-stream-protocol`) and TypeScript (`@zerolog/stream-protocol`).

## Design Priorities

1. **Correctness** — deterministic per-stream FIFO ordering (`(stream_id, epoch, seq)`), canonical base-10 decimal string `u64` sequences (zero JS `Number` precision loss), pre-sequence coalescing, atomic replay boundaries, zero silent loss of reliable events.
2. **Security & Privacy** — bounded O(n) pre-parse validation (`max_frame_bytes = 64 KiB`, `max_string_bytes = 48 KiB`, `max_json_depth = 32`, duplicate JSON key rejection, strict cross-chunk UTF-8), fail-closed major version & required-feature negotiation, mandatory `idempotency_key` on control/interaction commands, zero PII in IDs or trace headers.
3. **Latency & Resource Efficiency** — paginated multiplexed resume (`<= 128` cursors/page), zero-allocation-bomb framing, separate emergency/routine control semantics.

## Repository Layout

- [spec/ZSP-v0.1.md](./spec/ZSP-v0.1.md) — Normative specification (MUST/SHOULD/MAY, state machines, error taxonomy, transport bindings)
- [spec/INTEROP-MAPPING.md](./spec/INTEROP-MAPPING.md) — Lossless/lossy mapping tables for AG-UI 1.0 and Vercel AI SDK UI Stream v1
- [schemas/](./schemas/) — JSON Schema Draft 2020-12 (`zsp-v1.schema.json`), OpenAPI 3.1 (`openapi-v1.yaml`), AsyncAPI 3.0 (`asyncapi-v1.yaml`)
- [golden-vectors/](./golden-vectors/) — Cross-language valid, invalid, negotiation, and sequencing conformance vectors
- [rust/](./rust/) — Rust SDK crate (`zerolog-stream-protocol`, `#![forbid(unsafe_code)]`) and `zsp-conformance` CLI
- [ts/](./ts/) — Zero-runtime-dependency TypeScript SDK (`@zerolog/stream-protocol`)
- [docs/adr/](./docs/adr/) — Architecture Decision Records with independent Council counter-positions
- [docs/SECURITY_THREAT_MODEL.md](./docs/SECURITY_THREAT_MODEL.md) — Threat model and STRIDE verification matrix

## Quickstart (<= 2 minutes)

### Rust
```bash
cd rust
cargo test
cargo run --bin zsp-conformance -- ../golden-vectors
```

### TypeScript (Node >= 22)
```bash
cd ts
npm install
npm test
```

## Minimal Example (TypeScript)

```ts
import { decodeEnvelopeStr, StreamTracker, DEFAULT_LIMITS } from "@zerolog/stream-protocol";

const tracker = new StreamTracker();
const env = decodeEnvelopeStr(
  JSON.stringify({
    v: 1,
    stream_id: "s_1",
    run_id: "r_1",
    epoch: "1",
    seq: "1",
    type: "text.delta",
    payload: { message_id: "m_1", text: "Hello from ZSP" },
  }),
  DEFAULT_LIMITS,
);

const outcome = tracker.observe(env);
console.log(outcome.kind); // "apply"
```

## Related Repositories

- `zerolog-stream-engine` (ZSE) — High-concurrency Rust streaming engine (1,024+ active streams, 1-to-N fan-out, provider adapters, trace CLI)
- `zerolog-stream-renderer` (ZSR) — Headless TypeScript client core, adaptive smoothing, safe Markdown/Math/Diff/Terminal renderer, React adapter, and DevTools inspector

## Compatibility & Versioning

Semantic Versioning (`0.1.x` pre-1.0). Additive optional event types are backwards-compatible within ZSP major version `1`; incompatible major versions fail closed during `hello`/`hello.ack`.

## Limitations & Security Contact

- JSON UTF-8 is the normative v0.1 wire codec; optional binary codec evaluation is tracked in [ADR-0007](./docs/adr/ADR-0007-codec-and-optional-extensions.md).
- Report security issues per [SECURITY.md](./SECURITY.md) (`security@zerolog.ch`).

## License

MIT — see [LICENSE](./LICENSE). Third-party dependencies retain their original licenses (see [THIRD-PARTY-NOTICES.md](./THIRD-PARTY-NOTICES.md)).
