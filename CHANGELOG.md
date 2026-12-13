# Changelog — zerolog-stream-protocol

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-13

### Added
- Normative ZSP Batch Framing across both Rust and TypeScript (`encode_batch` / `decode_batch_str` / `decode_batch_bytes` / `decode_frame_or_batch_str` / `decode_frame_or_batch_bytes` and `encodeBatch` / `decodeBatchStr` / `decodeBatchBytes` / `decodeFrameOrBatchStr` / `decodeFrameOrBatchBytes`), bounded to `1..=64` validated envelopes and `<= 256 KiB` with full cross-language parity, BOM rejection, and strict per-element validation.
- Zero-allocation `isValidDecimalU64` helper in TypeScript SDK.

### Changed
- **2.04× faster TypeScript decoder hot path:** `decodeEnvelopeStr(text.delta)` improved from `7.33 µs/frame` (`136k frames/s`) to **`3.59 µs/frame` (`278k frames/s`)** via pooled, immediately-scrubbed prescan scratch buffers (zero retained V8 sliced-string references across calls), tight ASCII-prefix string scanning, zero-allocation decimal-u64 checks, and single-chunk zero-copy fast paths in `LineFrameDecoder` and `SseFrameDecoder`.

## [0.1.0-rc.3] - 2026-12-10

### Added
- Normative ZSP v0.1 specification (`docs/SPEC-v0.1.md`), Council-hardened ADRs (`ADR-0001`–`ADR-0004`, `ADR-0007`), STRIDE Threat Model (`T-01`–`T-30`), and strict JSON Schema (`schemas/zsp-v1.schema.json`).
- Rust crate (`zerolog-stream-protocol` + `zsp-conformance` CLI) and TypeScript SDK (`@zerolog/stream-protocol`) with 100% cross-language differential parity across `26` valid, `40` invalid, `5` negotiation, and `3` sequencing golden vectors (plus RFC 8785 canonical JSON + SHA-256 verification).
- Allocation-light single-pass TypeScript `prescanJson` (~7.4 µs/frame) and O(1) memory `StreamTracker` (`recordTranscript = false` by default, opt-in `{ recordTranscript: true }` for conformance digests, plus `removeStream()` / `clear()`).
- Strict cross-language integer bounds (`<= 2^53 - 1`, rejecting `-0`, floats, and exponents on envelope/payload integer fields while allowing arbitrary free-form JSON inside `state.snapshot.state`, `state.patch.ops[].value`, and `x_*` extensions), independent `state.snapshot` pagination caps (`part_index <= 63`, `1 <= total_parts <= 64`), and well-formed UTF-16 validation.
- Clean npm packaging (`dist/src` only, repository metadata) and SPDX/CycloneDX SBOM (`SBOM.cdx.json`, `THIRD-PARTY-NOTICES.md`).
