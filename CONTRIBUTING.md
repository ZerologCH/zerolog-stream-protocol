# Contributing to zerolog-stream-protocol

Thank you for your interest in **zerolog-stream-protocol** (Normative ZSP specification, schemas, codecs, golden vectors, and Rust/TypeScript SDKs).

## Engineering Priorities
1. **Correctness** — deterministic state machines, zero silent data loss, exact framing and sequencing.
2. **Security & Privacy** — strict input bounds, auth enforcement, zero-retention defaults.
3. **Latency** — low overhead, bounded queues, fair scheduling.
4. **Resource efficiency** — bounded memory and file descriptors.
5. **Developer ergonomics** — clear APIs and reproducible examples.

No performance optimization may compromise Correctness or Security/Privacy.

## Workflow
- Work on isolated feature branches; never push directly to `main`.
- Keep PRs small, focused, and accompanied by unit/property/conformance tests.
- Security- or correctness-critical changes require at least two independent reviews (neither by the author).
- Benchmarks must execute the exact same validation, auth, UTF-8, sanitization, and bounds-checking code paths as production.

## License Policy
Contributions are licensed under the MIT License (`SPDX-License-Identifier: MIT`). Third-party dependencies must satisfy the repository license allowlist (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0). No copyleft (GPL/AGPL/LGPL) dependencies without explicit written approval.
