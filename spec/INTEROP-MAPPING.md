# ZSP v0.1 Interoperability Mapping (AG-UI 1.0 & Vercel AI SDK UI Stream v1)

This document defines lossless mappings, lossy downgrades, and explicit non-equivalences between ZSP v1, AG-UI 1.0, and Vercel AI SDK UI Message Stream v1.

## 1. ZSP v1 ↔ AG-UI 1.0

| ZSP v1 Event | AG-UI 1.0 Event | Mapping Fidelity | Notes / Fallbacks |
|---|---|---|---|
| `run.start` | `RUN_STARTED` | Lossless (core) | ZSP `epoch`/`seq` mapped to custom metadata if preserved. |
| `run.end` + `usage.update(final)` | `RUN_FINISHED` | Lossy on `estimated` usage | AG-UI reports usage primarily at `RUN_FINISHED`; live `usage.update(kind="estimated")` maps to `CUSTOM(name="zsp.usage.estimated")` or is omitted. |
| `run.error` / `error` | `RUN_ERROR` | Lossy on error class | ZSP structured `class`, `retryable`, `retry_after_ms` serialized into `RUN_ERROR` code/message fields. |
| `message.start` | `TEXT_MESSAGE_START` | Lossless | `message_id` ↔ `messageId`. |
| `text.delta` | `TEXT_MESSAGE_CHUNK` | Lossless | `text` ↔ `delta`. |
| `message.end` | `TEXT_MESSAGE_END` | Lossless | `finish_reason` optional in AG-UI. |
| `reasoning.summary.delta` | `REASONING_CHUNK` | Lossless | Legacy AG-UI 0.x `THINKING_*` normalized to `reasoning.summary.delta` on ingress. |
| `tool.start` | `TOOL_CALL_START` | Lossless | `tool_call_id` ↔ `toolCallId`, `name` ↔ `toolCallName`. |
| `tool.args.delta` | `TOOL_CALL_ARGS` | Lossless | `delta` ↔ `delta`. |
| `tool.end` | `TOOL_CALL_END` | Lossless | — |
| `tool.result` | `TOOL_CALL_RESULT` | Lossless | — |
| `state.snapshot` | `STATE_SNAPSHOT` | Lossless | — |
| `state.patch` | `STATE_DELTA` | Lossless | Both use RFC 6902 JSON Patch. |
| `agent.start` / `agent.end` | `SUBAGENT_STARTED` / `SUBAGENT_FINISHED` | Lossless (core) | ZSP `parent_stream_id` + `root_run_id` carries full arbitrary-depth DAG/tree. |
| `terminal.*`, `file.diff`, `media.ref` | `CUSTOM` / `ACTIVITY_DELTA` | Lossy fallback | AG-UI lacks native PTY/diff/media-ref primitives; bridged via namespaced `CUSTOM` events. |
| `interaction.request/response`, `auth.*`, `resume.*`, `control.*`, `flow.credit` | *(No native AG-UI equivalent)* | **Incompatible** | Documented gap: AG-UI bridge operates in single-stream mode without in-band auth refresh, credit flow control, or multiplexed paginated resume. |

## 2. ZSP v1 ↔ Vercel AI SDK UI Stream v1 (`x-vercel-ai-ui-message-stream: v1`)

| ZSP v1 Event | Vercel UI Stream v1 Part | Mapping Fidelity | Notes / Fallbacks |
|---|---|---|---|
| `message.start` | `start` + `text-start` | Lossless | `message_id` ↔ `id`. |
| `text.delta` | `text-delta` | Lossless | `text` ↔ `delta`. |
| `message.end` | `text-end` + `finish` | Lossless | — |
| `reasoning.summary.delta` | `reasoning-delta` | Lossless | Wrapped with `reasoning-start`/`reasoning-end`. |
| `tool.start` / `tool.args.delta` / `tool.result` | `tool-input-start` / `tool-input-delta` / `tool-output-available` | Lossless (core) | Requires buffering/tracking tool call IDs in adapter. |
| `error` / `run.error` | `error` | Lossy on taxonomy | Vercel `error` part carries `errorText`; structured ZSP error class/code encoded in `data-zsp-error` custom part. |
| `terminal.*`, `file.diff`, `progress.update`, `usage.update` | `data-*` custom parts | Lossy fallback | Bridged as `data-zsp-terminal`, `data-zsp-diff`, `data-zsp-usage`. |
| Multiplexing (1,024 streams), `epoch`/`seq`, `auth.refresh`, `resume.*`, `control.*` | *(No native Vercel equivalent)* | **Incompatible** | Vercel UI Stream v1 is 1-stream-per-HTTP-response SSE. ZSE's Vercel bridge exposes a single-stream compatibility endpoint while preserving ZSP internals. |

## 3. Provider Ingress Normalizers (ZSE)

- **OpenAI Chat Completions & OpenAI-Compatible** (OpenRouter, Featherless, Groq, Fireworks, DeepInfra): maps `choices[].delta.content` → `text.delta`, `delta.reasoning_content` / opt-in `<think>...</think>` → `reasoning.summary.delta`, `delta.tool_calls` → `tool.start` / `tool.args.delta`, `usage` → `usage.update`, HTTP 200 JSON/SSE error quirks → `error` (`provider_error` / `rate_limited`), missing `[DONE]` → `error` (`provider_error`, truncated).
- **OpenAI Responses API**: maps `response.output_text.delta` → `text.delta`, `response.function_call_arguments.delta` → `tool.args.delta`, `response.completed` → `message.end` + `usage.update(final)` + `run.end`.
- **Anthropic Messages API**: maps `message_start` (input/cache usage) → `usage.update(estimated)`, `content_block_start/delta/stop` (`text_delta`, `thinking_delta`, `input_json_delta`) → `text.delta` / `reasoning.summary.delta` / `tool.*`, `message_delta` + `message_stop` → `usage.update(final)` + `run.end`.
- **Google Gemini (`streamGenerateContent?alt=sse`)**: maps `candidates[].content.parts[]` (`thought: true` → `reasoning.summary.delta`, `text` → `text.delta`, `functionCall` → `tool.*`), `usageMetadata` (incl. `thoughtsTokenCount`) → `usage.update`.
