/**
 * ZeroLog Stream Protocol (ZSP) v1 — Normative TypeScript SDK (Council & Review Hardened)
 *
 * Pure standard ESM (browser & Node >= 22 compatible, zero runtime dependencies).
 * Exact Rust parity:
 * - Strict UTF-8 with ignoreBOM: true + explicit BOM rejection
 * - Single-pass pre-scanner rejecting lone UTF-16 surrogates, duplicate keys, depth > 32,
 *   both encoded & decoded string lengths > 49152 bytes, and float/exponent syntax on integer fields
 * - Normative lane table enforcement (`_conn` vs StreamFifo vs StreamClientUnsequenced vs DualError)
 * - Complete strict payload validation (`additionalProperties: false`) + `class -> retryable` matrix
 * - RFC 8785 sorted-key canonical JSON + bounded `StreamTracker` with `seedCursor` & snapshot recovery
 * - Both `SseFrameDecoder` and `LineFrameDecoder`
 */

export const PROTOCOL_VERSION_V1 = 1 as const;
export const CONN_SCOPE_ID = "_conn" as const;
export const MIN_NEGOTIATED_FRAME_BYTES = 16_384;
export const DEFAULT_HEARTBEAT_MS = 10_000;
export const MAX_TOTAL_TRACKED_STREAMS = 1_024;

export interface ProtocolLimits {
  maxFrameBytes: number;
  maxStringBytes: number;
  maxJsonDepth: number;
  maxBatchEvents: number;
  maxBatchBytes: number;
  maxCursorsPerResumePage: number;
}

export const DEFAULT_LIMITS: Readonly<ProtocolLimits> = Object.freeze({
  maxFrameBytes: 65_536,
  maxStringBytes: 49_152,
  maxJsonDepth: 32,
  maxBatchEvents: 64,
  maxBatchBytes: 262_144,
  maxCursorsPerResumePage: 128,
});

export const U64_MAX = 18_446_744_073_709_551_615n;

export type ErrorClass =
  | "retryable"
  | "fatal_stream"
  | "fatal_session"
  | "auth_expired"
  | "auth_revoked"
  | "budget_exhausted"
  | "rate_limited"
  | "provider_error"
  | "policy_blocked"
  | "gap_unrecoverable"
  | "stalled_upstream";

export const ERROR_CLASSES: ReadonlySet<string> = new Set<ErrorClass>([
  "retryable",
  "fatal_stream",
  "fatal_session",
  "auth_expired",
  "auth_revoked",
  "budget_exhausted",
  "rate_limited",
  "provider_error",
  "policy_blocked",
  "gap_unrecoverable",
  "stalled_upstream",
]);

export function isRetryableAllowedForClass(cls: ErrorClass, retryable: boolean): boolean {
  switch (cls) {
    case "retryable":
    case "rate_limited":
      return retryable === true;
    case "fatal_stream":
    case "fatal_session":
    case "auth_expired":
    case "auth_revoked":
    case "budget_exhausted":
    case "policy_blocked":
    case "gap_unrecoverable":
      return retryable === false;
    case "provider_error":
    case "stalled_upstream":
      return true;
  }
}

export type ErrorScope = "stream" | "session" | "connection";

export interface ErrorPayload {
  code: string;
  class: ErrorClass;
  retryable: boolean;
  message: string;
  retry_after_ms?: number | null;
  scope?: ErrorScope;
  reauth_required?: boolean;
}

export interface Envelope {
  v: 1;
  stream_id: string;
  run_id: string;
  epoch: string;
  seq: string;
  type: string;
  payload: Record<string, unknown>;
  root_run_id?: string;
  parent_stream_id?: string;
  agent_id?: string;
  message_id?: string;
  tool_call_id?: string;
  ts_ms?: number;
  traceparent?: string;
  idempotency_key?: string;
}

export type ProtocolErrorTag =
  | "frame_too_large"
  | "invalid_utf8"
  | "malformed_json"
  | "depth_exceeded"
  | "string_too_large"
  | "duplicate_key"
  | "unsupported_version"
  | "invalid_decimal_u64"
  | "invalid_lane"
  | "invalid_stream_epoch"
  | "invalid_stream_seq"
  | "missing_idempotency_key"
  | "invalid_identifier"
  | "invalid_event_type"
  | "invalid_traceparent"
  | "invalid_payload";

export class ZspProtocolError extends Error {
  readonly tag: ProtocolErrorTag;
  constructor(tag: ProtocolErrorTag, message: string) {
    super(message);
    this.name = "ZspProtocolError";
    this.tag = tag;
  }
}

export const KNOWN_EVENT_TYPES: ReadonlySet<string> = new Set([
  "run.start",
  "run.end",
  "run.error",
  "stream.open",
  "stream.close",
  "stream.reset",
  "agent.start",
  "agent.status",
  "agent.end",
  "message.start",
  "message.end",
  "text.delta",
  "reasoning.summary.delta",
  "tool.start",
  "tool.args.delta",
  "tool.result",
  "tool.end",
  "tool.error",
  "state.snapshot",
  "state.patch",
  "terminal.delta",
  "terminal.resize",
  "terminal.exit",
  "file.diff",
  "progress.update",
  "media.ref",
  "interaction.request",
  "interaction.response",
  "interaction.resolved",
  "control.cancel",
  "control.abort_all",
  "control.pause",
  "control.resume",
  "control.steer",
  "control.ack",
  "usage.update",
  "hello",
  "hello.ack",
  "flow.credit",
  "heartbeat",
  "resume.request",
  "resume.result",
  "auth.challenge",
  "auth.refresh",
  "auth.ack",
  "error",
]);

export type EventLane = "conn_control" | "dual_error" | "stream_client_unsequenced" | "stream_fifo";

const CONN_CONTROL_TYPES: ReadonlySet<string> = new Set([
  "hello",
  "hello.ack",
  "heartbeat",
  "flow.credit",
  "resume.request",
  "resume.result",
  "auth.challenge",
  "auth.refresh",
  "auth.ack",
  "control.cancel",
  "control.abort_all",
  "control.pause",
  "control.resume",
  "control.steer",
  "control.ack",
]);

export function eventLane(eventType: string): EventLane {
  if (CONN_CONTROL_TYPES.has(eventType)) return "conn_control";
  if (eventType === "error") return "dual_error";
  if (eventType === "interaction.response") return "stream_client_unsequenced";
  return "stream_fifo";
}

const IDEMPOTENCY_REQUIRED_TYPES: ReadonlySet<string> = new Set([
  "control.cancel",
  "control.abort_all",
  "control.pause",
  "control.resume",
  "control.steer",
  "interaction.response",
  "resume.request",
  "auth.refresh",
]);

// Integer-only envelope root fields (checked strictly at depth 1).
const ENVELOPE_UINT_FIELDS: ReadonlySet<string> = new Set(["v", "ts_ms"]);

// Integer-only top-level payload fields (checked strictly at depth 2 under `payload`, NEVER inside free-form state/value).
const PAYLOAD_UINT_FIELDS: ReadonlySet<string> = new Set([
  "input_tokens",
  "output_tokens",
  "cached_input_tokens",
  "cache_creation_tokens",
  "reasoning_tokens",
  "retry_after_ms",
  "page_index",
  "total_pages",
  "part_index",
  "total_parts",
  "cols",
  "rows",
  "size_bytes",
  "expires_at_ms",
  "expires_in_ms",
]);

const OPAQUE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const DECIMAL_U64_RE = /^(0|[1-9][0-9]{0,19})$/;
const STRICT_UINT_TOKEN_RE = /^(0|[1-9][0-9]*)$/;
const EVENT_TYPE_RE = /^(hello|heartbeat|error|[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+)$/;
const TRACEPARENT_RE = /^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;
const ERROR_CODE_RE = /^[A-Z0-9_]{1,64}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

const textEncoder = new TextEncoder();
// CRITICAL (B1): ignoreBOM: true so UTF-8 BOM is NEVER silently stripped!
const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Zero-allocation exact UTF-8 byte length (matches TextEncoder: valid surrogate pair = 4B, lone surrogate = 3B). */
export function utf8ByteLength(str: string): number {
  let bytes = 0;
  const len = str.length;
  for (let i = 0; i < len; i++) {
    const c = str.charCodeAt(i);
    if (c < 0x80) {
      bytes += 1;
    } else if (c < 0x800) {
      bytes += 2;
    } else if (c >= 0xd800 && c <= 0xdbff) {
      if (i + 1 < len) {
        const nx = str.charCodeAt(i + 1);
        if (nx >= 0xdc00 && nx <= 0xdfff) {
          bytes += 4;
          i++;
          continue;
        }
      }
      bytes += 3;
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/** Zero-allocation comparison for two validated canonical decimal u64 strings. */
export function compareCanonicalDecimal(a: string, b: string): number {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  return a < b ? -1 : a > b ? 1 : 0;
}

const U64_MAX_STR = "18446744073709551615";

/** Zero-allocation validation of canonical decimal u64 string (`0` or `[1-9][0-9]{0,19}` <= U64_MAX). */
export function isValidDecimalU64(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const len = value.length;
  if (len === 0 || len > 20) return false;
  const c0 = value.charCodeAt(0);
  if (len === 1) return c0 >= 48 && c0 <= 57;
  if (c0 < 49 || c0 > 57) return false;
  for (let i = 1; i < len; i++) {
    const c = value.charCodeAt(i);
    if (c < 48 || c > 57) return false;
  }
  return len < 20 || value <= U64_MAX_STR;
}

function assertDecimalU64Str(value: unknown): string {
  if (!isValidDecimalU64(value)) {
    throw new ZspProtocolError("invalid_decimal_u64", `Invalid canonical decimal u64: ${String(value)}`);
  }
  return value;
}

export function parseDecimalU64(value: unknown): bigint {
  if (!isValidDecimalU64(value)) {
    throw new ZspProtocolError("invalid_decimal_u64", `Invalid canonical decimal u64: ${String(value)}`);
  }
  return BigInt(value);
}

export function formatDecimalU64(value: bigint): string {
  if (value < 0n || value > U64_MAX) {
    throw new ZspProtocolError("invalid_decimal_u64", "Value out of u64 range");
  }
  return value.toString(10);
}

export function isValidOpaqueId(value: unknown): value is string {
  return typeof value === "string" && OPAQUE_ID_RE.test(value);
}

export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_RE.test(value);
}

export function isValidTraceparent(value: unknown): value is string {
  if (typeof value !== "string" || !TRACEPARENT_RE.test(value)) return false;
  const parts = value.split("-");
  if (parts.length !== 4) return false;
  const [ver, traceId, spanId] = parts;
  if (ver === "ff") return false;
  if (!traceId || /^0+$/.test(traceId)) return false;
  if (!spanId || /^0+$/.test(spanId)) return false;
  return true;
}

/** Deterministic sorted-key canonical JSON (RFC 8785 object-key ordering) matching Rust SDK. */
export function canonicalJsonString(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return JSON.stringify(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJsonString(item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJsonString(obj[k])}`).join(",") + "}";
  }
  return "null";
}

function isHexCode(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
}

function hexNibble(c: number): number {
  return c <= 57 ? c - 48 : c <= 70 ? c - 55 : c - 87;
}

const PRESCAN_OBJ = 0;
const PRESCAN_ARR = 1;
const FLAG_EXPECT_KEY = 1;
const FLAG_EXPECT_COLON = 2;
const FLAG_EXPECT_VALUE = 4;
const FLAG_FIRST = 8;
const SMALL_KEYS_LIMIT = 16;
const POOL_MAX_DEPTH = 64;

// Reusable module-level scratch buffers for prescanJsonInternal (zero per-frame array/Set allocations).
const PS_KIND = new Uint8Array(POOL_MAX_DEPTH);
const PS_FLAGS = new Uint8Array(POOL_MAX_DEPTH);
const PS_LAST_KEY: Array<string | null> = new Array(POOL_MAX_DEPTH).fill(null);
const PS_SMALL_LEN = new Int32Array(POOL_MAX_DEPTH);
const PS_SMALL_KEYS: string[][] = Array.from({ length: POOL_MAX_DEPTH }, () => new Array<string>(SMALL_KEYS_LIMIT));
const PS_BIG_KEYS: Array<Set<string> | null> = new Array(POOL_MAX_DEPTH).fill(null);

function isStrictUintToken(raw: string, start: number, end: number): boolean {
  const len = end - start;
  if (len === 0) return false;
  const c0 = raw.charCodeAt(start);
  if (len === 1) return c0 >= 48 && c0 <= 57;
  if (c0 < 49 || c0 > 57) return false;
  for (let j = start + 1; j < end; j++) {
    const c = raw.charCodeAt(j);
    if (c < 48 || c > 57) return false;
  }
  if (len < 16) return true;
  if (len > 16) return false;
  return raw.slice(start, end) <= "9007199254740991";
}

/**
 * Single-pass allocation-light bounded JSON pre-scanner enforcing exact parity with Rust `prescan_json`:
 * - wire size <= maxFrameBytes
 * - rejects leading UTF-8 BOM
 * - rejects nesting depth > maxJsonDepth
 * - rejects BOTH encoded wire bytes AND decoded UTF-8 bytes > maxStringBytes
 * - rejects lone UTF-16 surrogates (`\ud800`..`\udfff`)
 * - rejects duplicate keys in any object
 * - rejects float/exponent syntax (`1.0`, `1e20`) and unsafe integers for integer-only ZSP fields
 */
export function prescanJson(raw: string, limits: ProtocolLimits = DEFAULT_LIMITS): void {
  prescanJsonInternal(raw, limits);
}

function prescanJsonInternal(raw: string, limits: ProtocolLimits = DEFAULT_LIMITS): Set<string> | null {
  const n = raw.length;
  // Fast upper bound: each UTF-16 code unit encodes to at most 3 UTF-8 bytes (4 for a 2-unit pair = 2/unit).
  if (n * 3 > limits.maxFrameBytes) {
    const wireLen = utf8ByteLength(raw);
    if (wireLen > limits.maxFrameBytes) {
      throw new ZspProtocolError("frame_too_large", `Frame ${wireLen} > ${limits.maxFrameBytes}`);
    }
  }
  if (n === 0) throw new ZspProtocolError("malformed_json", "Empty JSON input");
  if (raw.charCodeAt(0) === 0xfeff) {
    throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
  }

  const maxDepth = limits.maxJsonDepth;
  const usePool = maxDepth <= POOL_MAX_DEPTH;
  const kind = usePool ? PS_KIND : new Uint8Array(maxDepth + 1);
  const flags = usePool ? PS_FLAGS : new Uint8Array(maxDepth + 1);
  const lastKey = usePool ? PS_LAST_KEY : new Array<string | null>(maxDepth + 1).fill(null);
  const smallLen = usePool ? PS_SMALL_LEN : new Int32Array(maxDepth + 1);
  const smallKeys = usePool
    ? PS_SMALL_KEYS
    : Array.from({ length: maxDepth + 1 }, () => new Array<string>(SMALL_KEYS_LIMIT));
  const bigKeys = usePool ? PS_BIG_KEYS : new Array<Set<string> | null>(maxDepth + 1).fill(null);

  let i = 0;
  let depth = 0;
  let rootDone = false;
  let badPayloadInts: Set<string> | null = null;
  const maxStr = limits.maxStringBytes;

  let encBytes = 0;
  let decBytes = 0;
  let pendingHigh = false;
  let lone = false;

  const addUnit = (u: number): void => {
    if (u >= 0xd800 && u <= 0xdbff) {
      if (pendingHigh) {
        lone = true;
        decBytes += 3;
      }
      pendingHigh = true;
    } else if (u >= 0xdc00 && u <= 0xdfff) {
      if (pendingHigh) {
        pendingHigh = false;
        decBytes += 4;
      } else {
        lone = true;
        decBytes += 3;
      }
    } else {
      if (pendingHigh) {
        lone = true;
        pendingHigh = false;
        decBytes += 3;
      }
      decBytes += u < 0x80 ? 1 : u < 0x800 ? 2 : 3;
    }
  };

  const encWidthAt = (pos: number): number => {
    const c = raw.charCodeAt(pos);
    if (c >= 0xd800 && c <= 0xdbff) {
      const nx = raw.charCodeAt(pos + 1);
      return pos + 1 < n && nx >= 0xdc00 && nx <= 0xdfff ? 4 : 3;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return 3;
    return c < 0x80 ? 1 : c < 0x800 ? 2 : 3;
  };

  const readString = (wantValue: boolean): string | null => {
    if (raw.charCodeAt(i) !== 34) {
      throw new ZspProtocolError("malformed_json", "Expected string");
    }
    const start = i;
    i++;
    // Ultra-fast ASCII path (handles ~98% of ZSP keys and deltas with zero branching)
    let j = i;
    while (j < n) {
      const c = raw.charCodeAt(j);
      if (c < 0x20 || c >= 0x80 || c === 34 || c === 92) break;
      j++;
    }
    if (j < n && raw.charCodeAt(j) === 34) {
      const len = j - i;
      if (len > maxStr) {
        throw new ZspProtocolError("string_too_large", `Encoded string ${len} > ${maxStr}`);
      }
      const end = j;
      i = j + 1;
      return wantValue ? raw.slice(start + 1, end) : null;
    }

    encBytes = j - i;
    decBytes = encBytes;
    i = j;
    pendingHigh = false;
    lone = false;
    let badEscape = false;
    let hasEscape = false;
    while (i < n) {
      const c = raw.charCodeAt(i);
      if (c >= 0x20 && c < 0x80 && c !== 34 && c !== 92) {
        if (pendingHigh) {
          lone = true;
          pendingHigh = false;
          decBytes += 3;
        }
        const runStart = i;
        i++;
        while (i < n) {
          const c2 = raw.charCodeAt(i);
          if (c2 < 0x20 || c2 >= 0x80 || c2 === 34 || c2 === 92) break;
          i++;
        }
        const runLen = i - runStart;
        encBytes += runLen;
        decBytes += runLen;
        continue;
      }
      if (c === 34) {
        if (pendingHigh) {
          lone = true;
          decBytes += 3;
        }
        if (encBytes > maxStr) {
          throw new ZspProtocolError("string_too_large", `Encoded string ${encBytes} > ${maxStr}`);
        }
        if (badEscape) {
          throw new ZspProtocolError("malformed_json", "Invalid JSON string escape");
        }
        if (lone) {
          throw new ZspProtocolError("malformed_json", "Lone UTF-16 surrogate is forbidden");
        }
        if (decBytes > maxStr) {
          throw new ZspProtocolError("string_too_large", `String ${decBytes} > ${maxStr}`);
        }
        const end = i;
        i++;
        if (!wantValue) return null;
        return hasEscape ? (JSON.parse(raw.slice(start, end + 1)) as string) : raw.slice(start + 1, end);
      }
      if (c === 92) {
        hasEscape = true;
        encBytes += 1;
        if (i + 1 >= n) {
          i++;
          continue;
        }
        const e = raw.charCodeAt(i + 1);
        if (
          e === 117 &&
          i + 5 < n &&
          isHexCode(raw.charCodeAt(i + 2)) &&
          isHexCode(raw.charCodeAt(i + 3)) &&
          isHexCode(raw.charCodeAt(i + 4)) &&
          isHexCode(raw.charCodeAt(i + 5))
        ) {
          encBytes += 5;
          addUnit(
            (hexNibble(raw.charCodeAt(i + 2)) << 12) |
              (hexNibble(raw.charCodeAt(i + 3)) << 8) |
              (hexNibble(raw.charCodeAt(i + 4)) << 4) |
              hexNibble(raw.charCodeAt(i + 5)),
          );
          i += 6;
          continue;
        }
        if (e === 34 || e === 92 || e === 47 || e === 98 || e === 102 || e === 110 || e === 114 || e === 116) {
          encBytes += 1;
          addUnit(e === 34 || e === 92 || e === 47 ? e : 10);
          i += 2;
          continue;
        }
        badEscape = true;
        const w = encWidthAt(i + 1);
        encBytes += w;
        i += w === 4 ? 3 : 2;
        continue;
      }
      if (c < 0x20) {
        throw new ZspProtocolError("malformed_json", "Unescaped control char in JSON string");
      }
      const w = encWidthAt(i);
      encBytes += w;
      if (w === 4) {
        if (pendingHigh) {
          lone = true;
          pendingHigh = false;
          decBytes += 3;
        }
        decBytes += 4;
        i += 2;
      } else if (c >= 0xd800 && c <= 0xdfff) {
        if (pendingHigh) {
          pendingHigh = false;
          decBytes += 3;
        }
        lone = true;
        decBytes += 3;
        i++;
      } else {
        addUnit(c);
        i++;
      }
    }
    throw new ZspProtocolError("malformed_json", "Unterminated JSON string");
  };

  while (i < n) {
    const c0 = raw.charCodeAt(i);
    if (c0 === 32 || c0 === 9 || c0 === 10 || c0 === 13) i++;
    else break;
  }
  if (i >= n) throw new ZspProtocolError("malformed_json", "Empty JSON input");

  try {
    while (i < n) {
      while (i < n) {
        const ws = raw.charCodeAt(i);
        if (ws === 32 || ws === 9 || ws === 10 || ws === 13) i++;
        else break;
      }
      if (i >= n) break;
      if (rootDone && depth === 0) {
        throw new ZspProtocolError("malformed_json", "Trailing characters");
      }

      const top = depth - 1;
      let currentFieldKey: string | null = null;
      if (depth > 0 && kind[top] === PRESCAN_OBJ) {
        const fl = flags[top]!;
        if ((fl & FLAG_EXPECT_KEY) !== 0) {
          if (raw.charCodeAt(i) === 125 && (fl & FLAG_FIRST) !== 0) {
            i++;
            bigKeys[top] = null;
            depth--;
            if (depth === 0) rootDone = true;
            continue;
          }
          const key = readString(true) as string;
          const big = bigKeys[top];
          if (big !== null && big !== undefined) {
            if (big.has(key)) {
              throw new ZspProtocolError("duplicate_key", `Duplicate JSON key: ${key}`);
            }
            big.add(key);
          } else {
            const arr = smallKeys[top]!;
            const len = smallLen[top]!;
            for (let k = 0; k < len; k++) {
              if (arr[k] === key) {
                throw new ZspProtocolError("duplicate_key", `Duplicate JSON key: ${key}`);
              }
            }
            if (len < SMALL_KEYS_LIMIT) {
              arr[len] = key;
              smallLen[top] = len + 1;
            } else {
              const s = new Set<string>();
              for (let k = 0; k < SMALL_KEYS_LIMIT; k++) {
                s.add(arr[k]!);
                arr[k] = "";
              }
              smallLen[top] = 0;
              s.add(key);
              bigKeys[top] = s;
            }
          }
          lastKey[top] = key;
          flags[top] = FLAG_EXPECT_COLON;
          continue;
        }
        if ((fl & FLAG_EXPECT_COLON) !== 0) {
          if (raw.charCodeAt(i) !== 58) {
            throw new ZspProtocolError("malformed_json", "Expected ':'");
          }
          i++;
          flags[top] = FLAG_EXPECT_VALUE;
          continue;
        }
        if ((fl & FLAG_EXPECT_VALUE) === 0) {
          const c = raw.charCodeAt(i);
          if (c === 44) {
            i++;
            flags[top] = FLAG_EXPECT_KEY;
            continue;
          }
          if (c === 125) {
            i++;
            if (usePool) {
              const len = smallLen[top]!;
              if (len > 0) {
                const arr = smallKeys[top]!;
                for (let k = 0; k < len; k++) arr[k] = "";
                smallLen[top] = 0;
              }
              bigKeys[top] = null;
              lastKey[top] = null;
            }
            depth--;
            if (depth === 0) rootDone = true;
            continue;
          }
          throw new ZspProtocolError("malformed_json", "Expected ',' or '}'");
        }
        currentFieldKey = lastKey[top] ?? null;
        flags[top] = 0;
      } else if (depth > 0) {
        const fl = flags[top]!;
        if ((fl & FLAG_EXPECT_VALUE) !== 0) {
          if (raw.charCodeAt(i) === 93 && (fl & FLAG_FIRST) !== 0) {
            i++;
            depth--;
            if (depth === 0) rootDone = true;
            continue;
          }
          flags[top] = 0;
        } else {
          const c = raw.charCodeAt(i);
          if (c === 44) {
            i++;
            flags[top] = FLAG_EXPECT_VALUE;
            continue;
          }
          if (c === 93) {
            i++;
            depth--;
            if (depth === 0) rootDone = true;
            continue;
          }
          throw new ZspProtocolError("malformed_json", "Expected ',' or ']'");
        }
      }

      const ch = raw.charCodeAt(i);
      if (ch === 123 || ch === 91) {
        if (depth + 1 > maxDepth) {
          throw new ZspProtocolError("depth_exceeded", `Depth > ${maxDepth}`);
        }
        i++;
        if (ch === 123) {
          kind[depth] = PRESCAN_OBJ;
          flags[depth] = FLAG_EXPECT_KEY | FLAG_FIRST;
          smallLen[depth] = 0;
          bigKeys[depth] = null;
          lastKey[depth] = null;
        } else {
          kind[depth] = PRESCAN_ARR;
          flags[depth] = FLAG_EXPECT_VALUE | FLAG_FIRST;
        }
        depth++;
      } else if (ch === 34) {
        readString(false);
        if (depth === 0) rootDone = true;
      } else {
        const start = i;
        while (i < n) {
          const c = raw.charCodeAt(i);
          if (c === 32 || c === 9 || c === 10 || c === 13 || c === 44 || c === 93 || c === 125) break;
          i++;
        }
        if (i === start) throw new ZspProtocolError("malformed_json", "Unexpected token");
        const cStart = raw.charCodeAt(start);
        const len = i - start;
        let isLiteral = false;
        if (
          (cStart === 116 && len === 4 && raw.charCodeAt(start + 1) === 114 && raw.charCodeAt(start + 2) === 117 && raw.charCodeAt(start + 3) === 101) ||
          (cStart === 110 && len === 4 && raw.charCodeAt(start + 1) === 117 && raw.charCodeAt(start + 2) === 108 && raw.charCodeAt(start + 3) === 108) ||
          (cStart === 102 && len === 5 && raw.charCodeAt(start + 1) === 97 && raw.charCodeAt(start + 2) === 108 && raw.charCodeAt(start + 3) === 115 && raw.charCodeAt(start + 4) === 101)
        ) {
          isLiteral = true;
        } else {
          const strictUint = isStrictUintToken(raw, start, i);
          if (!strictUint) {
            const token = raw.slice(start, i);
            if (!Number.isFinite(Number(token))) {
              throw new ZspProtocolError("malformed_json", `Non-finite or invalid JSON token '${token}'`);
            }
          }
          if (currentFieldKey !== null) {
            if (depth === 1 && kind[0] === PRESCAN_OBJ && ENVELOPE_UINT_FIELDS.has(currentFieldKey)) {
              if (!strictUint) {
                const token = raw.slice(start, i);
                if (!STRICT_UINT_TOKEN_RE.test(token)) {
                  throw new ZspProtocolError("malformed_json", `Non-integer syntax '${token}' for envelope field '${currentFieldKey}'`);
                }
                throw new ZspProtocolError("malformed_json", `Integer exceeds safe precision for envelope field '${currentFieldKey}'`);
              }
            } else if (
              depth === 2 &&
              kind[0] === PRESCAN_OBJ &&
              lastKey[0] === "payload" &&
              kind[1] === PRESCAN_OBJ &&
              PAYLOAD_UINT_FIELDS.has(currentFieldKey)
            ) {
              if (!strictUint) {
                if (badPayloadInts === null) badPayloadInts = new Set();
                badPayloadInts.add(currentFieldKey);
              }
            } else if (
              depth === 4 &&
              kind[0] === PRESCAN_OBJ &&
              lastKey[0] === "payload" &&
              kind[1] === PRESCAN_OBJ &&
              lastKey[1] === "credits" &&
              kind[2] === PRESCAN_ARR &&
              kind[3] === PRESCAN_OBJ &&
              (currentFieldKey === "add_events" || currentFieldKey === "add_bytes")
            ) {
              if (!strictUint) {
                if (badPayloadInts === null) badPayloadInts = new Set();
                badPayloadInts.add(`credits.${currentFieldKey}`);
              }
            }
          }
        }
        if (depth === 0) rootDone = true;
      }
    }
  } finally {
    if (usePool) {
      for (let d = 0; d < depth; d++) {
        const len = smallLen[d]!;
        if (len > 0) {
          const arr = smallKeys[d]!;
          for (let k = 0; k < len; k++) arr[k] = "";
          smallLen[d] = 0;
        }
        bigKeys[d] = null;
        lastKey[d] = null;
      }
    }
  }

  if (depth > 0 || !rootDone) {
    throw new ZspProtocolError("malformed_json", "Incomplete JSON");
  }
  return badPayloadInts;
}

const ALLOWED_ENVELOPE_KEYS = new Set([
  "v",
  "stream_id",
  "run_id",
  "epoch",
  "seq",
  "type",
  "payload",
  "root_run_id",
  "parent_stream_id",
  "agent_id",
  "message_id",
  "tool_call_id",
  "ts_ms",
  "traceparent",
  "idempotency_key",
]);

const HAS_OWN = Object.prototype.hasOwnProperty;

function assertAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>, ctx: string): void {
  for (const k in obj) {
    if (HAS_OWN.call(obj, k) && !allowed.has(k)) {
      throw new ZspProtocolError("invalid_payload", `Unknown field '${k}' in ${ctx}`);
    }
  }
}

function assertNonNegInt(
  val: unknown,
  name: string,
  max?: number,
  badInts?: Set<string> | null,
  badKey?: string,
): number {
  if (
    (badInts && badInts.has(badKey ?? name)) ||
    typeof val !== "number" ||
    !Number.isSafeInteger(val) ||
    val < 0 ||
    (max !== undefined && val > max)
  ) {
    throw new ZspProtocolError("invalid_payload", `Invalid integer field ${name}`);
  }
  return val;
}

export function decodeEnvelopeBytes(raw: Uint8Array, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope {
  if (raw.byteLength > limits.maxFrameBytes) {
    throw new ZspProtocolError("frame_too_large", `Frame ${raw.byteLength} > ${limits.maxFrameBytes}`);
  }
  if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
  }
  let text: string;
  try {
    text = strictUtf8Decoder.decode(raw);
  } catch {
    throw new ZspProtocolError("invalid_utf8", "Invalid UTF-8 byte sequence");
  }
  return decodeEnvelopeStr(text, limits);
}

export function decodeEnvelopeStr(raw: string, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope {
  const badPayloadInts = prescanJsonInternal(raw, limits);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ZspProtocolError("malformed_json", String(err));
  }
  return validateEnvelopeInternal(parsed, limits, badPayloadInts);
}

export function validateEnvelope(input: unknown, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope {
  return validateEnvelopeInternal(input, limits, null);
}

function validateEnvelopeInternal(
  input: unknown,
  limits: ProtocolLimits,
  badPayloadInts: Set<string> | null,
): Envelope {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new ZspProtocolError("malformed_json", "Envelope must be a JSON object");
  }
  const obj = input as Record<string, unknown>;

  if (typeof obj.v !== "number" || !Number.isSafeInteger(obj.v) || obj.v < 0) {
    throw new ZspProtocolError("malformed_json", "Envelope 'v' must be an unsigned integer");
  }
  if (obj.v !== PROTOCOL_VERSION_V1) {
    throw new ZspProtocolError("unsupported_version", `Unsupported ZSP version: ${obj.v}`);
  }

  for (const key in obj) {
    if (HAS_OWN.call(obj, key) && !ALLOWED_ENVELOPE_KEYS.has(key)) {
      throw new ZspProtocolError("malformed_json", `Unknown envelope field: ${key}`);
    }
  }

  const epoch = assertDecimalU64Str(obj.epoch);
  const seq = assertDecimalU64Str(obj.seq);

  if (!isValidOpaqueId(obj.stream_id)) {
    throw new ZspProtocolError("invalid_identifier", "Invalid stream_id");
  }
  if (!isValidOpaqueId(obj.run_id)) {
    throw new ZspProtocolError("invalid_identifier", "Invalid run_id");
  }
  if (typeof obj.type !== "string" || obj.type.length < 5 || obj.type.length > 64 || !EVENT_TYPE_RE.test(obj.type)) {
    throw new ZspProtocolError("invalid_event_type", `Invalid event type: ${String(obj.type)}`);
  }
  if (!obj.payload || typeof obj.payload !== "object" || Array.isArray(obj.payload)) {
    throw new ZspProtocolError("invalid_payload", "payload must be a JSON object");
  }

  const checkOptId = (val: unknown, name: string): void => {
    if (val === undefined) return;
    if (val === null) {
      throw new ZspProtocolError("malformed_json", `Optional envelope field '${name}' must be omitted rather than null`);
    }
    if (!isValidOpaqueId(val)) {
      throw new ZspProtocolError("invalid_identifier", `Invalid ${name}`);
    }
  };
  checkOptId(obj.root_run_id, "root_run_id");
  checkOptId(obj.parent_stream_id, "parent_stream_id");
  checkOptId(obj.agent_id, "agent_id");
  checkOptId(obj.message_id, "message_id");
  checkOptId(obj.tool_call_id, "tool_call_id");
  checkOptId(obj.idempotency_key, "idempotency_key");

  if (obj.ts_ms !== undefined) {
    if (obj.ts_ms === null) {
      throw new ZspProtocolError("malformed_json", "Optional envelope field 'ts_ms' must be omitted rather than null");
    }
    if (typeof obj.ts_ms !== "number" || !Number.isSafeInteger(obj.ts_ms) || obj.ts_ms < 0) {
      throw new ZspProtocolError("malformed_json", "ts_ms must be a non-negative safe integer");
    }
  }
  if (obj.traceparent !== undefined) {
    if (obj.traceparent === null) {
      throw new ZspProtocolError("malformed_json", "Optional envelope field 'traceparent' must be omitted rather than null");
    }
    if (!isValidTraceparent(obj.traceparent)) {
      throw new ZspProtocolError("invalid_traceparent", "Invalid W3C traceparent");
    }
  }
  if (IDEMPOTENCY_REQUIRED_TYPES.has(obj.type) && obj.idempotency_key === undefined) {
    throw new ZspProtocolError("missing_idempotency_key", `Missing idempotency_key for ${obj.type}`);
  }

  // Strict Normative Lane Table Enforcement (ADR-0001 / Spec §3)
  const isConn = obj.stream_id === CONN_SCOPE_ID;
  const epochIsZero = epoch === "0";
  const seqIsZero = seq === "0";
  const lane = eventLane(obj.type);
  if (lane === "conn_control") {
    if (!isConn || !epochIsZero || !seqIsZero) {
      throw new ZspProtocolError("invalid_lane", `${obj.type} must be on _conn with epoch=0, seq=0`);
    }
  } else if (lane === "dual_error") {
    if (isConn) {
      if (!epochIsZero || !seqIsZero) {
        throw new ZspProtocolError("invalid_lane", "Connection error must have epoch=0, seq=0");
      }
    } else {
      if (epochIsZero) throw new ZspProtocolError("invalid_stream_epoch", "Stream error requires epoch >= 1");
      if (seqIsZero) throw new ZspProtocolError("invalid_stream_seq", "Stream error requires seq >= 1");
    }
  } else if (lane === "stream_client_unsequenced") {
    if (isConn) throw new ZspProtocolError("invalid_lane", `${obj.type} cannot use _conn`);
    if (epochIsZero) throw new ZspProtocolError("invalid_stream_epoch", `${obj.type} requires epoch >= 1`);
    if (!seqIsZero) throw new ZspProtocolError("invalid_lane", `${obj.type} requires seq=0`);
  } else {
    if (isConn) throw new ZspProtocolError("invalid_lane", `${obj.type} cannot use _conn`);
    if (epochIsZero) throw new ZspProtocolError("invalid_stream_epoch", "Stream event requires epoch >= 1");
    if (seqIsZero) throw new ZspProtocolError("invalid_stream_seq", "Stream event requires seq >= 1");
  }

  validatePayload(obj.type, obj.payload as Record<string, unknown>, limits, badPayloadInts);
  return obj as unknown as Envelope;
}

const K_TEXT_DELTA = new Set(["message_id", "text"]);
const K_REASONING = new Set(["message_id", "text", "source"]);
const K_ERROR = new Set(["code", "class", "retryable", "message", "retry_after_ms", "scope", "reauth_required"]);
const K_USAGE = new Set(["kind", "input_tokens", "output_tokens", "cached_input_tokens", "cache_creation_tokens", "reasoning_tokens"]);
const K_TERM_DELTA = new Set(["channel", "data", "coalesced"]);
const K_TERM_RESIZE = new Set(["cols", "rows"]);
const K_FILE_DIFF = new Set(["path", "unified_diff", "truncated"]);
const K_MEDIA_REF = new Set(["ref_id", "mime_type", "size_bytes", "sha256", "expires_at_ms", "url"]);
const K_SNAPSHOT = new Set(["snapshot_seq", "state", "part_index", "total_parts", "checksum_sha256"]);
const K_PATCH = new Set(["base_seq", "ops"]);
const K_PATCH_OP = new Set(["op", "path", "from", "value"]);
const K_RESET = new Set(["previous_epoch", "new_epoch", "reason"]);
const K_CANCEL = new Set(["target_stream_id", "cancel_children", "reason", "connection_id", "connection_gen"]);
const K_ABORT_ALL = new Set(["root_run_id", "reason", "connection_id", "connection_gen"]);
const K_TOGGLE = new Set(["target_stream_id", "control_seq", "connection_id", "connection_gen"]);
const K_STEER = new Set(["target_stream_id", "instruction", "connection_id", "connection_gen"]);
const K_FLOW_CREDIT = new Set(["credits"]);
const K_FLOW_ITEM = new Set(["stream_id", "add_events", "add_bytes"]);
const K_INT_REQ = new Set(["interaction_id", "interaction_nonce", "kind", "tool_name", "args_canonical", "args_sha256", "rationale_untrusted", "prompt", "options", "expires_in_ms", "timeout_action"]);
const K_INT_RESP = new Set(["interaction_id", "interaction_nonce", "decision", "args_sha256", "answer", "connection_id", "connection_gen"]);
const K_INT_RES = new Set(["interaction_id", "outcome", "source", "by_subject"]);
const K_AUTH_CHAL = new Set(["challenge_id", "auth_gen", "expires_at_ms", "reason"]);
const K_AUTH_REF = new Set(["challenge_id", "expected_auth_gen", "token", "connection_id", "connection_gen"]);
const K_AUTH_ACK = new Set(["auth_gen", "expires_at_ms"]);
const K_RESUME_REQ = new Set(["resume_token", "page_index", "total_pages", "cursors"]);
const K_RESUME_CUR = new Set(["stream_id", "epoch", "last_seq"]);
const VALID_PATCH_OPS = new Set(["add", "remove", "replace", "move", "copy", "test"]);

function validatePayload(
  eventType: string,
  payload: Record<string, unknown>,
  limits: ProtocolLimits,
  badInts: Set<string> | null,
): void {
  switch (eventType) {
    case "text.delta": {
      assertAllowedKeys(payload, K_TEXT_DELTA, eventType);
      if (!isValidOpaqueId(payload.message_id)) throw new ZspProtocolError("invalid_identifier", "Invalid payload.message_id");
      if (typeof payload.text !== "string") throw new ZspProtocolError("invalid_payload", "text.delta requires string text");
      if (utf8ByteLength(payload.text) > limits.maxStringBytes) throw new ZspProtocolError("string_too_large", "text exceeds maxStringBytes");
      break;
    }
    case "reasoning.summary.delta": {
      assertAllowedKeys(payload, K_REASONING, eventType);
      if (!isValidOpaqueId(payload.message_id)) throw new ZspProtocolError("invalid_identifier", "Invalid payload.message_id");
      if (typeof payload.text !== "string") throw new ZspProtocolError("invalid_payload", "reasoning requires string text");
      if (payload.source !== undefined && payload.source !== "provider_native" && payload.source !== "opt_in_tag") {
        throw new ZspProtocolError("invalid_payload", "Invalid reasoning source");
      }
      break;
    }
    case "error":
    case "run.error": {
      assertAllowedKeys(payload, K_ERROR, eventType);
      if (typeof payload.code !== "string" || !ERROR_CODE_RE.test(payload.code)) throw new ZspProtocolError("invalid_payload", "Invalid error code");
      if (typeof payload.class !== "string" || !ERROR_CLASSES.has(payload.class)) throw new ZspProtocolError("invalid_payload", "Invalid error class");
      if (typeof payload.retryable !== "boolean") throw new ZspProtocolError("invalid_payload", "error.retryable must be boolean");
      if (!isRetryableAllowedForClass(payload.class as ErrorClass, payload.retryable)) {
        throw new ZspProtocolError("invalid_payload", "Contradictory error class and retryable flag");
      }
      if (typeof payload.message !== "string" || utf8ByteLength(payload.message) > 2048) throw new ZspProtocolError("invalid_payload", "Invalid error message");
      if (payload.retry_after_ms !== undefined && payload.retry_after_ms !== null) assertNonNegInt(payload.retry_after_ms, "retry_after_ms", undefined, badInts);
      if (payload.scope !== undefined && payload.scope !== "stream" && payload.scope !== "session" && payload.scope !== "connection") {
        throw new ZspProtocolError("invalid_payload", "Invalid error scope");
      }
      if (payload.reauth_required !== undefined && typeof payload.reauth_required !== "boolean") {
        throw new ZspProtocolError("invalid_payload", "reauth_required must be boolean");
      }
      break;
    }
    case "usage.update": {
      assertAllowedKeys(payload, K_USAGE, eventType);
      if (payload.kind !== "estimated" && payload.kind !== "final") throw new ZspProtocolError("invalid_payload", "Invalid usage kind");
      assertNonNegInt(payload.input_tokens, "input_tokens", undefined, badInts);
      assertNonNegInt(payload.output_tokens, "output_tokens", undefined, badInts);
      for (const opt of ["cached_input_tokens", "cache_creation_tokens", "reasoning_tokens"] as const) {
        if (payload[opt] !== undefined) assertNonNegInt(payload[opt], opt, undefined, badInts);
      }
      break;
    }
    case "terminal.delta": {
      assertAllowedKeys(payload, K_TERM_DELTA, eventType);
      if (payload.channel !== "stdout" && payload.channel !== "stderr") throw new ZspProtocolError("invalid_payload", "Invalid terminal channel");
      if (typeof payload.data !== "string") throw new ZspProtocolError("invalid_payload", "terminal.delta requires string data");
      if (utf8ByteLength(payload.data) > limits.maxStringBytes) throw new ZspProtocolError("string_too_large", "terminal data > maxStringBytes");
      if (payload.coalesced !== undefined && typeof payload.coalesced !== "boolean") throw new ZspProtocolError("invalid_payload", "coalesced must be boolean");
      break;
    }
    case "terminal.resize": {
      assertAllowedKeys(payload, K_TERM_RESIZE, eventType);
      const cols = assertNonNegInt(payload.cols, "cols", 1000, badInts);
      const rows = assertNonNegInt(payload.rows, "rows", 1000, badInts);
      if (cols < 1 || rows < 1) throw new ZspProtocolError("invalid_payload", "cols/rows must be 1..=1000");
      break;
    }
    case "file.diff": {
      assertAllowedKeys(payload, K_FILE_DIFF, eventType);
      if (typeof payload.path !== "string" || utf8ByteLength(payload.path) < 1 || utf8ByteLength(payload.path) > 1024) {
        throw new ZspProtocolError("invalid_payload", "Invalid file.diff path");
      }
      if (typeof payload.unified_diff !== "string") throw new ZspProtocolError("invalid_payload", "unified_diff must be string");
      if (payload.truncated !== undefined && typeof payload.truncated !== "boolean") throw new ZspProtocolError("invalid_payload", "truncated must be boolean");
      break;
    }
    case "media.ref": {
      assertAllowedKeys(payload, K_MEDIA_REF, eventType);
      if (!isValidOpaqueId(payload.ref_id)) throw new ZspProtocolError("invalid_identifier", "Invalid ref_id");
      if (typeof payload.mime_type !== "string" || utf8ByteLength(payload.mime_type) < 3 || utf8ByteLength(payload.mime_type) > 128) {
        throw new ZspProtocolError("invalid_payload", "Invalid mime_type");
      }
      assertNonNegInt(payload.size_bytes, "size_bytes", undefined, badInts);
      if (!isValidSha256Hex(payload.sha256)) throw new ZspProtocolError("invalid_payload", "Invalid sha256");
      assertNonNegInt(payload.expires_at_ms, "expires_at_ms", undefined, badInts);
      if (payload.url !== undefined && (typeof payload.url !== "string" || utf8ByteLength(payload.url) > 2048)) {
        throw new ZspProtocolError("invalid_payload", "Invalid url");
      }
      break;
    }
    case "state.snapshot": {
      assertAllowedKeys(payload, K_SNAPSHOT, eventType);
      parseDecimalU64(payload.snapshot_seq);
      if (!payload.state || typeof payload.state !== "object" || Array.isArray(payload.state)) {
        throw new ZspProtocolError("invalid_payload", "state.snapshot state must be object");
      }
      if (payload.part_index !== undefined) assertNonNegInt(payload.part_index, "part_index", 63, badInts);
      if (payload.total_parts !== undefined) {
        const tp = assertNonNegInt(payload.total_parts, "total_parts", 64, badInts);
        if (tp < 1) throw new ZspProtocolError("invalid_payload", "total_parts must be >= 1");
      }
      if (payload.part_index !== undefined && payload.total_parts !== undefined) {
        const pi = payload.part_index as number;
        const tp = payload.total_parts as number;
        if (pi >= tp) throw new ZspProtocolError("invalid_payload", "Invalid snapshot pagination");
      }
      if (payload.checksum_sha256 !== undefined && !isValidSha256Hex(payload.checksum_sha256)) {
        throw new ZspProtocolError("invalid_payload", "Invalid snapshot checksum_sha256");
      }
      break;
    }
    case "state.patch": {
      assertAllowedKeys(payload, K_PATCH, eventType);
      if (payload.base_seq !== undefined) parseDecimalU64(payload.base_seq);
      if (!Array.isArray(payload.ops) || payload.ops.length > 128) throw new ZspProtocolError("invalid_payload", "Invalid state.patch ops");
      for (const rawOp of payload.ops) {
        if (!rawOp || typeof rawOp !== "object" || Array.isArray(rawOp)) throw new ZspProtocolError("invalid_payload", "Invalid patch op");
        const opObj = rawOp as Record<string, unknown>;
        assertAllowedKeys(opObj, K_PATCH_OP, "state.patch.op");
        if (typeof opObj.op !== "string" || !VALID_PATCH_OPS.has(opObj.op)) throw new ZspProtocolError("invalid_payload", "Invalid RFC 6902 op");
        if (typeof opObj.path !== "string" || utf8ByteLength(opObj.path) > 1024) throw new ZspProtocolError("invalid_payload", "Invalid patch path");
      }
      break;
    }
    case "stream.reset": {
      assertAllowedKeys(payload, K_RESET, eventType);
      const prev = parseDecimalU64(payload.previous_epoch);
      const next = parseDecimalU64(payload.new_epoch);
      if (next <= prev) throw new ZspProtocolError("invalid_payload", "new_epoch must exceed previous_epoch");
      if (payload.reason !== "handover" && payload.reason !== "replay_evicted" && payload.reason !== "client_requested") {
        throw new ZspProtocolError("invalid_payload", "Invalid stream.reset reason");
      }
      break;
    }
    case "control.cancel": {
      assertAllowedKeys(payload, K_CANCEL, eventType);
      if (!isValidOpaqueId(payload.target_stream_id)) throw new ZspProtocolError("invalid_identifier", "Invalid target_stream_id");
      if (payload.connection_id !== undefined && !isValidOpaqueId(payload.connection_id)) throw new ZspProtocolError("invalid_identifier", "Invalid connection_id");
      if (payload.connection_gen !== undefined) parseDecimalU64(payload.connection_gen);
      break;
    }
    case "control.abort_all": {
      assertAllowedKeys(payload, K_ABORT_ALL, eventType);
      if (payload.root_run_id !== undefined && !isValidOpaqueId(payload.root_run_id)) throw new ZspProtocolError("invalid_identifier", "Invalid root_run_id");
      if (payload.connection_id !== undefined && !isValidOpaqueId(payload.connection_id)) throw new ZspProtocolError("invalid_identifier", "Invalid connection_id");
      if (payload.connection_gen !== undefined) parseDecimalU64(payload.connection_gen);
      break;
    }
    case "control.pause":
    case "control.resume": {
      assertAllowedKeys(payload, K_TOGGLE, eventType);
      if (!isValidOpaqueId(payload.target_stream_id)) throw new ZspProtocolError("invalid_identifier", "Invalid target_stream_id");
      parseDecimalU64(payload.control_seq);
      if (payload.connection_id !== undefined && !isValidOpaqueId(payload.connection_id)) throw new ZspProtocolError("invalid_identifier", "Invalid connection_id");
      if (payload.connection_gen !== undefined) parseDecimalU64(payload.connection_gen);
      break;
    }
    case "control.steer": {
      assertAllowedKeys(payload, K_STEER, eventType);
      if (!isValidOpaqueId(payload.target_stream_id)) throw new ZspProtocolError("invalid_identifier", "Invalid target_stream_id");
      if (typeof payload.instruction !== "string" || utf8ByteLength(payload.instruction) < 1 || utf8ByteLength(payload.instruction) > 16384) {
        throw new ZspProtocolError("invalid_payload", "Invalid steer instruction");
      }
      if (payload.connection_gen !== undefined) parseDecimalU64(payload.connection_gen);
      break;
    }
    case "flow.credit": {
      assertAllowedKeys(payload, K_FLOW_CREDIT, eventType);
      if (!Array.isArray(payload.credits) || payload.credits.length < 1 || payload.credits.length > 128) {
        throw new ZspProtocolError("invalid_payload", "flow.credit requires 1..=128 credits");
      }
      for (const raw of payload.credits) {
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new ZspProtocolError("invalid_payload", "Invalid credit item");
        const item = raw as Record<string, unknown>;
        assertAllowedKeys(item, K_FLOW_ITEM, "flow.credit.item");
        if (!isValidOpaqueId(item.stream_id)) throw new ZspProtocolError("invalid_identifier", "Invalid credit stream_id");
        const ev = assertNonNegInt(item.add_events, "add_events", 10_000, badInts, "credits.add_events");
        if (ev < 1) throw new ZspProtocolError("invalid_payload", "add_events must be >= 1");
        if (item.add_bytes !== undefined) assertNonNegInt(item.add_bytes, "add_bytes", 1_048_576, badInts, "credits.add_bytes");
      }
      break;
    }
    case "interaction.request": {
      assertAllowedKeys(payload, K_INT_REQ, eventType);
      if (!isValidOpaqueId(payload.interaction_id)) throw new ZspProtocolError("invalid_identifier", "Invalid interaction_id");
      if (!isValidOpaqueId(payload.interaction_nonce)) throw new ZspProtocolError("invalid_identifier", "Invalid interaction_nonce");
      if (payload.kind !== "approval" && payload.kind !== "question" && payload.kind !== "form") throw new ZspProtocolError("invalid_payload", "Invalid kind");
      if (typeof payload.prompt !== "string" || utf8ByteLength(payload.prompt) < 1 || utf8ByteLength(payload.prompt) > 4096) throw new ZspProtocolError("invalid_payload", "Invalid prompt");
      const exp = assertNonNegInt(payload.expires_in_ms, "expires_in_ms", 3_600_000, badInts);
      if (exp < 1) throw new ZspProtocolError("invalid_payload", "expires_in_ms must be >= 1");
      if (payload.timeout_action !== "deny" && payload.timeout_action !== "cancel") throw new ZspProtocolError("invalid_payload", "Invalid timeout_action");
      if (payload.args_sha256 !== undefined && !isValidSha256Hex(payload.args_sha256)) throw new ZspProtocolError("invalid_payload", "Invalid args_sha256");
      break;
    }
    case "interaction.response": {
      assertAllowedKeys(payload, K_INT_RESP, eventType);
      if (!isValidOpaqueId(payload.interaction_id)) throw new ZspProtocolError("invalid_identifier", "Invalid interaction_id");
      if (!isValidOpaqueId(payload.interaction_nonce)) throw new ZspProtocolError("invalid_identifier", "Invalid interaction_nonce");
      if (payload.decision !== "approve" && payload.decision !== "deny" && payload.decision !== "answer" && payload.decision !== "cancel") {
        throw new ZspProtocolError("invalid_payload", "Invalid decision");
      }
      if (payload.args_sha256 !== undefined && !isValidSha256Hex(payload.args_sha256)) throw new ZspProtocolError("invalid_payload", "Invalid args_sha256");
      if (payload.connection_id !== undefined && !isValidOpaqueId(payload.connection_id)) throw new ZspProtocolError("invalid_identifier", "Invalid connection_id");
      if (payload.connection_gen !== undefined) parseDecimalU64(payload.connection_gen);
      break;
    }
    case "interaction.resolved": {
      assertAllowedKeys(payload, K_INT_RES, eventType);
      if (!isValidOpaqueId(payload.interaction_id)) throw new ZspProtocolError("invalid_identifier", "Invalid interaction_id");
      if (!["approved", "denied", "answered", "expired", "cancelled"].includes(String(payload.outcome))) throw new ZspProtocolError("invalid_payload", "Invalid outcome");
      if (!["user", "timeout", "cancel"].includes(String(payload.source))) throw new ZspProtocolError("invalid_payload", "Invalid source");
      break;
    }
    case "auth.challenge": {
      assertAllowedKeys(payload, K_AUTH_CHAL, eventType);
      if (!isValidOpaqueId(payload.challenge_id)) throw new ZspProtocolError("invalid_identifier", "Invalid challenge_id");
      parseDecimalU64(payload.auth_gen);
      assertNonNegInt(payload.expires_at_ms, "expires_at_ms", undefined, badInts);
      if (payload.reason !== "expiring_soon" && payload.reason !== "reverify") throw new ZspProtocolError("invalid_payload", "Invalid auth.challenge reason");
      break;
    }
    case "auth.refresh": {
      assertAllowedKeys(payload, K_AUTH_REF, eventType);
      if (payload.challenge_id !== undefined && !isValidOpaqueId(payload.challenge_id)) throw new ZspProtocolError("invalid_identifier", "Invalid challenge_id");
      parseDecimalU64(payload.expected_auth_gen);
      if (typeof payload.token !== "string" || utf8ByteLength(payload.token) < 16 || utf8ByteLength(payload.token) > 4096) {
        throw new ZspProtocolError("invalid_payload", "Invalid auth.refresh token");
      }
      if (payload.connection_id !== undefined && !isValidOpaqueId(payload.connection_id)) throw new ZspProtocolError("invalid_identifier", "Invalid connection_id");
      if (payload.connection_gen !== undefined) parseDecimalU64(payload.connection_gen);
      break;
    }
    case "auth.ack": {
      assertAllowedKeys(payload, K_AUTH_ACK, eventType);
      parseDecimalU64(payload.auth_gen);
      assertNonNegInt(payload.expires_at_ms, "expires_at_ms", undefined, badInts);
      break;
    }
    case "resume.request": {
      assertAllowedKeys(payload, K_RESUME_REQ, eventType);
      if (typeof payload.resume_token !== "string") throw new ZspProtocolError("invalid_payload", "Invalid resume_token");
      const tokBytes = utf8ByteLength(payload.resume_token);
      if (tokBytes < 16 || tokBytes > 1024) throw new ZspProtocolError("invalid_payload", "Invalid resume_token byte length");
      const pi = assertNonNegInt(payload.page_index, "page_index", 63, badInts);
      const tp = assertNonNegInt(payload.total_pages, "total_pages", 64, badInts);
      if (tp < 1 || pi >= tp) throw new ZspProtocolError("invalid_payload", "Invalid resume pagination");
      if (!Array.isArray(payload.cursors) || payload.cursors.length > limits.maxCursorsPerResumePage) {
        throw new ZspProtocolError("invalid_payload", "Resume cursor page exceeds cap");
      }
      for (const c of payload.cursors) {
        if (!c || typeof c !== "object" || Array.isArray(c)) throw new ZspProtocolError("invalid_payload", "Invalid cursor");
        const cur = c as Record<string, unknown>;
        assertAllowedKeys(cur, K_RESUME_CUR, "resume.cursor");
        if (!isValidOpaqueId(cur.stream_id)) throw new ZspProtocolError("invalid_identifier", "Invalid cursor stream_id");
        parseDecimalU64(cur.epoch);
        parseDecimalU64(cur.last_seq);
      }
      break;
    }
    default:
      break;
  }
}

export function encodeEnvelope(env: Envelope, limits: ProtocolLimits = DEFAULT_LIMITS): Uint8Array {
  validateEnvelope(env, limits);
  const bytes = textEncoder.encode(JSON.stringify(env));
  if (bytes.byteLength > limits.maxFrameBytes) {
    throw new ZspProtocolError("frame_too_large", `Encoded frame ${bytes.byteLength} > ${limits.maxFrameBytes}`);
  }
  return bytes;
}

// --- Normative ZSP Batch Framing (1..=maxBatchEvents, <= maxBatchBytes) ---

/**
 * Encodes 1..=limits.maxBatchEvents envelopes into a compact JSON array batch frame
 * bounded by limits.maxBatchBytes. Every envelope is individually validated and frame-capped.
 */
export function encodeBatch(envelopes: readonly Envelope[], limits: ProtocolLimits = DEFAULT_LIMITS): Uint8Array {
  if (envelopes.length === 0 || envelopes.length > limits.maxBatchEvents) {
    throw new ZspProtocolError(
      "invalid_payload",
      `Batch size ${envelopes.length} must be in 1..=${limits.maxBatchEvents}`,
    );
  }
  const encodedParts: string[] = new Array(envelopes.length);
  let totalBytes = 2; // '[' + ']'
  for (let i = 0; i < envelopes.length; i++) {
    const env = envelopes[i]!;
    validateEnvelope(env, limits);
    const json = JSON.stringify(env);
    const frameBytes = utf8ByteLength(json);
    if (frameBytes > limits.maxFrameBytes) {
      throw new ZspProtocolError("frame_too_large", `Batch item ${i} frame ${frameBytes} > ${limits.maxFrameBytes}`);
    }
    totalBytes += frameBytes + (i > 0 ? 1 : 0);
    if (totalBytes > limits.maxBatchBytes) {
      throw new ZspProtocolError("frame_too_large", `Batch ${totalBytes} > ${limits.maxBatchBytes}`);
    }
    encodedParts[i] = json;
  }
  return textEncoder.encode(`[${encodedParts.join(",")}]`);
}

function splitBatchElements(raw: string, limits: ProtocolLimits): string[] {
  const n = raw.length;
  if (n * 3 > limits.maxBatchBytes) {
    const wireLen = utf8ByteLength(raw);
    if (wireLen > limits.maxBatchBytes) {
      throw new ZspProtocolError("frame_too_large", `Batch ${wireLen} > ${limits.maxBatchBytes}`);
    }
  }
  if (n === 0) throw new ZspProtocolError("malformed_json", "Empty batch input");
  if (raw.charCodeAt(0) === 0xfeff) {
    throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
  }
  let i = 0;
  while (i < n) {
    const c = raw.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) i++;
    else break;
  }
  if (i >= n || raw.charCodeAt(i) !== 91) {
    throw new ZspProtocolError("malformed_json", "Batch frame must be a JSON array");
  }
  i++; // skip '['

  const items: string[] = [];
  const skipWs = (): void => {
    while (i < n) {
      const c = raw.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) i++;
      else break;
    }
  };

  skipWs();
  if (i < n && raw.charCodeAt(i) === 93) {
    throw new ZspProtocolError("invalid_payload", "Batch must contain at least 1 envelope");
  }

  while (i < n) {
    skipWs();
    if (i >= n || raw.charCodeAt(i) !== 123) {
      throw new ZspProtocolError("malformed_json", "Batch elements must be JSON objects");
    }
    if (items.length >= limits.maxBatchEvents) {
      throw new ZspProtocolError("invalid_payload", `Batch exceeds maxBatchEvents (${limits.maxBatchEvents})`);
    }
    const start = i;
    let objDepth = 0;
    let inStr = false;
    let closed = false;
    while (i < n) {
      const c = raw.charCodeAt(i);
      if (inStr) {
        if (c === 92) {
          i += 2;
          continue;
        }
        if (c === 34) inStr = false;
        i++;
      } else {
        if (c === 34) {
          inStr = true;
        } else if (c === 123) {
          objDepth++;
        } else if (c === 125) {
          objDepth--;
          if (objDepth === 0) {
            i++;
            items.push(raw.slice(start, i));
            closed = true;
            break;
          }
        }
        i++;
      }
    }
    if (!closed) {
      throw new ZspProtocolError("malformed_json", "Unterminated object in batch frame");
    }
    skipWs();
    if (i >= n) throw new ZspProtocolError("malformed_json", "Unterminated batch array");
    const sep = raw.charCodeAt(i);
    if (sep === 44) {
      i++;
      continue;
    }
    if (sep === 93) {
      i++;
      skipWs();
      if (i < n) throw new ZspProtocolError("malformed_json", "Trailing characters after batch array");
      return items;
    }
    throw new ZspProtocolError("malformed_json", "Expected ',' or ']' in batch array");
  }
  throw new ZspProtocolError("malformed_json", "Unterminated batch array");
}

/** Decodes and strictly validates every envelope in a normative ZSP JSON batch array string. */
export function decodeBatchStr(raw: string, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope[] {
  const parts = splitBatchElements(raw, limits);
  const out: Envelope[] = new Array(parts.length);
  for (let i = 0; i < parts.length; i++) {
    out[i] = decodeEnvelopeStr(parts[i]!, limits);
  }
  return out;
}

/** Decodes and strictly validates every envelope in a normative ZSP UTF-8 batch byte buffer. */
export function decodeBatchBytes(raw: Uint8Array, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope[] {
  if (raw.byteLength > limits.maxBatchBytes) {
    throw new ZspProtocolError("frame_too_large", `Batch ${raw.byteLength} > ${limits.maxBatchBytes}`);
  }
  if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
  }
  let text: string;
  try {
    text = strictUtf8Decoder.decode(raw);
  } catch {
    throw new ZspProtocolError("invalid_utf8", "Invalid UTF-8 byte sequence");
  }
  return decodeBatchStr(text, limits);
}

/** Decodes either a single ZSP envelope object or a ZSP batch array from a JSON string. */
export function decodeFrameOrBatchStr(raw: string, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope[] {
  const n = raw.length;
  if (n > 0 && raw.charCodeAt(0) === 0xfeff) {
    throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
  }
  let i = 0;
  while (i < n) {
    const c = raw.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) i++;
    else break;
  }
  if (i < n && raw.charCodeAt(i) === 91) {
    return decodeBatchStr(raw, limits);
  }
  return [decodeEnvelopeStr(raw, limits)];
}

/** Decodes either a single ZSP envelope object or a ZSP batch array from UTF-8 bytes. */
export function decodeFrameOrBatchBytes(raw: Uint8Array, limits: ProtocolLimits = DEFAULT_LIMITS): Envelope[] {
  if (raw.byteLength >= 3 && raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf) {
    throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
  }
  let i = 0;
  while (i < raw.byteLength) {
    const b = raw[i]!;
    if (b === 32 || b === 9 || b === 10 || b === 13) i++;
    else break;
  }
  if (i < raw.byteLength && raw[i] === 91) {
    return decodeBatchBytes(raw, limits);
  }
  return [decodeEnvelopeBytes(raw, limits)];
}

// --- Incremental UTF-8 Line & SSE Frame Decoders (Full Rust Parity) ---

export class LineFrameDecoder {
  private readonly limits: ProtocolLimits;
  private chunks: Uint8Array[] = [];
  private len = 0;
  private seenAny = false;

  constructor(limits: ProtocolLimits = DEFAULT_LIMITS) {
    this.limits = limits;
  }

  push(chunk: Uint8Array): Envelope[] {
    const out: Envelope[] = [];
    let offset = 0;
    while (offset < chunk.byteLength) {
      const nl = chunk.indexOf(10, offset);
      if (nl === -1) {
        const rem = chunk.subarray(offset);
        if (this.len + rem.byteLength > this.limits.maxFrameBytes + 1) {
          this.chunks = [];
          this.len = 0;
          throw new ZspProtocolError("frame_too_large", "Line exceeds maxFrameBytes");
        }
        this.chunks.push(rem.slice());
        this.len += rem.byteLength;
        break;
      }
      const part = chunk.subarray(offset, nl);
      if (this.len + part.byteLength > this.limits.maxFrameBytes + 1) {
        this.chunks = [];
        this.len = 0;
        throw new ZspProtocolError("frame_too_large", "Line exceeds maxFrameBytes");
      }
      offset = nl + 1;

      let line: Uint8Array;
      if (this.chunks.length === 0) {
        line = part;
      } else {
        this.chunks.push(part);
        this.len += part.byteLength;
        line = concatBytes(this.chunks, this.len);
        this.chunks = [];
        this.len = 0;
      }
      const trimmed = line.byteLength > 0 && line[line.byteLength - 1] === 13 ? line.subarray(0, line.byteLength - 1) : line;
      if (!this.seenAny) {
        this.seenAny = true;
        if (trimmed.byteLength >= 3 && trimmed[0] === 0xef && trimmed[1] === 0xbb && trimmed[2] === 0xbf) {
          throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden");
        }
      }
      if (trimmed.byteLength > 0) {
        out.push(decodeEnvelopeBytes(trimmed, this.limits));
      }
    }
    return out;
  }
}

export interface DecodedSseEvent {
  eventName: string;
  eventId: string | null;
  envelope: Envelope;
}

export class SseFrameDecoder {
  private readonly limits: ProtocolLimits;
  private lineChunks: Uint8Array[] = [];
  private lineLen = 0;
  private eventName: string | null = null;
  private eventId: string | null = null;
  private dataParts: Uint8Array[] = [];
  private dataLen = 0;
  private seenFirstLine = false;

  constructor(limits: ProtocolLimits = DEFAULT_LIMITS) {
    this.limits = limits;
  }

  push(chunk: Uint8Array): DecodedSseEvent[] {
    const out: DecodedSseEvent[] = [];
    const maxLine = this.limits.maxFrameBytes + 64;
    let offset = 0;

    while (offset < chunk.byteLength) {
      const nl = chunk.indexOf(10, offset);
      if (nl === -1) {
        const rem = chunk.subarray(offset);
        if (this.lineLen + rem.byteLength > maxLine) {
          this.resetAll();
          throw new ZspProtocolError("frame_too_large", "SSE line exceeds maxFrameBytes");
        }
        this.lineChunks.push(rem.slice());
        this.lineLen += rem.byteLength;
        break;
      }

      const part = chunk.subarray(offset, nl);
      if (this.lineLen + part.byteLength > maxLine) {
        this.resetAll();
        throw new ZspProtocolError("frame_too_large", "SSE line exceeds maxFrameBytes");
      }
      offset = nl + 1;

      let lineBytes: Uint8Array;
      if (this.lineChunks.length === 0) {
        lineBytes = part;
      } else {
        this.lineChunks.push(part);
        this.lineLen += part.byteLength;
        lineBytes = concatBytes(this.lineChunks, this.lineLen);
        this.lineChunks = [];
        this.lineLen = 0;
      }

      const trimmed =
        lineBytes.byteLength > 0 && lineBytes[lineBytes.byteLength - 1] === 13
          ? lineBytes.subarray(0, lineBytes.byteLength - 1)
          : lineBytes;

      if (!this.seenFirstLine) {
        this.seenFirstLine = true;
        if (trimmed.byteLength >= 3 && trimmed[0] === 0xef && trimmed[1] === 0xbb && trimmed[2] === 0xbf) {
          this.resetEvent();
          throw new ZspProtocolError("malformed_json", "UTF-8 BOM is forbidden on SSE stream");
        }
      }

      if (trimmed.byteLength === 0) {
        const ev = this.flushEvent();
        if (ev) out.push(ev);
        continue;
      }
      if (trimmed[0] === 58) continue;

      const colon = trimmed.indexOf(58);
      let fieldBytes: Uint8Array;
      let valBytes: Uint8Array;
      if (colon === -1) {
        fieldBytes = trimmed;
        valBytes = new Uint8Array(0);
      } else {
        fieldBytes = trimmed.subarray(0, colon);
        valBytes = trimmed.subarray(colon + 1);
        if (valBytes.byteLength > 0 && valBytes[0] === 32) {
          valBytes = valBytes.subarray(1);
        }
      }

      const field = decodeStrictUtf8(fieldBytes);
      if (field === "event") {
        if (valBytes.byteLength > 64) throw new ZspProtocolError("frame_too_large", "SSE event name > 64 bytes");
        this.eventName = decodeStrictUtf8(valBytes);
      } else if (field === "id") {
        if (valBytes.byteLength > 128) throw new ZspProtocolError("frame_too_large", "SSE id > 128 bytes");
        this.eventId = decodeStrictUtf8(valBytes);
      } else if (field === "data") {
        const extra = this.dataParts.length > 0 ? 1 : 0;
        if (this.dataLen + extra + valBytes.byteLength > this.limits.maxFrameBytes) {
          this.resetEvent();
          throw new ZspProtocolError("frame_too_large", "SSE data exceeds maxFrameBytes");
        }
        if (extra === 1) {
          this.dataParts.push(new Uint8Array([10]));
          this.dataLen += 1;
        }
        this.dataParts.push(valBytes.slice());
        this.dataLen += valBytes.byteLength;
      }
    }
    return out;
  }

  private flushEvent(): DecodedSseEvent | null {
    if (this.dataParts.length === 0) {
      this.resetEvent();
      return null;
    }
    const payloadBytes = concatBytes(this.dataParts, this.dataLen);
    const eventName = this.eventName ?? "message";
    const eventId = this.eventId;
    this.resetEvent();
    const envelope = decodeEnvelopeBytes(payloadBytes, this.limits);
    return { eventName, eventId, envelope };
  }

  private resetEvent(): void {
    this.eventName = null;
    this.eventId = null;
    this.dataParts = [];
    this.dataLen = 0;
  }

  private resetAll(): void {
    this.lineChunks = [];
    this.lineLen = 0;
    this.resetEvent();
  }
}

function concatBytes(parts: Uint8Array[], total: number): Uint8Array {
  if (parts.length === 1 && parts[0]) return parts[0];
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.byteLength;
  }
  return out;
}

function decodeStrictUtf8(bytes: Uint8Array): string {
  try {
    return strictUtf8Decoder.decode(bytes);
  } catch {
    throw new ZspProtocolError("invalid_utf8", "Invalid UTF-8 in SSE field");
  }
}

export function formatSseFrame(env: Envelope, shortId?: string, limits: ProtocolLimits = DEFAULT_LIMITS): string {
  if (shortId !== undefined) {
    if (utf8ByteLength(shortId) > 128) {
      throw new ZspProtocolError("frame_too_large", "SSE shortId > 128 bytes");
    }
    if (/[\r\n\0]/.test(shortId)) {
      throw new ZspProtocolError("invalid_identifier", "SSE shortId must not contain CR, LF, or NUL");
    }
  }
  const bytes = encodeEnvelope(env, limits);
  const json = strictUtf8Decoder.decode(bytes);
  return `event: zsp\n${shortId !== undefined ? `id: ${shortId}\n` : ""}data: ${json}\n\n`;
}

// --- Fail-Closed Capability Negotiation (ADR-0002 hardened) ---

export interface ServerCapabilities {
  versions: number[];
  codecs: string[];
  supported_features: string[];
  max_frame_bytes: number;
  min_heartbeat_ms: number;
  max_heartbeat_ms: number;
}

export interface ClientHello {
  versions: number[];
  codecs: string[];
  required_features?: string[];
  optional_features?: string[];
  max_frame_bytes?: number;
  heartbeat_ms?: number;
  auth_refresh_mode?: "in_band" | "reconnect";
}

export interface NegotiatedSession {
  version: number;
  codec: string;
  accepted_features: string[];
  max_frame_bytes: number;
  heartbeat_ms: number;
  auth_refresh_mode: "in_band" | "reconnect";
}

export type NegotiationResult =
  | { ok: true; session: NegotiatedSession }
  | { ok: false; error: ErrorPayload };

export function negotiate(server: ServerCapabilities, client: ClientHello): NegotiationResult {
  const commonVersions = client.versions.filter((v) => server.versions.includes(v));
  if (commonVersions.length === 0) {
    return {
      ok: false,
      error: {
        code: "ZSP_E_UNSUPPORTED_VERSION",
        class: "fatal_session",
        retryable: false,
        message: "No mutually supported ZSP major version.",
        scope: "connection",
      },
    };
  }
  const version = Math.max(...commonVersions);

  const codec = client.codecs.find((c) => server.codecs.includes(c));
  if (!codec) {
    return {
      ok: false,
      error: {
        code: "ZSP_E_UNSUPPORTED_CODEC",
        class: "fatal_session",
        retryable: false,
        message: "No mutually supported codec.",
        scope: "connection",
      },
    };
  }

  const supported = new Set(server.supported_features);
  for (const req of client.required_features ?? []) {
    if (!supported.has(req)) {
      return {
        ok: false,
        error: {
          code: "ZSP_E_UNSUPPORTED_REQUIRED_FEATURE",
          class: "policy_blocked",
          retryable: false,
          message: `Required feature '${req}' is not supported by server.`,
          scope: "connection",
        },
      };
    }
  }

  const accepted: string[] = [];
  const seen = new Set<string>();
  for (const f of [...(client.required_features ?? []), ...(client.optional_features ?? [])]) {
    if (supported.has(f) && !seen.has(f)) {
      seen.add(f);
      accepted.push(f);
    }
  }

  const requestedFrame = client.max_frame_bytes ?? server.max_frame_bytes;
  if (requestedFrame < MIN_NEGOTIATED_FRAME_BYTES) {
    return {
      ok: false,
      error: {
        code: "ZSP_E_INVALID_LIMIT",
        class: "policy_blocked",
        retryable: false,
        message: `max_frame_bytes must be >= ${MIN_NEGOTIATED_FRAME_BYTES}.`,
        scope: "connection",
      },
    };
  }
  const max_frame_bytes = Math.min(requestedFrame, server.max_frame_bytes);

  const defHb = Math.min(Math.max(DEFAULT_HEARTBEAT_MS, server.min_heartbeat_ms), server.max_heartbeat_ms);
  const heartbeat_ms = Math.min(
    Math.max(client.heartbeat_ms ?? defHb, server.min_heartbeat_ms),
    server.max_heartbeat_ms,
  );

  const auth_refresh_mode: "in_band" | "reconnect" =
    client.auth_refresh_mode === "reconnect"
      ? "reconnect"
      : supported.has("in_band_auth_refresh")
        ? "in_band"
        : "reconnect";

  return {
    ok: true,
    session: {
      version,
      codec,
      accepted_features: accepted,
      max_frame_bytes,
      heartbeat_ms,
      auth_refresh_mode,
    },
  };
}

// --- Per-Stream Bounded FIFO Sequence Tracker (Full Rust Parity) ---

export type ApplyOutcome =
  | { kind: "unsequenced" }
  | { kind: "apply" }
  | { kind: "apply_unknown_optional" }
  | { kind: "apply_reset" }
  | { kind: "apply_snapshot" }
  | { kind: "duplicate" }
  | { kind: "stale_epoch" }
  | { kind: "gap"; expected: bigint; got: bigint }
  | { kind: "seq_exhausted" }
  | { kind: "stream_limit_exceeded" };

export interface StreamCursorState {
  epoch: bigint;
  lastAppliedSeq: bigint;
  appliedCount: number;
  duplicateCount: number;
  canonicalLines: string[];
}

export interface StreamTrackerOptions {
  /**
   * When true, retains per-event canonical digest lines for conformance SHA-256 verification.
   * Defaults to `false` so long-running browser/server sessions stay strictly O(1) memory per stream.
   */
  recordTranscript?: boolean;
}

export class StreamTracker {
  private readonly maxStreams: number;
  private readonly recordTranscript: boolean;
  private readonly streams = new Map<string, StreamCursorState>();

  constructor(maxStreams: number = MAX_TOTAL_TRACKED_STREAMS, options: StreamTrackerOptions = {}) {
    this.maxStreams = maxStreams;
    this.recordTranscript = options.recordTranscript === true;
  }

  trackedCount(): number {
    return this.streams.size;
  }

  removeStream(streamId: string): boolean {
    return this.streams.delete(streamId);
  }

  clear(): void {
    this.streams.clear();
  }

  getCursor(streamId: string): { epoch: bigint; lastAppliedSeq: bigint } | undefined {
    const s = this.streams.get(streamId);
    return s ? { epoch: s.epoch, lastAppliedSeq: s.lastAppliedSeq } : undefined;
  }

  /** Returns the canonical transcript input used for SHA-256 content digest parity (requires `recordTranscript: true`). */
  getCanonicalDigestInput(streamId: string): string | undefined {
    if (!this.recordTranscript) return undefined;
    const s = this.streams.get(streamId);
    return s ? s.canonicalLines.join("") : undefined;
  }

  seedCursor(streamId: string, epoch: bigint, lastAppliedSeq: bigint): boolean {
    if (!this.streams.has(streamId) && this.streams.size >= this.maxStreams) {
      return false;
    }
    this.streams.set(streamId, {
      epoch,
      lastAppliedSeq,
      appliedCount: 0,
      duplicateCount: 0,
      canonicalLines: [],
    });
    return true;
  }

  observe(env: Envelope): ApplyOutcome {
    const lane = eventLane(env.type);
    if (env.stream_id === CONN_SCOPE_ID || lane === "conn_control" || lane === "stream_client_unsequenced") {
      return { kind: "unsequenced" };
    }

    const epoch = parseDecimalU64(env.epoch);
    const seq = parseDecimalU64(env.seq);
    const existing = this.streams.get(env.stream_id);

    if (existing) {
      if (epoch < existing.epoch) return { kind: "stale_epoch" };

      if (env.type === "state.snapshot") {
        const snapSeq =
          typeof env.payload.snapshot_seq === "string"
            ? parseDecimalU64(env.payload.snapshot_seq)
            : seq;
        if (epoch > existing.epoch || snapSeq >= existing.lastAppliedSeq) {
          existing.epoch = epoch;
          existing.lastAppliedSeq = snapSeq;
          existing.appliedCount += 1;
          if (this.recordTranscript) existing.canonicalLines.push(formatDigestLine(env));
          return { kind: "apply_snapshot" };
        }
        existing.duplicateCount += 1;
        return { kind: "duplicate" };
      }

      if (epoch > existing.epoch) {
        if (env.type === "stream.reset" && seq === 1n) {
          const prevOk =
            typeof env.payload.previous_epoch === "string" &&
            parseDecimalU64(env.payload.previous_epoch) === existing.epoch;
          const nextOk =
            existing.epoch < U64_MAX &&
            existing.epoch + 1n === epoch &&
            typeof env.payload.new_epoch === "string" &&
            parseDecimalU64(env.payload.new_epoch) === epoch;
          if (prevOk && nextOk) {
            existing.epoch = epoch;
            existing.lastAppliedSeq = 1n;
            existing.appliedCount += 1;
            if (this.recordTranscript) existing.canonicalLines.push(formatDigestLine(env));
            return { kind: "apply_reset" };
          }
        }
        return { kind: "gap", expected: 1n, got: seq };
      }

      if (seq <= existing.lastAppliedSeq) {
        existing.duplicateCount += 1;
        return { kind: "duplicate" };
      }
      if (existing.lastAppliedSeq === U64_MAX) {
        return { kind: "seq_exhausted" };
      }
      const expected = existing.lastAppliedSeq + 1n;
      if (seq > expected) {
        return { kind: "gap", expected, got: seq };
      }
      existing.lastAppliedSeq = seq;
      existing.appliedCount += 1;
      if (this.recordTranscript) existing.canonicalLines.push(formatDigestLine(env));
      return KNOWN_EVENT_TYPES.has(env.type) ? { kind: "apply" } : { kind: "apply_unknown_optional" };
    }

    // Brand-new stream: do NOT allocate on Gap frames (T-17)!
    if (env.type === "state.snapshot") {
      if (this.streams.size >= this.maxStreams) return { kind: "stream_limit_exceeded" };
      const snapSeq =
        typeof env.payload.snapshot_seq === "string"
          ? parseDecimalU64(env.payload.snapshot_seq)
          : seq;
      this.streams.set(env.stream_id, {
        epoch,
        lastAppliedSeq: snapSeq,
        appliedCount: 1,
        duplicateCount: 0,
        canonicalLines: this.recordTranscript ? [formatDigestLine(env)] : [],
      });
      return { kind: "apply_snapshot" };
    }

    if (seq !== 1n) {
      return { kind: "gap", expected: 1n, got: seq };
    }
    if (this.streams.size >= this.maxStreams) return { kind: "stream_limit_exceeded" };
    this.streams.set(env.stream_id, {
      epoch,
      lastAppliedSeq: 1n,
      appliedCount: 1,
      duplicateCount: 0,
      canonicalLines: this.recordTranscript ? [formatDigestLine(env)] : [],
    });
    return KNOWN_EVENT_TYPES.has(env.type) ? { kind: "apply" } : { kind: "apply_unknown_optional" };
  }
}

function formatDigestLine(env: Envelope): string {
  return `${env.stream_id}|${env.epoch}|${env.seq}|${env.type}|${canonicalJsonString(env.payload)}\n`;
}
