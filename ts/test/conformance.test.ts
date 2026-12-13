import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_LIMITS,
  LineFrameDecoder,
  SseFrameDecoder,
  StreamTracker,
  U64_MAX,
  ZspProtocolError,
  decodeBatchBytes,
  decodeBatchStr,
  decodeEnvelopeBytes,
  decodeEnvelopeStr,
  decodeFrameOrBatchBytes,
  decodeFrameOrBatchStr,
  encodeBatch,
  encodeEnvelope,
  formatSseFrame,
  negotiate,
  parseDecimalU64,
  type ClientHello,
  type Envelope,
  type ServerCapabilities,
} from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const GOLDEN_DIR = path.resolve(__dirname, "../../../golden-vectors");

test("golden valid vectors roundtrip with u64 BigInt fidelity", () => {
  const doc = JSON.parse(fs.readFileSync(path.join(GOLDEN_DIR, "valid-events.json"), "utf8")) as {
    vectors: Array<{ name: string; envelope: Envelope }>;
  };

  for (const v of doc.vectors) {
    const raw = JSON.stringify(v.envelope);
    const decoded = decodeEnvelopeStr(raw, DEFAULT_LIMITS);
    const reencoded = encodeEnvelope(decoded, DEFAULT_LIMITS);
    const again = decodeEnvelopeBytes(reencoded, DEFAULT_LIMITS);
    assert.deepEqual(again, decoded, `roundtrip mismatch for ${v.name}`);
  }

  const bigVec = doc.vectors.find((v) => v.name === "text_delta_unicode_and_u64_beyond_js_safe_int");
  assert.ok(bigVec);
  assert.equal(parseDecimalU64(bigVec.envelope.epoch), 9007199254740993n);
  assert.equal(parseDecimalU64(bigVec.envelope.seq), U64_MAX);
});

test("golden invalid vectors reject with exact matching error tags", () => {
  const doc = JSON.parse(fs.readFileSync(path.join(GOLDEN_DIR, "invalid-events.json"), "utf8")) as {
    vectors: Array<{ name: string; expected_error: string; raw_json: string }>;
  };

  for (const v of doc.vectors) {
    assert.throws(
      () => decodeEnvelopeStr(v.raw_json, DEFAULT_LIMITS),
      (err: unknown) => {
        assert.ok(err instanceof ZspProtocolError, `${v.name}: expected ZspProtocolError, got ${String(err)}`);
        assert.equal(err.tag, v.expected_error, `${v.name}: expected ${v.expected_error}, got ${err.tag} (${err.message})`);
        return true;
      },
      `expected vector ${v.name} to fail`,
    );
  }
});

test("golden negotiation (all fields) and sequencing (including same-epoch snapshot)", () => {
  const doc = JSON.parse(fs.readFileSync(path.join(GOLDEN_DIR, "negotiation-vectors.json"), "utf8")) as {
    negotiation: Array<{
      name: string;
      server: ServerCapabilities;
      client: ClientHello;
      expect: {
        ok: boolean;
        version?: number;
        codec?: string;
        max_frame_bytes?: number;
        heartbeat_ms?: number;
        auth_refresh_mode?: string;
        accepted_features?: string[];
        error_class?: string;
      };
    }>;
    sequencing: Array<{
      name: string;
      steps: Array<{
        stream_id: string;
        epoch: string;
        seq: string;
        type: string;
        payload?: Record<string, unknown>;
        expect: string;
      }>;
    }>;
  };

  for (const item of doc.negotiation) {
    const res = negotiate(item.server, item.client);
    assert.equal(res.ok, item.expect.ok, item.name);
    if (res.ok) {
      assert.equal(res.session.version, item.expect.version);
      assert.equal(res.session.codec, item.expect.codec);
      assert.equal(res.session.max_frame_bytes, item.expect.max_frame_bytes);
      assert.equal(res.session.heartbeat_ms, item.expect.heartbeat_ms);
      assert.equal(res.session.auth_refresh_mode, item.expect.auth_refresh_mode);
      assert.deepEqual(res.session.accepted_features, item.expect.accepted_features);
    } else {
      assert.equal(res.error.class, item.expect.error_class);
    }
  }

  for (const seqTest of doc.sequencing) {
    const tracker = new StreamTracker();
    for (const step of seqTest.steps) {
      const outcome = tracker.observe({
        v: 1,
        stream_id: step.stream_id,
        run_id: "r_seq",
        epoch: step.epoch,
        seq: step.seq,
        type: step.type,
        payload: step.payload ?? {},
      });
      assert.equal(outcome.kind, step.expect, `${seqTest.name}: step ${step.seq}`);
    }
  }
});

test("SSE and LineFrameDecoder handle 1-byte split UTF-8 and reject BOM", () => {
  const env: Envelope = {
    v: 1,
    stream_id: "s_utf8",
    run_id: "r_1",
    epoch: "9007199254740993",
    seq: U64_MAX.toString(),
    type: "text.delta",
    payload: {
      message_id: "m_1",
      text: "Hallo 🌍 👨‍👩‍👧‍👦 مرحبا 日本語 cafe\u0301",
    },
  };
  const sseText = `: keepalive comment\r\n` + formatSseFrame(env, "c_1_1", DEFAULT_LIMITS).replace(/\n/g, "\r\n");
  const wire = new TextEncoder().encode(sseText);

  const dec = new SseFrameDecoder(DEFAULT_LIMITS);
  const events = [];
  for (let i = 0; i < wire.byteLength; i++) {
    events.push(...dec.push(wire.subarray(i, i + 1)));
  }
  assert.equal(events.length, 1);
  assert.equal(events[0]?.eventName, "zsp");
  assert.equal(events[0]?.eventId, "c_1_1");
  assert.deepEqual(events[0]?.envelope, env);

  // Reject UTF-8 BOM on SSE stream
  const bomSse = new Uint8Array([0xef, 0xbb, 0xbf, ...wire]);
  assert.throws(
    () => new SseFrameDecoder(DEFAULT_LIMITS).push(bomSse),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "malformed_json",
  );

  // LineFrameDecoder split chunks + BOM rejection
  const lineWire = new Uint8Array([...encodeEnvelope(env, DEFAULT_LIMITS), 13, 10]);
  const lineDec = new LineFrameDecoder(DEFAULT_LIMITS);
  const lineGot: Envelope[] = [];
  for (let i = 0; i < lineWire.byteLength; i += 3) {
    lineGot.push(...lineDec.push(lineWire.subarray(i, Math.min(i + 3, lineWire.byteLength))));
  }
  assert.deepEqual(lineGot, [env]);
});

test("bounds, escape inflation, BOM bytes, UTF-8 byte lengths, and bounded StreamTracker", () => {
  // Oversized frame
  const big = "a".repeat(70_000);
  assert.throws(
    () =>
      decodeEnvelopeStr(
        `{"v":1,"stream_id":"s_1","run_id":"r_1","epoch":"1","seq":"1","type":"text.delta","payload":{"message_id":"m_1","text":"${big}"}}`,
      ),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "frame_too_large",
  );

  // Escape inflation (8200 x "\u001b" = 49,200 encoded bytes > 49,152)
  const esc = "\\u001b".repeat(8200);
  assert.throws(
    () =>
      decodeEnvelopeStr(
        `{"v":1,"stream_id":"s_1","run_id":"r_1","epoch":"1","seq":"1","type":"text.delta","payload":{"message_id":"m_1","text":"${esc}"}}`,
      ),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "string_too_large",
  );

  // Multi-byte UTF-8 resume_token (600 x 'é' = 1200 UTF-8 bytes > 1024)
  const mbToken = "é".repeat(600);
  assert.throws(
    () =>
      decodeEnvelopeStr(
        JSON.stringify({
          v: 1,
          stream_id: "_conn",
          run_id: "_conn",
          epoch: "0",
          seq: "0",
          type: "resume.request",
          idempotency_key: "idem_mb",
          payload: { resume_token: mbToken, page_index: 0, total_pages: 1, cursors: [] },
        }),
      ),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "invalid_payload",
  );

  // Raw UTF-8 BOM bytes rejected
  assert.throws(
    () => decodeEnvelopeBytes(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "malformed_json",
  );

  // Resume > 128 cursors rejected (low-entropy synthetic placeholder)
  const tooManyCursors = Array.from({ length: 129 }, (_, i) => ({
    stream_id: `s_${i}`,
    epoch: "1",
    last_seq: "1",
  }));
  assert.throws(
    () =>
      decodeEnvelopeStr(
        JSON.stringify({
          v: 1,
          stream_id: "_conn",
          run_id: "_conn",
          epoch: "0",
          seq: "0",
          type: "resume.request",
          idempotency_key: "idem_over",
          payload: {
            resume_token: "test_resume_placeholder_cccccccc",
            page_index: 0,
            total_pages: 1,
            cursors: tooManyCursors,
          },
        }),
      ),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "invalid_payload",
  );

  // StreamTracker T-17: gap frames MUST NOT allocate map entries
  const tracker = new StreamTracker(4);
  for (let i = 0; i < 500; i++) {
    const out = tracker.observe({
      v: 1,
      stream_id: `s_flood_${i}`,
      run_id: "r_1",
      epoch: "1",
      seq: "99",
      type: "text.delta",
      payload: { message_id: "m_1", text: "x" },
    });
    assert.equal(out.kind, "gap");
  }
  assert.equal(tracker.trackedCount(), 0);
});

test("StreamTracker defaults to O(1) memory (recordTranscript=false) with opt-in transcript & eviction helpers", () => {
  const tracker = new StreamTracker();
  for (let i = 1; i <= 1000; i++) {
    const out = tracker.observe({
      v: 1,
      stream_id: "s_long",
      run_id: "r_1",
      epoch: "1",
      seq: String(i),
      type: "text.delta",
      payload: { message_id: "m_1", text: "tok " },
    });
    assert.equal(out.kind, "apply");
  }
  assert.equal(tracker.trackedCount(), 1);
  assert.deepEqual(tracker.getCursor("s_long"), { epoch: 1n, lastAppliedSeq: 1000n });
  // Default mode MUST NOT accumulate unbounded canonical transcript strings (returns undefined)
  assert.equal(tracker.getCanonicalDigestInput("s_long"), undefined);
  assert.equal(tracker.removeStream("s_long"), true);
  assert.equal(tracker.trackedCount(), 0);

  // Opt-in transcript recording for conformance SHA-256 verification
  const recording = new StreamTracker(undefined, { recordTranscript: true });
  recording.observe({
    v: 1,
    stream_id: "s_rec",
    run_id: "r_1",
    epoch: "1",
    seq: "1",
    type: "text.delta",
    payload: { message_id: "m_1", text: "hi" },
  });
  assert.ok((recording.getCanonicalDigestInput("s_rec") ?? "").includes("s_rec|1|1|text.delta|"));
  recording.clear();
  assert.equal(recording.trackedCount(), 0);
});

test("decodeEnvelopeStr sustains high throughput (< 25 us/frame) with strict prescan parity", () => {
  const sample = JSON.stringify({
    v: 1,
    stream_id: "agent-0001",
    run_id: "run-agent-0001",
    epoch: "1",
    seq: "42",
    type: "text.delta",
    payload: { message_id: "m_1", text: "Hello streaming world! " },
  });
  for (let i = 0; i < 500; i++) {
    decodeEnvelopeStr(sample, DEFAULT_LIMITS);
  }
  const N = 20_000;
  const t0 = performance.now();
  for (let i = 0; i < N; i++) {
    decodeEnvelopeStr(sample, DEFAULT_LIMITS);
  }
  const usPerFrame = ((performance.now() - t0) * 1000) / N;
  assert.ok(usPerFrame < 25, `expected decodeEnvelopeStr < 25 us/frame, got ${usPerFrame.toFixed(2)} us`);

  // Literal lone surrogate + escaped low surrogate MUST be rejected
  const mixedSurrogate = `{"v":1,"stream_id":"s_1","run_id":"r_1","epoch":"1","seq":"1","type":"text.delta","payload":{"message_id":"m_1","text":"\ud83d\\ude00"}}`;
  assert.throws(
    () => decodeEnvelopeStr(mixedSurrogate, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "malformed_json",
  );

  // Free-form JSON inside state.snapshot.state allows arbitrary numeric values even when key matches envelope/payload names
  const freeform = decodeEnvelopeStr(
    `{"v":1,"stream_id":"s_1","run_id":"r_1","epoch":"1","seq":"1","type":"state.snapshot","payload":{"snapshot_seq":"1","state":{"rows":1.5,"v":2.5,"cols":1e3,"ts_ms":9007199254740993}}}`,
    DEFAULT_LIMITS,
  );
  assert.equal(freeform.type, "state.snapshot");
});

test("normative ZSP batch framing roundtrip, fallback, and strict rejection parity", () => {
  const mkDelta = (seq: number, text: string): Envelope => ({
    v: 1,
    stream_id: "s_batch",
    run_id: "r_batch",
    epoch: "1",
    seq: String(seq),
    type: "text.delta",
    payload: { message_id: "m_1", text },
  });

  const batch = [
    mkDelta(1, "hello {braces} and \"quotes\" \\\\ end"),
    mkDelta(2, "second frame with emoji 🚀 and [brackets]"),
    mkDelta(3, "third"),
  ];
  const wireBytes = encodeBatch(batch, DEFAULT_LIMITS);
  const decodedBytes = decodeBatchBytes(wireBytes, DEFAULT_LIMITS);
  assert.deepEqual(decodedBytes, batch);

  const wireStr = new TextDecoder().decode(wireBytes);
  assert.deepEqual(decodeBatchStr(wireStr, DEFAULT_LIMITS), batch);
  assert.deepEqual(decodeFrameOrBatchStr(wireStr, DEFAULT_LIMITS), batch);
  assert.deepEqual(decodeFrameOrBatchBytes(wireBytes, DEFAULT_LIMITS), batch);

  // Single envelope fallback through decodeFrameOrBatch*
  const first = batch[0]!;
  const singleBytes = encodeEnvelope(first, DEFAULT_LIMITS);
  assert.deepEqual(decodeFrameOrBatchBytes(singleBytes, DEFAULT_LIMITS), [first]);
  assert.deepEqual(
    decodeFrameOrBatchStr(new TextDecoder().decode(singleBytes), DEFAULT_LIMITS),
    [first],
  );

  // Empty batch rejected on encode and decode
  assert.throws(
    () => encodeBatch([], DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "invalid_payload",
  );
  assert.throws(
    () => decodeBatchStr("[]", DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "invalid_payload",
  );

  // Exceeding maxBatchEvents rejected on encode and decode
  const tooMany = Array.from({ length: DEFAULT_LIMITS.maxBatchEvents + 1 }, (_, i) =>
    mkDelta(i + 1, "x"),
  );
  assert.throws(
    () => encodeBatch(tooMany, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "invalid_payload",
  );
  const rawTooMany = `[${tooMany.map((e) => JSON.stringify(e)).join(",")}]`;
  assert.throws(
    () => decodeBatchStr(rawTooMany, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "invalid_payload",
  );

  // Exceeding maxBatchBytes rejected
  const tightLimits = { ...DEFAULT_LIMITS, maxBatchBytes: 200 };
  assert.throws(
    () => encodeBatch(batch, tightLimits),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "frame_too_large",
  );
  assert.throws(
    () => decodeBatchStr(wireStr, tightLimits),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "frame_too_large",
  );

  // Poisoned inner element (duplicate key) rejected with exact tag
  const poisoned = `[${JSON.stringify(batch[0])},{"v":1,"v":1,"stream_id":"s_batch","run_id":"r_batch","epoch":"1","seq":"2","type":"text.delta","payload":{"message_id":"m_1","text":"bad"}}]`;
  assert.throws(
    () => decodeBatchStr(poisoned, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "duplicate_key",
  );

  // BOM and trailing characters rejected
  assert.throws(
    () => decodeFrameOrBatchStr(`\uFEFF${wireStr}`, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "malformed_json",
  );
  assert.throws(
    () => decodeBatchStr(`${wireStr} trailing`, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "malformed_json",
  );
  assert.throws(
    () => decodeBatchStr(`[${JSON.stringify(batch[0])},]`, DEFAULT_LIMITS),
    (e: unknown) => e instanceof ZspProtocolError && e.tag === "malformed_json",
  );
});
