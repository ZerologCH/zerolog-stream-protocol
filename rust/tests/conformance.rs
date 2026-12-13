use proptest::prelude::*;
use serde_json::Value;
use std::path::PathBuf;
use zerolog_stream_protocol::{
    decode_batch_bytes, decode_batch_str, decode_envelope_bytes, decode_envelope_str,
    decode_frame_or_batch_bytes, decode_frame_or_batch_str, encode_batch, encode_envelope,
    format_sse_frame, negotiate, ApplyOutcome, ClientHello, DecimalU64, Envelope, LineFrameDecoder,
    ProtocolError, ProtocolLimits, ServerCapabilities, SseFrameDecoder, StreamTracker,
};

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("golden-vectors")
}

#[test]
fn golden_valid_and_invalid_vectors() {
    let limits = ProtocolLimits::default();
    let valid_doc: Value = serde_json::from_str(
        &std::fs::read_to_string(golden_dir().join("valid-events.json")).unwrap(),
    )
    .unwrap();
    for item in valid_doc["vectors"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let json = serde_json::to_string(&item["envelope"]).unwrap();
        let env = decode_envelope_str(&json, limits)
            .unwrap_or_else(|e| panic!("valid vector {name} failed: {e}"));
        let bytes = encode_envelope(&env, limits).unwrap();
        let again = decode_envelope_bytes(&bytes, limits).unwrap();
        assert_eq!(env, again, "roundtrip {name}");
    }

    let invalid_doc: Value = serde_json::from_str(
        &std::fs::read_to_string(golden_dir().join("invalid-events.json")).unwrap(),
    )
    .unwrap();
    for item in invalid_doc["vectors"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let expected = item["expected_error"].as_str().unwrap();
        let raw = item["raw_json"].as_str().unwrap();
        let err = decode_envelope_str(raw, limits)
            .expect_err(&format!("invalid vector {name} must fail"));
        assert_eq!(err.golden_tag(), expected, "vector {name}");
    }
}

#[test]
fn golden_negotiation_all_fields_and_sequencing() {
    let neg_doc: Value = serde_json::from_str(
        &std::fs::read_to_string(golden_dir().join("negotiation-vectors.json")).unwrap(),
    )
    .unwrap();
    for item in neg_doc["negotiation"].as_array().unwrap() {
        let name = item["name"].as_str().unwrap();
        let server: ServerCapabilities = serde_json::from_value(item["server"].clone()).unwrap();
        let client: ClientHello = serde_json::from_value(item["client"].clone()).unwrap();
        let expect_ok = item["expect"]["ok"].as_bool().unwrap();
        match negotiate(&server, &client) {
            Ok(s) => {
                assert!(expect_ok, "{name}");
                assert_eq!(
                    s.version,
                    item["expect"]["version"].as_u64().unwrap() as u32
                );
                assert_eq!(s.codec, item["expect"]["codec"].as_str().unwrap());
                assert_eq!(
                    s.max_frame_bytes,
                    item["expect"]["max_frame_bytes"].as_u64().unwrap() as usize
                );
                assert_eq!(
                    s.heartbeat_ms,
                    item["expect"]["heartbeat_ms"].as_u64().unwrap()
                );
                assert_eq!(
                    s.auth_refresh_mode,
                    item["expect"]["auth_refresh_mode"].as_str().unwrap()
                );
                let exp_feats: Vec<String> = item["expect"]["accepted_features"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(s.accepted_features, exp_feats, "{name}");
            }
            Err(e) => {
                assert!(!expect_ok, "{name}");
                assert_eq!(
                    serde_json::to_value(e.class).unwrap().as_str().unwrap(),
                    item["expect"]["error_class"].as_str().unwrap(),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn sse_and_line_decoder_split_utf8_and_bom_rejection() {
    let limits = ProtocolLimits::default();
    let env = Envelope {
        v: 1,
        stream_id: "s_utf8".into(),
        run_id: "r_1".into(),
        epoch: DecimalU64(9_007_199_254_740_993),
        seq: DecimalU64(u64::MAX),
        event_type: "text.delta".into(),
        payload: serde_json::json!({
            "message_id": "m_1",
            "text": "🌍 👨‍👩‍👧‍👦 مرحبا 日本語 cafe\u{0301} — line"
        }),
        root_run_id: None,
        parent_stream_id: None,
        agent_id: None,
        message_id: None,
        tool_call_id: None,
        ts_ms: None,
        traceparent: None,
        idempotency_key: None,
    };

    let sse_wire = format_sse_frame(&env, Some("c_1_1"), limits).unwrap();
    let mut sse_dec = SseFrameDecoder::new(limits);
    let mut got = Vec::new();
    for b in sse_wire.as_bytes() {
        got.extend(sse_dec.push(&[*b]).unwrap());
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].event_name, "zsp");
    assert_eq!(got[0].event_id.as_deref(), Some("c_1_1"));
    assert_eq!(got[0].envelope, env);

    // Reject UTF-8 BOM prefix on SSE stream
    let mut bom_sse = vec![0xEF, 0xBB, 0xBF];
    bom_sse.extend_from_slice(sse_wire.as_bytes());
    let mut bom_dec = SseFrameDecoder::new(limits);
    assert!(matches!(
        bom_dec.push(&bom_sse),
        Err(ProtocolError::MalformedJson(_))
    ));

    // LineFrameDecoder split & BOM rejection
    let mut line_wire = encode_envelope(&env, limits).unwrap();
    line_wire.extend_from_slice(b"\r\n");
    let mut line_dec = LineFrameDecoder::new(limits);
    let mut line_got = Vec::new();
    for chunk in line_wire.chunks(3) {
        line_got.extend(line_dec.push(chunk).unwrap());
    }
    assert_eq!(line_got, vec![env]);
}

#[test]
fn bounds_escape_inflation_and_tracker_hardening() {
    let limits = ProtocolLimits::default();

    // 1. Oversized frame (> 65536 bytes)
    let big = "a".repeat(70_000);
    let oversized = format!(
        "{{\"v\":1,\"stream_id\":\"s_1\",\"run_id\":\"r_1\",\"epoch\":\"1\",\"seq\":\"1\",\"type\":\"text.delta\",\"payload\":{{\"message_id\":\"m_1\",\"text\":\"{big}\"}}}}"
    );
    assert!(matches!(
        decode_envelope_str(&oversized, limits),
        Err(ProtocolError::FrameTooLarge { .. })
    ));

    // 2. Escape inflation: 8200 x "\u001b" = 49,200 encoded bytes > 49,152 max_string_bytes
    let esc = "\\u001b".repeat(8200);
    let esc_frame = format!(
        "{{\"v\":1,\"stream_id\":\"s_1\",\"run_id\":\"r_1\",\"epoch\":\"1\",\"seq\":\"1\",\"type\":\"text.delta\",\"payload\":{{\"message_id\":\"m_1\",\"text\":\"{esc}\"}}}}"
    );
    assert!(esc_frame.len() < limits.max_frame_bytes);
    assert!(matches!(
        decode_envelope_str(&esc_frame, limits),
        Err(ProtocolError::StringTooLarge { .. })
    ));

    // 3. JSON nesting depth > 32
    let open = "[".repeat(40);
    let close = "]".repeat(40);
    let deep = format!(
        "{{\"v\":1,\"stream_id\":\"s_1\",\"run_id\":\"r_1\",\"epoch\":\"1\",\"seq\":\"1\",\"type\":\"state.snapshot\",\"payload\":{{\"snapshot_seq\":\"1\",\"state\":{{\"x\":{open}1{close}}}}}}}"
    );
    assert!(matches!(
        decode_envelope_str(&deep, limits),
        Err(ProtocolError::DepthExceeded { .. })
    ));

    // 4. Invalid UTF-8 bytes & raw BOM bytes
    assert!(matches!(
        decode_envelope_bytes(&[0x7b, 0xff, 0xfe, 0x7d], limits),
        Err(ProtocolError::InvalidUtf8)
    ));
    assert!(matches!(
        decode_envelope_bytes(&[0xEF, 0xBB, 0xBF, b'{', b'}'], limits),
        Err(ProtocolError::MalformedJson(_))
    ));

    // 5. Resume cursor page > 128 rejected (low-entropy synthetic placeholder token)
    let cursors: Vec<Value> = (0..129)
        .map(|i| serde_json::json!({"stream_id": format!("s_{i}"), "epoch": "1", "last_seq": "1"}))
        .collect();
    let bad_resume = serde_json::json!({
        "v": 1,
        "stream_id": "_conn",
        "run_id": "_conn",
        "epoch": "0",
        "seq": "0",
        "type": "resume.request",
        "idempotency_key": "idem_over",
        "payload": {
            "resume_token": "test_resume_placeholder_bbbbbbbb",
            "page_index": 0,
            "total_pages": 1,
            "cursors": cursors
        }
    });
    assert!(matches!(
        decode_envelope_str(&bad_resume.to_string(), limits),
        Err(ProtocolError::InvalidPayload { .. })
    ));

    // 6. StreamTracker T-17: gap frames on unknown stream IDs MUST NOT allocate entries
    let mut tracker = StreamTracker::with_max_streams(4);
    for i in 0..500 {
        let gap_env = Envelope {
            v: 1,
            stream_id: format!("s_flood_{i}"),
            run_id: "r_1".into(),
            epoch: DecimalU64(1),
            seq: DecimalU64(99),
            event_type: "text.delta".into(),
            payload: serde_json::json!({"message_id": "m_1", "text": "x"}),
            root_run_id: None,
            parent_stream_id: None,
            agent_id: None,
            message_id: None,
            tool_call_id: None,
            ts_ms: None,
            traceparent: None,
            idempotency_key: None,
        };
        assert_eq!(
            tracker.observe(&gap_env),
            ApplyOutcome::Gap {
                expected: 1,
                got: 99
            }
        );
    }
    assert_eq!(tracker.tracked_count(), 0);

    // 7. StreamTracker seed_cursor + epoch wedge prevention + SeqExhausted
    tracker.seed_cursor("s_seed", 1, u64::MAX).unwrap();
    let after_max = Envelope {
        v: 1,
        stream_id: "s_seed".into(),
        run_id: "r_1".into(),
        epoch: DecimalU64(1),
        seq: DecimalU64(u64::MAX),
        event_type: "text.delta".into(),
        payload: serde_json::json!({"message_id": "m_1", "text": "dup"}),
        root_run_id: None,
        parent_stream_id: None,
        agent_id: None,
        message_id: None,
        tool_call_id: None,
        ts_ms: None,
        traceparent: None,
        idempotency_key: None,
    };
    assert_eq!(tracker.observe(&after_max), ApplyOutcome::Duplicate);

    // Epoch jump straight to u64::MAX (skipping epoch 2) MUST be rejected!
    let wedge_reset = Envelope {
        v: 1,
        stream_id: "s_seed".into(),
        run_id: "r_1".into(),
        epoch: DecimalU64(u64::MAX),
        seq: DecimalU64(1),
        event_type: "stream.reset".into(),
        payload: serde_json::json!({
            "previous_epoch": "1",
            "new_epoch": u64::MAX.to_string(),
            "reason": "handover"
        }),
        root_run_id: None,
        parent_stream_id: None,
        agent_id: None,
        message_id: None,
        tool_call_id: None,
        ts_ms: None,
        traceparent: None,
        idempotency_key: None,
    };
    assert!(matches!(
        tracker.observe(&wedge_reset),
        ApplyOutcome::Gap { .. }
    ));
}

proptest! {
    #[test]
    fn prop_decimal_u64_roundtrip(v in any::<u64>()) {
        let d = DecimalU64(v);
        let s = d.to_string();
        let parsed = DecimalU64::parse_canonical(&s).unwrap();
        prop_assert_eq!(parsed, d);
    }

    #[test]
    fn prop_arbitrary_bytes_never_panic_decoder(bytes in prop::collection::vec(any::<u8>(), 0..2048)) {
        let limits = ProtocolLimits::default();
        let _ = decode_envelope_bytes(&bytes, limits);
        let mut line = LineFrameDecoder::new(limits);
        let _ = line.push(&bytes);
        let mut sse = SseFrameDecoder::new(limits);
        let _ = sse.push(&bytes);
    }

    #[test]
    fn prop_stream_tracker_full_lifecycle(
        n in 1usize..32,
        snap_jump in 2u64..100,
        text in "[a-zA-Z0-9 ]{0,48}"
    ) {
        let mut tracker = StreamTracker::new();
        for i in 1..=n {
            let env = Envelope {
                v: 1,
                stream_id: "s_prop".into(),
                run_id: "r_prop".into(),
                epoch: DecimalU64(1),
                seq: DecimalU64(i as u64),
                event_type: "text.delta".into(),
                payload: serde_json::json!({"message_id": "m_1", "text": text}),
                root_run_id: None,
                parent_stream_id: None,
                agent_id: None,
                message_id: None,
                tool_call_id: None,
                ts_ms: None,
                traceparent: None,
                idempotency_key: None,
            };
            prop_assert_eq!(tracker.observe(&env), ApplyOutcome::Apply);
            let before = tracker.digest_hex("s_prop");
            prop_assert_eq!(tracker.observe(&env), ApplyOutcome::Duplicate);
            prop_assert_eq!(tracker.digest_hex("s_prop"), before);
        }

        // Same-epoch snapshot jump
        let target_seq = (n as u64) + snap_jump;
        let snap = Envelope {
            v: 1,
            stream_id: "s_prop".into(),
            run_id: "r_prop".into(),
            epoch: DecimalU64(1),
            seq: DecimalU64(target_seq),
            event_type: "state.snapshot".into(),
            payload: serde_json::json!({"snapshot_seq": target_seq.to_string(), "state": {}}),
            root_run_id: None,
            parent_stream_id: None,
            agent_id: None,
            message_id: None,
            tool_call_id: None,
            ts_ms: None,
            traceparent: None,
            idempotency_key: None,
        };
        prop_assert_eq!(tracker.observe(&snap), ApplyOutcome::ApplySnapshot);
        prop_assert_eq!(tracker.cursor("s_prop"), Some((1, target_seq)));

        // Strict +1 epoch reset
        let reset = Envelope {
            v: 1,
            stream_id: "s_prop".into(),
            run_id: "r_prop".into(),
            epoch: DecimalU64(2),
            seq: DecimalU64(1),
            event_type: "stream.reset".into(),
            payload: serde_json::json!({"previous_epoch": "1", "new_epoch": "2", "reason": "handover"}),
            root_run_id: None,
            parent_stream_id: None,
            agent_id: None,
            message_id: None,
            tool_call_id: None,
            ts_ms: None,
            traceparent: None,
            idempotency_key: None,
        };
        prop_assert_eq!(tracker.observe(&reset), ApplyOutcome::ApplyReset);
        prop_assert_eq!(tracker.cursor("s_prop"), Some((2, 1)));
    }
}

#[test]
fn normative_batch_framing_roundtrip_and_limits() {
    let limits = ProtocolLimits::default();
    let mk_delta = |seq: u64, text: &str| Envelope {
        v: 1,
        stream_id: "s_batch".into(),
        run_id: "r_batch".into(),
        epoch: DecimalU64(1),
        seq: DecimalU64(seq),
        event_type: "text.delta".into(),
        payload: serde_json::json!({"message_id": "m_1", "text": text}),
        root_run_id: None,
        parent_stream_id: None,
        agent_id: None,
        message_id: None,
        tool_call_id: None,
        ts_ms: None,
        traceparent: None,
        idempotency_key: None,
    };

    let batch = vec![
        mk_delta(1, "hello {braces} and \"quotes\" \\\\ end"),
        mk_delta(2, "second frame with emoji 🚀 and [brackets]"),
        mk_delta(3, "third"),
    ];
    let bytes = encode_batch(&batch, limits).unwrap();
    assert_eq!(decode_batch_bytes(&bytes, limits).unwrap(), batch);
    let raw = std::str::from_utf8(&bytes).unwrap();
    assert_eq!(decode_batch_str(raw, limits).unwrap(), batch);
    assert_eq!(decode_frame_or_batch_str(raw, limits).unwrap(), batch);
    assert_eq!(decode_frame_or_batch_bytes(&bytes, limits).unwrap(), batch);

    // Single envelope fallback
    let single = encode_envelope(&batch[0], limits).unwrap();
    assert_eq!(
        decode_frame_or_batch_bytes(&single, limits).unwrap(),
        vec![batch[0].clone()]
    );

    // Empty batch rejected
    assert_eq!(
        encode_batch(&[], limits).unwrap_err().golden_tag(),
        "invalid_payload"
    );
    assert_eq!(
        decode_batch_str("[]", limits).unwrap_err().golden_tag(),
        "invalid_payload"
    );

    // Exceeding max_batch_events rejected
    let too_many: Vec<Envelope> = (1..=(limits.max_batch_events as u64 + 1))
        .map(|i| mk_delta(i, "x"))
        .collect();
    assert_eq!(
        encode_batch(&too_many, limits).unwrap_err().golden_tag(),
        "invalid_payload"
    );
    let raw_too_many = format!(
        "[{}]",
        too_many
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        decode_batch_str(&raw_too_many, limits)
            .unwrap_err()
            .golden_tag(),
        "invalid_payload"
    );

    // Exceeding max_batch_bytes rejected
    let tight = ProtocolLimits {
        max_batch_bytes: 200,
        ..limits
    };
    assert_eq!(
        encode_batch(&batch, tight).unwrap_err().golden_tag(),
        "frame_too_large"
    );
    assert_eq!(
        decode_batch_str(raw, tight).unwrap_err().golden_tag(),
        "frame_too_large"
    );

    // Poisoned inner element (duplicate key) rejected with exact tag
    let poisoned = format!(
        "[{},{{\"v\":1,\"v\":1,\"stream_id\":\"s_batch\",\"run_id\":\"r_batch\",\"epoch\":\"1\",\"seq\":\"2\",\"type\":\"text.delta\",\"payload\":{{\"message_id\":\"m_1\",\"text\":\"bad\"}}}}]",
        serde_json::to_string(&batch[0]).unwrap()
    );
    assert_eq!(
        decode_batch_str(&poisoned, limits)
            .unwrap_err()
            .golden_tag(),
        "duplicate_key"
    );

    // BOM and trailing characters rejected
    let mut with_bom = vec![0xEF, 0xBB, 0xBF];
    with_bom.extend_from_slice(&bytes);
    assert_eq!(
        decode_frame_or_batch_bytes(&with_bom, limits)
            .unwrap_err()
            .golden_tag(),
        "malformed_json"
    );
    assert_eq!(
        decode_batch_str(&format!("{raw} trailing"), limits)
            .unwrap_err()
            .golden_tag(),
        "malformed_json"
    );
}
