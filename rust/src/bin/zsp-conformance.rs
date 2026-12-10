#![forbid(unsafe_code)]

use serde_json::Value;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use zerolog_stream_protocol::{
    canonical_json_string, decode_envelope_str, encode_envelope, negotiate, ApplyOutcome,
    ClientHello, DecimalU64, Envelope, ProtocolLimits, ServerCapabilities, StreamTracker,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: zsp-conformance <golden-vectors-dir> [--emit-digests]");
        process::exit(2);
    }
    let dir = PathBuf::from(&args[1]);
    let emit_digests = args.iter().any(|a| a == "--emit-digests");
    let limits = ProtocolLimits::default();

    // 1. Valid vectors + canonical JSON check
    let valid_raw = fs::read_to_string(dir.join("valid-events.json")).expect("read valid-events");
    let valid_doc: Value = serde_json::from_str(&valid_raw).expect("parse valid-events");
    let valid_list = valid_doc["vectors"].as_array().expect("vectors array");
    let mut valid_passed = 0usize;
    let mut canonical_samples = serde_json::Map::new();
    for item in valid_list {
        let name = item["name"].as_str().unwrap_or("?");
        let env_str = serde_json::to_string(&item["envelope"]).expect("stringify");
        let decoded = decode_envelope_str(&env_str, limits)
            .unwrap_or_else(|e| panic!("valid vector '{name}' failed: {e}"));
        let reencoded = encode_envelope(&decoded, limits)
            .unwrap_or_else(|e| panic!("reencode '{name}' failed: {e}"));
        let roundtrip = decode_envelope_str(std::str::from_utf8(&reencoded).unwrap(), limits)
            .unwrap_or_else(|e| panic!("roundtrip '{name}' failed: {e}"));
        assert_eq!(decoded, roundtrip, "roundtrip mismatch for '{name}'");
        canonical_samples.insert(
            name.to_string(),
            Value::String(canonical_json_string(&decoded.payload)),
        );
        valid_passed += 1;
    }

    // 2. Invalid vectors
    let invalid_raw =
        fs::read_to_string(dir.join("invalid-events.json")).expect("read invalid-events");
    let invalid_doc: Value = serde_json::from_str(&invalid_raw).expect("parse invalid-events");
    let invalid_list = invalid_doc["vectors"].as_array().expect("vectors array");
    let mut invalid_passed = 0usize;
    for item in invalid_list {
        let name = item["name"].as_str().unwrap_or("?");
        let expected = item["expected_error"].as_str().expect("expected_error");
        let raw_json = item["raw_json"].as_str().expect("raw_json");
        match decode_envelope_str(raw_json, limits) {
            Ok(_) => panic!("invalid vector '{name}' unexpectedly succeeded!"),
            Err(err) => {
                assert_eq!(
                    err.golden_tag(),
                    expected,
                    "invalid vector '{name}' error mismatch: got {err:?}"
                );
                invalid_passed += 1;
            }
        }
    }

    // 3. Negotiation vectors (assert ALL fields)
    let neg_raw =
        fs::read_to_string(dir.join("negotiation-vectors.json")).expect("read negotiation-vectors");
    let neg_doc: Value = serde_json::from_str(&neg_raw).expect("parse negotiation-vectors");
    let mut neg_passed = 0usize;
    for item in neg_doc["negotiation"].as_array().expect("negotiation") {
        let name = item["name"].as_str().unwrap_or("?");
        let server: ServerCapabilities = serde_json::from_value(item["server"].clone()).unwrap();
        let client: ClientHello = serde_json::from_value(item["client"].clone()).unwrap();
        let expect_ok = item["expect"]["ok"].as_bool().unwrap();
        match negotiate(&server, &client) {
            Ok(res) => {
                assert!(expect_ok, "negotiation '{name}' unexpectedly succeeded");
                assert_eq!(
                    res.version,
                    item["expect"]["version"].as_u64().unwrap() as u32
                );
                assert_eq!(res.codec, item["expect"]["codec"].as_str().unwrap());
                assert_eq!(
                    res.max_frame_bytes,
                    item["expect"]["max_frame_bytes"].as_u64().unwrap() as usize
                );
                assert_eq!(
                    res.heartbeat_ms,
                    item["expect"]["heartbeat_ms"].as_u64().unwrap()
                );
                assert_eq!(
                    res.auth_refresh_mode,
                    item["expect"]["auth_refresh_mode"].as_str().unwrap()
                );
                let exp_feats: Vec<String> = item["expect"]["accepted_features"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                assert_eq!(res.accepted_features, exp_feats);
            }
            Err(err) => {
                assert!(
                    !expect_ok,
                    "negotiation '{name}' failed unexpectedly: {err:?}"
                );
                let cls = serde_json::to_value(err.class).unwrap();
                assert_eq!(
                    cls.as_str().unwrap(),
                    item["expect"]["error_class"].as_str().unwrap()
                );
            }
        }
        neg_passed += 1;
    }

    // 4. Sequencing vectors
    let mut seq_passed = 0usize;
    let mut tracker_digests = serde_json::Map::new();
    for item in neg_doc["sequencing"].as_array().expect("sequencing") {
        let name = item["name"].as_str().unwrap_or("?");
        let mut tracker = StreamTracker::new();
        let mut last_sid = String::new();
        for step in item["steps"].as_array().unwrap() {
            last_sid = step["stream_id"].as_str().unwrap().to_string();
            let env = Envelope {
                v: 1,
                stream_id: last_sid.clone(),
                run_id: "r_seq".into(),
                epoch: DecimalU64::parse_canonical(step["epoch"].as_str().unwrap()).unwrap(),
                seq: DecimalU64::parse_canonical(step["seq"].as_str().unwrap()).unwrap(),
                event_type: step["type"].as_str().unwrap().to_string(),
                payload: step
                    .get("payload")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!({})),
                root_run_id: None,
                parent_stream_id: None,
                agent_id: None,
                message_id: None,
                tool_call_id: None,
                ts_ms: None,
                traceparent: None,
                idempotency_key: None,
            };
            let outcome = tracker.observe(&env);
            let actual = match outcome {
                ApplyOutcome::Apply => "apply",
                ApplyOutcome::ApplyUnknownOptional => "apply_unknown_optional",
                ApplyOutcome::ApplyReset => "apply_reset",
                ApplyOutcome::ApplySnapshot => "apply_snapshot",
                ApplyOutcome::Duplicate => "duplicate",
                ApplyOutcome::StaleEpoch => "stale_epoch",
                ApplyOutcome::Gap { .. } => "gap",
                ApplyOutcome::Unsequenced => "unsequenced",
                ApplyOutcome::SeqExhausted => "seq_exhausted",
                ApplyOutcome::StreamLimitExceeded => "stream_limit_exceeded",
            };
            assert_eq!(
                actual,
                step["expect"].as_str().unwrap(),
                "seq test '{name}'"
            );
        }
        if let Some(d) = tracker.digest_hex(&last_sid) {
            tracker_digests.insert(name.to_string(), Value::String(d));
        }
        seq_passed += 1;
    }

    if emit_digests {
        let out = serde_json::json!({
            "valid": valid_passed,
            "invalid": invalid_passed,
            "negotiation": neg_passed,
            "sequencing": seq_passed,
            "canonical_payloads": canonical_samples,
            "tracker_digests": tracker_digests,
        });
        println!("{}", serde_json::to_string(&out).unwrap());
    } else {
        println!(
            "ZSP Rust Conformance PASS: valid={valid_passed}, invalid={invalid_passed}, negotiation={neg_passed}, sequencing={seq_passed}"
        );
    }
}
