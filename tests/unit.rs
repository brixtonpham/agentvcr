use std::io::Cursor;

use serde_json::{json, Value};

use agentvcr::cassette::{parse_wire_line, Direction, Frame};
use agentvcr::diff::compare_frames;
use agentvcr::fault::{ErrorFault, FaultAction, FaultConfig};
use agentvcr::inspect::summarize;
use agentvcr::redact::Redactor;
use agentvcr::replay::{replay_io, ReplayMode, ReplayTape};

fn mk_frame(seq: u64, ts_ms: u64, dir: Direction, latency_ms: Option<u64>, msg: Value) -> Frame {
    Frame {
        seq,
        ts_ms,
        dir,
        latency_ms,
        msg,
        redacted: false,
    }
}

#[test]
fn redact_all_builtin_and_custom_secrets_idempotently() {
    let redactor = Redactor::new(&[r"MYCORP_[0-9]{6}".to_string()]).unwrap();
    let mut payload = json!({
        "ghp": "ghp_1234567890abcdef123456",
        "gho": "gho_abcdef1234567890",
        "ghu": "ghu_abcdef1234567890",
        "ghs": "ghs_abcdef1234567890",
        "pat": "github_pat_11ABCDEF0123456789",
        "ant": "sk-ant-api03-secretvalue12345",
        "proj": "sk-proj-secretvalue12345",
        "gen": "sk-1234567890abcdefghijklmnop",
        "aws": "AKIAIOSFODNN7EXAMPLE",
        "slack": "xoxb-1234567890-abcdef",
        "bearer": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "headers": {
            "Authorization": "Basic dXNlcjpwYXNz",
            "X-Other": "safe-value"
        },
        "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        "custom": "token=MYCORP_987654"
    });

    assert!(redactor.contains_secret_in_value(&payload));
    let count = redactor.redact_value(&mut payload);
    assert!(count >= 14, "expected >=14 redactions, got {count}");
    assert!(!redactor.contains_secret_in_value(&payload));
    assert_eq!(redactor.redact_value(&mut payload), 0, "must be idempotent");

    let serialized = payload.to_string();
    for secret in [
        "ghp_1234",
        "gho_abcd",
        "github_pat_11",
        "sk-ant-api03",
        "sk-proj-secret",
        "sk-12345678",
        "AKIAIOSFODNN7EXAMPLE",
        "xoxb-1234",
        "eyJhbGciOi",
        "dXNlcjpwYXNz",
        "MIIEowIBAAKCAQEA",
        "MYCORP_987654",
    ] {
        assert!(!serialized.contains(secret), "secret leaked: {secret}");
    }
    assert_eq!(payload["headers"]["X-Other"], "safe-value");
    assert_eq!(
        payload["headers"]["Authorization"],
        "[REDACTED:authorization]"
    );
    assert_eq!(payload["aws"], "[REDACTED:aws_access_key]");
    assert_eq!(payload["custom"], "token=[REDACTED:custom]");
}

#[test]
fn parse_wire_line_handles_invalid_utf8_and_non_json() {
    assert_eq!(parse_wire_line(b"   \r\n"), None);
    let non_json = parse_wire_line(b"not-json-frame\n").unwrap();
    assert_eq!(non_json["_raw"], "not-json-frame");

    let bad_utf8 = parse_wire_line(&[0xff, 0xfe, b'o', b'k', b'\n']).unwrap();
    assert!(bad_utf8["_raw"].as_str().unwrap().contains("ok"));
}

#[test]
fn fault_parsing_and_matching() {
    let err = ErrorFault::parse("tools/call:-32001:upstream: timeout").unwrap();
    assert_eq!(err.target, "tools/call");
    assert_eq!(err.code, -32001);
    assert_eq!(err.message, "upstream: timeout");

    assert!(ErrorFault::parse("badformat").is_err());
    assert!(ErrorFault::parse("method:notanint:msg").is_err());

    let cfg = FaultConfig {
        latency_ms: None,
        errors: vec![ErrorFault::parse("search:-32050:boom").unwrap()],
        drops: vec!["ping".to_string()],
        corrupts: vec!["tools/list".to_string()],
    };

    assert_eq!(cfg.evaluate("ping", None, &json!(1)), FaultAction::Drop);
    assert!(matches!(
        cfg.evaluate("tools/list", None, &json!(2)),
        FaultAction::Corrupt(s) if serde_json::from_str::<Value>(&s).is_err()
    ));
    match cfg.evaluate("tools/call", Some("search"), &json!(3)) {
        FaultAction::Error(v) => {
            assert_eq!(v["id"], 3);
            assert_eq!(v["error"]["code"], -32050);
            assert_eq!(v["error"]["message"], "boom");
        }
        other => panic!("expected Error fault, got {other:?}"),
    }
    assert_eq!(
        cfg.evaluate("tools/call", Some("other"), &json!(4)),
        FaultAction::None
    );
}

#[test]
fn replay_modes_notifications_and_id_rewriting() {
    let frames = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"a.txt"}}}),
        ),
        mk_frame(
            2,
            2,
            Direction::S2c,
            None,
            json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":50}}),
        ),
        mk_frame(
            3,
            5,
            Direction::S2c,
            Some(5),
            json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}),
        ),
    ];

    // Strict mode: matching params works and rewrites ID; mismatch fails closed with -32004.
    let mut tape = ReplayTape::from_frames(&frames);
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"tools/call\",\"params\":{\"name\":\"read\",\"arguments\":{\"path\":\"a.txt\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/call\",\"params\":{\"name\":\"read\",\"arguments\":{\"path\":\"other.txt\"}}}\n",
    );
    let mut out = Vec::new();
    replay_io(
        &mut tape,
        ReplayMode::Strict,
        &FaultConfig::default(),
        &mut Cursor::new(input),
        &mut out,
        None,
    )
    .unwrap();

    let lines: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "expected notification + response + miss");
    assert_eq!(lines[0]["method"], "notifications/progress");
    assert_eq!(lines[1]["id"], "abc");
    assert_eq!(lines[1]["result"]["content"][0]["text"], "hello");
    assert_eq!(lines[2]["id"], 99);
    assert_eq!(lines[2]["error"]["code"], -32004);

    // Method mode matches same tool even when arguments differ.
    let mut tape_m = ReplayTape::from_frames(&frames);
    let mut out_m = Vec::new();
    let req_diff_args = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"read\",\"arguments\":{\"path\":\"z.txt\"}}}\n";
    replay_io(
        &mut tape_m,
        ReplayMode::Method,
        &FaultConfig::default(),
        &mut Cursor::new(req_diff_args),
        &mut out_m,
        None,
    )
    .unwrap();
    let m_lines: Vec<Value> = String::from_utf8(out_m)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(m_lines.last().unwrap()["id"], 7);
    assert!(m_lines.last().unwrap().get("result").is_some());

    // Sequential mode replays in order regardless of method.
    let mut tape_s = ReplayTape::from_frames(&frames);
    let mut out_s = Vec::new();
    let req_any = "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"anything\"}\n";
    replay_io(
        &mut tape_s,
        ReplayMode::Sequential,
        &FaultConfig::default(),
        &mut Cursor::new(req_any),
        &mut out_s,
        None,
    )
    .unwrap();
    let s_lines: Vec<Value> = String::from_utf8(out_s)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(s_lines.last().unwrap()["id"], 5);
    assert!(s_lines.last().unwrap().get("result").is_some());
}

#[test]
fn diff_ignores_ids_and_timestamps_but_flags_regressions() {
    let base = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        ),
        mk_frame(
            2,
            10,
            Direction::S2c,
            Some(10),
            json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}}),
        ),
        mk_frame(
            3,
            12,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"a","arguments":{"x":1}}}),
        ),
        mk_frame(
            4,
            22,
            Direction::S2c,
            Some(10),
            json!({"jsonrpc":"2.0","id":2,"result":{"ok":true}}),
        ),
        mk_frame(
            5,
            25,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"b","arguments":{"y":2}}}),
        ),
        mk_frame(
            6,
            35,
            Direction::S2c,
            Some(10),
            json!({"jsonrpc":"2.0","id":3,"result":{"ok":true}}),
        ),
    ];

    let equiv = vec![
        mk_frame(
            1,
            100,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":"r1","method":"initialize"}),
        ),
        mk_frame(
            2,
            111,
            Direction::S2c,
            Some(11),
            json!({"jsonrpc":"2.0","id":"r1","result":{"ok":true}}),
        ),
        mk_frame(
            3,
            120,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":"r2","method":"tools/call","params":{"name":"a","arguments":{"x":1}}}),
        ),
        mk_frame(
            4,
            130,
            Direction::S2c,
            Some(10),
            json!({"jsonrpc":"2.0","id":"r2","result":{"ok":true}}),
        ),
        mk_frame(
            5,
            140,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":"r3","method":"tools/call","params":{"name":"b","arguments":{"y":2}}}),
        ),
        mk_frame(
            6,
            150,
            Direction::S2c,
            Some(10),
            json!({"jsonrpc":"2.0","id":"r3","result":{"ok":true}}),
        ),
    ];
    let r_eq = compare_frames(&base, &equiv, Some(50.0));
    assert!(r_eq.equivalent, "expected equivalent: {r_eq:?}");

    // Reordered tools + arg drift + new error + latency spike.
    let regressed = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        ),
        mk_frame(
            2,
            50,
            Direction::S2c,
            Some(50),
            json!({"jsonrpc":"2.0","id":1,"result":{"ok":true}}),
        ),
        mk_frame(
            3,
            55,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"b","arguments":{"y":2}}}),
        ),
        mk_frame(
            4,
            105,
            Direction::S2c,
            Some(50),
            json!({"jsonrpc":"2.0","id":2,"result":{"ok":true}}),
        ),
        mk_frame(
            5,
            110,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"a","arguments":{"x":999}}}),
        ),
        mk_frame(
            6,
            160,
            Direction::S2c,
            Some(50),
            json!({"jsonrpc":"2.0","id":3,"error":{"code":-32000,"message":"fail"}}),
        ),
        mk_frame(
            7,
            165,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"c"}}),
        ),
        mk_frame(
            8,
            215,
            Direction::S2c,
            Some(50),
            json!({"jsonrpc":"2.0","id":4,"result":{}}),
        ),
    ];
    let r_bad = compare_frames(&base, &regressed, Some(50.0));
    assert!(!r_bad.equivalent);
    assert_eq!(r_bad.reordered.len(), 1);
    assert_eq!(r_bad.added.len(), 1);
    assert_eq!(r_bad.arg_drifts.len(), 1);
    assert_eq!(r_bad.new_errors.len(), 1);
    assert!(r_bad.latency.regressed);
}

#[test]
fn inspect_summarizes_counts_and_latency() {
    let mut f2 = mk_frame(
        2,
        12,
        Direction::S2c,
        Some(12),
        json!({"jsonrpc":"2.0","id":1,"result":{"tok":"[REDACTED:github_token]"}}),
    );
    f2.redacted = true;
    let frames = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch"}}),
        ),
        f2,
        mk_frame(
            3,
            20,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fetch"}}),
        ),
        mk_frame(
            4,
            60,
            Direction::S2c,
            Some(40),
            json!({"jsonrpc":"2.0","id":2,"error":{"code":-1,"message":"err"}}),
        ),
    ];
    let summary = summarize(&frames);
    assert_eq!(summary.total_frames, 4);
    assert_eq!(summary.methods.get("tools/call"), Some(&2));
    assert_eq!(summary.tools.get("fetch"), Some(&2));
    assert_eq!(summary.error_count, 1);
    assert_eq!(summary.redacted_frames, 1);
    assert_eq!(summary.redacted_secrets, 1);
    assert_eq!(summary.duration_ms, 60);
    assert_eq!(summary.latency_p50_ms, Some(12));
    assert_eq!(summary.latency_p95_ms, Some(40));
}

#[test]
fn pair_steps_handles_pipelined_requests_and_leading_notifications() {
    let frames = vec![
        mk_frame(
            1,
            0,
            Direction::S2c,
            None,
            json!({"jsonrpc":"2.0","method":"notifications/ready"}),
        ),
        mk_frame(
            2,
            1,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"first"}}),
        ),
        mk_frame(
            3,
            1,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"second"}}),
        ),
        mk_frame(
            4,
            2,
            Direction::S2c,
            None,
            json!({"jsonrpc":"2.0","method":"notifications/progress","params":{"step":1}}),
        ),
        mk_frame(
            5,
            3,
            Direction::S2c,
            Some(2),
            json!({"jsonrpc":"2.0","id":1,"result":{"v":1}}),
        ),
        mk_frame(
            6,
            4,
            Direction::S2c,
            Some(3),
            json!({"jsonrpc":"2.0","id":2,"result":{"v":2}}),
        ),
    ];
    let tape = ReplayTape::from_frames(&frames);
    assert_eq!(tape.leading_notifications.len(), 1);
    assert_eq!(tape.steps.len(), 2);
    assert_eq!(tape.steps[0].notifications.len(), 1);
    assert_eq!(tape.steps[1].notifications.len(), 0);
}

#[test]
fn replay_handles_malformed_json_and_reused_ids() {
    let frames = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ),
        mk_frame(
            2,
            1,
            Direction::S2c,
            Some(1),
            json!({"jsonrpc":"2.0","id":1,"result":{"seq":1}}),
        ),
        mk_frame(
            3,
            2,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        ),
        mk_frame(
            4,
            3,
            Direction::S2c,
            Some(1),
            json!({"jsonrpc":"2.0","id":1,"result":{"seq":2}}),
        ),
    ];
    let mut tape = ReplayTape::from_frames(&frames);
    let input = concat!(
        "{not-json\n",
        "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":20,\"method\":\"ping\"}\n",
    );
    let mut out = Vec::new();
    replay_io(
        &mut tape,
        ReplayMode::Strict,
        &FaultConfig::default(),
        &mut Cursor::new(input),
        &mut out,
        None,
    )
    .unwrap();
    let msgs: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0]["error"]["code"], -32700);
    assert_eq!(msgs[1]["id"], 10);
    assert_eq!(msgs[1]["result"]["seq"], 1);
    assert_eq!(msgs[2]["id"], 20);
    assert_eq!(msgs[2]["result"]["seq"], 2);
}

#[test]
fn scrub_in_place_redacts_and_verifies() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("agentvcr-unit-scrub");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("inplace.jsonl");
    let raw = "{\"seq\":1,\"ts_ms\":0,\"dir\":\"c2s\",\"latency_ms\":null,\"msg\":{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"auth\",\"arguments\":{\"token\":\"ghp_1234567890abcdef\",\"extra\":\"SECRET_42\"}}},\"redacted\":false}\n";
    std::fs::write(&path, raw).unwrap();

    let report = agentvcr::scrub::run(&path, &path, &["SECRET_[0-9]+".to_string()]).unwrap();
    assert_eq!(report.total_frames, 1);
    assert_eq!(report.frames_redacted, 1);
    assert_eq!(report.secrets_redacted, 2);

    let after = std::fs::read_to_string(&path).unwrap();
    assert!(!after.contains("ghp_1234567890abcdef"));
    assert!(!after.contains("SECRET_42"));
    assert!(after.contains("[REDACTED:github_token]"));
    assert!(after.contains("[REDACTED:custom]"));
}
