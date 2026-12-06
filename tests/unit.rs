use std::io::Cursor;

use serde_json::{json, Value};

use agentvcr::cassette::{pair_steps, parse_wire_line, Direction, Frame};
use agentvcr::diff::{compare_frames, format_human};
use agentvcr::fault::{ErrorFault, FaultAction, FaultConfig};
use agentvcr::inspect::summarize;
use agentvcr::record::map_exit_code;
use agentvcr::redact::{is_single_redacted_marker, Redactor};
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
fn redact_all_builtin_sensitive_keys_urls_jwts_truncated_pem_and_keys() {
    let redactor = Redactor::new(&[r"MYCORP_[0-9]{6}".to_string()]).unwrap();
    let mut payload = json!({
        "ghp": "KEY_ghp_1234567890abcdef123456",
        "gho": "gho_abcdef1234567890",
        "ghu": "ghu_abcdef1234567890",
        "ghs": "ghs_abcdef1234567890",
        "ghr": "ghr_refresh1234567890",
        "pat": "github_pat_11ABCDEF0123456789",
        "ant": "PRE_sk-ant-api03-secretvalue12345-",
        "proj": "sk-proj-secretvalue12345-",
        "gen": "KEY_sk-1234567890abcdefghijklmnop-",
        "aws_akia": "AKIAIOSFODNN7EXAMPLE",
        "aws_asia": "AWS_ASIAIOSFODNN7EXAMPLE",
        "slack": "TOK_xoxb-1234567890-abcdef-",
        "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "url_creds": "postgres://admin:super_secret_pw@db.internal:5432/prod",
        "url_query": "https://api.example.com/v1/items?api_key=livekey12345&token=tok987654&ok=1",
        "quoted_hdr": "{\"Authorization\": \"Basic dXNlcjpwYXNz\", \"X-Api-Key\": \"rawkey999\"}",
        "headers": {
            "Authorization": "Basic dXNlcjpwYXNz Bearer extra_tok_12345678",
            "Proxy-Authorization": "Basic cHJveHk6cGFzcw==",
            "X-Api-Key": "secret-header-val",
            "Set-Cookie": ["session=abc123; HttpOnly", "csrf=xyz789"],
            "X-Other": "safe-value"
        },
        "password": "hunter2-password",
        "client_secret": "cs-live-secret",
        "pem_full": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
        "pem_truncated": "-----BEGIN EC PRIVATE KEY-----\nTRUNCATED_KEY_BODY_LINE_1\nLINE_2",
        "custom": "token=MYCORP_987654",
        "ghp_KEYSECRET_12345678": "value-under-secret-key"
    });

    assert!(redactor.contains_secret_in_value(&payload));
    let count = redactor.redact_value(&mut payload);
    assert!(count >= 20, "expected >=20 redactions, got {count}");
    assert!(
        !redactor.contains_secret_in_value(&payload),
        "remaining secret in: {payload}"
    );
    assert_eq!(redactor.redact_value(&mut payload), 0, "must be idempotent");

    let serialized = payload.to_string();
    for secret in [
        "ghp_1234",
        "gho_abcd",
        "ghr_refresh",
        "github_pat_11",
        "sk-ant-api03",
        "sk-proj-secret",
        "sk-12345678",
        "AKIAIOSFODNN7EXAMPLE",
        "ASIAIOSFODNN7EXAMPLE",
        "xoxb-1234",
        "SflKxwRJSMeKKF2QT4",
        "super_secret_pw",
        "livekey12345",
        "tok987654",
        "rawkey999",
        "dXNlcjpwYXNz",
        "cHJveHk6cGFzcw==",
        "secret-header-val",
        "session=abc123",
        "csrf=xyz789",
        "hunter2-password",
        "cs-live-secret",
        "MIIEowIBAAKCAQEA",
        "TRUNCATED_KEY_BODY_LINE_1",
        "LINE_2",
        "MYCORP_987654",
        "ghp_KEYSECRET_12345678",
    ] {
        assert!(!serialized.contains(secret), "secret leaked: {secret}");
    }
    assert_eq!(payload["headers"]["X-Other"], "safe-value");
    assert_eq!(
        payload["headers"]["Authorization"],
        "[REDACTED:authorization]"
    );
    assert_eq!(payload["headers"]["Set-Cookie"][0], "[REDACTED:set_cookie]");
    assert_eq!(payload["headers"]["Set-Cookie"][1], "[REDACTED:set_cookie]");
    assert_eq!(
        payload["url_creds"],
        "postgres://[REDACTED:url_credentials]@db.internal:5432/prod"
    );
    assert!(payload["url_query"].as_str().unwrap().contains("ok=1"));
}

#[test]
fn single_redacted_marker_validation_is_strict() {
    assert!(is_single_redacted_marker("[REDACTED:github_token]"));
    assert!(is_single_redacted_marker("  [REDACTED:api_key_2] "));
    assert!(!is_single_redacted_marker(
        "[REDACTED:a] secret [REDACTED:b]"
    ));
    assert!(!is_single_redacted_marker("[REDACTED:a] trailing"));
    assert!(!is_single_redacted_marker("[REDACTED:]"));
    assert!(!is_single_redacted_marker("[REDACTED:UPPER]"));
}

#[test]
fn exit_code_mapping_never_clamps_negative_to_zero() {
    assert_eq!(map_exit_code(Some(0), None), 0);
    assert_eq!(map_exit_code(Some(42), None), 42);
    assert_eq!(map_exit_code(Some(-1), None), 1);
    assert_eq!(map_exit_code(Some(-1073741819), None), 1);
    assert_eq!(map_exit_code(Some(300), None), 1);
    assert_eq!(map_exit_code(None, Some(9)), 137);
    assert_eq!(map_exit_code(None, None), 1);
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
fn replay_modes_method_fail_closed_and_redacted_strict_match() {
    let frames = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"a.txt","token":"[REDACTED:github_token]"}}}),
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

    // Strict mode: real dummy token matches redacted cassette; different arg misses (-32004).
    let mut tape = ReplayTape::from_frames(&frames);
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"tools/call\",\"params\":{\"name\":\"read\",\"arguments\":{\"path\":\"a.txt\",\"token\":\"ghp_DUMMY_REPLAY_TOKEN_1234\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/call\",\"params\":{\"name\":\"read\",\"arguments\":{\"path\":\"other.txt\",\"token\":\"ghp_DUMMY_REPLAY_TOKEN_1234\"}}}\n",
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
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["method"], "notifications/progress");
    assert_eq!(lines[1]["id"], "abc");
    assert_eq!(lines[1]["result"]["content"][0]["text"], "hello");
    assert_eq!(lines[2]["id"], 99);
    assert_eq!(lines[2]["error"]["code"], -32004);

    // Method mode MUST NOT fall back to a different tool name!
    let mut tape_m = ReplayTape::from_frames(&frames);
    let mut out_m = Vec::new();
    let req_wrong_tool = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"delete\",\"arguments\":{}}}\n";
    replay_io(
        &mut tape_m,
        ReplayMode::Method,
        &FaultConfig::default(),
        &mut Cursor::new(req_wrong_tool),
        &mut out_m,
        None,
    )
    .unwrap();
    let miss: Value = serde_json::from_str(std::str::from_utf8(&out_m).unwrap().trim()).unwrap();
    assert_eq!(miss["id"], 7);
    assert_eq!(miss["error"]["code"], -32004);
}

#[test]
fn replay_handles_invalid_utf8_invalid_requests_batches_and_missing_response() {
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
            json!({"jsonrpc":"2.0","id":2,"method":"orphan"}),
        ),
    ];
    let mut tape = ReplayTape::from_frames(&frames);
    let mut input: Vec<u8> = Vec::new();
    input.extend_from_slice(&[0xff, 0xfe, b'\n']); // invalid UTF-8 -> -32700
    input.extend_from_slice(b"42\n"); // non-object -> -32600
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":7}\n"); // missing method -> -32600
    input.extend_from_slice(b"[]\n"); // empty batch -> -32600
    input.extend_from_slice(
        b"[{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"},{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"orphan\"}]\n",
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
    assert_eq!(msgs.len(), 5);
    assert_eq!(msgs[0]["error"]["code"], -32700);
    assert_eq!(msgs[1]["error"]["code"], -32600);
    assert_eq!(msgs[2]["id"], 7);
    assert_eq!(msgs[2]["error"]["code"], -32600);
    assert_eq!(msgs[3]["error"]["code"], -32600);
    let batch = msgs[4].as_array().expect("batch response array");
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0]["id"], 10);
    assert_eq!(batch[0]["result"]["seq"], 1);
    assert_eq!(batch[1]["id"], 11);
    assert_eq!(batch[1]["error"]["code"], -32004);
}

#[test]
fn pair_steps_ignores_bidirectional_s2c_server_requests() {
    let frames = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask"}}),
        ),
        // Server-initiated request reusing id:1!
        mk_frame(
            2,
            2,
            Direction::S2c,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{}}),
        ),
        // Client response to server request
        mk_frame(
            3,
            5,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"result":{"model":"x"}}),
        ),
        // Actual S2C response to client's tools/call
        mk_frame(
            4,
            10,
            Direction::S2c,
            Some(10),
            json!({"jsonrpc":"2.0","id":1,"result":{"final":true}}),
        ),
    ];
    let (_, steps) = pair_steps(&frames);
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].response.as_ref().unwrap()["result"]["final"], true);
}

#[test]
fn diff_and_inspect_flag_mcp_is_error_and_zero_ms_latency_regression() {
    let base = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run"}}),
        ),
        mk_frame(
            2,
            0,
            Direction::S2c,
            Some(0),
            json!({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}),
        ),
    ];
    let head = vec![
        mk_frame(
            1,
            0,
            Direction::C2s,
            None,
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"run"}}),
        ),
        mk_frame(
            2,
            500,
            Direction::S2c,
            Some(500),
            json!({"jsonrpc":"2.0","id":9,"result":{"isError":true,"content":[{"type":"text","text":"denied"}]}}),
        ),
    ];

    let summary = summarize(&head);
    assert_eq!(summary.error_count, 1);

    let report = compare_frames(&base, &head, Some(50.0));
    assert!(!report.equivalent);
    assert_eq!(report.new_errors.len(), 1);
    assert!(report.latency.regressed);
    assert!(format_human(&report).contains("+inf%"));
    assert!(serde_json::to_string(&report).is_ok());
}

#[test]
fn scrub_atomic_in_place_redacts_and_verifies() {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("agentvcr-unit-scrub");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("inplace.jsonl");
    let raw = "{\"seq\":1,\"ts_ms\":0,\"dir\":\"c2s\",\"latency_ms\":null,\"msg\":{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"auth\",\"arguments\":{\"authorization\":\"Basic dXNlcjpwYXNz Bearer extra_tok_12345\",\"token\":\"ghp_1234567890abcdef\",\"extra\":\"SECRET_42\"}}},\"redacted\":false}\n";
    std::fs::write(&path, raw).unwrap();

    let report = agentvcr::scrub::run(&path, &path, &["SECRET_[0-9]+".to_string()]).unwrap();
    assert_eq!(report.total_frames, 1);
    assert_eq!(report.frames_redacted, 1);
    assert_eq!(report.secrets_redacted, 3);

    let after = std::fs::read_to_string(&path).unwrap();
    assert!(!after.contains("ghp_1234567890abcdef"));
    assert!(!after.contains("dXNlcjpwYXNz"));
    assert!(!after.contains("extra_tok_12345"));
    assert!(!after.contains("SECRET_42"));
    assert!(after.contains("[REDACTED:authorization]"));
    assert!(after.contains("[REDACTED:github_token]"));
    assert!(after.contains("[REDACTED:custom]"));
}
