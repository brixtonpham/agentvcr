use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;

use serde_json::Value;

const MOCK_SERVER_SRC: &str = r#"
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        if line.contains("\"initialize\"") {
            writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":\"2024-11-05\",\"serverInfo\":{{\"name\":\"mock-mcp\",\"version\":\"0.1.0\"}}}}}}").unwrap();
            out.flush().unwrap();
        } else if line.contains("\"tools/list\"") {
            writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[{{\"name\":\"fetch_repo\"}}]}}}}").unwrap();
            out.flush().unwrap();
        } else if line.contains("\"fetch_repo\"") {
            writeln!(out, "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progress\":1,\"total\":1}}}}").unwrap();
            writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"repo=ok token=ghp_LIVE_SECRET_1234567890 key=sk-ant-LIVE_KEY_1234567890 auth=Bearer live_bearer_tok_12345 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig1234567890 url=https://u:p@host.io/x?token=qtok123 pem=-----BEGIN RSA PRIVATE KEY-----\\nTRUNCATED_SECRET_BODY custom=CUSTOM_SECRET_999\"}}]}}}}").unwrap();
            out.flush().unwrap();
        } else if line.contains("\"ping\"") {
            writeln!(out, "{{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{{\"pong\":true}}}}").unwrap();
            out.flush().unwrap();
        } else if !line.starts_with('{') {
            writeln!(out, "RAW_ECHO:{line}").unwrap();
            out.flush().unwrap();
        }
    }
}
"#;

fn agentvcr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentvcr")
}

fn test_root(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("agentvcr-e2e-{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn mock_mcp_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("agentvcr-mock-server");
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("mock_mcp.rs");
        let bin = dir.join(format!("mock_mcp{}", std::env::consts::EXE_SUFFIX));
        fs::write(&src, MOCK_SERVER_SRC).unwrap();
        let status = Command::new("rustc")
            .args(["-O", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .expect("rustc must be available to build mock MCP server");
        assert!(status.success(), "failed to compile mock MCP server");
        bin
    })
}

fn run_stdio(bin: &str, args: &[&str], stdin_payload: &str) -> (i32, String, String) {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn failed");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_payload.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn sample_mcp_session() -> String {
    concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"e2e\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_repo\",\"arguments\":{\"repo\":\"brixtonpham/agentvcr\",\"token\":\"ghp_CLIENT_SECRET_1234567890\",\"anthropic\":\"sk-ant-CLIENT_KEY_1234567890\",\"aws\":\"ASIAIOSFODNN7EXAMPLE\",\"authorization\":\"Basic dXNlcjpwYXNz\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}\n",
    )
    .to_string()
}

#[test]
fn e2e_record_redacts_cassette_while_forwarding_live_payload() {
    let dir = test_root("record");
    let cassette = dir.join("session.jsonl");
    let mock = mock_mcp_bin().to_str().unwrap();

    let payload = format!("{}not-a-json-line\n", sample_mcp_session());
    let (code, stdout, stderr) = run_stdio(
        agentvcr_bin(),
        &[
            "record",
            "-o",
            cassette.to_str().unwrap(),
            "--redact-pattern",
            "CUSTOM_SECRET_[0-9]+",
            "--",
            mock,
        ],
        &payload,
    );
    assert_eq!(code, 0, "record stderr: {stderr}");

    // Live client MUST receive real unredacted server responses and raw pass-through.
    assert!(stdout.contains("ghp_LIVE_SECRET_1234567890"));
    assert!(stdout.contains("sk-ant-LIVE_KEY_1234567890"));
    assert!(stdout.contains("CUSTOM_SECRET_999"));
    assert!(stdout.contains("RAW_ECHO:not-a-json-line"));

    // Cassette on disk MUST have ZERO raw secrets!
    let disk = fs::read_to_string(&cassette).unwrap();
    for secret in [
        "ghp_CLIENT_SECRET_1234567890",
        "ghp_LIVE_SECRET_1234567890",
        "sk-ant-CLIENT_KEY_1234567890",
        "sk-ant-LIVE_KEY_1234567890",
        "ASIAIOSFODNN7EXAMPLE",
        "dXNlcjpwYXNz",
        "live_bearer_tok_12345",
        "sig1234567890",
        "u:p@host.io",
        "qtok123",
        "TRUNCATED_SECRET_BODY",
        "CUSTOM_SECRET_999",
    ] {
        assert!(
            !disk.contains(secret),
            "secret leaked to cassette: {secret}"
        );
    }
    assert!(disk.contains("[REDACTED:github_token]"));
    assert!(disk.contains("[REDACTED:anthropic_key]"));
    assert!(disk.contains("[REDACTED:aws_access_key]"));
    assert!(disk.contains("[REDACTED:authorization]"));
    assert!(disk.contains("[REDACTED:jwt]"));
    assert!(disk.contains("[REDACTED:url_credentials]"));
    assert!(disk.contains("[REDACTED:url_secret]"));
    assert!(disk.contains("[REDACTED:private_key]"));
    assert!(disk.contains("\"_raw\":\"not-a-json-line\""));

    // Bad command / invalid regex must NOT truncate an existing cassette file!
    let before = fs::read_to_string(&cassette).unwrap();
    let bad_cmd = Command::new(agentvcr_bin())
        .args([
            "record",
            "-o",
            cassette.to_str().unwrap(),
            "--",
            "definitely-nonexistent-binary-agentvcr-xyz",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_cmd.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&cassette).unwrap(), before);
}

#[test]
fn e2e_replay_offline_matches_redacted_cassette_redacts_log_and_fails_closed() {
    let dir = test_root("replay");
    let cassette = dir.join("recorded.jsonl");
    let replay_log = dir.join("replayed.jsonl");
    let mock = mock_mcp_bin().to_str().unwrap();

    let (rec_code, _, rec_err) = run_stdio(
        agentvcr_bin(),
        &["record", "-o", cassette.to_str().unwrap(), "--", mock],
        &sample_mcp_session(),
    );
    assert_eq!(rec_code, 0, "record failed: {rec_err}");

    // Client sends fresh dummy secrets in --mode strict: must match redacted cassette AND redact --log!
    let replay_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":\"r-init\",\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"e2e\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":\"r-list\",\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_repo\",\"arguments\":{\"repo\":\"brixtonpham/agentvcr\",\"token\":\"ghp_FRESH_DUMMY_1234567890\",\"anthropic\":\"sk-ant-FRESH_DUMMY_1234567890\",\"aws\":\"AKIAIOSFODNN7EXAMPLE\",\"authorization\":\"Basic ZnJlc2g6ZHVtbXk=\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/call\",\"params\":{\"name\":\"drop_database\",\"arguments\":{}}}\n",
    );

    let start = Instant::now();
    let (code, stdout, stderr) = run_stdio(
        agentvcr_bin(),
        &[
            "replay",
            cassette.to_str().unwrap(),
            "--mode",
            "strict",
            "--log",
            replay_log.to_str().unwrap(),
        ],
        replay_input,
    );
    let elapsed = start.elapsed();
    assert_eq!(code, 0, "replay stderr: {stderr}");
    assert!(
        elapsed.as_millis() < 2000,
        "offline replay unexpectedly slow: {elapsed:?}"
    );

    let msgs: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();
    assert_eq!(
        msgs.len(),
        5,
        "init + list + progress notif + fetch_repo + miss"
    );
    assert_eq!(msgs[0]["id"], "r-init");
    assert_eq!(msgs[1]["id"], "r-list");
    assert_eq!(msgs[2]["method"], "notifications/progress");
    assert_eq!(msgs[3]["id"], 42);
    assert!(msgs[3]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("repo=ok"));
    assert_eq!(msgs[4]["id"], 99);
    assert_eq!(msgs[4]["error"]["code"], -32004);

    // Verify --log redacted the fresh dummy secrets by default!
    let logged = fs::read_to_string(&replay_log).unwrap();
    assert!(logged.lines().count() >= 9);
    assert!(!logged.contains("ghp_FRESH_DUMMY_1234567890"));
    assert!(!logged.contains("sk-ant-FRESH_DUMMY_1234567890"));
    assert!(!logged.contains("ZnJlc2g6ZHVtbXk="));
}

#[test]
fn e2e_replay_fault_injection_error_corrupt_drop_latency() {
    let dir = test_root("faults");
    let cassette = dir.join("base.jsonl");
    let mock = mock_mcp_bin().to_str().unwrap();

    let (rec_code, _, _) = run_stdio(
        agentvcr_bin(),
        &["record", "-o", cassette.to_str().unwrap(), "--", mock],
        &sample_mcp_session(),
    );
    assert_eq!(rec_code, 0);

    let reqs = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"e2e\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"fetch_repo\",\"arguments\":{}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"ping\"}\n",
    );

    let start = Instant::now();
    let (code, stdout, stderr) = run_stdio(
        agentvcr_bin(),
        &[
            "replay",
            cassette.to_str().unwrap(),
            "--mode",
            "method",
            "--fault-latency-ms",
            "15",
            "--fault-corrupt",
            "tools/list",
            "--fault-error",
            "fetch_repo:-32099:rate limited",
            "--fault-drop",
            "ping",
        ],
        reqs,
    );
    let elapsed = start.elapsed();
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        elapsed.as_millis() >= 55,
        "expected >=60ms total injected latency across 4 requests, got {elapsed:?}"
    );

    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "ping was dropped, so 3 lines expected: {lines:?}"
    );
    let init_resp: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert!(serde_json::from_str::<Value>(lines[1]).is_err());
    let err_resp: Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(err_resp["id"], 3);
    assert_eq!(err_resp["error"]["code"], -32099);
    assert_eq!(err_resp["error"]["message"], "rate limited");
}

#[test]
fn e2e_diff_inspect_scrub_and_cli_validation() {
    let dir = test_root("diff_inspect_scrub");
    let raw_cassette = dir.join("raw.jsonl");
    let clean_cassette = dir.join("clean.jsonl");
    let equiv_cassette = dir.join("equiv.jsonl");
    let regressed_cassette = dir.join("regressed.jsonl");
    let mock = mock_mcp_bin().to_str().unwrap();

    let (code, _, stderr) = run_stdio(
        agentvcr_bin(),
        &[
            "record",
            "-o",
            raw_cassette.to_str().unwrap(),
            "--no-redact",
            "--",
            mock,
        ],
        &sample_mcp_session(),
    );
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(fs::read_to_string(&raw_cassette)
        .unwrap()
        .contains("ghp_LIVE_SECRET_1234567890"));

    let scrub_out = Command::new(agentvcr_bin())
        .args([
            "scrub",
            raw_cassette.to_str().unwrap(),
            "-o",
            clean_cassette.to_str().unwrap(),
            "--redact-pattern",
            "CUSTOM_SECRET_[0-9]+",
        ])
        .output()
        .unwrap();
    assert_eq!(scrub_out.status.code(), Some(0));
    let clean_text = fs::read_to_string(&clean_cassette).unwrap();
    assert!(!clean_text.contains("ghp_LIVE_SECRET_1234567890"));
    assert!(!clean_text.contains("sk-ant-LIVE_KEY_1234567890"));
    assert!(!clean_text.contains("CUSTOM_SECRET_999"));

    let inspect_out = Command::new(agentvcr_bin())
        .args(["inspect", clean_cassette.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(report["tools"]["fetch_repo"], 1);
    assert_eq!(report["error_count"], 0);
    assert!(report["redacted_secrets"].as_u64().unwrap() >= 6);

    let equiv_text = clean_text
        .replace("\"id\":1", "\"id\":\"init-99\"")
        .replace("\"ts_ms\":0", "\"ts_ms\":500");
    fs::write(&equiv_cassette, equiv_text).unwrap();

    let diff_eq = Command::new(agentvcr_bin())
        .args([
            "diff",
            clean_cassette.to_str().unwrap(),
            equiv_cassette.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(diff_eq.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&diff_eq.stdout).contains("EQUIVALENT"));

    // Invalid --latency-threshold-pct (NaN and negative) must fail with exit code 2.
    for bad in ["NaN", "-5"] {
        let arg = format!("--latency-threshold-pct={bad}");
        let out = Command::new(agentvcr_bin())
            .args([
                "diff",
                clean_cassette.to_str().unwrap(),
                equiv_cassette.to_str().unwrap(),
                &arg,
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {bad}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("finite non-negative"),
            "unexpected stderr for {bad}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let mut regressed = clean_text.clone();
    regressed.push_str(
        "{\"seq\":99,\"ts_ms\":500,\"dir\":\"c2s\",\"latency_ms\":null,\"msg\":{\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"tools/call\",\"params\":{\"name\":\"extra_tool\",\"arguments\":{}}},\"redacted\":false}\n",
    );
    regressed.push_str(
        "{\"seq\":100,\"ts_ms\":520,\"dir\":\"s2c\",\"latency_ms\":20,\"msg\":{\"jsonrpc\":\"2.0\",\"id\":77,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\",\"text\":\"tool failed\"}]}},\"redacted\":false}\n",
    );
    fs::write(&regressed_cassette, regressed).unwrap();

    let diff_bad = Command::new(agentvcr_bin())
        .args([
            "diff",
            clean_cassette.to_str().unwrap(),
            regressed_cassette.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(diff_bad.status.code(), Some(1));
    let diff_json: Value = serde_json::from_slice(&diff_bad.stdout).unwrap();
    assert_eq!(diff_json["equivalent"], false);
    assert_eq!(diff_json["added"][0]["label"], "tools/call:extra_tool");
    assert_eq!(diff_json["new_errors"][0]["label"], "tools/call:extra_tool");
}
