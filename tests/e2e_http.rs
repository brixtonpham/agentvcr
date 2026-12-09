use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agentvcr::http_proto::{
    header_value, parse_framing, read_body_bytes, read_http_request, read_http_response_head,
    read_next_sse_event, write_chunk, write_final_chunk, write_http_response,
    write_http_response_head, ChunkedReader, MAX_BODY_BYTES,
};
use serde_json::{json, Value};

fn agentvcr_bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentvcr")
}

fn test_root(tag: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "agentvcr-http-e2e-{}-{}-{}-{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_and_wait_listen(args: &[&str]) -> (ChildGuard, String) {
    let mut guard = ChildGuard(
        Command::new(agentvcr_bin())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn agentvcr"),
    );

    let stderr = guard.0.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut collected = String::new();
    let start = Instant::now();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        if n == 0 {
            panic!("agentvcr exited before printing listening address; stderr:\n{collected}");
        }
        collected.push_str(&line);
        if let Some(idx) = line.find("listening on http://") {
            let tail = &line[idx + "listening on http://".len()..];
            let addr = tail.split_whitespace().next().unwrap().to_string();
            // Drain stderr in background so child never blocks on stderr pipe.
            thread::spawn(move || {
                let mut sink = String::new();
                let _ = reader.read_to_string(&mut sink);
            });
            return (guard, addr);
        }
        if start.elapsed() > Duration::from_secs(5) {
            panic!("timed out waiting for listening address; stderr:\n{collected}");
        }
    }
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn send_http(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    chunked_req: bool,
) -> HttpResp {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_nodelay(true).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if chunked_req {
        req.push_str("Transfer-Encoding: chunked\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mid = body.len() / 2;
        if mid > 0 {
            write_chunk(&mut stream, &body[..mid]).unwrap();
        }
        if mid < body.len() {
            write_chunk(&mut stream, &body[mid..]).unwrap();
        }
        write_final_chunk(&mut stream).unwrap();
    } else {
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        stream.write_all(req.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
    }

    let mut reader = BufReader::new(stream);
    let head = read_http_response_head(&mut reader).expect("read resp head");
    let framing = parse_framing(&head.headers, head.status != 204).expect("parse framing");
    let resp_body = read_body_bytes(&mut reader, framing, MAX_BODY_BYTES).expect("read body");
    HttpResp {
        status: head.status,
        headers: head.headers,
        body: resp_body,
    }
}

fn parse_sse_payload(raw: &[u8]) -> Vec<Value> {
    let mut cursor = BufReader::new(raw);
    let mut out = Vec::new();
    while let Some(ev) = read_next_sse_event(&mut cursor).expect("parse sse") {
        out.push(serde_json::from_str(&ev.data).expect("sse json"));
    }
    out
}

fn start_mock_mcp_http_server(saw_real_auth: Arc<AtomicBool>) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let auth_flag = Arc::clone(&saw_real_auth);
                    thread::spawn(move || {
                        stream.set_nonblocking(false).unwrap();
                        let _ = stream.set_nodelay(true);
                        let mut writer = stream.try_clone().unwrap();
                        let mut reader = BufReader::new(stream);
                        let Ok(Some(req)) = read_http_request(&mut reader) else {
                            return;
                        };

                        if header_value(&req.headers, "authorization")
                            == Some("Bearer sk-proj-REAL_UPSTREAM_SECRET_123456")
                            && header_value(&req.headers, "x-api-key") == Some("live-api-key-9999")
                        {
                            auth_flag.store(true, Ordering::Relaxed);
                        }

                        if req.method == "DELETE" {
                            let _ = write_http_response(
                                &mut writer,
                                200,
                                &[("Connection".into(), "close".into())],
                                b"",
                            );
                            return;
                        }

                        let body_json: Value =
                            serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                        let method = body_json
                            .get("method")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let id = body_json.get("id").cloned();

                        match method {
                            "initialize" => {
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "protocolVersion": "2025-03-26",
                                        "serverInfo": {"name": "mock-http-mcp", "version": "1.0"}
                                    }
                                });
                                let bytes = serde_json::to_vec(&resp).unwrap();
                                let _ = write_http_response(
                                    &mut writer,
                                    200,
                                    &[
                                        ("Content-Type".into(), "application/json".into()),
                                        ("Mcp-Session-Id".into(), "sess-live-42".into()),
                                        ("Set-Cookie".into(), "sid=serversecretcookie".into()),
                                        ("Connection".into(), "close".into()),
                                    ],
                                    &bytes,
                                );
                            }
                            "notifications/initialized" => {
                                let _ = write_http_response(
                                    &mut writer,
                                    202,
                                    &[("Connection".into(), "close".into())],
                                    b"",
                                );
                            }
                            "tools/list" => {
                                // Respond with Transfer-Encoding: chunked JSON.
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "tools": [{"name": "search", "description": "Search docs"}]
                                    }
                                });
                                let bytes = serde_json::to_vec(&resp).unwrap();
                                let _ = write_http_response_head(
                                    &mut writer,
                                    200,
                                    &[
                                        ("Content-Type".into(), "application/json".into()),
                                        ("Transfer-Encoding".into(), "chunked".into()),
                                        ("Connection".into(), "close".into()),
                                    ],
                                );
                                let _ = write_chunk(&mut writer, &bytes[..16]);
                                let _ = write_chunk(&mut writer, &bytes[16..]);
                                let _ = write_final_chunk(&mut writer);
                            }
                            "tools/call" => {
                                // Respond with multi-event chunked SSE stream.
                                let _ = write_http_response_head(
                                    &mut writer,
                                    200,
                                    &[
                                        ("Content-Type".into(), "text/event-stream".into()),
                                        ("Cache-Control".into(), "no-cache".into()),
                                        ("Transfer-Encoding".into(), "chunked".into()),
                                        ("Mcp-Session-Id".into(), "sess-live-42".into()),
                                        ("Connection".into(), "close".into()),
                                    ],
                                );
                                let notif = json!({
                                    "jsonrpc": "2.0",
                                    "method": "notifications/progress",
                                    "params": {"progress": 50, "total": 100}
                                });
                                let ev1 = format!("event: message\nid: 1\ndata: {notif}\n\n");
                                let _ = write_chunk(&mut writer, ev1.as_bytes());
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {
                                        "content": [{
                                            "type": "text",
                                            "text": "found token ghp_1234567890abcdef123456"
                                        }]
                                    }
                                });
                                let ev2 = format!(
                                    "event: message\nid: ghp_9876543210abcdef987654\ndata: {resp}\n\n"
                                );
                                let _ = write_chunk(&mut writer, ev2.as_bytes());
                                let _ = write_final_chunk(&mut writer);
                            }
                            "ping" => {
                                // Send HTTP/1.1 100 Continue interim response before 200 OK.
                                let _ = writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                                let _ = writer.flush();
                                let resp = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "result": {"pong": true}
                                });
                                let bytes = serde_json::to_vec(&resp).unwrap();
                                let _ = write_http_response(
                                    &mut writer,
                                    200,
                                    &[
                                        ("Content-Type".into(), "application/json".into()),
                                        ("Connection".into(), "close".into()),
                                    ],
                                    &bytes,
                                );
                            }
                            _ => {
                                let _ = write_http_response(
                                    &mut writer,
                                    404,
                                    &[("Connection".into(), "close".into())],
                                    b"not found",
                                );
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (addr, stop)
}

#[test]
fn e2e_record_http_inspect_scrub_replay_http_diff_full_lifecycle() {
    let dir = test_root("full_lifecycle");
    let cassette = dir.join("http_session.jsonl");
    let scrubbed = dir.join("http_scrubbed.jsonl");
    let replay_log = dir.join("http_replay_log.jsonl");

    let saw_real_auth = Arc::new(AtomicBool::new(false));
    let (mock_addr, mock_stop) = start_mock_mcp_http_server(Arc::clone(&saw_real_auth));
    let upstream_url = format!("http://{mock_addr}");

    let (rec_guard, proxy_addr) = spawn_and_wait_listen(&[
        "record-http",
        "--upstream",
        &upstream_url,
        "--listen",
        "127.0.0.1:0",
        "--out",
        cassette.to_str().unwrap(),
    ]);

    let auth_headers = [
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        (
            "Authorization",
            "Bearer sk-proj-REAL_UPSTREAM_SECRET_123456",
        ),
        ("X-API-Key", "live-api-key-9999"),
        ("Cookie", "session=topsecretcookie"),
        ("X-Auth-Token", "auth-tok-8888"),
    ];

    // 1. initialize (JSON Content-Length)
    let r1 = send_http(
        &proxy_addr,
        "POST",
        "/mcp?api_key=querysecret999",
        &auth_headers,
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"test"}}}"#,
        false,
    );
    assert_eq!(r1.status, 200);
    assert_eq!(
        header_value(&r1.headers, "mcp-session-id"),
        Some("sess-live-42")
    );
    let v1: Value = serde_json::from_slice(&r1.body).unwrap();
    assert_eq!(v1["result"]["protocolVersion"], "2025-03-26");
    assert!(
        saw_real_auth.load(Ordering::Relaxed),
        "upstream must receive real unmodified auth headers during live recording"
    );

    // 2. notifications/initialized (202 Accepted)
    let r2 = send_http(
        &proxy_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        false,
    );
    assert_eq!(r2.status, 202);

    // 3. tools/list (upstream responds Transfer-Encoding: chunked)
    let r3 = send_http(
        &proxy_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        false,
    );
    assert_eq!(r3.status, 200);
    let v3: Value = serde_json::from_slice(&r3.body).unwrap();
    assert_eq!(v3["result"]["tools"][0]["name"], "search");

    // 4. tools/call (client sends Transfer-Encoding: chunked, upstream streams multi-event SSE!)
    let r4 = send_http(
        &proxy_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"q":"agentvcr"}}}"#,
        true,
    );
    assert_eq!(r4.status, 200);
    assert!(header_value(&r4.headers, "content-type")
        .unwrap_or("")
        .contains("text/event-stream"));
    let sse_events = parse_sse_payload(&r4.body);
    assert_eq!(sse_events.len(), 2);
    assert_eq!(sse_events[0]["method"], "notifications/progress");
    assert!(sse_events[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("ghp_1234567890abcdef123456"));

    // 4b. ping (upstream sends 100 Continue interim response before 200 OK!)
    let r_ping = send_http(
        &proxy_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","id":4,"method":"ping","params":{}}"#,
        false,
    );
    assert_eq!(r_ping.status, 200);
    let v_ping: Value = serde_json::from_slice(&r_ping.body).unwrap();
    assert_eq!(v_ping["result"]["pong"], true);

    // 5. DELETE session
    let r5 = send_http(
        &proxy_addr,
        "DELETE",
        "/mcp",
        &[("Mcp-Session-Id", "sess-live-42")],
        b"",
        false,
    );
    assert_eq!(r5.status, 200);

    // Stop recorder & mock server so replay is 100% offline.
    drop(rec_guard);
    mock_stop.store(true, Ordering::Relaxed);

    // Verify fail-closed redaction on disk!
    let raw_cassette = fs::read_to_string(&cassette).unwrap();
    for secret in [
        "sk-proj-REAL_UPSTREAM_SECRET_123456",
        "live-api-key-9999",
        "topsecretcookie",
        "serversecretcookie",
        "auth-tok-8888",
        "querysecret999",
        "ghp_1234567890abcdef123456",
        "ghp_9876543210abcdef987654",
    ] {
        assert!(
            !raw_cassette.contains(secret),
            "secret '{secret}' leaked into cassette:\n{raw_cassette}"
        );
    }
    assert!(raw_cassette.contains("[REDACTED:authorization]"));
    assert!(raw_cassette.contains("[REDACTED:x_api_key]"));
    assert!(raw_cassette.contains("[REDACTED:cookie]"));
    assert!(raw_cassette.contains("[REDACTED:set_cookie]"));
    assert!(raw_cassette.contains("[REDACTED:x_auth_token]"));
    assert!(raw_cassette.contains("[REDACTED:url_secret]"));
    assert!(raw_cassette.contains("[REDACTED:github_token]"));

    // Verify `inspect` on HTTP/SSE cassette.
    let inspect_out = Command::new(agentvcr_bin())
        .args(["inspect", cassette.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    let inspect_json: Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert!(inspect_json["http_frames"].as_u64().unwrap() >= 8);
    assert_eq!(inspect_json["sse_events"].as_u64().unwrap(), 2);
    assert!(inspect_json["redacted_secrets"].as_u64().unwrap() >= 7);

    // Verify `scrub` on HTTP/SSE cassette.
    let scrub_out = Command::new(agentvcr_bin())
        .args([
            "scrub",
            cassette.to_str().unwrap(),
            "-o",
            scrubbed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(scrub_out.status.code(), Some(0));

    // Now replay 100% offline via `replay-http`!
    let (rep_guard, replay_addr) = spawn_and_wait_listen(&[
        "replay-http",
        "--cassette",
        scrubbed.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--mode",
        "exact",
        "--log",
        replay_log.to_str().unwrap(),
    ]);

    let p1 = send_http(
        &replay_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        br#"{"jsonrpc":"2.0","id":101,"method":"initialize","params":{"clientInfo":{"name":"test"}}}"#,
        false,
    );
    assert_eq!(p1.status, 200);
    assert_eq!(
        header_value(&p1.headers, "mcp-session-id"),
        Some("sess-live-42")
    );
    let pv1: Value = serde_json::from_slice(&p1.body).unwrap();
    assert_eq!(pv1["id"], 101);
    assert_eq!(pv1["result"]["protocolVersion"], "2025-03-26");

    let p2 = send_http(
        &replay_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        false,
    );
    assert_eq!(p2.status, 202);

    let p3 = send_http(
        &replay_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","id":102,"method":"tools/list","params":{}}"#,
        false,
    );
    assert_eq!(p3.status, 200);
    let pv3: Value = serde_json::from_slice(&p3.body).unwrap();
    assert_eq!(pv3["id"], 102);
    assert_eq!(pv3["result"]["tools"][0]["name"], "search");

    let p4 = send_http(
        &replay_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","id":103,"method":"tools/call","params":{"name":"search","arguments":{"q":"agentvcr"}}}"#,
        false,
    );
    assert_eq!(p4.status, 200);
    assert!(header_value(&p4.headers, "content-type")
        .unwrap_or("")
        .contains("text/event-stream"));
    let replayed_sse = parse_sse_payload(&p4.body);
    assert_eq!(replayed_sse.len(), 2);
    assert_eq!(replayed_sse[0]["method"], "notifications/progress");
    assert_eq!(replayed_sse[1]["id"], 103);
    assert!(replayed_sse[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("[REDACTED:github_token]"));

    let p_ping = send_http(
        &replay_addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", "sess-live-42"),
        ],
        br#"{"jsonrpc":"2.0","id":104,"method":"ping","params":{}}"#,
        false,
    );
    assert_eq!(p_ping.status, 200);
    let pv_ping: Value = serde_json::from_slice(&p_ping.body).unwrap();
    assert_eq!(pv_ping["id"], 104);
    assert_eq!(pv_ping["result"]["pong"], true);

    let p5 = send_http(
        &replay_addr,
        "DELETE",
        "/mcp",
        &[("Mcp-Session-Id", "sess-live-42")],
        b"",
        false,
    );
    assert_eq!(p5.status, 200);

    drop(rep_guard);

    // Verify `diff` between recorded cassette and offline replay log is EQUIVALENT!
    let diff_out = Command::new(agentvcr_bin())
        .args([
            "diff",
            cassette.to_str().unwrap(),
            replay_log.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        diff_out.status.code(),
        Some(0),
        "diff stderr: {}\nstdout: {}",
        String::from_utf8_lossy(&diff_out.stderr),
        String::from_utf8_lossy(&diff_out.stdout)
    );

    let _ = fs::remove_dir_all(&dir);
}

fn write_repeat_cassette(path: &Path, count: usize) {
    let mut lines = String::new();
    let mut seq = 0u64;
    for i in 0..count {
        seq += 1;
        lines.push_str(&format!(
            "{{\"seq\":{seq},\"ts_ms\":0,\"dir\":\"c2s\",\"latency_ms\":null,\"msg\":{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"tools/call\",\"params\":{{\"name\":\"echo\",\"arguments\":{{\"n\":{i}}}}}}},\"redacted\":false,\"http\":{{\"method\":\"POST\",\"path\":\"/mcp\",\"content_type\":\"application/json\"}}}}\n",
            id = i + 1
        ));
        seq += 1;
        lines.push_str(&format!(
            "{{\"seq\":{seq},\"ts_ms\":1,\"dir\":\"s2c\",\"latency_ms\":1,\"msg\":{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"n\":{i}}}}},\"redacted\":false,\"http\":{{\"path\":\"/mcp\",\"status\":200,\"content_type\":\"application/json\"}}}}\n",
            id = i + 1
        ));
    }
    fs::write(path, lines).unwrap();
}

#[test]
fn e2e_replay_http_concurrent_clients_and_sub_5ms_latency() {
    let dir = test_root("concurrent_latency");
    let cassette = dir.join("concurrent.jsonl");
    // 40 for concurrency + 50 for latency benchmark = 90 steps.
    write_repeat_cassette(&cassette, 90);

    let (_guard, addr) = spawn_and_wait_listen(&[
        "replay-http",
        "--cassette",
        cassette.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--mode",
        "exact",
    ]);

    // 1. Concurrent clients: 8 threads x 5 unique requests = 40 concurrent RPCs.
    let mut handles = Vec::new();
    for t in 0..8usize {
        let addr = addr.clone();
        handles.push(thread::spawn(move || {
            for k in 0..5usize {
                let n = t * 5 + k;
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"echo","arguments":{{"n":{n}}}}}}}"#,
                    1000 + n
                );
                let resp = send_http(
                    &addr,
                    "POST",
                    "/mcp",
                    &[("Content-Type", "application/json")],
                    body.as_bytes(),
                    false,
                );
                assert_eq!(resp.status, 200);
                let v: Value = serde_json::from_slice(&resp.body).unwrap();
                assert_eq!(v["id"], 1000 + n);
                assert_eq!(v["result"]["n"], n);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // 2. Measure real loopback keep-alive latency over 50 sequential RPCs.
    let stream = TcpStream::connect(&addr).unwrap();
    stream.set_nodelay(true).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut latencies_us = Vec::with_capacity(50);

    for i in 40..90usize {
        let payload = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"echo","arguments":{{"n":{i}}}}}}}"#,
            2000 + i
        );
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let t0 = Instant::now();
        writer.write_all(req.as_bytes()).unwrap();
        writer.flush().unwrap();
        let head = read_http_response_head(&mut reader).unwrap();
        let framing = parse_framing(&head.headers, false).unwrap();
        let body = read_body_bytes(&mut reader, framing, MAX_BODY_BYTES).unwrap();
        let dt_us = t0.elapsed().as_micros() as u64;
        latencies_us.push(dt_us);

        assert_eq!(head.status, 200);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["result"]["n"], i);
    }

    latencies_us.sort_unstable();
    let p50_ms = latencies_us[latencies_us.len() / 2] as f64 / 1000.0;
    let p95_ms = latencies_us[(latencies_us.len() * 95) / 100] as f64 / 1000.0;
    eprintln!("replay-http loopback latency (50 RPCs): p50={p50_ms:.3}ms, p95={p95_ms:.3}ms");
    assert!(p50_ms < 5.0, "expected p50 < 5ms, got {p50_ms:.3}ms");
    assert!(p95_ms < 5.0, "expected p95 < 5ms, got {p95_ms:.3}ms");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_replay_http_mode_method_and_faults() {
    let dir = test_root("method_faults");
    let cassette = dir.join("faults.jsonl");
    let lines = [
        json!({"seq":1,"ts_ms":0,"dir":"c2s","latency_ms":null,"msg":{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"q":"old"}}},"redacted":false}),
        json!({"seq":2,"ts_ms":1,"dir":"s2c","latency_ms":1,"msg":{"jsonrpc":"2.0","id":1,"result":{"ok":true}},"redacted":false}),
        json!({"seq":3,"ts_ms":2,"dir":"c2s","latency_ms":null,"msg":{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fail_tool","arguments":{}}},"redacted":false}),
        json!({"seq":4,"ts_ms":3,"dir":"s2c","latency_ms":1,"msg":{"jsonrpc":"2.0","id":2,"result":{"ok":true}},"redacted":false}),
        json!({"seq":5,"ts_ms":4,"dir":"c2s","latency_ms":null,"msg":{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}},"redacted":false}),
        json!({"seq":6,"ts_ms":5,"dir":"s2c","latency_ms":1,"msg":{"jsonrpc":"2.0","id":3,"result":{"tools":[]}},"redacted":false}),
        json!({"seq":7,"ts_ms":6,"dir":"c2s","latency_ms":null,"msg":{"jsonrpc":"2.0","id":4,"method":"ping","params":{}},"redacted":false}),
        json!({"seq":8,"ts_ms":7,"dir":"s2c","latency_ms":1,"msg":{"jsonrpc":"2.0","id":4,"result":{}},"redacted":false}),
    ]
    .iter()
    .map(Value::to_string)
    .collect::<Vec<_>>()
    .join("\n")
        + "\n";
    fs::write(&cassette, lines).unwrap();

    let (_guard, addr) = spawn_and_wait_listen(&[
        "replay-http",
        "--cassette",
        cassette.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--mode",
        "method",
        "--fault-latency-ms",
        "15",
        "--fault-error",
        "fail_tool:-32099:rate limited",
        "--fault-corrupt",
        "tools/list",
        "--fault-drop",
        "ping",
    ]);

    // 1. --mode method matches `search` even with changed args, and applies 15ms latency fault.
    let t0 = Instant::now();
    let r1 = send_http(
        &addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"search","arguments":{"q":"brand-new-query"}}}"#,
        false,
    );
    assert!(t0.elapsed() >= Duration::from_millis(12));
    assert_eq!(r1.status, 200);
    let v1: Value = serde_json::from_slice(&r1.body).unwrap();
    assert_eq!(v1["id"], 10);
    assert_eq!(v1["result"]["ok"], true);

    // 2. --fault-error injects JSON-RPC -32099 error.
    let r2 = send_http(
        &addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"fail_tool","arguments":{}}}"#,
        false,
    );
    assert_eq!(r2.status, 200);
    let v2: Value = serde_json::from_slice(&r2.body).unwrap();
    assert_eq!(v2["error"]["code"], -32099);
    assert_eq!(v2["error"]["message"], "rate limited");

    // 3. --fault-corrupt returns malformed truncated JSON.
    let r3 = send_http(
        &addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{}}"#,
        false,
    );
    assert_eq!(r3.status, 200);
    assert!(serde_json::from_slice::<Value>(&r3.body).is_err());

    // 4. --fault-drop closes connection without any response bytes.
    let mut drop_stream = TcpStream::connect(&addr).unwrap();
    drop_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let drop_body = br#"{"jsonrpc":"2.0","id":13,"method":"ping","params":{}}"#;
    let drop_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        drop_body.len()
    );
    drop_stream.write_all(drop_req.as_bytes()).unwrap();
    drop_stream.write_all(drop_body).unwrap();
    drop_stream.flush().unwrap();
    let mut got = Vec::new();
    let _ = drop_stream.read_to_end(&mut got);
    assert!(got.is_empty(), "expected dropped connection, got {:?}", got);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_http_rejects_smuggling_and_malformed_framing() {
    let dir = test_root("smuggling");
    let cassette = dir.join("empty.jsonl");
    fs::write(&cassette, "").unwrap();

    let (_guard, addr) = spawn_and_wait_listen(&[
        "replay-http",
        "--cassette",
        cassette.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
    ]);

    let cases = [
        // CL + TE ambiguity
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        // Conflicting duplicate Content-Length
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
        // Invalid header name with space before colon
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nBad Header : value\r\nContent-Length: 0\r\n\r\n",
    ];

    for raw in cases {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut reader = BufReader::new(s);
        let head = read_http_response_head(&mut reader).expect("must return 400");
        assert_eq!(head.status, 400, "expected 400 for smuggled request: {raw}");
    }

    // Also sanity-check ChunkedReader handles multi-chunk decoding cleanly.
    let chunked_wire = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut cr = ChunkedReader::new(BufReader::new(&chunked_wire[..]), 1024);
    let mut decoded = String::new();
    cr.read_to_string(&mut decoded).unwrap();
    assert_eq!(decoded, "hello world");

    let _ = fs::remove_dir_all(&dir);
}
