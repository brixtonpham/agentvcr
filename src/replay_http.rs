use std::cell::OnceCell;
use std::io::{BufReader, BufWriter};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::cassette::{
    normalized_params, read_cassette, rpc_id, rpc_method, tool_name, Direction, HttpMeta,
};
use crate::error::VcrError;
use crate::fault::{FaultAction, FaultConfig};
use crate::http_proto::{
    accepts_event_stream, accepts_json, format_sse_event, header_value, json_error_body,
    read_http_request, should_keep_alive, write_http_response, ActiveConnGuard,
};
use crate::replay::{ReplayMode, ReplayTape, SessionLogger};

const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub struct ReplayHttpConfig {
    pub cassette: PathBuf,
    pub listen: String,
    pub mode: ReplayMode,
    pub faults: FaultConfig,
    pub log: Option<PathBuf>,
    pub redact_log: bool,
}

struct ReplayHttpState {
    tape: ReplayTape,
    mode: ReplayMode,
    default_session_id: String,
    logger: Option<SessionLogger>,
}

enum HttpRpcOutcome {
    NotificationOnly,
    Drop,
    Corrupt(String),
    Reply {
        notifications: Vec<Value>,
        response: Value,
        sse: bool,
        session_id: Option<String>,
        status: u16,
    },
}

pub fn run(cfg: &ReplayHttpConfig) -> Result<(), VcrError> {
    let frames = read_cassette(&cfg.cassette)?;
    let default_session_id = frames
        .iter()
        .find_map(|f| f.http.as_ref().and_then(|h| h.session_id.clone()))
        .unwrap_or_else(|| "agentvcr-session-1".to_string());
    let tape = ReplayTape::from_frames(&frames);
    let logger = cfg
        .log
        .as_deref()
        .map(|p| SessionLogger::open(p, cfg.redact_log))
        .transpose()?;

    let listener = TcpListener::bind(&cfg.listen)?;
    let local_addr = listener.local_addr()?;

    let state = Arc::new(Mutex::new(ReplayHttpState {
        tape,
        mode: cfg.mode,
        default_session_id,
        logger,
    }));
    let faults = Arc::new(cfg.faults.clone());

    if !local_addr.ip().is_loopback() {
        eprintln!(
            "agentvcr warning: binding replay-http on non-loopback address {local_addr}; traffic is unencrypted HTTP"
        );
    }
    eprintln!("agentvcr replay-http listening on http://{local_addr}");

    let active_conns = Arc::new(AtomicUsize::new(0));

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("agentvcr replay-http accept error: {e}");
                continue;
            }
        };
        let Some(conn_guard) = ActiveConnGuard::try_acquire(&active_conns) else {
            let body = json_error_body("too many concurrent connections");
            let _ = write_http_response(
                &mut stream,
                503,
                &[
                    ("Content-Type".into(), "application/json".into()),
                    ("Connection".into(), "close".into()),
                ],
                &body,
            );
            continue;
        };
        let state = Arc::clone(&state);
        let faults = Arc::clone(&faults);
        if let Err(e) = thread::Builder::new().spawn(move || {
            let _guard = conn_guard;
            if let Err(err) = handle_connection(stream, &state, &faults) {
                eprintln!("agentvcr replay-http connection error: {err}");
            }
        }) {
            eprintln!("agentvcr replay-http thread spawn error: {e}");
        }
    }
    Ok(())
}

fn handle_connection(
    stream: TcpStream,
    state: &Arc<Mutex<ReplayHttpState>>,
    faults: &FaultConfig,
) -> Result<(), VcrError> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let write_stream = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut writer = BufWriter::new(write_stream);

    // Fault config without sleep for running inside the mutex lock.
    let instant_faults = FaultConfig {
        latency_ms: None,
        errors: faults.errors.clone(),
        drops: faults.drops.clone(),
        corrupts: faults.corrupts.clone(),
    };

    loop {
        let req = match read_http_request(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(VcrError::Http(msg)) => {
                let status = if msg.contains("exceeds maximum") {
                    413
                } else {
                    400
                };
                let body = json_error_body(&msg);
                let _ = write_http_response(
                    &mut writer,
                    status,
                    &[
                        ("Content-Type".into(), "application/json".into()),
                        ("Connection".into(), "close".into()),
                    ],
                    &body,
                );
                break;
            }
            Err(VcrError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            Err(e) => return Err(e),
        };

        let keep_alive = should_keep_alive(&req.version, &req.headers);
        let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
        let req_session_id = header_value(&req.headers, "mcp-session-id").map(str::to_string);

        match req.method.as_str() {
            "DELETE" => {
                let mut hdrs = vec![("Connection".into(), conn_hdr.into())];
                if let Some(sid) = req_session_id {
                    hdrs.push(("Mcp-Session-Id".into(), sid));
                }
                write_http_response(&mut writer, 200, &hdrs, b"")?;
            }
            "GET" => {
                if accepts_event_stream(&req.headers) {
                    let (leading, sid) = {
                        let st = state.lock().expect("replay-http mutex poisoned");
                        (
                            st.tape.leading_notifications.clone(),
                            req_session_id.unwrap_or_else(|| st.default_session_id.clone()),
                        )
                    };
                    let mut body = Vec::new();
                    for notif in &leading {
                        let data = serde_json::to_string(notif)?;
                        body.extend_from_slice(&format_sse_event(Some("message"), None, &data));
                    }
                    let hdrs = vec![
                        ("Content-Type".into(), "text/event-stream".into()),
                        ("Cache-Control".into(), "no-cache".into()),
                        ("Mcp-Session-Id".into(), sid),
                        ("Connection".into(), conn_hdr.into()),
                    ];
                    write_http_response(&mut writer, 200, &hdrs, &body)?;
                } else {
                    write_http_response(
                        &mut writer,
                        405,
                        &[
                            ("Allow".into(), "POST, GET, DELETE".into()),
                            ("Connection".into(), conn_hdr.into()),
                        ],
                        b"Method Not Allowed",
                    )?;
                }
            }
            "POST" => {
                let req_start = Instant::now();
                let msg: Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = json!({
                            "jsonrpc": "2.0",
                            "id": null,
                            "error": { "code": -32700, "message": format!("parse error: {e}") }
                        });
                        let body = serde_json::to_vec(&err)?;
                        write_http_response(
                            &mut writer,
                            400,
                            &[
                                ("Content-Type".into(), "application/json".into()),
                                ("Connection".into(), conn_hdr.into()),
                            ],
                            &body,
                        )?;
                        if !keep_alive {
                            break;
                        }
                        continue;
                    }
                };

                // Apply global latency fault outside the lock so concurrent clients aren't blocked.
                if let Some(ms) = faults.latency_ms {
                    if ms > 0 {
                        thread::sleep(Duration::from_millis(ms));
                    }
                }

                let outcome = evaluate_http_post(
                    state,
                    &instant_faults,
                    &msg,
                    &req.target,
                    req_session_id.as_deref(),
                )?;

                let elapsed_ms = req_start.elapsed().as_millis() as u64;

                match outcome {
                    HttpRpcOutcome::Drop => {
                        // Simulate abrupt connection drop without sending response bytes.
                        break;
                    }
                    HttpRpcOutcome::NotificationOnly => {
                        let mut hdrs = vec![("Connection".into(), conn_hdr.into())];
                        if let Some(sid) = req_session_id {
                            hdrs.push(("Mcp-Session-Id".into(), sid));
                        }
                        write_http_response(&mut writer, 202, &hdrs, b"")?;
                    }
                    HttpRpcOutcome::Corrupt(bad) => {
                        log_s2c_if_enabled(
                            state,
                            json!({ "_raw": bad }),
                            Some(elapsed_ms),
                            Some(HttpMeta {
                                path: Some(req.target.clone()),
                                status: Some(200),
                                content_type: Some("application/json".into()),
                                ..Default::default()
                            }),
                        )?;
                        write_http_response(
                            &mut writer,
                            200,
                            &[
                                ("Content-Type".into(), "application/json".into()),
                                ("Connection".into(), conn_hdr.into()),
                            ],
                            bad.as_bytes(),
                        )?;
                    }
                    HttpRpcOutcome::Reply {
                        notifications,
                        response,
                        sse,
                        session_id,
                        status,
                    } => {
                        let want_sse = sse
                            || (!notifications.is_empty() && accepts_event_stream(&req.headers))
                            || (accepts_event_stream(&req.headers) && !accepts_json(&req.headers));
                        let sid = session_id.or(req_session_id);

                        if want_sse {
                            let mut body = Vec::new();
                            for notif in &notifications {
                                let data = serde_json::to_string(notif)?;
                                body.extend_from_slice(&format_sse_event(
                                    Some("message"),
                                    None,
                                    &data,
                                ));
                                log_s2c_if_enabled(
                                    state,
                                    notif.clone(),
                                    None,
                                    Some(HttpMeta {
                                        path: Some(req.target.clone()),
                                        status: Some(status),
                                        content_type: Some("text/event-stream".into()),
                                        session_id: sid.clone(),
                                        sse: true,
                                        sse_event: Some("message".into()),
                                        ..Default::default()
                                    }),
                                )?;
                            }
                            let resp_str = serde_json::to_string(&response)?;
                            body.extend_from_slice(&format_sse_event(
                                Some("message"),
                                None,
                                &resp_str,
                            ));
                            log_s2c_if_enabled(
                                state,
                                response,
                                Some(elapsed_ms),
                                Some(HttpMeta {
                                    path: Some(req.target.clone()),
                                    status: Some(status),
                                    content_type: Some("text/event-stream".into()),
                                    session_id: sid.clone(),
                                    sse: true,
                                    sse_event: Some("message".into()),
                                    ..Default::default()
                                }),
                            )?;

                            let mut hdrs = vec![
                                ("Content-Type".into(), "text/event-stream".into()),
                                ("Cache-Control".into(), "no-cache".into()),
                                ("Connection".into(), conn_hdr.into()),
                            ];
                            if let Some(s) = sid {
                                hdrs.push(("Mcp-Session-Id".into(), s));
                            }
                            write_http_response(&mut writer, status, &hdrs, &body)?;
                        } else {
                            let body = serde_json::to_vec(&response)?;
                            log_s2c_if_enabled(
                                state,
                                response,
                                Some(elapsed_ms),
                                Some(HttpMeta {
                                    path: Some(req.target.clone()),
                                    status: Some(status),
                                    content_type: Some("application/json".into()),
                                    session_id: sid.clone(),
                                    ..Default::default()
                                }),
                            )?;
                            let mut hdrs = vec![
                                ("Content-Type".into(), "application/json".into()),
                                ("Connection".into(), conn_hdr.into()),
                            ];
                            if let Some(s) = sid {
                                hdrs.push(("Mcp-Session-Id".into(), s));
                            }
                            write_http_response(&mut writer, status, &hdrs, &body)?;
                        }
                    }
                }
            }
            _ => {
                write_http_response(
                    &mut writer,
                    405,
                    &[
                        ("Allow".into(), "POST, GET, DELETE".into()),
                        ("Connection".into(), conn_hdr.into()),
                    ],
                    b"Method Not Allowed",
                )?;
            }
        }

        if !keep_alive {
            break;
        }
    }
    Ok(())
}

fn log_s2c_if_enabled(
    state: &Arc<Mutex<ReplayHttpState>>,
    msg: Value,
    latency_ms: Option<u64>,
    http: Option<HttpMeta>,
) -> Result<(), VcrError> {
    let mut st = state.lock().expect("replay-http mutex poisoned");
    if let Some(logger) = st.logger.as_mut() {
        logger.log_with_http(Direction::S2c, msg, latency_ms, http)?;
    }
    Ok(())
}

fn evaluate_http_post(
    state: &Arc<Mutex<ReplayHttpState>>,
    faults: &FaultConfig,
    msg: &Value,
    path: &str,
    req_session_id: Option<&str>,
) -> Result<HttpRpcOutcome, VcrError> {
    let mut st = state.lock().expect("replay-http mutex poisoned");
    if let Some(logger) = st.logger.as_mut() {
        logger.log_with_http(
            Direction::C2s,
            msg.clone(),
            None,
            Some(HttpMeta {
                method: Some("POST".into()),
                path: Some(path.to_string()),
                content_type: Some("application/json".into()),
                session_id: req_session_id.map(str::to_string),
                ..Default::default()
            }),
        )?;
    }

    let param_redactor = OnceCell::new();
    match msg {
        Value::Array(items) => {
            if items.is_empty() {
                return Ok(HttpRpcOutcome::Reply {
                    notifications: Vec::new(),
                    response: invalid_request(Value::Null, "empty batch"),
                    sse: false,
                    session_id: None,
                    status: 200,
                });
            }
            let mut all_notifs = Vec::new();
            let mut responses = Vec::new();
            let mut any_sse = false;
            let mut session_id = None;
            for item in items {
                match eval_single_http(item, &mut st, faults, &param_redactor)? {
                    HttpRpcOutcome::NotificationOnly => {}
                    HttpRpcOutcome::Drop => return Ok(HttpRpcOutcome::Drop),
                    HttpRpcOutcome::Corrupt(bad) => return Ok(HttpRpcOutcome::Corrupt(bad)),
                    HttpRpcOutcome::Reply {
                        mut notifications,
                        response,
                        sse,
                        session_id: sid,
                        ..
                    } => {
                        all_notifs.append(&mut notifications);
                        responses.push(response);
                        any_sse |= sse;
                        if session_id.is_none() {
                            session_id = sid;
                        }
                    }
                }
            }
            if responses.is_empty() {
                Ok(HttpRpcOutcome::NotificationOnly)
            } else {
                Ok(HttpRpcOutcome::Reply {
                    notifications: all_notifs,
                    response: Value::Array(responses),
                    sse: any_sse,
                    session_id,
                    status: 200,
                })
            }
        }
        other => eval_single_http(other, &mut st, faults, &param_redactor),
    }
}

fn eval_single_http(
    msg: &Value,
    st: &mut ReplayHttpState,
    faults: &FaultConfig,
    param_redactor: &OnceCell<crate::redact::Redactor>,
) -> Result<HttpRpcOutcome, VcrError> {
    if !msg.is_object() {
        return Ok(HttpRpcOutcome::Reply {
            notifications: Vec::new(),
            response: invalid_request(Value::Null, "request must be a JSON object"),
            sse: false,
            session_id: None,
            status: 200,
        });
    }
    let Some(req_id) = rpc_id(msg).cloned() else {
        return Ok(HttpRpcOutcome::NotificationOnly);
    };
    let Some(method) = rpc_method(msg) else {
        return Ok(HttpRpcOutcome::Reply {
            notifications: Vec::new(),
            response: invalid_request(req_id, "missing JSON-RPC method"),
            sse: false,
            session_id: None,
            status: 200,
        });
    };
    let tool = tool_name(msg).map(str::to_string);
    let params = normalized_params(msg);

    match faults.evaluate(method, tool.as_deref(), &req_id) {
        FaultAction::Drop => return Ok(HttpRpcOutcome::Drop),
        FaultAction::Corrupt(bad) => return Ok(HttpRpcOutcome::Corrupt(bad)),
        FaultAction::Error(err_resp) => {
            return Ok(HttpRpcOutcome::Reply {
                notifications: Vec::new(),
                response: err_resp,
                sse: false,
                session_id: None,
                status: 200,
            });
        }
        FaultAction::None => {}
    }

    let target = tool
        .as_deref()
        .map_or_else(|| method.to_string(), |t| format!("{method}:{t}"));
    let mode = st.mode;
    let default_sid = st.default_session_id.clone();

    if let Some(step) =
        st.tape
            .match_step(mode, method, tool.as_deref(), &params, param_redactor)?
    {
        let sid = step
            .session_id
            .clone()
            .or_else(|| (method == "initialize").then_some(default_sid));
        let status = step.http_status.unwrap_or(200);
        if let Some(mut resp) = step.response.clone() {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("id".to_string(), req_id);
            }
            return Ok(HttpRpcOutcome::Reply {
                notifications: step.notifications.clone(),
                response: resp,
                sse: step.sse,
                session_id: sid,
                status,
            });
        }
        return Ok(HttpRpcOutcome::Reply {
            notifications: step.notifications.clone(),
            response: cassette_miss(
                req_id,
                &format!("agentvcr cassette miss: recorded step for '{target}' has no response"),
            ),
            sse: step.sse,
            session_id: sid,
            status: 200,
        });
    }

    Ok(HttpRpcOutcome::Reply {
        notifications: Vec::new(),
        response: cassette_miss(
            req_id,
            &format!("agentvcr cassette miss: no matching entry for '{target}'"),
        ),
        sse: false,
        session_id: None,
        status: 200,
    })
}

fn invalid_request(id: Value, detail: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":format!("invalid request: {detail}")}})
}

fn cassette_miss(id: Value, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32004,"message":message}})
}
