use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::cassette::{id_key, rpc_id, rpc_method, write_frame, Direction, Frame, HttpMeta};
use crate::error::VcrError;
use crate::http_proto::{
    header_value, headers_to_map, is_event_stream, is_hop_by_hop_header, json_error_body,
    parse_framing, read_body_bytes, read_http_request, read_http_response_head,
    read_next_sse_event, response_has_no_body, should_keep_alive, write_chunk, write_final_chunk,
    write_http_request, write_http_response, write_http_response_head, ActiveConnGuard,
    BodyFraming, ChunkedReader, UpstreamUrl, MAX_BODY_BYTES,
};
use crate::record::create_private_file;
use crate::redact::Redactor;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_INTERIM_RESPONSES: usize = 8;

pub struct RecordHttpConfig {
    pub upstream: String,
    pub listen: String,
    pub output: PathBuf,
    pub redact: bool,
    pub redact_patterns: Vec<String>,
}

struct HttpRecorderState {
    seq: u64,
    start: Instant,
    pending: HashMap<String, Instant>,
    writer: BufWriter<File>,
    redactor: Option<Redactor>,
}

impl HttpRecorderState {
    fn record_frame(
        &mut self,
        dir: Direction,
        mut msg: Value,
        mut http: HttpMeta,
        fallback_latency_ms: Option<u64>,
    ) -> Result<(), VcrError> {
        let now = Instant::now();
        let ts_ms = now.saturating_duration_since(self.start).as_millis() as u64;

        let latency_ms = match dir {
            Direction::C2s => {
                self.track_c2s_pending(&msg, now);
                None
            }
            Direction::S2c => self.take_s2c_latency(&msg, now).or(fallback_latency_ms),
        };

        let redacted = if let Some(redactor) = &self.redactor {
            let mut hits = redactor.redact_value(&mut msg);
            hits += redactor.redact_http_meta(&mut http);
            if redactor.contains_secret_in_value(&msg)
                || redactor.contains_secret_in_http_meta(&http)
            {
                msg = json!({ "_redacted_frame": "[REDACTED:fail_closed]" });
                http.headers.clear();
                http.path = Some("[REDACTED:fail_closed]".to_string());
                http.session_id = None;
                http.content_type = None;
                http.sse_event = None;
                http.sse_id = None;
                true
            } else {
                hits > 0
            }
        } else {
            false
        };

        self.seq += 1;
        let frame = Frame {
            seq: self.seq,
            ts_ms,
            dir,
            latency_ms,
            msg,
            redacted,
            http: Some(http),
        };
        write_frame(&mut self.writer, &frame)?;
        self.writer.flush()?;
        Ok(())
    }

    fn track_c2s_pending(&mut self, msg: &Value, now: Instant) {
        match msg {
            Value::Array(items) => {
                for item in items {
                    if let (Some(id), Some(_)) = (rpc_id(item), rpc_method(item)) {
                        self.pending.insert(id_key(id), now);
                    }
                }
            }
            other => {
                if let (Some(id), Some(_)) = (rpc_id(other), rpc_method(other)) {
                    self.pending.insert(id_key(id), now);
                }
            }
        }
    }

    fn take_s2c_latency(&mut self, msg: &Value, now: Instant) -> Option<u64> {
        match msg {
            Value::Array(items) => items.iter().find_map(|item| {
                if rpc_method(item).is_none() {
                    rpc_id(item)
                        .and_then(|id| self.pending.remove(&id_key(id)))
                        .map(|sent| now.saturating_duration_since(sent).as_millis() as u64)
                } else {
                    None
                }
            }),
            other => {
                if rpc_method(other).is_none() {
                    rpc_id(other)
                        .and_then(|id| self.pending.remove(&id_key(id)))
                        .map(|sent| now.saturating_duration_since(sent).as_millis() as u64)
                } else {
                    None
                }
            }
        }
    }
}

pub fn run(cfg: &RecordHttpConfig) -> Result<(), VcrError> {
    let upstream = Arc::new(UpstreamUrl::parse(&cfg.upstream)?);
    let redactor = cfg
        .redact
        .then(|| Redactor::new(&cfg.redact_patterns))
        .transpose()?;

    let listener = TcpListener::bind(&cfg.listen)?;
    let local_addr = listener.local_addr()?;
    let file = create_private_file(&cfg.output)?;

    let state = Arc::new(Mutex::new(HttpRecorderState {
        seq: 0,
        start: Instant::now(),
        pending: HashMap::new(),
        writer: BufWriter::new(file),
        redactor,
    }));

    if !local_addr.ip().is_loopback() {
        eprintln!(
            "agentvcr warning: binding record-http on non-loopback address {local_addr}; traffic is unencrypted HTTP"
        );
    }
    eprintln!(
        "agentvcr record-http listening on http://{local_addr} -> http://{}{}",
        upstream.host_header(),
        upstream.base_path
    );

    let active_conns = Arc::new(AtomicUsize::new(0));

    for incoming in listener.incoming() {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("agentvcr record-http accept error: {e}");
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
        let upstream = Arc::clone(&upstream);
        if let Err(e) = thread::Builder::new().spawn(move || {
            let _guard = conn_guard;
            if let Err(err) = handle_client(stream, &upstream, &state) {
                eprintln!("agentvcr record-http connection error: {err}");
            }
        }) {
            eprintln!("agentvcr record-http thread spawn error: {e}");
        }
    }
    Ok(())
}

fn handle_client(
    stream: TcpStream,
    upstream: &UpstreamUrl,
    state: &Arc<Mutex<HttpRecorderState>>,
) -> Result<(), VcrError> {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let write_stream = stream.try_clone()?;
    let mut client_reader = BufReader::new(stream);
    let mut client_writer = BufWriter::new(write_stream);

    loop {
        let req = match read_http_request(&mut client_reader) {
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
                    &mut client_writer,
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
        let req_start = Instant::now();

        // Record C2S frame(s) with scrubbed headers/body.
        let c2s_meta = HttpMeta {
            method: Some(req.method.clone()),
            path: Some(req.target.clone()),
            status: None,
            content_type: header_value(&req.headers, "content-type").map(str::to_string),
            session_id: header_value(&req.headers, "mcp-session-id").map(str::to_string),
            sse: false,
            sse_event: None,
            sse_id: None,
            headers: headers_to_map(&req.headers),
        };
        let c2s_msg = if req.body.is_empty() {
            json!({ "_http": req.method })
        } else {
            parse_json_or_raw(&req.body)
        };
        state
            .lock()
            .expect("http recorder mutex poisoned")
            .record_frame(Direction::C2s, c2s_msg, c2s_meta, None)?;

        // Forward unmodified request (including real auth headers) to upstream.
        let up_stream = match connect_upstream_timeout(upstream, IO_TIMEOUT) {
            Ok(s) => s,
            Err(e) => {
                let body = json_error_body(&format!("upstream connect failed: {e}"));
                let conn_hdr = if keep_alive { "keep-alive" } else { "close" };
                let _ = write_http_response(
                    &mut client_writer,
                    502,
                    &[
                        ("Content-Type".into(), "application/json".into()),
                        ("Connection".into(), conn_hdr.into()),
                    ],
                    &body,
                );
                if !keep_alive {
                    break;
                }
                continue;
            }
        };
        let _ = up_stream.set_nodelay(true);
        let _ = up_stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = up_stream.set_write_timeout(Some(IO_TIMEOUT));

        let mut up_writer = BufWriter::new(up_stream.try_clone()?);
        let mut up_reader = BufReader::new(up_stream);

        let mut up_headers = Vec::with_capacity(req.headers.len() + 2);
        up_headers.push(("Host".into(), upstream.host_header()));
        up_headers.push(("Connection".into(), "close".into()));
        for (k, v) in &req.headers {
            if !is_hop_by_hop_header(k) && !k.eq_ignore_ascii_case("host") {
                up_headers.push((k.clone(), v.clone()));
            }
        }
        let target = upstream.resolve_target(&req.target);
        if let Err(e) =
            write_http_request(&mut up_writer, &req.method, &target, &up_headers, &req.body)
        {
            let body = json_error_body(&format!("upstream write failed: {e}"));
            let _ = write_http_response(
                &mut client_writer,
                502,
                &[
                    ("Content-Type".into(), "application/json".into()),
                    ("Connection".into(), "close".into()),
                ],
                &body,
            );
            break;
        }

        let resp_head = match read_final_response_head(&mut up_reader) {
            Ok(h) => h,
            Err(e) => {
                let body = json_error_body(&format!("upstream response error: {e}"));
                let _ = write_http_response(
                    &mut client_writer,
                    502,
                    &[
                        ("Content-Type".into(), "application/json".into()),
                        ("Connection".into(), "close".into()),
                    ],
                    &body,
                );
                break;
            }
        };

        let no_body = response_has_no_body(&req.method, resp_head.status);
        let framing = match parse_framing(&resp_head.headers, !no_body) {
            Ok(f) => f,
            Err(e) => {
                let body = json_error_body(&format!("upstream framing error: {e}"));
                let _ = write_http_response(
                    &mut client_writer,
                    502,
                    &[
                        ("Content-Type".into(), "application/json".into()),
                        ("Connection".into(), "close".into()),
                    ],
                    &body,
                );
                break;
            }
        };

        let resp_content_type =
            header_value(&resp_head.headers, "content-type").map(str::to_string);
        let resp_session_id =
            header_value(&resp_head.headers, "mcp-session-id").map(str::to_string);
        let resp_headers_map = headers_to_map(&resp_head.headers);

        if !no_body && is_event_stream(&resp_head.headers) {
            // Allow long-lived SSE streams without premature 30s timeout.
            let _ = up_reader.get_ref().set_read_timeout(None);

            let mut down_headers = Vec::new();
            for (k, v) in &resp_head.headers {
                if !is_hop_by_hop_header(k) {
                    down_headers.push((k.clone(), v.clone()));
                }
            }
            down_headers.push(("Transfer-Encoding".into(), "chunked".into()));
            down_headers.push((
                "Connection".into(),
                if keep_alive { "keep-alive" } else { "close" }.into(),
            ));
            write_http_response_head(&mut client_writer, resp_head.status, &down_headers)?;

            match framing {
                BodyFraming::Chunked => {
                    let mut sse_buf =
                        BufReader::new(ChunkedReader::new(&mut up_reader, usize::MAX));
                    stream_sse_events(
                        &mut sse_buf,
                        &mut client_writer,
                        state,
                        &req.target,
                        resp_head.status,
                        resp_content_type.as_deref(),
                        resp_session_id.as_deref(),
                        &resp_headers_map,
                        req_start,
                    )?;
                }
                BodyFraming::ContentLength(len) => {
                    let mut sse_buf = BufReader::new((&mut up_reader).take(len as u64));
                    stream_sse_events(
                        &mut sse_buf,
                        &mut client_writer,
                        state,
                        &req.target,
                        resp_head.status,
                        resp_content_type.as_deref(),
                        resp_session_id.as_deref(),
                        &resp_headers_map,
                        req_start,
                    )?;
                }
                BodyFraming::UntilEof => {
                    stream_sse_events(
                        &mut up_reader,
                        &mut client_writer,
                        state,
                        &req.target,
                        resp_head.status,
                        resp_content_type.as_deref(),
                        resp_session_id.as_deref(),
                        &resp_headers_map,
                        req_start,
                    )?;
                }
                BodyFraming::None => {}
            }
            write_final_chunk(&mut client_writer)?;
        } else {
            let resp_body = if no_body {
                Vec::new()
            } else {
                read_body_bytes(&mut up_reader, framing, MAX_BODY_BYTES)?
            };
            let elapsed_ms = req_start.elapsed().as_millis() as u64;

            let s2c_meta = HttpMeta {
                method: None,
                path: Some(req.target.clone()),
                status: Some(resp_head.status),
                content_type: resp_content_type,
                session_id: resp_session_id,
                sse: false,
                sse_event: None,
                sse_id: None,
                headers: resp_headers_map,
            };
            let s2c_msg = if resp_body.is_empty() {
                json!({ "_http_status": resp_head.status })
            } else {
                parse_json_or_raw(&resp_body)
            };
            state
                .lock()
                .expect("http recorder mutex poisoned")
                .record_frame(Direction::S2c, s2c_msg, s2c_meta, Some(elapsed_ms))?;

            let mut down_headers = Vec::new();
            for (k, v) in &resp_head.headers {
                if !is_hop_by_hop_header(k) {
                    down_headers.push((k.clone(), v.clone()));
                }
            }
            down_headers.push((
                "Connection".into(),
                if keep_alive { "keep-alive" } else { "close" }.into(),
            ));
            write_http_response(
                &mut client_writer,
                resp_head.status,
                &down_headers,
                &resp_body,
            )?;
        }

        if !keep_alive {
            break;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn stream_sse_events<R: std::io::BufRead, W: std::io::Write>(
    sse_reader: &mut R,
    client_writer: &mut W,
    state: &Arc<Mutex<HttpRecorderState>>,
    req_path: &str,
    status: u16,
    content_type: Option<&str>,
    session_id: Option<&str>,
    resp_headers_map: &std::collections::BTreeMap<String, String>,
    req_start: Instant,
) -> Result<(), VcrError> {
    let mut first = true;
    while let Some(ev) = read_next_sse_event(sse_reader)? {
        write_chunk(client_writer, &ev.raw)?;

        let msg = parse_json_or_raw(ev.data.as_bytes());
        let elapsed_ms = req_start.elapsed().as_millis() as u64;
        let meta = HttpMeta {
            method: None,
            path: Some(req_path.to_string()),
            status: Some(status),
            content_type: content_type.map(str::to_string),
            session_id: session_id.map(str::to_string),
            sse: true,
            sse_event: ev.event,
            sse_id: ev.id,
            headers: if first {
                resp_headers_map.clone()
            } else {
                Default::default()
            },
        };
        first = false;
        let fallback_lat = if rpc_method(&msg).is_none() && rpc_id(&msg).is_some() {
            Some(elapsed_ms)
        } else {
            None
        };
        state
            .lock()
            .expect("http recorder mutex poisoned")
            .record_frame(Direction::S2c, msg, meta, fallback_lat)?;
    }
    Ok(())
}

fn connect_upstream_timeout(
    upstream: &UpstreamUrl,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let mut last_err = None;
    let addrs = upstream.connect_addr().to_socket_addrs()?;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "upstream hostname resolved to no addresses",
        )
    }))
}

fn read_final_response_head<R: std::io::BufRead>(
    reader: &mut R,
) -> Result<crate::http_proto::HttpResponseHead, VcrError> {
    for _ in 0..=MAX_INTERIM_RESPONSES {
        let head = read_http_response_head(reader)?;
        if !(100..200).contains(&head.status) {
            return Ok(head);
        }
    }
    Err(VcrError::Http(format!(
        "upstream sent more than {MAX_INTERIM_RESPONSES} interim 1xx responses"
    )))
}

fn parse_json_or_raw(bytes: &[u8]) -> Value {
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() {
        return json!({ "_raw": "" });
    }
    serde_json::from_slice::<Value>(trimmed)
        .unwrap_or_else(|_| json!({ "_raw": String::from_utf8_lossy(trimmed).into_owned() }))
}
