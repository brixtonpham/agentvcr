use std::cell::OnceCell;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use clap::ValueEnum;
use serde_json::{json, Value};

use crate::cassette::{
    normalized_params, pair_steps, read_cassette, rpc_id, rpc_method, tool_name, write_frame,
    Direction, Frame, PairedStep,
};
use crate::error::VcrError;
use crate::fault::{FaultAction, FaultConfig};
use crate::record::create_private_file;
use crate::redact::Redactor;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ReplayMode {
    #[value(alias = "exact")]
    Strict,
    Sequential,
    Method,
}

pub struct ReplayConfig {
    pub cassette: PathBuf,
    pub mode: ReplayMode,
    pub faults: FaultConfig,
    pub log: Option<PathBuf>,
    pub redact_log: bool,
}

#[derive(Debug)]
pub struct ReplayTape {
    pub leading_notifications: Vec<Value>,
    pub steps: Vec<PairedStep>,
}

impl ReplayTape {
    pub fn from_frames(frames: &[Frame]) -> Self {
        let (leading_notifications, steps) = pair_steps(frames);
        Self {
            leading_notifications,
            steps,
        }
    }

    pub fn match_step(
        &mut self,
        mode: ReplayMode,
        method: &str,
        tool: Option<&str>,
        params: &Option<Value>,
        param_redactor: &OnceCell<Redactor>,
    ) -> Result<Option<&mut PairedStep>, VcrError> {
        let idx = match mode {
            ReplayMode::Strict => {
                if let Some(i) = self
                    .steps
                    .iter()
                    .position(|s| !s.used && s.method == method && s.params == *params)
                {
                    Some(i)
                } else if let Some(mut rp) = params.clone() {
                    let redactor = match param_redactor.get() {
                        Some(r) => r,
                        None => {
                            let r = Redactor::new(&[])?;
                            let _ = param_redactor.set(r);
                            param_redactor.get().expect("just initialized")
                        }
                    };
                    if redactor.redact_value(&mut rp) > 0 {
                        let rp_opt = Some(rp);
                        self.steps
                            .iter()
                            .position(|s| !s.used && s.method == method && s.params == rp_opt)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            ReplayMode::Method => self
                .steps
                .iter()
                .position(|s| !s.used && s.method == method && s.tool_name.as_deref() == tool),
            ReplayMode::Sequential => self.steps.iter().position(|s| !s.used),
        };
        let Some(idx) = idx else {
            return Ok(None);
        };
        self.steps[idx].used = true;
        Ok(Some(&mut self.steps[idx]))
    }
}

pub struct SessionLogger {
    writer: BufWriter<File>,
    seq: u64,
    start: Instant,
    redactor: Option<Redactor>,
}

impl SessionLogger {
    pub fn open(path: &Path, redact: bool) -> Result<Self, VcrError> {
        let redactor = redact.then(|| Redactor::new(&[])).transpose()?;
        Ok(Self {
            writer: BufWriter::new(create_private_file(path)?),
            seq: 0,
            start: Instant::now(),
            redactor,
        })
    }

    pub fn log(
        &mut self,
        dir: Direction,
        msg: Value,
        latency_ms: Option<u64>,
    ) -> Result<(), VcrError> {
        self.log_with_http(dir, msg, latency_ms, None)
    }

    pub fn log_with_http(
        &mut self,
        dir: Direction,
        mut msg: Value,
        latency_ms: Option<u64>,
        mut http: Option<crate::cassette::HttpMeta>,
    ) -> Result<(), VcrError> {
        let redacted = if let Some(r) = &self.redactor {
            let mut hits = r.redact_value(&mut msg);
            if let Some(meta) = &mut http {
                hits += r.redact_http_meta(meta);
            }
            let residual = r.contains_secret_in_value(&msg)
                || http
                    .as_ref()
                    .is_some_and(|m| r.contains_secret_in_http_meta(m));
            if residual {
                msg = json!({ "_redacted_frame": "[REDACTED:fail_closed]" });
                if let Some(meta) = &mut http {
                    meta.headers.clear();
                    meta.path = Some("[REDACTED:fail_closed]".to_string());
                    meta.session_id = None;
                    meta.content_type = None;
                    meta.sse_event = None;
                    meta.sse_id = None;
                }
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
            ts_ms: self.start.elapsed().as_millis() as u64,
            dir,
            latency_ms,
            msg,
            redacted,
            http,
        };
        write_frame(&mut self.writer, &frame)?;
        self.writer.flush()?;
        Ok(())
    }
}

pub fn run(cfg: &ReplayConfig) -> Result<(), VcrError> {
    let mut tape = ReplayTape::from_frames(&read_cassette(&cfg.cassette)?);
    let mut logger = cfg
        .log
        .as_deref()
        .map(|p| SessionLogger::open(p, cfg.redact_log))
        .transpose()?;
    let mut reader = BufReader::new(io::stdin().lock());
    let mut writer = BufWriter::new(io::stdout().lock());
    replay_io(
        &mut tape,
        cfg.mode,
        &cfg.faults,
        &mut reader,
        &mut writer,
        logger.as_mut(),
    )
}

enum SingleOutcome {
    None,
    Corrupt(String),
    Response {
        notifications: Vec<Value>,
        response: Value,
    },
}

pub fn replay_io<R: BufRead, W: Write>(
    tape: &mut ReplayTape,
    mode: ReplayMode,
    faults: &FaultConfig,
    reader: &mut R,
    writer: &mut W,
    mut logger: Option<&mut SessionLogger>,
) -> Result<(), VcrError> {
    let param_redactor = OnceCell::new();
    for notif in &tape.leading_notifications {
        emit_s2c(writer, &mut logger, notif, None)?;
    }

    let mut buf = Vec::with_capacity(4096);
    while {
        buf.clear();
        reader.read_until(b'\n', &mut buf)? > 0
    } {
        let mut trimmed = buf.as_slice();
        while matches!(trimmed.last(), Some(b'\n' | b'\r')) {
            trimmed = &trimmed[..trimmed.len() - 1];
        }
        if trimmed.is_empty() || trimmed.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let req_start = Instant::now();
        let elapsed = || Some(req_start.elapsed().as_millis() as u64);
        let msg: Value = match std::str::from_utf8(trimmed)
            .map_err(|e| format!("invalid UTF-8: {e}"))
            .and_then(|s| serde_json::from_str(s).map_err(|e| e.to_string()))
        {
            Ok(v) => v,
            Err(e) => {
                let err = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":format!("parse error: {e}")}});
                emit_s2c(writer, &mut logger, &err, None)?;
                continue;
            }
        };

        if let Some(log) = logger.as_deref_mut() {
            log.log(Direction::C2s, msg.clone(), None)?;
        }

        match msg {
            Value::Array(items) => {
                if items.is_empty() {
                    let err = invalid_request(Value::Null, "empty batch");
                    emit_s2c(writer, &mut logger, &err, elapsed())?;
                    continue;
                }
                let mut responses = Vec::new();
                for item in &items {
                    match eval_single(item, tape, mode, faults, &param_redactor)? {
                        SingleOutcome::None => {}
                        SingleOutcome::Corrupt(bad) => {
                            emit_corrupt(writer, &mut logger, &bad, elapsed())?;
                        }
                        SingleOutcome::Response {
                            notifications,
                            response,
                        } => {
                            for n in &notifications {
                                emit_s2c(writer, &mut logger, n, None)?;
                            }
                            responses.push(response);
                        }
                    }
                }
                if !responses.is_empty() {
                    emit_s2c(writer, &mut logger, &Value::Array(responses), elapsed())?;
                }
            }
            other => match eval_single(&other, tape, mode, faults, &param_redactor)? {
                SingleOutcome::None => {}
                SingleOutcome::Corrupt(bad) => {
                    emit_corrupt(writer, &mut logger, &bad, elapsed())?;
                }
                SingleOutcome::Response {
                    notifications,
                    response,
                } => {
                    for n in &notifications {
                        emit_s2c(writer, &mut logger, n, None)?;
                    }
                    emit_s2c(writer, &mut logger, &response, elapsed())?;
                }
            },
        }
    }
    Ok(())
}

fn eval_single(
    msg: &Value,
    tape: &mut ReplayTape,
    mode: ReplayMode,
    faults: &FaultConfig,
    param_redactor: &OnceCell<Redactor>,
) -> Result<SingleOutcome, VcrError> {
    if !msg.is_object() {
        return Ok(SingleOutcome::Response {
            notifications: Vec::new(),
            response: invalid_request(Value::Null, "request must be a JSON object"),
        });
    }
    let Some(req_id) = rpc_id(msg).cloned() else {
        return Ok(SingleOutcome::None);
    };
    let Some(method) = rpc_method(msg) else {
        return Ok(SingleOutcome::Response {
            notifications: Vec::new(),
            response: invalid_request(req_id, "missing JSON-RPC method"),
        });
    };
    let tool = tool_name(msg).map(str::to_string);
    let params = normalized_params(msg);

    match faults.evaluate(method, tool.as_deref(), &req_id) {
        FaultAction::Drop => return Ok(SingleOutcome::None),
        FaultAction::Corrupt(bad) => return Ok(SingleOutcome::Corrupt(bad)),
        FaultAction::Error(err_resp) => {
            return Ok(SingleOutcome::Response {
                notifications: Vec::new(),
                response: err_resp,
            });
        }
        FaultAction::None => {}
    }

    let target = tool
        .as_deref()
        .map_or_else(|| method.to_string(), |t| format!("{method}:{t}"));
    if let Some(step) = tape.match_step(mode, method, tool.as_deref(), &params, param_redactor)? {
        if let Some(mut resp) = step.response.clone() {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("id".to_string(), req_id);
            }
            return Ok(SingleOutcome::Response {
                notifications: step.notifications.clone(),
                response: resp,
            });
        }
        return Ok(SingleOutcome::Response {
            notifications: step.notifications.clone(),
            response: cassette_miss(
                req_id,
                &format!("agentvcr cassette miss: recorded step for '{target}' has no response"),
            ),
        });
    }
    Ok(SingleOutcome::Response {
        notifications: Vec::new(),
        response: cassette_miss(
            req_id,
            &format!("agentvcr cassette miss: no matching entry for '{target}'"),
        ),
    })
}

fn invalid_request(id: Value, detail: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":format!("invalid request: {detail}")}})
}

fn cassette_miss(id: Value, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32004,"message":message}})
}

fn emit_corrupt<W: Write>(
    writer: &mut W,
    logger: &mut Option<&mut SessionLogger>,
    bad: &str,
    latency_ms: Option<u64>,
) -> Result<(), VcrError> {
    writeln!(writer, "{bad}")?;
    writer.flush()?;
    if let Some(log) = logger.as_deref_mut() {
        log.log(Direction::S2c, json!({ "_raw": bad }), latency_ms)?;
    }
    Ok(())
}

fn emit_s2c<W: Write>(
    writer: &mut W,
    logger: &mut Option<&mut SessionLogger>,
    value: &Value,
    latency_ms: Option<u64>,
) -> Result<(), VcrError> {
    serde_json::to_writer(&mut *writer, value)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    if let Some(log) = logger.as_deref_mut() {
        log.log(Direction::S2c, value.clone(), latency_ms)?;
    }
    Ok(())
}
