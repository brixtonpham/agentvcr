use std::fs::{self, File};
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

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ReplayMode {
    Strict,
    Sequential,
    Method,
}

pub struct ReplayConfig {
    pub cassette: PathBuf,
    pub mode: ReplayMode,
    pub faults: FaultConfig,
    pub log: Option<PathBuf>,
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

    fn match_step(
        &mut self,
        mode: ReplayMode,
        method: &str,
        tool: Option<&str>,
        params: &Option<Value>,
    ) -> Option<&mut PairedStep> {
        let idx = match mode {
            ReplayMode::Strict => self
                .steps
                .iter()
                .position(|s| !s.used && s.method == method && s.params == *params),
            ReplayMode::Method => self
                .steps
                .iter()
                .position(|s| !s.used && s.method == method && s.tool_name.as_deref() == tool)
                .or_else(|| {
                    self.steps
                        .iter()
                        .position(|s| !s.used && s.method == method)
                }),
            ReplayMode::Sequential => self.steps.iter().position(|s| !s.used),
        }?;
        self.steps[idx].used = true;
        Some(&mut self.steps[idx])
    }
}

pub struct SessionLogger {
    writer: BufWriter<File>,
    seq: u64,
    start: Instant,
}

impl SessionLogger {
    pub fn open(path: &Path) -> Result<Self, VcrError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        Ok(Self {
            writer: BufWriter::new(File::create(path)?),
            seq: 0,
            start: Instant::now(),
        })
    }

    fn log(&mut self, dir: Direction, msg: Value, latency_ms: Option<u64>) -> Result<(), VcrError> {
        self.seq += 1;
        let frame = Frame {
            seq: self.seq,
            ts_ms: self.start.elapsed().as_millis() as u64,
            dir,
            latency_ms,
            msg,
            redacted: false,
        };
        write_frame(&mut self.writer, &frame)?;
        self.writer.flush()?;
        Ok(())
    }
}

pub fn run(cfg: &ReplayConfig) -> Result<(), VcrError> {
    let mut tape = ReplayTape::from_frames(&read_cassette(&cfg.cassette)?);
    let mut logger = cfg.log.as_deref().map(SessionLogger::open).transpose()?;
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

pub fn replay_io<R: BufRead, W: Write>(
    tape: &mut ReplayTape,
    mode: ReplayMode,
    faults: &FaultConfig,
    reader: &mut R,
    writer: &mut W,
    mut logger: Option<&mut SessionLogger>,
) -> Result<(), VcrError> {
    for notif in &tape.leading_notifications {
        emit_s2c(writer, &mut logger, notif, None)?;
    }
    let mut line = String::new();
    while {
        line.clear();
        reader.read_line(&mut line)? > 0
    } {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req_start = Instant::now();
        let msg: Value = match serde_json::from_str(trimmed) {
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
        let Some(req_id) = rpc_id(&msg).cloned() else {
            continue;
        };
        let method = rpc_method(&msg).unwrap_or("").to_string();
        let tool = tool_name(&msg).map(str::to_string);
        let params = normalized_params(&msg);

        let elapsed = || Some(req_start.elapsed().as_millis() as u64);
        match faults.evaluate(&method, tool.as_deref(), &req_id) {
            FaultAction::Drop => continue,
            FaultAction::Corrupt(bad) => {
                writeln!(writer, "{bad}")?;
                writer.flush()?;
                if let Some(log) = logger.as_deref_mut() {
                    log.log(Direction::S2c, json!({ "_raw": bad }), elapsed())?;
                }
                continue;
            }
            FaultAction::Error(err_resp) => {
                emit_s2c(writer, &mut logger, &err_resp, elapsed())?;
                continue;
            }
            FaultAction::None => {}
        }

        if let Some(step) = tape.match_step(mode, &method, tool.as_deref(), &params) {
            for notif in &step.notifications {
                emit_s2c(writer, &mut logger, notif, None)?;
            }
            if let Some(mut resp) = step.response.clone() {
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("id".to_string(), req_id);
                }
                emit_s2c(writer, &mut logger, &resp, elapsed())?;
            }
        } else {
            let target = tool
                .as_deref()
                .map_or_else(|| method.clone(), |t| format!("{method}:{t}"));
            let miss = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32004,
                    "message": format!("agentvcr cassette miss: no matching entry for '{target}'")
                }
            });
            emit_s2c(writer, &mut logger, &miss, elapsed())?;
        }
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
