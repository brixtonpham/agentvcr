use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cassette::{id_key, parse_wire_line, rpc_id, write_frame, Direction, Frame};
use crate::error::VcrError;
use crate::redact::Redactor;

pub struct RecordConfig {
    pub output: PathBuf,
    pub redact: bool,
    pub redact_patterns: Vec<String>,
    pub command: Vec<String>,
}

struct RecorderState {
    seq: u64,
    start: Instant,
    pending: HashMap<String, Instant>,
    writer: BufWriter<File>,
    redactor: Option<Redactor>,
}

impl RecorderState {
    fn record_line(&mut self, dir: Direction, raw: &[u8]) -> Result<(), VcrError> {
        let Some(mut msg) = parse_wire_line(raw) else {
            return Ok(());
        };
        let now = Instant::now();
        let ts_ms = now.saturating_duration_since(self.start).as_millis() as u64;
        let latency_ms = match dir {
            Direction::C2s => {
                if let Some(id) = rpc_id(&msg) {
                    self.pending.insert(id_key(id), now);
                }
                None
            }
            Direction::S2c => rpc_id(&msg)
                .and_then(|id| self.pending.remove(&id_key(id)))
                .map(|sent| now.saturating_duration_since(sent).as_millis() as u64),
        };
        let redacted = self
            .redactor
            .as_ref()
            .is_some_and(|r| r.redact_value(&mut msg) > 0);
        self.seq += 1;
        let frame = Frame {
            seq: self.seq,
            ts_ms,
            dir,
            latency_ms,
            msg,
            redacted,
        };
        write_frame(&mut self.writer, &frame)?;
        self.writer.flush()?;
        Ok(())
    }
}

fn pump<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    dir: Direction,
    state: &Arc<Mutex<RecorderState>>,
    stop_on_write_err: bool,
) -> Result<(), VcrError> {
    let mut buf = Vec::with_capacity(4096);
    while {
        buf.clear();
        reader.read_until(b'\n', &mut buf)? > 0
    } {
        state
            .lock()
            .expect("recorder mutex poisoned")
            .record_line(dir, &buf)?;
        let write_res = writer.write_all(&buf).and_then(|()| writer.flush());
        if let Err(e) = write_res {
            if stop_on_write_err {
                break;
            }
            return Err(e.into());
        }
    }
    Ok(())
}

pub fn run(cfg: &RecordConfig) -> Result<i32, VcrError> {
    if cfg.command.is_empty() {
        return Err(VcrError::InvalidArg(
            "missing target command after `--`".into(),
        ));
    }
    if let Some(parent) = cfg.output.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let state = Arc::new(Mutex::new(RecorderState {
        seq: 0,
        start: Instant::now(),
        pending: HashMap::new(),
        writer: BufWriter::new(File::create(&cfg.output)?),
        redactor: cfg
            .redact
            .then(|| Redactor::new(&cfg.redact_patterns))
            .transpose()?,
    }));
    let mut child = Command::new(&cfg.command[0])
        .args(&cfg.command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| VcrError::Spawn {
            cmd: cfg.command[0].clone(),
            source,
        })?;
    let child_stdin = child.stdin.take().expect("piped stdin");
    let child_stdout = child.stdout.take().expect("piped stdout");

    let c2s_state = Arc::clone(&state);
    let c2s_done = Arc::new(AtomicBool::new(false));
    let c2s_flag = Arc::clone(&c2s_done);
    let c2s = thread::spawn(move || -> Result<(), VcrError> {
        let r = pump(
            BufReader::new(io::stdin().lock()),
            child_stdin,
            Direction::C2s,
            &c2s_state,
            true,
        );
        c2s_flag.store(true, Ordering::Release);
        r
    });

    let s2c_res = pump(
        BufReader::new(child_stdout),
        io::stdout().lock(),
        Direction::S2c,
        &state,
        false,
    );
    let status = child.wait()?;
    let deadline = Instant::now() + Duration::from_millis(50);
    while !c2s_done.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if c2s_done.load(Ordering::Acquire) {
        if let Ok(res) = c2s.join() {
            res?;
        }
    }
    s2c_res?;
    if let Ok(mut g) = state.lock() {
        g.writer.flush()?;
    }
    Ok(status.code().unwrap_or(1))
}
