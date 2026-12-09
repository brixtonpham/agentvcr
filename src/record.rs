use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::cassette::{id_key, parse_wire_line, rpc_id, rpc_method, write_frame, Direction, Frame};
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
                if let (Some(id), Some(_)) = (rpc_id(&msg), rpc_method(&msg)) {
                    self.pending.insert(id_key(id), now);
                }
                None
            }
            Direction::S2c => {
                if rpc_method(&msg).is_none() {
                    rpc_id(&msg)
                        .and_then(|id| self.pending.remove(&id_key(id)))
                        .map(|sent| now.saturating_duration_since(sent).as_millis() as u64)
                } else {
                    None
                }
            }
        };
        let redacted = if let Some(redactor) = &self.redactor {
            let hits = redactor.redact_value(&mut msg);
            if redactor.contains_secret_in_value(&msg) {
                msg = json!({ "_redacted_frame": "[REDACTED:fail_closed]" });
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
            http: None,
        };
        write_frame(&mut self.writer, &frame)?;
        self.writer.flush()?;
        Ok(())
    }
}

pub fn map_exit_code(code: Option<i32>, signal: Option<i32>) -> u8 {
    match code {
        Some(0) => 0,
        Some(c) if (1..=255).contains(&c) => c as u8,
        Some(_) => 1,
        None => match signal {
            Some(sig) => 128u8.saturating_add((sig & 0x7f) as u8),
            None => 1,
        },
    }
}

fn exit_status_to_u8(status: ExitStatus) -> u8 {
    #[cfg(unix)]
    let sig = {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    };
    #[cfg(not(unix))]
    let sig: Option<i32> = None;
    map_exit_code(status.code(), sig)
}

pub fn create_private_file(path: &Path) -> Result<File, VcrError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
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
        if let Err(e) = writer.write_all(&buf).and_then(|()| writer.flush()) {
            if stop_on_write_err {
                break;
            }
            return Err(e.into());
        }
    }
    Ok(())
}

pub fn run(cfg: &RecordConfig) -> Result<u8, VcrError> {
    if cfg.command.is_empty() {
        return Err(VcrError::InvalidArg(
            "missing target command after `--`".into(),
        ));
    }
    // Validate redactor and spawn child BEFORE creating/truncating output cassette.
    let redactor = cfg
        .redact
        .then(|| Redactor::new(&cfg.redact_patterns))
        .transpose()?;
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

    let file = match create_private_file(&cfg.output) {
        Ok(f) => f,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };

    let state = Arc::new(Mutex::new(RecorderState {
        seq: 0,
        start: Instant::now(),
        pending: HashMap::new(),
        writer: BufWriter::new(file),
        redactor,
    }));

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
    if s2c_res.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let deadline = Instant::now() + Duration::from_millis(50);
    while !c2s_done.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    if c2s_done.load(Ordering::Acquire) {
        match c2s.join() {
            Ok(res) => res?,
            Err(_) => {
                return Err(VcrError::InvalidArg("c2s recorder thread panicked".into()));
            }
        }
    }
    s2c_res?;
    if let Ok(mut g) = state.lock() {
        g.writer.flush()?;
    }
    Ok(exit_status_to_u8(status))
}
