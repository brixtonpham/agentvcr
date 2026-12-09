use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cassette::{read_cassette, write_frame};
use crate::error::VcrError;
use crate::redact::Redactor;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScrubReport {
    pub total_frames: usize,
    pub frames_redacted: usize,
    pub secrets_redacted: usize,
}

pub fn run(
    input: &Path,
    output: &Path,
    custom_patterns: &[String],
) -> Result<ScrubReport, VcrError> {
    let redactor = Redactor::new(custom_patterns)?;
    let mut frames = read_cassette(input)?;

    let (mut frames_redacted, mut secrets_redacted) = (0usize, 0usize);
    for frame in &mut frames {
        let mut hits = redactor.redact_value(&mut frame.msg);
        if let Some(http) = &mut frame.http {
            hits += redactor.redact_http_meta(http);
        }
        if hits > 0 {
            frame.redacted = true;
            frames_redacted += 1;
            secrets_redacted += hits;
        }
    }

    let remaining = frames
        .iter()
        .filter(|f| {
            redactor.contains_secret_in_value(&f.msg)
                || f.http
                    .as_ref()
                    .is_some_and(|h| redactor.contains_secret_in_http_meta(h))
        })
        .count();
    if remaining > 0 {
        return Err(VcrError::RedactionIncomplete(remaining));
    }

    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let existing_perms = fs::metadata(output).ok().map(|m| m.permissions());
    let (tmp_path, file) = create_temp_file(parent)?;

    let write_res = (|| -> Result<(), VcrError> {
        {
            let mut writer = BufWriter::new(file);
            for frame in &frames {
                write_frame(&mut writer, frame)?;
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
        }
        if let Some(perms) = existing_perms {
            fs::set_permissions(&tmp_path, perms)?;
        }
        fs::rename(&tmp_path, output)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res?;

    Ok(ScrubReport {
        total_frames: frames.len(),
        frames_redacted,
        secrets_redacted,
    })
}

fn create_temp_file(dir: &Path) -> Result<(PathBuf, fs::File), VcrError> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for _ in 0..32 {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".agentvcr-scrub-{pid}-{nanos}-{n}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(VcrError::InvalidArg(
        "failed to create unique temporary file for atomic scrub".into(),
    ))
}
