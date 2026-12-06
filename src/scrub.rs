use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use crate::cassette::{read_cassette, write_frame};
use crate::error::VcrError;
use crate::redact::Redactor;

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

    let mut frames_redacted = 0usize;
    let mut secrets_redacted = 0usize;

    for frame in &mut frames {
        let hits = redactor.redact_value(&mut frame.msg);
        if hits > 0 {
            frame.redacted = true;
            frames_redacted += 1;
            secrets_redacted += hits;
        }
    }

    let remaining = frames
        .iter()
        .filter(|f| redactor.contains_secret_in_value(&f.msg))
        .count();
    if remaining > 0 {
        return Err(VcrError::RedactionIncomplete(remaining));
    }

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut writer = BufWriter::new(File::create(output)?);
    for frame in &frames {
        write_frame(&mut writer, frame)?;
    }
    writer.flush()?;

    Ok(ScrubReport {
        total_frames: frames.len(),
        frames_redacted,
        secrets_redacted,
    })
}
