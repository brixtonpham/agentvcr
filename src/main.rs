#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use agentvcr::error::VcrError;
use agentvcr::fault::{ErrorFault, FaultConfig};
use agentvcr::record::RecordConfig;
use agentvcr::record_http::RecordHttpConfig;
use agentvcr::replay::{ReplayConfig, ReplayMode};
use agentvcr::replay_http::ReplayHttpConfig;
use agentvcr::{diff, inspect, record, record_http, replay, replay_http, scrub};

#[derive(Parser)]
#[command(
    name = "agentvcr",
    version,
    about = "Deterministic MCP (stdio + Streamable HTTP/SSE) flight recorder, offline replayer, fault injector, and trajectory differ"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum DiffFormat {
    Text,
    Json,
    Html,
}

#[derive(Subcommand)]
enum Commands {
    /// Record an MCP stdio session to a JSONL cassette with inline secret redaction
    Record {
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        #[arg(long = "no-redact")]
        no_redact: bool,
        #[arg(long = "redact-pattern")]
        redact_patterns: Vec<String>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Replay a recorded cassette offline as a stdio MCP server
    Replay {
        cassette: PathBuf,
        #[arg(long = "mode", value_enum, default_value_t = ReplayMode::Strict)]
        mode: ReplayMode,
        #[arg(long = "fault-latency-ms")]
        fault_latency_ms: Option<u64>,
        #[arg(long = "fault-error")]
        fault_errors: Vec<String>,
        #[arg(long = "fault-drop")]
        fault_drops: Vec<String>,
        #[arg(long = "fault-corrupt")]
        fault_corrupts: Vec<String>,
        #[arg(long = "log")]
        log: Option<PathBuf>,
        #[arg(long = "no-redact")]
        no_redact: bool,
    },
    /// Record a Streamable HTTP / SSE MCP session via reverse proxy with inline secret redaction
    RecordHttp {
        #[arg(long = "upstream")]
        upstream: String,
        #[arg(long = "listen", default_value = "127.0.0.1:0")]
        listen: String,
        #[arg(short = 'o', long = "out", visible_alias = "output")]
        output: PathBuf,
        #[arg(long = "no-redact")]
        no_redact: bool,
        #[arg(long = "redact-pattern")]
        redact_patterns: Vec<String>,
    },
    /// Replay a recorded cassette offline as a Streamable HTTP / SSE MCP server
    ReplayHttp {
        #[arg(short = 'c', long = "cassette")]
        cassette: PathBuf,
        #[arg(long = "listen", default_value = "127.0.0.1:0")]
        listen: String,
        #[arg(long = "mode", value_enum, default_value_t = ReplayMode::Strict)]
        mode: ReplayMode,
        #[arg(long = "fault-latency-ms")]
        fault_latency_ms: Option<u64>,
        #[arg(long = "fault-error")]
        fault_errors: Vec<String>,
        #[arg(long = "fault-drop")]
        fault_drops: Vec<String>,
        #[arg(long = "fault-corrupt")]
        fault_corrupts: Vec<String>,
        #[arg(long = "log")]
        log: Option<PathBuf>,
        #[arg(long = "no-redact")]
        no_redact: bool,
    },
    /// Semantically diff two cassettes (exits 0 if equivalent, 1 on regression)
    Diff {
        base: PathBuf,
        head: PathBuf,
        #[arg(long = "json", conflicts_with = "format")]
        json: bool,
        #[arg(long = "format", value_enum)]
        format: Option<DiffFormat>,
        #[arg(long = "html", value_name = "OUT_HTML")]
        html: Option<PathBuf>,
        #[arg(long = "latency-threshold-pct")]
        latency_threshold_pct: Option<f64>,
    },
    /// Summarize frames, methods, tools, errors, latency, and redactions
    Inspect {
        cassette: PathBuf,
        #[arg(long = "json")]
        json: bool,
    },
    /// Re-run secret redaction over an existing cassette and verify 0 secrets remain
    Scrub {
        input: PathBuf,
        #[arg(short = 'o', long = "output")]
        output: PathBuf,
        #[arg(long = "redact-pattern")]
        redact_patterns: Vec<String>,
    },
}

fn dispatch(cli: Cli) -> Result<ExitCode, VcrError> {
    match cli.command {
        Commands::Record {
            output,
            no_redact,
            redact_patterns,
            command,
        } => {
            let code = record::run(&RecordConfig {
                output,
                redact: !no_redact,
                redact_patterns,
                command,
            })?;
            Ok(ExitCode::from(code))
        }
        Commands::Replay {
            cassette,
            mode,
            fault_latency_ms,
            fault_errors,
            fault_drops,
            fault_corrupts,
            log,
            no_redact,
        } => {
            let errors = fault_errors
                .iter()
                .map(|s| ErrorFault::parse(s))
                .collect::<Result<Vec<_>, _>>()?;
            replay::run(&ReplayConfig {
                cassette,
                mode,
                faults: FaultConfig {
                    latency_ms: fault_latency_ms,
                    errors,
                    drops: fault_drops,
                    corrupts: fault_corrupts,
                },
                log,
                redact_log: !no_redact,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::RecordHttp {
            upstream,
            listen,
            output,
            no_redact,
            redact_patterns,
        } => {
            record_http::run(&RecordHttpConfig {
                upstream,
                listen,
                output,
                redact: !no_redact,
                redact_patterns,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::ReplayHttp {
            cassette,
            listen,
            mode,
            fault_latency_ms,
            fault_errors,
            fault_drops,
            fault_corrupts,
            log,
            no_redact,
        } => {
            let errors = fault_errors
                .iter()
                .map(|s| ErrorFault::parse(s))
                .collect::<Result<Vec<_>, _>>()?;
            replay_http::run(&ReplayHttpConfig {
                cassette,
                listen,
                mode,
                faults: FaultConfig {
                    latency_ms: fault_latency_ms,
                    errors,
                    drops: fault_drops,
                    corrupts: fault_corrupts,
                },
                log,
                redact_log: !no_redact,
            })?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            base,
            head,
            json,
            format,
            html,
            latency_threshold_pct,
        } => {
            if let Some(pct) = latency_threshold_pct {
                if !pct.is_finite() || pct < 0.0 {
                    return Err(VcrError::InvalidArg(format!(
                        "--latency-threshold-pct must be a finite non-negative number, got {pct}"
                    )));
                }
            }
            let report = diff::run(&base, &head, latency_threshold_pct)?;
            let base_label = base.display().to_string();
            let head_label = head.display().to_string();

            if let Some(html_path) = html {
                let html_doc = diff::format_html(&report, &base_label, &head_label);
                write_file_atomic(&html_path, html_doc.as_bytes())?;
            }

            let eff_format = match (json, format) {
                (true, _) => DiffFormat::Json,
                (false, Some(f)) => f,
                (false, None) => DiffFormat::Text,
            };
            match eff_format {
                DiffFormat::Text => print!("{}", diff::format_human(&report)),
                DiffFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                DiffFormat::Html => {
                    print!("{}", diff::format_html(&report, &base_label, &head_label));
                }
            }
            Ok(if report.equivalent {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Commands::Inspect { cassette, json } => {
            let report = inspect::run(&cassette)?;
            print_report(&report, json, inspect::format_human)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Scrub {
            input,
            output,
            redact_patterns,
        } => {
            let r = scrub::run(&input, &output, &redact_patterns)?;
            println!(
                "Scrubbed {} frame(s): redacted {} secret(s) across {} frame(s); verified 0 remaining secrets.",
                r.total_frames, r.secrets_redacted, r.frames_redacted
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn print_report<T: serde::Serialize>(
    r: &T,
    json: bool,
    human: fn(&T) -> String,
) -> Result<(), VcrError> {
    if json {
        println!("{}", serde_json::to_string_pretty(r)?);
    } else {
        print!("{}", human(r));
    }
    Ok(())
}

fn write_file_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<(), VcrError> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            VcrError::InvalidArg(format!("Invalid output file path: {}", path.display()))
        })?;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{nanos}.{seq}", std::process::id());
    let tmp_path = path.with_file_name(tmp_name);

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(file);

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn main() -> ExitCode {
    match dispatch(Cli::parse()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("agentvcr: {err}");
            ExitCode::from(2)
        }
    }
}
