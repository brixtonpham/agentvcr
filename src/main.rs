#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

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
        #[arg(long = "json")]
        json: bool,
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
            print_report(&report, json, diff::format_human)?;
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

fn main() -> ExitCode {
    match dispatch(Cli::parse()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("agentvcr: {err}");
            ExitCode::from(2)
        }
    }
}
