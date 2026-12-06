# agentvcr

Deterministic MCP (`stdio` JSON-RPC 2.0) flight recorder, offline replayer, fault injector, pattern-based secret redactor, and semantic trajectory differ.

Drop `agentvcr` in front of any stdio MCP server with zero server or client code changes:

- **Record** live MCP traffic to line-delimited JSONL cassettes while redacting matched keys and secret patterns inline before disk writes (failing closed by wiping the frame if any matcher still hits).
- **Replay** recorded cassettes 100% offline as a stdio MCP server with fail-closed `-32004` cassette misses and deterministic fault injection.
- **Diff** two agent trajectories semantically (ignoring JSON-RPC IDs and timestamps, flagging both JSON-RPC errors and MCP `result.isError: true`) as a CI regression gate.
- **Inspect** and atomically **scrub** cassettes before sharing or committing fixtures.

## Demo

Watch the 24-second 60fps terminal demo (`record` -> offline `replay` with fault injection -> semantic `diff`): [agentvcr-demo-60fps.mp4](https://github.com/brixtonpham/agentvcr/releases/download/v0.1.0/agentvcr-demo-60fps.mp4) (also attached to the [`v0.1.0` GitHub Release](https://github.com/brixtonpham/agentvcr/releases/tag/v0.1.0)).

## Measured Performance (`v0.1.0`, Apple Silicon)

Pure `std` Rust (`#![forbid(unsafe_code)]`, zero async runtime, 5 direct dependencies). Reproduce locally with `bash scripts/bench.sh`:

| Metric | Measured |
| --- | --- |
| Release binary size (stripped + LTO) | **1.71 MiB** (`1,795,328` bytes) |
| Fresh process spawn (after 3 warmups) + 3-RPC MCP session replay + exit (30 runs) | **2.32 ms** p50 / **2.59 ms** p95 |
| Steady-state per-RPC stdio roundtrip (100 RPCs) | **0.006 ms** p50 / **0.010 ms** p95 |

## Install

Download a prebuilt binary for Linux, macOS, or Windows from [GitHub Releases (`v0.1.0`)](https://github.com/brixtonpham/agentvcr/releases/tag/v0.1.0), or build from source:

```sh
cargo install --path .
```

## Quick Start

### 1. Record a live MCP stdio session

Wrap your existing MCP server command after `--`. Live traffic is forwarded untouched while the cassette written to disk (`0600` on Unix) is redacted inline by default:

```sh
agentvcr record -o fixtures/github.jsonl -- npx -y @modelcontextprotocol/server-github
```

> **Windows note:** use `npx.cmd` instead of `npx` (e.g. `-- npx.cmd -y @modelcontextprotocol/server-github`) because `Command::new` spawns executables directly without a shell.

Options:
- `-o, --output <PATH>` — destination JSONL cassette path (created only after validating patterns and spawning the child).
- `--redact-pattern <REGEX>` — repeatable extra regex redacted as `[REDACTED:custom]`.
- `--no-redact` — disable inline redaction (writes raw wire payloads).

### 2. Replay 100% offline (with optional fault injection)

Point your agent or test harness at `agentvcr replay` instead of the live MCP server:

```sh
agentvcr replay fixtures/github.jsonl --mode strict
```

Modes:
- `strict` (default) — matches `method` + exact `params`, consuming duplicates in FIFO order (and matching incoming dummy secrets against redacted cassettes automatically); unexpected calls or missing responses fail closed with JSON-RPC `-32004`.
- `method` — matches by `method` (and exact `params.name` for `tools/call`, never falling back to a different tool), tolerating argument changes.
- `sequential` — replays recorded responses strictly in cassette order.

Fault injection flags:
- **Global latency:** `--fault-latency-ms <MS>` injects a deterministic delay before every reply.
- **Targeted faults** (match a JSON-RPC `method`, a `tools/call` tool name, or `*`):
  - `--fault-error <METHOD_OR_TOOL:CODE:MSG>` — returns a JSON-RPC error response.
  - `--fault-corrupt <METHOD_OR_TOOL>` — emits truncated malformed JSON to test client parser resilience.
  - `--fault-drop <METHOD_OR_TOOL>` — drops the reply silently.
- **Session logging:** `--log <PATH>` records the replayed session (redacted by default; pass `--no-redact` to disable).

```sh
agentvcr replay fixtures/github.jsonl \
  --fault-latency-ms 50 \
  --fault-error search_code:-32099:"rate limit exceeded" \
  --fault-corrupt tools/list \
  --fault-drop ping \
  --log out/replay-run.jsonl
```

### 3. Diff two trajectories in CI

Compare a baseline cassette against a candidate run. Ignores nondeterministic JSON-RPC `id`s and timestamps, and flags added/removed/reordered calls, tool argument drift, new JSON-RPC errors or MCP `result.isError: true` failures, and optional p50/p95 latency regressions:

```sh
agentvcr diff fixtures/base.jsonl out/head.jsonl --latency-threshold-pct 25
agentvcr diff fixtures/base.jsonl out/head.jsonl --json
```

Exit codes: `0` when semantically equivalent, `1` on regression, `2` on CLI/parse error.

### 4. Inspect a cassette

```sh
agentvcr inspect fixtures/github.jsonl
agentvcr inspect fixtures/github.jsonl --json
```

Reports total/directional frame counts, unique methods, `tools/call` breakdown, error count (JSON-RPC `error` + MCP `result.isError: true`), redacted secret count, total duration, and p50/p95 server latency.

### 5. Scrub an existing cassette

Atomically re-runs all built-in and custom redaction rules over an existing cassette (temp file + `fsync` + rename) and verifies zero remaining matches before replacing the output:

```sh
agentvcr scrub raw.jsonl -o clean.jsonl --redact-pattern "INTERNAL_KEY_[0-9]+"
```

## Cassette Format

Each line in a `.jsonl` cassette is one self-contained JSON record:

```json
{"seq":1,"ts_ms":0,"dir":"c2s","latency_ms":null,"msg":{"jsonrpc":"2.0","id":1,"method":"initialize"},"redacted":false}
{"seq":2,"ts_ms":14,"dir":"s2c","latency_ms":14,"msg":{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}},"redacted":false}
```

Non-JSON or invalid UTF-8 wire lines are forwarded unchanged on the wire during `record` and recorded safely as `{"_raw": "..."}` without panicking.

## Built-in Secret Redaction

Redaction runs recursively across every JSON string, JSON object key, and sensitive key (`Authorization`, `Proxy-Authorization`, `X-Api-Key`, `api_key`, `password`, `secret`, `client_secret`, `access_token`, `refresh_token`, `id_token`, `session_token`, `auth_token`, `private_key`, `cookie`, `set-cookie`) using the built-in matchers below plus any custom `--redact-pattern` regexes before writing to disk. Recording fails closed against those matchers: if any built-in or custom matcher still hits after redaction, the frame payload is wiped and replaced with `{"_redacted_frame": "[REDACTED:fail_closed]"}`. Unknown or proprietary secret formats that do not match a built-in key or pattern require `--redact-pattern`.

| Secret type | Replacement |
| --- | --- |
| GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`) | `[REDACTED:github_token]` |
| Anthropic keys (`sk-ant-`) / OpenAI keys (`sk-proj-`) / generic `sk-` | `[REDACTED:anthropic_key]` / `[REDACTED:openai_key]` / `[REDACTED:api_key]` |
| AWS Access & STS Key IDs (`AKIA...`, `ASIA...`) | `[REDACTED:aws_access_key]` |
| Slack tokens (`xox[baprs]-`) | `[REDACTED:slack_token]` |
| Raw JWTs (`eyJ...\.eyJ...\....`) | `[REDACTED:jwt]` |
| URL embedded credentials (`scheme://user:pass@host`) & secret query params | `[REDACTED:url_credentials]` / `[REDACTED:url_secret]` |
| `Bearer <token>`, quoted header strings, sensitive JSON keys | `[REDACTED:bearer_token]` / `[REDACTED:header]` / `[REDACTED:<key>]` |
| PEM private key blocks (full or truncated) | `[REDACTED:private_key]` |
| Custom `--redact-pattern <REGEX>` | `[REDACTED:custom]` |

## Scope (`v0.1.0`)

- Supported: newline-delimited JSON-RPC 2.0 over `stdio` (including batch arrays and bidirectional server requests).
- Out of scope in `v0.1.0`: Streamable HTTP / SSE MCP transports and binary framing.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --all-targets
```

## License

MIT — see [LICENSE](LICENSE).
