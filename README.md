# agentvcr

Deterministic MCP (`stdio` JSON-RPC 2.0) flight recorder, offline replayer, fault injector, fail-closed secret redactor, and semantic trajectory differ.

Drop `agentvcr` in front of any stdio MCP server with zero server or client code changes:

- **Record** live MCP traffic to line-delimited JSONL cassettes while redacting credentials inline before disk writes.
- **Replay** recorded cassettes 100% offline as a stdio MCP server with fail-closed `-32004` cassette misses and deterministic fault injection.
- **Diff** two agent trajectories semantically (ignoring JSON-RPC IDs and timestamps) as a CI regression gate.
- **Inspect** and **scrub** cassettes before sharing or committing fixtures.

## Measured Performance (`v0.1.0`, Apple Silicon)

Pure `std` Rust (`#![forbid(unsafe_code)]`, zero async runtime, 5 direct dependencies):

| Metric | Measured |
| --- | --- |
| Release binary size (stripped + LTO) | **1.70 MiB** (`1,778,512` bytes) |
| Cold spawn + 3-RPC MCP session replay + exit (30 runs) | **2.38 ms** p50 / **2.60 ms** p95 |
| Steady-state per-RPC stdio roundtrip (100 RPCs) | **0.008 ms** p50 / **0.015 ms** p95 |

## Install

```sh
cargo install --path .
```

## Quick Start

### 1. Record a live MCP stdio session

Wrap your existing MCP server command after `--`. Live traffic is forwarded untouched while the cassette written to disk is redacted inline by default:

```sh
agentvcr record -o fixtures/github.jsonl -- npx -y @modelcontextprotocol/server-github
```

Options:
- `-o, --output <PATH>` — destination JSONL cassette path.
- `--redact-pattern <REGEX>` — repeatable extra regex redacted as `[REDACTED:custom]`.
- `--no-redact` — disable inline redaction (writes raw wire payloads).

### 2. Replay 100% offline (with optional fault injection)

Point your agent or test harness at `agentvcr replay` instead of the live MCP server:

```sh
agentvcr replay fixtures/github.jsonl --mode strict
```

Modes:
- `strict` (default) — matches `method` + exact `params` in tape order; unexpected calls fail closed with JSON-RPC `-32004`.
- `method` — matches by `method` (and `params.name` for `tools/call`), tolerating argument changes.
- `sequential` — replays recorded responses strictly in cassette order.

Fault injection flags (match either a JSON-RPC `method`, a `tools/call` tool name, or `*`):

```sh
agentvcr replay fixtures/github.jsonl \
  --fault-latency-ms 50 \
  --fault-error search_code:-32099:"rate limit exceeded" \
  --fault-corrupt tools/list \
  --fault-drop ping \
  --log out/replay-run.jsonl
```

### 3. Diff two trajectories in CI

Compare a baseline cassette against a candidate run. Ignores nondeterministic JSON-RPC `id`s and timestamps, and flags added/removed/reordered calls, tool argument drift, new JSON-RPC errors, and optional p50/p95 latency regressions:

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

Reports total/directional frame counts, unique methods, `tools/call` breakdown, error count, redacted secret count, total duration, and p50/p95 server latency.

### 5. Scrub an existing cassette

Re-runs all built-in and custom redaction rules over an existing cassette and verifies zero remaining matches before writing:

```sh
agentvcr scrub raw.jsonl -o clean.jsonl --redact-pattern "INTERNAL_KEY_[0-9]+"
```

## Cassette Format

Each line in a `.jsonl` cassette is one self-contained JSON record:

```json
{"seq":1,"ts_ms":0,"dir":"c2s","latency_ms":null,"msg":{"jsonrpc":"2.0","id":1,"method":"initialize"},"redacted":false}
{"seq":2,"ts_ms":14,"dir":"s2c","latency_ms":14,"msg":{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}},"redacted":false}
```

Non-JSON or invalid UTF-8 wire lines are forwarded unchanged on the wire and recorded safely as `{"_raw": "..."}` without panicking.

## Built-in Secret Redaction

Redaction runs recursively across every JSON string and `Authorization` header key before writing to disk:

| Secret type | Replacement |
| --- | --- |
| GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`) | `[REDACTED:github_token]` |
| Anthropic keys (`sk-ant-`) | `[REDACTED:anthropic_key]` |
| OpenAI project keys (`sk-proj-`) | `[REDACTED:openai_key]` |
| Generic `sk-` API keys | `[REDACTED:api_key]` |
| AWS Access Key IDs (`AKIA...`) | `[REDACTED:aws_access_key]` |
| Slack tokens (`xox[baprs]-`) | `[REDACTED:slack_token]` |
| `Bearer <token>` / `Authorization` headers | `[REDACTED:bearer_token]` / `[REDACTED:authorization]` |
| PEM private key blocks | `[REDACTED:private_key]` |
| Custom `--redact-pattern <REGEX>` | `[REDACTED:custom]` |

## Scope (`v0.1.0`)

- Supported: newline-delimited JSON-RPC 2.0 over `stdio` (standard MCP stdio transport).
- Out of scope in `v0.1.0`: Streamable HTTP / SSE MCP transports and binary framing.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked --all-targets
```

## License

MIT — see [LICENSE](LICENSE).
