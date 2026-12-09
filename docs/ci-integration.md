# CI & Test-Runner Integration

Run deterministic, offline MCP agent tests in CI without live API keys, flaky upstream servers, or network egress.

## Python (`pytest`)

Copy [`integrations/pytest/agentvcr_fixture.py`](../integrations/pytest/agentvcr_fixture.py) into your test suite (zero external dependencies):

```python
from agentvcr_fixture import replay_http

def test_agent_flow():
    with replay_http("fixtures/mcp-session.jsonl", mode="exact") as mcp:
        # Point your MCP HTTP client at mcp.url (e.g. http://127.0.0.1:51234)
        ...
```

## Node (`vitest` / `node:test`)

Import [`integrations/vitest/agentvcr.mjs`](../integrations/vitest/agentvcr.mjs) (zero external dependencies):

```js
import { withReplayHttp } from "./integrations/vitest/agentvcr.mjs";

await withReplayHttp({ cassette: "fixtures/mcp-session.jsonl" }, async (mcp) => {
  // Point your MCP HTTP client at mcp.url
});
```

## GitHub Actions Workflow

```yaml
name: MCP Trajectory Tests
on: [push, pull_request]

jobs:
  mcp-replay:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install agentvcr
        run: cargo install --locked --git https://github.com/brixtonpham/agentvcr --tag v0.2.0

      - name: Verify fixtures contain zero secrets
        run: |
          for f in fixtures/*.jsonl; do
            agentvcr scrub "$f" -o "$f"
          done

      - name: Run offline MCP replay tests
        run: pytest tests/

      - name: Gate trajectory regressions against baseline
        run: agentvcr diff fixtures/baseline.jsonl out/candidate.jsonl --latency-threshold-pct 25
```
