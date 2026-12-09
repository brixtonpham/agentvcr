"""Runnable example showing offline MCP replay via agentvcr_fixture.

Run with pytest:
    AGENTVCR_BIN=/path/to/agentvcr pytest integrations/pytest/test_example_mcp.py

Or standalone with stdlib Python:
    AGENTVCR_BIN=/path/to/agentvcr python3 integrations/pytest/test_example_mcp.py
"""

from __future__ import annotations

import json
import tempfile
import urllib.request
from pathlib import Path

from agentvcr_fixture import replay_http

SAMPLE_CASSETTE = "\n".join(
    [
        json.dumps(
            {
                "seq": 1,
                "ts_ms": 0,
                "dir": "c2s",
                "latency_ms": None,
                "msg": {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                "redacted": False,
                "http": {"method": "POST", "path": "/mcp", "content_type": "application/json"},
            }
        ),
        json.dumps(
            {
                "seq": 2,
                "ts_ms": 2,
                "dir": "s2c",
                "latency_ms": 2,
                "msg": {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"protocolVersion": "2025-03-26", "capabilities": {}},
                },
                "redacted": False,
                "http": {
                    "path": "/mcp",
                    "status": 200,
                    "content_type": "application/json",
                    "session_id": "sess-demo-1",
                },
            }
        ),
        json.dumps(
            {
                "seq": 3,
                "ts_ms": 5,
                "dir": "c2s",
                "latency_ms": None,
                "msg": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "search", "arguments": {"q": "rust"}},
                },
                "redacted": False,
                "http": {"method": "POST", "path": "/mcp", "content_type": "application/json"},
            }
        ),
        json.dumps(
            {
                "seq": 4,
                "ts_ms": 7,
                "dir": "s2c",
                "latency_ms": 2,
                "msg": {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                },
                "redacted": False,
                "http": {"path": "/mcp", "status": 200, "content_type": "application/json"},
            }
        ),
    ]
) + "\n"


def _post_json(url: str, payload: dict[str, object]) -> tuple[dict[str, object], str | None]:
    req = urllib.request.Request(
        f"{url}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8")), resp.headers.get("Mcp-Session-Id")


def test_offline_http_replay() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cassette = Path(tmp) / "demo.jsonl"
        cassette.write_text(SAMPLE_CASSETTE, encoding="utf-8")

        with replay_http(cassette) as server:
            init_resp, sid = _post_json(
                server.url, {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}}
            )
            assert init_resp["id"] == 10
            assert init_resp["result"]["protocolVersion"] == "2025-03-26"
            assert sid == "sess-demo-1"

            tool_resp, _ = _post_json(
                server.url,
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {"name": "search", "arguments": {"q": "rust"}},
                },
            )
            assert tool_resp["id"] == 11
            assert tool_resp["result"]["content"][0]["text"] == "ok"


if __name__ == "__main__":
    test_offline_http_replay()
    print("pytest helper smoke test passed")
