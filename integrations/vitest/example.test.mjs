/**
 * Runnable example showing offline MCP replay via integrations/vitest/agentvcr.mjs.
 *
 * Run with Node's built-in test runner:
 *   AGENTVCR_BIN=/path/to/agentvcr node --test integrations/vitest/example.test.mjs
 *
 * Or with Vitest:
 *   AGENTVCR_BIN=/path/to/agentvcr npx vitest run integrations/vitest/example.test.mjs
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { withReplayHttp } from "./agentvcr.mjs";

const SAMPLE_CASSETTE =
  [
    {
      seq: 1,
      ts_ms: 0,
      dir: "c2s",
      latency_ms: null,
      msg: { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      redacted: false,
      http: { method: "POST", path: "/mcp", content_type: "application/json" },
    },
    {
      seq: 2,
      ts_ms: 1,
      dir: "s2c",
      latency_ms: 1,
      msg: {
        jsonrpc: "2.0",
        id: 1,
        result: { protocolVersion: "2025-03-26", capabilities: {} },
      },
      redacted: false,
      http: {
        path: "/mcp",
        status: 200,
        content_type: "application/json",
        session_id: "sess-node-1",
      },
    },
  ]
    .map((f) => JSON.stringify(f))
    .join("\n") + "\n";

test("replays MCP initialize deterministically over HTTP", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "agentvcr-node-"));
  const cassette = path.join(dir, "demo.jsonl");
  fs.writeFileSync(cassette, SAMPLE_CASSETTE, "utf8");

  try {
    await withReplayHttp({ cassette }, async (server) => {
      const res = await fetch(`${server.url}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 42,
          method: "initialize",
          params: {},
        }),
      });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("mcp-session-id"), "sess-node-1");
      const body = await res.json();
      assert.equal(body.id, 42);
      assert.equal(body.result.protocolVersion, "2025-03-26");
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
