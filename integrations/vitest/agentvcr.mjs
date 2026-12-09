/**
 * Zero-dependency Vitest / Node test helper for spawning offline agentvcr servers.
 */

import { spawn } from "node:child_process";
import net from "node:net";

const LISTEN_RE = /listening on (http:\/\/[^\s]+)\r?\n/;
const MAX_STDERR_BUF = 16 * 1024;

function waitTcpReady(host, port, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const attempt = () => {
      const sock = net.createConnection({ host, port });
      sock.once("connect", () => {
        sock.destroy();
        resolve();
      });
      sock.once("error", () => {
        sock.destroy();
        if (Date.now() >= deadline) {
          reject(
            new Error(`agentvcr replay-http at ${host}:${port} timed out after ${timeoutMs}ms`),
          );
        } else {
          setTimeout(attempt, 10);
        }
      });
    };
    attempt();
  });
}

function stopChild(child) {
  if (child.exitCode !== null || child.killed) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, 3000);
    child.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    child.kill("SIGTERM");
  });
}

/**
 * Start `agentvcr replay-http` on an ephemeral loopback port.
 *
 * @param {object} options
 * @param {string} options.cassette - Path to the recorded JSONL cassette.
 * @param {string} [options.mode="exact"] - Replay mode: exact|strict|method|sequential.
 * @param {string} [options.listen="127.0.0.1:0"] - Bind address.
 * @param {number} [options.faultLatencyMs] - Global latency fault in ms.
 * @param {string[]} [options.faultErrors=[]] - Repeatable METHOD:CODE:MSG specs.
 * @param {string[]} [options.faultDrops=[]] - Targets to drop.
 * @param {string[]} [options.faultCorrupts=[]] - Targets to corrupt.
 * @param {string} [options.logPath] - Optional replay log output path.
 * @param {string} [options.binary] - Path to agentvcr binary (defaults to AGENTVCR_BIN or "agentvcr").
 * @param {number} [options.startupTimeoutMs=5000] - Startup timeout.
 */
export async function startReplayHttp({
  cassette,
  mode = "exact",
  listen = "127.0.0.1:0",
  faultLatencyMs,
  faultErrors = [],
  faultDrops = [],
  faultCorrupts = [],
  logPath,
  binary = process.env.AGENTVCR_BIN || "agentvcr",
  startupTimeoutMs = 5000,
}) {
  const args = [
    "replay-http",
    "--cassette",
    String(cassette),
    "--listen",
    listen,
    "--mode",
    mode,
  ];
  if (faultLatencyMs !== undefined) {
    args.push("--fault-latency-ms", String(faultLatencyMs));
  }
  for (const spec of faultErrors) {
    args.push("--fault-error", spec);
  }
  for (const target of faultDrops) {
    args.push("--fault-drop", target);
  }
  for (const target of faultCorrupts) {
    args.push("--fault-corrupt", target);
  }
  if (logPath) {
    args.push("--log", String(logPath));
  }

  const child = spawn(binary, args, {
    stdio: ["ignore", "ignore", "pipe"],
  });

  try {
    let stderrBuf = "";
    const url = await new Promise((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(timer);
        child.stderr.removeListener("data", onData);
        child.removeListener("error", onError);
        child.removeListener("exit", onExit);
      };
      const timer = setTimeout(() => {
        cleanup();
        reject(
          new Error(
            `agentvcr replay-http startup timed out after ${startupTimeoutMs}ms: ${stderrBuf}`,
          ),
        );
      }, startupTimeoutMs);

      const onData = (chunk) => {
        if (stderrBuf.length < MAX_STDERR_BUF) {
          stderrBuf += chunk;
        }
        const match = LISTEN_RE.exec(stderrBuf);
        if (match) {
          cleanup();
          // Drain remaining stderr in O(1) memory so the pipe never fills.
          child.stderr.resume();
          resolve(match[1]);
        }
      };
      const onError = (err) => {
        cleanup();
        reject(err);
      };
      const onExit = (code) => {
        cleanup();
        reject(new Error(`agentvcr replay-http exited early (${code}): ${stderrBuf}`));
      };

      child.stderr.setEncoding("utf8");
      child.stderr.on("data", onData);
      child.once("error", onError);
      child.once("exit", onExit);
    });

    const parsed = new URL(url);
    const host = parsed.hostname.replace(/^\[|\]$/g, "");
    const port = Number(parsed.port);
    await waitTcpReady(host, port, startupTimeoutMs);

    return {
      url,
      host,
      port,
      process: child,
      close: () => stopChild(child),
    };
  } catch (err) {
    await stopChild(child);
    throw err;
  }
}

export async function withReplayHttp(options, fn) {
  const server = await startReplayHttp(options);
  try {
    return await fn(server);
  } finally {
    await server.close();
  }
}

export function startReplayStdio({
  cassette,
  mode = "exact",
  binary = process.env.AGENTVCR_BIN || "agentvcr",
}) {
  const child = spawn(binary, ["replay", String(cassette), "--mode", mode], {
    stdio: ["pipe", "pipe", "ignore"],
  });
  return {
    process: child,
    close: () => stopChild(child),
  };
}
