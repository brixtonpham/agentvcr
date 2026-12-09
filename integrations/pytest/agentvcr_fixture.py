"""Zero-dependency pytest / unittest helper for spawning offline agentvcr servers."""

from __future__ import annotations

import os
import re
import socket
import subprocess
import threading
import time
from collections import deque
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

_LISTEN_RE = re.compile(r"listening on (http://[^\s]+)")


@dataclass(frozen=True)
class ReplayHttpHandle:
    url: str
    host: str
    port: int
    process: subprocess.Popen[str]


def _wait_tcp_ready(host: str, port: int, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.01)
    raise TimeoutError(
        f"agentvcr replay-http at {host}:{port} did not become ready in {timeout_s}s"
    )


def _parse_host_port(url: str) -> tuple[str, int]:
    without_scheme = url.removeprefix("http://")
    host, port_s = without_scheme.rsplit(":", 1)
    return host.strip("[]"), int(port_s)


def _terminate(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)


@contextmanager
def replay_http(
    cassette: str | os.PathLike[str],
    *,
    mode: str = "exact",
    listen: str = "127.0.0.1:0",
    fault_latency_ms: int | None = None,
    fault_errors: Sequence[str] = (),
    fault_drops: Sequence[str] = (),
    fault_corrupts: Sequence[str] = (),
    log_path: str | os.PathLike[str] | None = None,
    binary: str | None = None,
    startup_timeout_s: float = 5.0,
) -> Iterator[ReplayHttpHandle]:
    """Spawn `agentvcr replay-http` on an ephemeral port and tear it down cleanly."""
    exe = binary or os.environ.get("AGENTVCR_BIN", "agentvcr")
    cmd: list[str] = [
        exe,
        "replay-http",
        "--cassette",
        str(Path(cassette)),
        "--listen",
        listen,
        "--mode",
        mode,
    ]
    if fault_latency_ms is not None:
        cmd.extend(["--fault-latency-ms", str(fault_latency_ms)])
    for spec in fault_errors:
        cmd.extend(["--fault-error", spec])
    for target in fault_drops:
        cmd.extend(["--fault-drop", target])
    for target in fault_corrupts:
        cmd.extend(["--fault-corrupt", target])
    if log_path is not None:
        cmd.extend(["--log", str(Path(log_path))])

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stderr is not None

    found_url: list[str] = []
    recent_stderr: deque[str] = deque(maxlen=64)
    ready_event = threading.Event()
    eof_event = threading.Event()

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        try:
            for line in proc.stderr:
                recent_stderr.append(line)
                if not found_url:
                    match = _LISTEN_RE.search(line)
                    if match:
                        found_url.append(match.group(1))
                        ready_event.set()
        finally:
            eof_event.set()
            ready_event.set()

    drain_thread = threading.Thread(target=_drain_stderr, daemon=True)
    drain_thread.start()

    try:
        if not ready_event.wait(timeout=startup_timeout_s):
            raise TimeoutError(
                f"agentvcr replay-http did not print listening URL within {startup_timeout_s}s: {''.join(recent_stderr)}"
            )
        if not found_url:
            proc.wait(timeout=1.0)
            raise RuntimeError(
                f"agentvcr replay-http exited early ({proc.returncode}): {''.join(recent_stderr)}"
            )
        url = found_url[0]
        host, port = _parse_host_port(url)
        _wait_tcp_ready(host, port, startup_timeout_s)
        yield ReplayHttpHandle(url=url, host=host, port=port, process=proc)
    finally:
        _terminate(proc)
        drain_thread.join(timeout=1.0)
        if proc.stderr is not None:
            proc.stderr.close()


@contextmanager
def replay_stdio(
    cassette: str | os.PathLike[str],
    *,
    mode: str = "exact",
    binary: str | None = None,
) -> Iterator[subprocess.Popen[str]]:
    """Spawn `agentvcr replay` as a stdio MCP server with clean teardown."""
    exe = binary or os.environ.get("AGENTVCR_BIN", "agentvcr")
    proc = subprocess.Popen(
        [exe, "replay", str(Path(cassette)), "--mode", mode],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        yield proc
    finally:
        if proc.stdin is not None and not proc.stdin.closed:
            proc.stdin.close()
        _terminate(proc)
        if proc.stdout is not None:
            proc.stdout.close()


def make_agentvcr_http_fixture(cassette: str | os.PathLike[str], **kwargs: object):
    """Create a pytest fixture yielding a ReplayHttpHandle."""
    import pytest  # type: ignore[import-not-found]

    @pytest.fixture
    def _fixture() -> Iterator[ReplayHttpHandle]:
        with replay_http(cassette, **kwargs) as handle:  # type: ignore[arg-type]
            yield handle

    return _fixture
