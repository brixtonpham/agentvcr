#!/usr/bin/env bash
# Reproducible release binary size and offline replay latency benchmark.
set -euo pipefail

target_dir="${CARGO_TARGET_DIR:-target}"
cargo build --release --locked
bin_path="${target_dir}/release/agentvcr"
bench_dir="${target_dir}/bench-tmp-$$"
trap 'rm -rf "$bench_dir"' EXIT
mkdir -p "$bench_dir"

AGENTVCR_BIN="$bin_path" AGENTVCR_BENCH_DIR="$bench_dir" python3 - <<'EOF'
import json, math, os, statistics, subprocess, time

bin_path = os.environ["AGENTVCR_BIN"]
bench_dir = os.environ["AGENTVCR_BENCH_DIR"]
cassette = os.path.join(bench_dir, "bench.jsonl")

frames = [
    {"seq":1,"ts_ms":0,"dir":"c2s","latency_ms":None,"msg":{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"bench"}}},"redacted":False},
    {"seq":2,"ts_ms":12,"dir":"s2c","latency_ms":12,"msg":{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"demo","version":"1.0"}}},"redacted":False},
    {"seq":3,"ts_ms":14,"dir":"c2s","latency_ms":None,"msg":{"jsonrpc":"2.0","id":2,"method":"tools/list"},"redacted":False},
    {"seq":4,"ts_ms":25,"dir":"s2c","latency_ms":11,"msg":{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"search"}]}},"redacted":False},
    {"seq":5,"ts_ms":30,"dir":"c2s","latency_ms":None,"msg":{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"q":"mcp"}}},"redacted":False},
    {"seq":6,"ts_ms":180,"dir":"s2c","latency_ms":150,"msg":{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}]}},"redacted":False},
]
with open(cassette, "w") as f:
    for fr in frames:
        f.write(json.dumps(fr) + "\n")

payload = (
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"bench"}}}\n'
    '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
    '{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n'
    '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search","arguments":{"q":"mcp"}}}\n'
).encode()

for _ in range(3):
    subprocess.run([bin_path, "replay", cassette], input=payload, stdout=subprocess.PIPE, check=True)

spawn_times = []
for _ in range(30):
    t0 = time.perf_counter()
    p = subprocess.run([bin_path, "replay", cassette], input=payload, stdout=subprocess.PIPE, check=True)
    dt = (time.perf_counter() - t0) * 1000.0
    assert len(p.stdout.splitlines()) == 3
    spawn_times.append(dt)

big_cassette = os.path.join(bench_dir, "big.jsonl")
with open(big_cassette, "w") as f:
    for i in range(1, 101):
        f.write(json.dumps({"seq":2*i-1,"ts_ms":i,"dir":"c2s","latency_ms":None,"msg":{"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"search","arguments":{"i":i}}},"redacted":False}) + "\n")
        f.write(json.dumps({"seq":2*i,"ts_ms":i,"dir":"s2c","latency_ms":1,"msg":{"jsonrpc":"2.0","id":i,"result":{"ok":i}},"redacted":False}) + "\n")

proc = subprocess.Popen([bin_path, "replay", big_cassette], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
rpc_times = []
for i in range(1, 101):
    req = f'{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"search","arguments":{{"i":{i}}}}}}}\n'.encode()
    t0 = time.perf_counter()
    proc.stdin.write(req)
    proc.stdin.flush()
    line = proc.stdout.readline()
    dt = (time.perf_counter() - t0) * 1000.0
    assert json.loads(line)["id"] == i
    rpc_times.append(dt)
proc.stdin.close()
proc.wait()

size_bytes = os.path.getsize(bin_path)
spawn_times.sort()
rpc_times.sort()
print(f"binary_bytes={size_bytes} ({size_bytes/1024/1024:.2f} MiB)")
print(f"full_session_spawn_ms: min={spawn_times[0]:.2f} p50={statistics.median(spawn_times):.2f} p95={spawn_times[math.ceil(0.95*len(spawn_times))-1]:.2f}")
print(f"per_rpc_roundtrip_ms:  min={rpc_times[0]:.3f} p50={statistics.median(rpc_times):.3f} p95={rpc_times[math.ceil(0.95*len(rpc_times))-1]:.3f}")
EOF
