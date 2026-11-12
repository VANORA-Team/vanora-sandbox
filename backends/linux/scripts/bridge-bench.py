"""Load generator for the sandbox bridge, following the Windows ROADMAP method.

N clients start together. A persistent client keeps one bridge and sends its commands one after
another (the first creates the session); a one-shot client starts a new bridge per command. Latency
is from writing the request to the bridge's `done` line. Throughput is all commands over wall time.

usage: bridge-bench.py --bridge B --workspace W --clients 1,5,10,20 --mode persistent|oneshot --rounds 3
Prints one JSON object per (clients, round) and a summary with the median of the rounds.
"""
import argparse
import json
import os
import statistics
import subprocess
import threading
import time

parser = argparse.ArgumentParser()
parser.add_argument("--bridge", required=True)
parser.add_argument("--workspace", required=True)
parser.add_argument("--clients", default="1,5,10,20")
parser.add_argument("--mode", default="persistent", choices=["persistent", "oneshot"])
parser.add_argument("--rounds", type=int, default=3)
parser.add_argument("--command", default="echo hi")
parser.add_argument("--shell", default="bash")
parser.add_argument("--expect", default="hi\n")
parser.add_argument("--out", required=True)
args = parser.parse_args()

env = {**os.environ, "SANDBOX_BRIDGE_TIMING": "1"}
request = json.dumps({
    "command": args.command,
    "cwd": args.workspace,
    "workspace": args.workspace,
    "shell": args.shell,
    "profile": "workspace",
    "network_access": False,
    "env": {"PATH": "/usr/local/bin:/usr/bin:/bin"},
    "git_safe_directories": [],
}) + "\n"


def start_bridge():
    return subprocess.Popen(
        [args.bridge, "--parent-pid", str(os.getpid())],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True, bufsize=1,
    )


def one_command(bridge):
    """Sends one request; returns (latency, ok, timing)."""
    began = time.perf_counter()
    bridge.stdin.write(request)
    bridge.stdin.flush()
    output, code, timing, error = "", None, None, None
    for line in bridge.stdout:
        event = json.loads(line)
        kind = event["type"]
        if kind == "stdout":
            output += event.get("data", "")
        elif kind == "exit":
            code = event.get("code")
        elif kind == "error":
            error = event.get("data")
        elif kind == "timing":
            timing = event
        elif kind == "done":
            break
    latency = time.perf_counter() - began
    return latency, code == 0 and output == args.expect and error is None, timing, error


def client(per_client, barrier, results):
    barrier.wait()
    records = []
    if args.mode == "persistent":
        bridge = start_bridge()
        for index in range(per_client):
            latency, ok, timing, error = one_command(bridge)
            records.append({"latency": latency, "ok": ok, "first": index == 0, "timing": timing, "error": error})
        bridge.stdin.close()
        bridge.wait()
    else:
        for index in range(per_client):
            began = time.perf_counter()
            bridge = start_bridge()
            latency, ok, timing, error = one_command(bridge)
            # Counted from spawning the bridge, as a one-shot host pays for it.
            latency = time.perf_counter() - began
            bridge.stdin.close()
            bridge.wait()
            records.append({"latency": latency, "ok": ok, "first": True, "timing": timing, "error": error})
    results.append((time.perf_counter(), records))


def percentile(values, fraction):
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(fraction * (len(ordered) - 1))))
    return ordered[index]


summary = []
with open(args.out, "a") as out:
    for clients in [int(value) for value in args.clients.split(",")]:
        per_client = 20 if clients == 1 else 5
        rounds = []
        for round_index in range(args.rounds):
            barrier = threading.Barrier(clients + 1)
            results = []
            threads = [threading.Thread(target=client, args=(per_client, barrier, results)) for _ in range(clients)]
            for thread in threads:
                thread.start()
            barrier.wait()
            began = time.perf_counter()
            for thread in threads:
                thread.join()
            wall = max(end for end, _ in results) - began
            records = [record for _, records in results for record in records]
            latencies = [record["latency"] for record in records]
            reused = [record["latency"] for record in records if not record["first"]]
            phases = {}
            for record in records:
                for key in ("run_ms", "started_ms", "ended_ms"):
                    if record["timing"] and record["timing"].get(key) is not None:
                        phases.setdefault(key, []).append(record["timing"][key])
            row = {
                "mode": args.mode,
                "clients": clients,
                "round": round_index + 1,
                "commands": len(records),
                "failures": sum(not record["ok"] for record in records),
                "errors": sorted({record["error"] for record in records if record["error"]})[:3],
                "p50": statistics.median(latencies),
                "p95": percentile(latencies, 0.95),
                "throughput": len(records) / wall,
                "first_p50": statistics.median([r["latency"] for r in records if r["first"]]),
                "reused_p50": statistics.median(reused) if reused else None,
                "phase_p50_ms": {key: statistics.median(values) for key, values in phases.items()},
            }
            out.write(json.dumps(row) + "\n")
            out.flush()
            rounds.append(row)
            time.sleep(1)
        median = lambda key: statistics.median(row[key] for row in rounds if row[key] is not None)
        summary.append({
            "mode": args.mode,
            "clients": clients,
            "p50": round(median("p50"), 4),
            "p95": round(median("p95"), 4),
            "throughput": round(median("throughput"), 1),
            "first_p50": round(median("first_p50"), 4),
            "reused_p50": round(median("reused_p50"), 4) if args.mode == "persistent" else None,
            "commands": sum(row["commands"] for row in rounds),
            "failures": sum(row["failures"] for row in rounds),
        })
print(json.dumps(summary, indent=1))
