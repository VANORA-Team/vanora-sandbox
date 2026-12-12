"""Crash and termination scenarios against the real Linux bridge.

usage: crash-e2e.py <bridge> <workspace> <user-workspace> <state-home>
Every scenario asserts: no sandboxed process and no runner survives, the bridge reports what
happened, placeholders end up removed, and the user's own `.env` elsewhere is never touched.
"""
import glob
import json
import os
import signal
import subprocess
import sys
import time

bridge_path, workspace, user_workspace, state_home = sys.argv[1:5]
env = {**os.environ, "XDG_STATE_HOME": state_home}
sessions = os.path.join(state_home, "vanora", "sandbox", "sessions")
placeholder = os.path.join(workspace, ".env")
user_env = os.path.join(user_workspace, ".env")
results = []


def check(name, condition, detail=""):
    results.append((name, bool(condition)))
    print(("PASS " if condition else "FAIL ") + name + (f"  [{detail}]" if detail and not condition else ""))


def request(command, cwd=workspace):
    return json.dumps({"command": command, "cwd": cwd, "workspace": cwd, "shell": "bash"}) + "\n"


def start(parent=None):
    args = [bridge_path] + (["--parent-pid", str(parent)] if parent else [])
    return subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1, env=env)


def read_until(bridge, kinds, timeout=15):
    events, deadline = [], time.time() + timeout
    while time.time() < deadline:
        line = bridge.stdout.readline()
        if not line:
            break
        event = json.loads(line)
        events.append(event)
        if event["type"] in kinds:
            break
    return events


def runner_pids():
    pids = []
    for exe in glob.glob("/proc/[0-9]*/exe"):
        try:
            if not os.path.samefile(exe, bridge_path):
                continue
            with open(os.path.join(os.path.dirname(exe), "cmdline"), "rb") as args:
                if args.read().split(b"\0", 1)[0] == b"/linux-sandbox-runner":
                    pids.append(int(exe.split("/")[2]))
        except OSError:
            pass
    return pids


def marked_processes(marker):
    found = []
    for cmdline in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            if open(cmdline, "rb").read().startswith(marker.encode()):
                found.append(cmdline)
        except OSError:
            pass
    return found


def children(pid):
    try:
        with open(f"/proc/{pid}/task/{pid}/children") as handle:
            return [int(value) for value in handle.read().split()]
    except OSError:
        return []


def start_long(marker, parent=None):
    bridge = start(parent)
    bridge.stdin.write(request(f"exec -a {marker} sleep 300"))
    bridge.stdin.flush()
    deadline = time.time() + 10
    while time.time() < deadline and not marked_processes(marker):
        time.sleep(0.05)
    return bridge


def settle(seconds=1.0):
    time.sleep(seconds)


def recover():
    """A fresh bridge start runs recovery; one trivial command proves it works."""
    bridge = start()
    bridge.stdin.write(request("echo recovered"))
    bridge.stdin.close()
    events = read_until(bridge, {"done"})
    bridge.wait(timeout=15)
    return events


user_env_before = open(user_env).read()

# A. kill -9 of the bridge while a command runs.
bridge = start_long("vanora-crash-a")
check("A: command running and placeholder present", marked_processes("vanora-crash-a") and os.path.exists(placeholder))
bridge.kill()
bridge.wait()
settle()
check("A: sandboxed process ended with the bridge", not marked_processes("vanora-crash-a"))
check("A: no runner left", not runner_pids(), runner_pids())
check("A: placeholder and session left for recovery", os.path.exists(placeholder) and os.listdir(sessions))
events = recover()
check("A: next start recovers and runs", any(e.get("data") == "recovered\n" for e in events), events)
check("A: placeholder removed, session folders cleaned", not os.path.exists(placeholder) and not os.listdir(sessions))

# B and C. The sandbox killed from outside: the monitor, then PID 1 of the sandbox.
for label, pick in [("B: monitor", lambda monitor: monitor), ("C: sandbox init", lambda monitor: children(monitor)[0])]:
    marker = "vanora-crash-" + label[0].lower()
    bridge = start_long(marker)
    # Bubblewrap monitors the bridge's embedded PID 1 from the parent namespace.
    runners = set(runner_pids())
    monitors = [pid for pid in children(bridge.pid) if runners.intersection(children(pid))]
    os.kill(pick(monitors[0]), signal.SIGKILL)
    events = read_until(bridge, {"done"})
    kinds = [event["type"] for event in events]
    check(f"{label} killed: bridge reports an error then done", kinds[-2:] == ["error", "done"], events)
    settle(0.3)
    check(f"{label} killed: sandboxed process gone", not marked_processes(marker))
    check(f"{label} killed: placeholder released", not os.path.exists(placeholder))
    bridge.stdin.write(request("echo still-serving"))
    bridge.stdin.close()
    events = read_until(bridge, {"done"})
    check(f"{label} killed: bridge serves the next command", any(e.get("data") == "still-serving\n" for e in events), events)
    bridge.wait(timeout=15)
    check(f"{label} killed: no runner left, session released", not runner_pids() and not os.listdir(sessions))

# D. The host process the bridge serves dies.
host = subprocess.Popen(["sleep", "300"])
bridge = start_long("vanora-crash-d", parent=host.pid)
host.kill()
host.wait()
try:
    bridge.wait(timeout=25)
    exited = True
except subprocess.TimeoutExpired:
    exited = False
check("D: bridge exits when its host dies", exited)
check("D: sandboxed process gone, no runner", not marked_processes("vanora-crash-d") and not runner_pids())
check("D: placeholder removed and session released", not os.path.exists(placeholder) and not os.listdir(sessions))

# E. SIGTERM to the bridge (no handler: it dies like a crash).
bridge = start_long("vanora-crash-e")
bridge.terminate()
bridge.wait()
settle()
check("E: sandboxed process gone, no runner", not marked_processes("vanora-crash-e") and not runner_pids())
recover()
check("E: next start cleans up", not os.path.exists(placeholder) and not os.listdir(sessions))

# F. An OS crash: the bridge dies and its journal never reached the disk.
bridge = start_long("vanora-crash-f")
bridge.kill()
bridge.wait()
settle()
for journal in glob.glob(os.path.join(sessions, "*", "journal.json")):
    open(journal, "w").close()
events = recover()
check("F: the next command runs although the journal was lost", any(e.get("data") == "recovered\n" for e in events), events)
check("F: the orphaned placeholder is identified by its marker and removed", not os.path.exists(placeholder))
check("F: no session folders left", not os.listdir(sessions))

check("user's own .env elsewhere untouched", open(user_env).read() == user_env_before)
check("no stray placeholder temp files", not glob.glob(os.path.join(workspace, ".vanora-placeholder-*")))
failed = [name for name, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
sys.exit(1 if failed else 0)
