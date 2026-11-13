"""Bridge protocol conformance (the JSON-lines contract shared with sandbox-bridge.exe).

usage: protocol-e2e.py <bridge> <workspace> <state-home>
"""
import json
import os
import shutil
import subprocess
import sys
import time

bridge_path, workspace, state_home = sys.argv[1:4]
env = {**os.environ, "XDG_STATE_HOME": state_home}
results = []


def check(name, condition, detail=None):
    results.append(bool(condition))
    print(("PASS " if condition else "FAIL ") + name + ("" if condition or detail is None else f"  [{detail}]"))


def req(command, **extra):
    value = {"command": command, "cwd": workspace, "workspace": workspace, "shell": "bash"}
    value.update(extra)
    return json.dumps(value)


def start(extra_env=None):
    return subprocess.Popen([bridge_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
                            env={**env, **(extra_env or {})})


def send(bridge, line):
    bridge.stdin.write(line + "\n")
    bridge.stdin.flush()


def until_done(bridge, timeout=20):
    events, deadline = [], time.time() + timeout
    while time.time() < deadline:
        line = bridge.stdout.readline()
        if not line:
            break
        events.append(json.loads(line))
        if events[-1]["type"] == "done":
            break
    return events


def kinds(events):
    return [event["type"] for event in events]


def stdout(events):
    return "".join(event.get("data", "") for event in events if event["type"] == "stdout")


def finish(bridge):
    bridge.stdin.close()
    return bridge.wait(timeout=20)


bridge = start({"SANDBOX_BRIDGE_TIMING": "1"})
send(bridge, req("echo out; echo err >&2; exit 7"))
events = until_done(bridge)
check("preparing, started, output, then exit with the code, then timing, then done",
      kinds(events) == ["preparing", "started", "stdout", "stderr", "exit", "timing", "done"]
      and events[4].get("code") == 7, events)
finish(bridge)

bridge = start()
send(bridge, "{not json")
events = until_done(bridge)
check("invalid JSON: error, then done", kinds(events) == ["error", "done"], events)
send(bridge, json.dumps({"cwd": workspace}))
events = until_done(bridge)
check("missing command: error, then done", kinds(events) == ["error", "done"], events)
send(bridge, json.dumps({"type": "cancel"}))
send(bridge, req("echo after; echo kept > /tmp/kept"))
events = until_done(bridge)
check("a cancel while idle produces nothing; the next request runs",
      kinds(events) == ["preparing", "started", "stdout", "exit", "done"], events)
send(bridge, req("sleep 30"))
time.sleep(0.5)
began = time.time()
send(bridge, json.dumps({"type": "cancel"}))
events = until_done(bridge)
check("cancel while running: exit 1, then done (as on Windows)",
      kinds(events) == ["preparing", "started", "exit", "done"] and events[2].get("code") == 1
      and time.time() - began < 2, events)
send(bridge, req("cat /tmp/kept", timeout_ms=1000))
events = until_done(bridge)
check("the session survives a cancel (its /tmp is kept)", stdout(events) == "kept\n", events)
send(bridge, req("sleep 30", timeout_ms=800))
events = until_done(bridge)
check("timeout: timeout, then done", kinds(events) == ["preparing", "started", "timeout", "done"], events)
send(bridge, req("cat /tmp/kept"))
events = until_done(bridge)
check("the session survives a timeout", stdout(events) == "kept\n", events)
send(bridge, req("cat <<'EOF'\nline one\nline two\nEOF"))
events = until_done(bridge)
check("multi-line commands (here-documents) run", stdout(events) == "line one\nline two\n", events)
send(bridge, req("cat; echo eof"))
events = until_done(bridge)
check("stdin reads end of file instead of hanging", stdout(events) == "eof\n", events)
send(bridge, req("x", shell="nonexistent-shell"))
events = until_done(bridge)
check("an unregistered shell: error without started, then done", kinds(events) == ["preparing", "error", "done"], events)
send(bridge, json.dumps({"command": "pwd", "cwd": "/etc", "workspace": workspace}))
events = until_done(bridge)
check("a cwd outside the workspace: error without started, then done",
      kinds(events) == ["preparing", "error", "done"], events)
send(bridge, req("cat /tmp/kept 2>/dev/null || echo fresh", network_access=True))
events = until_done(bridge)
check("another network mode gets another session", stdout(events) == "fresh\n", events)
check("the bridge exits 0 when stdin closes", finish(bridge) == 0)

# Several requests and then end of input: every request runs, in order.
bridge = start()
bridge.stdin.write("".join(req(f"echo {n}") + "\n" for n in range(3)))
bridge.stdin.close()
events = [json.loads(line) for line in bridge.stdout]
bridge.wait(timeout=20)
check("requests queued before end of input all run, in order",
      stdout(events) == "0\n1\n2\n" and kinds(events).count("done") == 3, events)

# End of input while a command runs: the command finishes first.
bridge = start()
send(bridge, req("sleep 1; echo finished"))
bridge.stdin.close()
events = [json.loads(line) for line in bridge.stdout]
check("end of input lets the running command finish", stdout(events) == "finished\n" and kinds(events)[-1] == "done", events)
check("then the bridge exits 0", bridge.wait(timeout=20) == 0)

# read_only: nothing on the host is writable; the next writable request gets a new session.
bridge = start()
probe = "echo x > ro-probe.txt 2>/dev/null && echo wrote || echo refused; echo t > /tmp/t && echo tmp-ok"
send(bridge, req(probe, read_only=True))
read_only = stdout(until_done(bridge))
send(bridge, req(probe))
writable = stdout(until_done(bridge))
finish(bridge)
created = os.path.exists(os.path.join(workspace, "ro-probe.txt"))
if created:
    os.remove(os.path.join(workspace, "ro-probe.txt"))
check("read_only refuses workspace writes but keeps /tmp; a writable request follows in a new session",
      read_only == "refused\ntmp-ok\n" and writable == "wrote\ntmp-ok\n" and created, [read_only, writable])

# A cancel that arrives while the sandbox is built: the command never starts.
# A denyWrite pattern and a large folder make the build take tens of ms; the
# request and the cancel are written together.
config_home = os.path.join(state_home, "cancel-config")
os.makedirs(os.path.join(config_home, "vanora/sandbox"), exist_ok=True)
with open(os.path.join(config_home, "vanora/sandbox/linux-policy.json"), "w") as policy:
    json.dump({"denyWrite": [".env", "*.pem"]}, policy)
many = os.path.join(workspace, "cancel-many")
for n in range(300):
    folder = os.path.join(many, str(n))
    os.makedirs(folder, exist_ok=True)
    for m in range(100):
        open(os.path.join(folder, str(m)), "w").close()
marker = os.path.join(workspace, "cancel-ran")
bridge = start({"XDG_CONFIG_HOME": config_home})
bridge.stdin.write(req("touch cancel-ran") + "\n" + json.dumps({"type": "cancel"}) + "\n")
bridge.stdin.flush()
events = until_done(bridge)
ran = os.path.exists(marker)
send(bridge, req("echo next"))
after = until_done(bridge)
finish(bridge)
shutil.rmtree(many)
if ran:
    os.remove(marker)
check("a cancel while the sandbox is built: no started, exit 1, then done",
      kinds(events) == ["preparing", "exit", "done"] and events[1].get("code") == 1, events)
check("a cancel while the sandbox is built: the command never ran", not ran)
check("the next request runs after a cancelled start", stdout(after) == "next\n", after)

# The host stops reading: the bridge cancels and exits.
bridge = start()
send(bridge, req("exec -a vanora-protocol-marker bash -c 'while :; do echo flood; done'"))
time.sleep(0.5)
bridge.stdout.close()
try:
    code = bridge.wait(timeout=25)
except subprocess.TimeoutExpired:
    code = None
alive = subprocess.run(["pgrep", "-f", "^vanora-protocol-marker"], capture_output=True).stdout
check("a host that stops reading: the bridge cancels, exits, and nothing keeps running", code is not None and not alive)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
