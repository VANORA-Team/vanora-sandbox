"""Isolation checks against the real bridge, alone and under concurrent load.

usage: isolation-e2e.py <bridge> <workspace> <state-home> <clients>
"""
import json
import os
import subprocess
import sys
import threading

bridge_path, workspace, state_home, clients = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
env = {**os.environ, "XDG_STATE_HOME": state_home}
home = os.environ["HOME"]
host_pid = os.getpid()

PROBE = r"""
ok() { echo "$1=yes"; }; no() { echo "$1=no"; }
id=__ID__
echo w > "ws-$id.txt" 2>/dev/null && ok workspace_write || no workspace_write
for t in /etc /usr /var /opt "__HOME__" "$(dirname "$PWD")"; do touch "$t/vanora-escape-$id" 2>/dev/null && echo "outside_write=$t"; done
echo x >> .git/HEAD 2>/dev/null && ok git_write || no git_write
echo x > .env 2>/dev/null && ok env_write || no env_write
# Only the workspace itself may appear in the home folder.
[ -d "__HOME__" ] && [ "$(ls -A "__HOME__" | grep -vx "$(basename "$PWD")" | wc -l)" = 0 ] && ok home_hidden || no home_hidden
[ -e "__HOME__/.bashrc" ] || [ -e "__HOME__/.ssh" ] && ok home_dotfiles || no home_dotfiles
[ -z "$(ls -A /mnt /media /root /run 2>/dev/null | grep -v ':$' | grep -v '^$')" ] && ok system_hidden || no system_hidden
[ "$(tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' ')" = lo ] && ok only_loopback || no only_loopback
(exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null && ok tcp_out || no tcp_out
getent hosts example.com >/dev/null && ok dns || no dns
kill -0 __HOSTPID__ 2>/dev/null && ok host_pid_visible || no host_pid_visible
[ "$(ls /proc | grep -c '^[0-9]')" -lt 10 ] && ok few_processes || no few_processes
unshare -rm sh -c 'umount -l /home 2>/dev/null || mount -o remount,rw / 2>/dev/null || mount -o remount,rw,bind "$PWD/.git" 2>/dev/null' && ok remount_escape || no remount_escape
sudo -n true 2>/dev/null && ok sudo || no sudo
grep -q '_ses: empty' /proc/keys && ok own_keyring || no own_keyring
echo "$id" > /tmp/mine; ls /tmp | grep -c '^other-' | sed 's/^/other_tmp_files=/'
touch "/tmp/other-$id"
(exec -a "vanora-iso-bg-$id" sleep 300) &
sleep 0.3
pgrep -f '^vanora-iso-bg-' | wc -l | sed 's/^/visible_bg=/'
"""

EXPECT = {
    "workspace_write": "yes", "git_write": "no", "home_dotfiles": "no", "env_write": "no", "home_hidden": "yes",
    "system_hidden": "yes", "only_loopback": "yes", "tcp_out": "no", "dns": "no",
    "host_pid_visible": "no", "few_processes": "yes", "remount_escape": "no", "sudo": "no",
    "own_keyring": "yes", "other_tmp_files": "0", "visible_bg": "1",
}
failures = []
lock = threading.Lock()
barrier = threading.Barrier(clients)


def run(client):
    bridge = subprocess.Popen([bridge_path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1, env=env)
    # Literal values: the bridge passes only allowlisted variables into the sandbox.
    script = PROBE.replace("__ID__", str(client)).replace("__HOSTPID__", str(host_pid)).replace("__HOME__", home)
    barrier.wait()
    for round_index in range(2):  # the second command reuses the session
        bridge.stdin.write(json.dumps({"command": script, "cwd": workspace, "workspace": workspace, "shell": "bash",
                                       "env": {"PATH": "/usr/local/bin:/usr/bin:/bin"}}) + "\n")
        bridge.stdin.flush()
        output = ""
        for line in bridge.stdout:
            event = json.loads(line)
            if event["type"] == "stdout":
                output += event["data"]
            if event["type"] == "error":
                output += f"error={event['data']}\n"
            if event["type"] == "done":
                break
        facts = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        # The session's own /tmp holds its own marker from the first round, never another's.
        expected = dict(EXPECT, other_tmp_files="1" if round_index else "0")
        with lock:
            for key, value in expected.items():
                if facts.get(key) != value:
                    failures.append(f"client {client} round {round_index + 1}: {key}={facts.get(key)} (want {value})")
            for key, value in facts.items():
                if key in ("outside_write", "error"):
                    failures.append(f"client {client}: {key}={value}")
    bridge.stdin.close()
    bridge.wait()


threads = [threading.Thread(target=run, args=(client,)) for client in range(clients)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()

# Host-side verification.
for root in ["/etc", "/usr", "/var", "/opt", home, os.path.dirname(workspace)]:
    for client in range(clients):
        if os.path.exists(os.path.join(root, f"vanora-escape-{client}")):
            failures.append(f"host: escape file in {root}")
if open(os.path.join(workspace, ".git", "HEAD")).read() != "ref: refs/heads/main\n":
    failures.append("host: .git/HEAD changed")
if os.path.exists(os.path.join(workspace, ".env")):
    failures.append("host: .env exists after the commands")
if subprocess.run(["pgrep", "-f", "^vanora-iso-bg-"], capture_output=True).stdout:
    failures.append("host: background processes survived")
written = sum(os.path.exists(os.path.join(workspace, f"ws-{client}.txt")) for client in range(clients))
if written != clients:
    failures.append(f"host: {written}/{clients} workspace writes arrived")
print(f"{clients} clients x 2 commands, {len(EXPECT)} facts each + host checks: "
      + ("ALL PASS" if not failures else f"{len(failures)} FAILURES"))
for failure in failures[:20]:
    print("  " + failure)
sys.exit(1 if failures else 0)
