# Compatibility

This document lists what works inside the sandbox, what does not and why, and
how compatibility is tested. The results come from the installed service on the
development machine (Windows 11, Git for Windows, Node 26, PowerShell 5.1),
driven through a persistent bridge with the same requests Vanora sends.

## What works

| Area | Verified |
| --- | --- |
| Git (read) | `status`, `log`, `diff`, `show`, `blame`, `grep`, `branch`, `worktree list`, `rev-parse`, in a trusted folder |
| Git Bash | pipes, `find`, `xargs`, `sed`, `awk`, `sort`, subshells, here-documents and multi-line scripts, `mktemp`, `cd /tmp`, background jobs with `wait`, `kill` within a session |
| PowerShell | object pipelines, `ConvertFrom-Json`, `Select-String`, `Start-Job`, `Add-Type`, `Start-Process`, `Stop-Process`, `Get-FileHash` |
| cmd | built-ins, nested `cmd /c`, `start /b` with or without a title, double-quoted arguments, exit codes |
| Node | scripts, `child_process`, `worker_threads` |
| npm | `init`, `pkg set`, `run`, `start`, installing a local package, all offline |
| TypeScript | `tsc -p` builds and reports type errors |
| Test runners | vitest, including tests that start their own child processes |
| Large builds | the Vanora monorepo's `tsc --noEmit` (about 4 seconds) |
| Long commands | output streams while the command runs; cancel ends it in about 0.3 s; timeouts end it and are reported as timeouts |
| Background processes | children started with `start /b`, `Start-Process`, `nohup`, `setsid`, `disown` or Node's `detached` end with their command |

Node, npm and pnpm under your profile need their folders listed as tool roots;
see [README.md](README.md#letting-sandboxed-commands-use-your-tools).

## What does not work, by design

| Command | Why | What to do |
| --- | --- | --- |
| `git add`, `commit`, `checkout`, `merge`, `stash`, `rebase` | `.git` is read-only in the sandbox | Approve running it outside the sandbox |
| `npm install` from a registry, `git fetch`, `curl`, `Invoke-WebRequest` | The policy is offline | Approve running it outside |
| Dev servers (`vite`, `next dev`, `node server.js`) | Listening on a port is not allowed | Run it outside, or publish a policy that allows local binding |
| Writing `.env` | It is in `denyWrite` | Ask the user, or approve the `write` tool's prompt |
| Writing outside the workspace or into your profile | Only the workspace is writable | Change the working folder, or run outside |
| Any change to the workspace in a read-only session, including builds that write next to the sources | Only the session's temp folder is writable | `/sandbox mode workspace-write`, or approve running the command outside |
| GUI windows | The desktop is private and invisible | None |

## Fixed in recent changes

These used to fail and now work; they are listed because older notes may still
mention them.

- Multi-line commands were rejected before they reached the shell.
- `cmd` received `\"` for every double quote, which broke quoted arguments and
  made `start "" /b` hang.
- `cd /tmp` and `cd /d %TEMP%` were refused, and programs in the session temp
  folder could not run.
- `npm` and other Node tools in tool roots failed with `EPERM` while resolving
  their own path.
- `ProgramData`, `ProgramFiles` and similar variables were missing, and a
  `Start-Process` created a `%SystemDrive%` folder in the workspace.

## The compatibility matrix

`compatibility::compatibility_matrix()` in
[`src/compatibility.rs`](src/compatibility.rs) defines a fixed set of cases. A
case counts only when it runs through the installed service and its output, exit
code, policy hash and session lifecycle are recorded.

| Case | Command | Checks |
| --- | --- | --- |
| `cmd-basic` | `cmd /d /s /c echo cmd-ok` | output, exit 0 |
| `powershell-basic` | `powershell -NoLogo -NoProfile -NonInteractive` | no profile prompt, Unicode output, exit 0 |
| `python-basic` | `python -c ...` | runs from an isolated `PATH`, or an explicit skip |
| `node-basic` | `node -e ...` | output, exit 0, or an explicit skip |
| `npm-basic` | `cmd /d /s /c "npm --version && echo npm-ok"` | the installed npm wrapper resolves through `cmd` and `PATH` |
| `npm-local-install` | in a scratch project under `%TEMP%`: `npm init -y`, then `npm install --offline --ignore-scripts ./dep` of a dependency-free local package | `node_modules` and `package-lock.json` are written with no network and no install scripts; the scratch project is removed afterwards |
| `git-basic`, `ripgrep-basic`, `gcc-basic`, `tar-basic`, `sevenzip-basic` | `--version` and similar | version output, exit 0, or an explicit skip |
| `cng-bcrypt-provider` | open and close a SHA-256 provider through `bcrypt.dll` | CNG works, no key persisted |
| `dll-kernel32-init` | call `GetCurrentProcessId` through `kernel32.dll` | the loader works |

Every case runs with pipes. With `-IncludeConPty`, shell and runtime cases also
run with a ConPTY, and tool cases get a ConPTY row recorded as `skipped-conpty`,
because a terminal start-up failure is not a tool failure. A missing tool is
recorded as a skip, never as a pass.

### Running it

```powershell
# Which tools exist on this machine; starts none of them.
.\scripts\windows-compatibility-preflight.ps1 -BrokerBinary C:\path\to\sandbox-broker.exe

# The matrix through the installed service (elevated).
.\scripts\windows-compatibility-e2e.ps1 `
  -ConfigPath   C:\ProgramData\Vanora\Sandbox\provisioning.json `
  -Workspace    C:\path\to\workspace `
  -BrokerBinary C:\ProgramData\Vanora\Sandbox\broker\sandbox-broker.exe `
  -ReportPath   .\target\windows-compatibility-service.json `
  -IncludeConPty
```

Results carry `scope=provisioned-service-control-pipe` and
`isolation_verified=true`. Tools are found where the installed service can see
them; the scripts install nothing.

`windows-control-e2e.ps1` is a smaller smoke test over the same pipe: `Hello`,
a session, two `cmd` commands, events until each exit, release.

### Without an installation

`cargo test --locked --test windows_runner` runs the matrix through real runner
processes under your own account and writes
`target\windows-runner-compatibility-report.json` with
`scope=current-user-runner-transport` and `isolation_verified=false`. It proves
the runner and its protocol, not the sandbox: there is no sandbox account,
restricted token or firewall involved. The same suite covers large output on
both streams, sequential commands, stdin end-of-file, cancelling while a command
waits for input, timeouts, the output budget, ConPTY input, resize and hang-up,
a broken pipe and a crashed runner.

With a ConPTY, stderr is merged into stdout and the output contains terminal
control sequences. Closing ConPTY input is a hang-up, so programs that need a
normal end-of-file should use pipes.
