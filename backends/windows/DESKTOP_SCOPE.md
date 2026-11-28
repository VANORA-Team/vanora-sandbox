# Windows private window station and desktop

Every Windows sandbox session receives its own non-interactive window station
and private desktop. Even console developer tools frequently load `user32.dll`
(for example PowerShell, .NET runtimes, and Git Bash); every process that loads
`user32.dll` attaches to a window station and desktop. Isolating each session
in its own station and desktop prevents cross-session access to the clipboard,
global atom table, windows, window messages, and desktop hooks.

## Object creation

For each session, the broker creates:

- A uniquely named, non-interactive window station (`AgentSandbox-Ws-<uuid>`)
  with `CWF_CREATE_ONLY`, guaranteeing it can never attach to a pre-existing
  station owned by another principal. Immediately after creation, the broker
  verifies `WSF_VISIBLE` reads back as `false`.
- A private desktop (`<prefix>-<session_id>`) inside that window station.

The interactive station (`WinSta0`) is never modified, and the broker never
calls `SwitchDesktop`. `sandbox-runner.exe` and every workload it spawns launch
with `lpDesktop` set to `<station>\<desktop>`.

## Access control

Newly created stations and desktops receive a protected DACL granting full
control to `SYSTEM` and the broker owner SID, plus narrow participant grants
scoped exclusively to the session's **logon SID** and **session SID** (and
AppContainer package SID when applicable):

| Object | Granted rights | Withheld rights |
| --- | --- | --- |
| **Window station** (`READ_CONTROL \| 0x0167`) | Enumerate station and desktops, read attributes, clipboard, global atoms, `WINSTA_EXITWINDOWS` (`0x40`) | Create desktops, write attributes, read screen, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` |
| **Desktop** (`READ_CONTROL \| 0x00cf`) | Read/write desktop objects, create windows and menus, install hooks on this desktop, enumerate | Journal record/playback, `SwitchDesktop`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` |

Two grant choices are load-bearing:

- **`WINSTA_EXITWINDOWS`**: Required for `user32.dll` initialization under a
  write-restricted token (without it, `user32` fails with
  `STATUS_DLL_INIT_FAILED`, preventing PowerShell and Git Bash from starting).
  The right is scoped strictly to the session's non-interactive station and the
  token holds no shutdown privileges.
- **No `VanoraSandboxRuntime` account SID grant**: Because the account SID is
  present in every session's token, granting it access to window stations or
  desktops would allow cross-session clipboard, atom, hook, and window access.
  Granting only `logon_sid` and `session_sid` keeps every session's station and
  desktop inaccessible to sibling sessions.

## Thread and process context safety

`CreateDesktopW` binds to the calling process's active window station and
associates the calling thread with it. Switching the broker's station to create
a desktop and restoring the broker's original station and thread desktop are
therefore serialized under a single `STATION_CONTEXT` mutex guarded by a
`CONTEXT_VALID` latch. If restoring the broker's context ever fails, the latch
trips and all subsequent desktop operations fail closed rather than executing
under an unknown station context.

Because `sandbox-runner.exe` is launched with an explicit `<station>\<desktop>`
string in `STARTUPINFO`, spawning runners does not switch the broker's window
station or contend on `STATION_CONTEXT`.

## Per-session lifecycle

Window stations and desktops are never pooled or reused across sessions.
Reusing a window station would risk leaking clipboard contents or global atoms
from one session to the next, whereas per-session stations are torn down by the
kernel automatically once all process and broker handles close.

## Crash recovery

Before returning a station and desktop to the session, the broker records their
names and captured original DACLs (preserving `DACL_PROTECTED`) in
`state\recovery.json`. On normal session release or startup crash recovery, the
broker reopens the objects, validates that the descriptor belongs to a
broker-created station, restores the original DACLs, and closes the handles.
