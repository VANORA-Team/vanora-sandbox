# Private window station and desktop

Every session gets its own window station with one private desktop in it.
Commands are console programs, but many of them still load `user32.dll`, and
anything that does belongs to a window station and a desktop. Sharing those
between sessions would share the clipboard, the global atom table and the
windows, which is enough for one session to inject hooks or send window messages
into another. A private station and desktop per session prevents that.

## What is created

- A named, non-interactive window station, created with `CREATE_ONLY` so it can
  never be an existing object someone else owns. After creation the broker
  checks that `WSF_VISIBLE` reads back as false.
- A desktop inside that station.

The interactive station `WinSta0` is never modified, and the broker never calls
`SwitchDesktop`. The runner and every command it starts are launched with
`station\desktop` as their desktop.

## Who may use them

The broker keeps `READ_CONTROL` and `WRITE_DAC` so it can save the original
DACLs and restore them when the session ends. The session's two identities, its
logon SID and its session SID, get:

| Object | Granted | Withheld |
| --- | --- | --- |
| Window station | Enumerate it and its desktops, read attributes, the clipboard, global atoms, `WINSTA_EXITWINDOWS` | Creating desktops, writing attributes, reading the screen, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` |
| Desktop | Read and write objects, create windows and menus, hooks on this desktop, enumerate | Journal record and playback, switching desktops, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` |

`WINSTA_EXITWINDOWS` looks surprising. Without it, `user32` fails to initialize
under the restricted token (`STATUS_DLL_INIT_FAILED`), so PowerShell and Git Bash
cannot start. The right applies only to the session's own non-interactive
station, and the token holds no shutdown privilege.

The account SID is never granted. It is in every session's token, both as a
normal and as a restricting SID, so granting it would grant every session. Before
this was changed, a probe from one session could open another session's station
with clipboard and atom rights and its desktop with hook, write and window
creation rights. Now those opens are refused, and so is enumerating another
session's station.

## Thread and process context

`CreateDesktop` uses the calling process's current window station and can tie
the calling thread to it, so switching stations, restoring the broker's own
station and thread desktop, and creating a desktop share one lock. If restoring
the context ever fails, later launches are refused rather than made from an
unknown context.

The runner is started with the full `station\desktop` name and does not need the
broker to switch stations, so starting runners does not take that lock. This
removed up to 16 ms of lock waiting per session under load.

## Why stations are not reused

Creating a station costs about 0.5 ms and a desktop about 0.2 ms, against tens to
hundreds of milliseconds for a whole session. Reusing them would save less than
a millisecond, while handing a station to the next session would carry over
clipboard contents and atoms that cannot be reliably cleared. They are created
per session and closed when it ends; Windows deletes them once the last handle is
gone.

## Recovery

The recovery journal records the station name, the desktop name and both
original DACLs. A restarted broker reopens them, restores the descriptors and
closes them. A restore keeps the `DACL_PROTECTED` flag and is refused for a
descriptor that is not bound to a station the broker created.

## Tests

`cargo test --locked --test windows_desktop` creates private stations and
desktops without elevation and checks DACL capture, grant and restore, reopening
for recovery, and refusal of a duplicate object. That GUI code runs under the
sandbox's real token is shown by the installed service: PowerShell, .NET,
`Add-Type` and Git Bash, which all load `user32`, start and exit normally (see
[COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md)).
