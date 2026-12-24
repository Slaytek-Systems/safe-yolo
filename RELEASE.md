# Safe YOLO 3.0.2

This release stops an agent from ending processes and services that aren't
its own.

## What was wrong

An agent tried to stop its own leftover test run with `kill`. One of the
numbers it passed belonged to the program that runs all of the user's
services, so they all went down. Safe YOLO allowed it. It also allowed
`pkill`, `killall`, `reboot` and `systemctl stop`.

## What is refused now

- **Signals:** `kill`, `pkill` and `killall`.
- **Services:** `systemctl` commands that stop a service or end the session,
  such as `stop`, `kill`, `isolate`, `exit` and `disable --now`, with or
  without `--user`. Also `loginctl terminate-*` and `kill-*`.
- **Power:** `reboot`, `halt`, `poweroff` and `shutdown`.

This includes commands run through `env`, `xargs`, `find -exec`, `sh -c`,
loops and similar. If Safe YOLO can't read a command to its end, it searches
the text for signals and service stops, and refuses what it finds.

## What still works

- `kill -l`, `kill -0`, and `kill $!` or `kill %1` for a job the same shell
  just started.
- Service status, lists, logs, `start` and `restart`.

An agent that needs to stop its own run should use its harness's stop tool.
For anything else, it should report the process ID to a person or its
coordinator.

This is a guard rail against accidents, not a wall. A script file or another
language can still send a signal. The
[architecture guide](https://github.com/Slaytek-Systems/safe-yolo/blob/main/docs/architecture.md)
lists the limits.

## Install or upgrade

- **New users** can follow the [installation guide](https://github.com/Slaytek-Systems/safe-yolo/blob/main/docs/download-install.md).
  The tested platform is Linux with Python 3.12 or newer.
- **Existing users** can run `safe-yolo update`. There's no need to
  reinstall. Your local settings stay in place.
- **Codex users** should restart and approve the updated hook in `/hooks`.
  Codex skips Safe YOLO until you do. Then run `safe-yolo doctor`.

Safe YOLO checks visible tool calls and cannot isolate untrusted code.
