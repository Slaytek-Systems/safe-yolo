# Safe YOLO 3.0.3

Safe YOLO now catches restricted commands it could miss after redirects,
inside complex shell quoting or behind `time` options. A new grammar fuzzer
generates shell commands and checks the decisions without running them.

## Restored protections

Tests now compare the current engine with the original deny list. This
release restores four groups of protections for visible actions.

- **Disk and OS control.** Safe YOLO refuses `dd`, `mkfs`, `mkfs.*`, `fdisk`,
  `diskutil`, `launchctl` and `osascript`. Help and selected read-only
  commands such as `dd --help` and `fdisk -l` still work.
- **Core records.** Use `core-edge archive` to preserve history. Safe YOLO
  refuses `core-edge delete` and `core-edge purge`.
- **Railway secrets.** Variable listings and `railway environment config`
  can print secret values. Safe YOLO refuses those reads. You can still
  check status, read logs and link a project.
- **Codex guidance.** Changes to global Codex `AGENTS.md` and the `rules`
  directory require operator maintenance. Project guidance remains editable.

Ordinary Git pushes, GitHub API calls and HTTP requests still work. The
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
