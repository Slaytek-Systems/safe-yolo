# Safe YOLO 3.0.1

This release closes a gap that could leave a whole command unchecked.

## What was wrong

A word such as `~5` or `~;` made Safe YOLO look for a user who doesn't
exist. The check then stopped with an error, and some agents run a command
when that happens. For example, `sudo ls` was denied, but
`echo took ~5 min; sudo ls` and `cd ~; sudo ls` weren't checked at all.
A looping symlink or an impossible file name did the same.

These words are now read as written, and the rest of the command is checked.
Everything that already got an answer still gets the same one.

A private path in your local settings that loops back on itself now blocks
calls until you repair it.

## Install or upgrade

- **New users** can follow the [installation guide](https://github.com/Slaytek-Systems/safe-yolo/blob/main/docs/download-install.md).
  The tested platform is Linux with Python 3.12 or newer.
- **Existing users** can run `safe-yolo update`. There's no need to
  reinstall. Your local settings stay in place.
- **Codex users** should restart and approve the updated hook in `/hooks`.
  Codex skips Safe YOLO until you do. Then run `safe-yolo doctor`.

Safe YOLO checks visible tool calls and cannot isolate untrusted code.
