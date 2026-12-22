# Safe YOLO 3.0.0

This is the first stable release of Safe YOLO. It brings the defaults we
use every day to the coding agent you already work with.

Safe YOLO lets routine work continue without approval prompts. When an
agent tries a restricted action, such as a force push, the hook blocks the
call and suggests a safer approach. You can add private paths and blocked
tools in your local settings. Those preferences survive updates.

## Install or upgrade

- **New users** can follow the [installation guide](https://github.com/Slaytek-Systems/safe-yolo/blob/main/docs/download-install.md).
  The tested platform is Linux with Python 3.12 or newer.
- **Existing beta users** can run `safe-yolo update`. There's no need to
  reinstall. Future updates from this release skip prereleases.
- **Codex users** should restart and approve the updated hook in `/hooks`.
  Run `safe-yolo doctor` and check that your agent loaded the hook.

The release keeps the v3 policy engine. Integration support varies by agent.
Check the [support matrix](https://github.com/Slaytek-Systems/safe-yolo/blob/main/docs/harness-support.md)
before installing. Safe YOLO checks visible tool calls and cannot isolate
untrusted code.
