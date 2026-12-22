# Troubleshoot an installation

Start on the machine where the agent runs. A source checkout can be newer
than the release the agent actually uses.

```sh
~/.local/bin/safe-yolo doctor --all
```

Look for the affected integration in the report. Check its release,
reported problems, and results for both allowed and blocked sample calls.

## Doctor passes but the agent runs a blocked call

1. Confirm that the agent uses the configuration directory you installed into.
   A separate profile or server can load different settings.
2. Follow the [activation steps for that agent](harness-support.md).
   For Codex, review Safe YOLO in `/hooks` after each update. For OpenCode,
   check the plugin status on the server that handles your session.
3. Check the [policy limits](architecture.md). For example, a project in
   `/tmp` uses the default scratch directory exception.

## An update fails

Run doctor again to see which integrations updated. Check for configuration
changes and read the reported error before retrying. Keep the files under
`~/.safe-yolo/backups/` for recovery. If necessary,
[roll back one integration](download-install.md#roll-back-or-uninstall).
Avoid editing files under `~/.safe-yolo/releases/`. The bootstrap checks
their integrity before use.

## Report an unexpected decision

Include the Safe YOLO version, agent version, operating system, tool name,
expected result, and actual result. Give a minimal example with fictional
paths and values. Remove credentials, private paths, and personal information.
Never run a destructive action to demonstrate a problem.
