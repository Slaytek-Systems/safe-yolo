# Install Safe YOLO

Use a terminal on the machine where your coding agent runs. You need Linux
and Python 3.12 or newer. The download includes the Python source. You don't
need Git, a GitHub account, administrator access, or a package manager.
The full installation process hasn't been verified on macOS or Windows.

## Before you install

Choose an [integration](harness-support.md). Safe YOLO installs for your user
across all projects. It backs up the selected configuration and refuses to
replace conflicting hooks. If Safe YOLO already protects your settings,
run maintenance from a separate terminal outside the agent session.

**Codex users** should check `config.toml` first. The installer requires
the following existing settings and won't change them. They disable native
approval prompts and the Codex sandbox. Safe YOLO can't provide that isolation.
If you rely on those protections, keep them enabled and skip this integration.

```toml
approval_policy = "never"
sandbox_mode = "danger-full-access"

[features]
hooks = true
```

## Install one integration

This example installs Cursor. For another agent, replace `cursor` with
`codex`, `claude-code`, `opencode`, or `antigravity`. OpenCode requires V2.
Antigravity also covers an existing [T3 Code profile](harness-support.md#antigravity-in-t3-code).

Download the installer into a new directory and inspect it before running it.

```sh
mkdir safe-yolo-setup && cd safe-yolo-setup
curl -fsSL https://raw.githubusercontent.com/Slaytek-Systems/safe-yolo/main/scripts/download.py -o download.py
cat download.py
```

```sh
python3 download.py --harness cursor
```

The installer fetches the newest complete stable 3.x release and
checks the ZIP against its SHA-256 checksum. Omit `--harness` only if you want
all detected integrations. In that mode the installer lists OpenCode V1 under
`skipped` and continues with the other tools.

## Activate and verify

Follow the [activation steps for your agent](harness-support.md). For Codex,
restart and approve Safe YOLO in `/hooks` after each install or update.
Until the saved approval matches, Codex skips the hook and doctor exits with
status 1. Doctor checks the saved approval. Codex validates the full configuration.

```sh
~/.local/bin/safe-yolo doctor
```

Check each report for `healthy: true`. Doctor verifies the release and runs
sample calls through the adapter. Only the agent can confirm it loaded the
hook. For example, check the active plugin in [OpenCode](harness-support.md#opencode-v2).

The examples below assume `~/.local/bin` is on your `PATH`. Otherwise use the
full path above. The installer leaves your shell profile alone. It stores the
runtime in `~/.safe-yolo/releases/` and management files in
`~/.safe-yolo/management/`. You can move the download after installation.

## Install from a ZIP

For an offline install or a specific version, get the ZIP and matching
`.zip.sha256` from [GitHub Releases](https://github.com/Slaytek-Systems/safe-yolo/releases).
Transfer both files to the same directory. Use a trusted source for both.
A checksum detects corruption but doesn't authenticate the publisher.

Replace the example version with the one you downloaded. Continue only if
`sha256sum` reports `OK`.

```sh
version=3.0.0
sha256sum -c "safe-yolo-$version.zip.sha256"
```

```sh
unzip "safe-yolo-$version.zip"
cd "safe-yolo-$version"
python3 safe-yolo harnesses
python3 safe-yolo install --harness cursor
```

[Activate and verify](#activate-and-verify) the integration.

## Update

Use the same command to upgrade from a 3.0.0 beta or update a stable
installation. Once you have 3.0.0, automatic release selection skips
prereleases. Your local customizations stay in place.

```sh
safe-yolo update
```

For an offline update, use `safe-yolo update --source /path/to/extracted-release`.
Each integration updates independently. If one fails, run `safe-yolo doctor`
before retrying. Completed updates remain in place. Repeat the
[activation and verification steps](#activate-and-verify), including Codex approval.

To move an agent's configuration, uninstall that integration before changing
its configuration directory or environment variables. Install it again in
the new location. Updates use the directory recorded at installation.

## Add local restrictions

You can ask your agent to draft extra restrictions using the tool IDs
and paths you choose. Review the draft before applying it. For example,
this configuration blocks one tool and protects a private directory.
Replace both example values with your own.

```json
{
  "deny_tools": ["dangerous_tool"],
  "private_paths": ["/absolute/path/to/private-material"]
}
```

Save the settings in `~/.safe-yolo/customizations.json`. If the file
already exists, merge your changes with the settings you want to keep.
Install, update, rollback, and uninstall preserve this file.

`deny_tools` matches exact normalized tool IDs. Use absolute paths for
`private_paths`. These settings can only add restrictions. Invalid JSON,
unknown fields, or oversized settings block calls. Edit the file outside
the agent session and run `safe-yolo doctor` afterward.

If you change the Python source, build a separate release with a unique
version. Editing an installed release invalidates its integrity checks.

## Roll back or uninstall

To restore the previous runtime and hook for one agent, run

```sh
safe-yolo rollback --harness cursor
```

To remove the integration instead, run

```sh
safe-yolo uninstall --harness cursor
```

Replace `cursor` with your integration ID. Omit `--harness` to act on all
active integrations. Restart the affected agents and verify the result.
For OpenCode, [restart every server that loaded the plugin](harness-support.md#opencode-v2).

Safe YOLO checks for conflicting edits before restoring settings. Claude Code
keeps other `PreToolUse` hooks added after installation. Older configurations
that already contained an enforcement hook may need manual review.
The legacy `deactivate` command restores the exact previous configuration,
which can reactivate an older hook.

Uninstall leaves downloaded releases, management commands, customizations,
and recovery files on disk.
