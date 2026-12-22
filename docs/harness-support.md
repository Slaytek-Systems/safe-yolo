# Supported coding agents

Use the ID in the second column with `safe-yolo install --harness`.
[Install Safe YOLO](download-install.md) before checking activation.

| Agent | Install ID | Status | How to activate |
| --- | --- | --- | --- |
| Codex | `codex` | Supported | Restart and approve Safe YOLO in `/hooks` after every install or update. |
| Claude Code | `claude-code` | Beta | Restart and check the `PreToolUse` hook in `/hooks`. |
| Cursor | `cursor` | Beta | Cursor reloads user hooks automatically. |
| [OpenCode V2](#opencode-v2) | `opencode` | Beta | Restart the server and check `opencode api plugin.list`. |
| [Antigravity](#antigravity) | `antigravity` | Beta | Start a new session and check `/hooks`. |
| [Antigravity in T3 Code](#antigravity-in-t3-code) | `antigravity-t3` | Beta | Install with Antigravity and start a new Antigravity thread. |

Devin and Grok have adapters for development only. The installer, doctor,
and deactivation commands don't support them. Run `safe-yolo harnesses` to see
which agents Safe YOLO detects and the support status of each one.

## Configuration locations

By default, Codex reads `~/.codex/hooks.json`, Claude Code reads
`~/.claude/settings.json`, and Cursor reads `~/.cursor/hooks.json`.

Each installation records its configuration directory. Before changing
`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `OPENCODE_CONFIG_DIR`, `XDG_CONFIG_HOME`,
or `--config-home`, uninstall the affected integration. Then install it
again in the new location. Updates use the recorded directory.

## OpenCode V2

Safe YOLO installs one file, `plugins/safe-yolo.js`. It leaves other plugins
and `opencode.json` alone. It uses the first available location in this
order, ignoring empty environment variables.

1. `OPENCODE_CONFIG_DIR`
2. `$XDG_CONFIG_HOME/opencode`
3. `~/.config/opencode`

The plugin must be a regular file. Neither the file nor the `plugins`
directory can be a symlink. Safe YOLO only replaces a plugin that matches
an installed release or the retired V1 plugin with changes limited to its
five pin constants. It backs up the V1 file first.

### Check compatibility

Safe YOLO has been tested with OpenCode 2.3.2. If `opencode` is on `PATH`,
the installer expects a single version line like `opencode v2.3.2` or
`2.3.2` within 30 seconds. If the executable is absent, installation can
proceed without a version check.

OpenCode V1 can't load the V2 plugin. Automatic detection skips V1 and
continues with other agents. An explicit `--harness opencode` install stops
to preserve the V1 hook.

Once loaded, the plugin blocks the tool call if the adapter denies it,
fails, returns no decision, or takes longer than 10 seconds. On a pipe
error or timeout the plugin stops the bootstrap and adapter processes.

### Check the running server

If you use the background service, run `opencode service restart` first.
If setup fails, OpenCode logs `failed to load plugin` and runs without
Safe YOLO. Doctor can pass in this case. Check the same server and location
your session uses. The command below can select or start the default server.

```sh
opencode api plugin.list
```

Look for `safe-yolo` with `"state":{"status":"active"}`. Check that the
source points to the installed `plugins/safe-yolo.js`. A failed plugin
shows `"status":"failed"` and an error. If the list is empty just after
startup, check again once the plugins finish loading. The similarly named
`opencode plugin list` omits status and also lists failed plugins.

### Remove the plugin

Uninstall, and deactivate when there was no previous file, copy the plugin to
`~/.safe-yolo/backups/`, check the copy, check the plugin still has the bytes
Safe YOLO installed, and only then delete it. The copy's name comes from the
plugin's digest. A failed fresh install removes its plugin the same way, into
that attempt's own `backups/pre-opencode-…` folder as `failed-safe-yolo.js`. If an
uninstall stops after deleting the plugin, doctor reports the plugin missing,
and running uninstall again finds that copy and finishes. If the plugin is
missing and no matching copy exists, or the plugin changed, uninstall refuses
and changes nothing. `deactivate` restores the exact previous file when there
was one. After uninstall, restart each OpenCode server that loaded Safe YOLO
and confirm the plugin is absent.

The OpenCode adapter treats OpenCode's credential stores as credentials: the
V1 `auth.json` and the V2 SQLite database, `opencode.db` in OpenCode's data
folder (`$XDG_DATA_HOME/opencode`, otherwise `~/.local/share/opencode`, or
`OPENCODE_DB`), with its `-wal`, `-shm` and `-journal` files.

## Antigravity

Keep every top-level value in `hooks.json` a named hook object. A string such
as a top-level description makes the CLI reject the file and log
`loaded 0 named hooks`, even if the ACP server accepts it.

Antigravity support targets the `agy` CLI and its
[hooks contract](https://antigravity.google/docs/hooks). Safe YOLO owns one
named group, `safe-yolo`, in `config/hooks.json` under the Gemini root. It
finds the root this way: the `--config-home` folder if given, otherwise
`~/.gemini`. `agy` 1.5.12 does not read `GEMINI_HOME`, so install ignores
it. The group install writes is:

```json
{
  "safe-yolo": {
    "enabled": true,
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "<pinned bootstrap>", "timeout": 10}]}
    ]
  }
}
```

The pinned bootstrap runs `--entry antigravity_v3` and passes the root as
`--harness-home`. Other named groups in the file are kept as they are and not
judged. Install, update, uninstall and deactivate refuse, and leave the hooks
file unchanged, when it holds a duplicate key anywhere or a number that Safe
YOLO would not write back character for character, such as `1e400`,
`1e-400`, `0.1234567890123456789`, `1.50` or `-0`; doctor reports it.
`<root>/config` must not be a symlink, and `hooks.json`, when it exists, must
be a regular file inside the chosen root. Install, doctor, update, rollback,
uninstall and deactivate all apply that rule. The check runs before the write,
so a link swapped in between them is not caught. Rollback also runs the
previous hook command's allow and deny check first, and refuses when that
command cannot start or replies wrongly. A group is Safe YOLO's only when it equals, field for field, what the
installer writes for the pin the receipt records; only the `python3`
interpreter path may differ, the command must keep the installer's spelling
and flag order, and `timeout` must be an integer. Doctor requires that group
once.

First install refuses, and leaves the hooks file unchanged, when a
`safe-yolo` group is already there. It may already have created the launcher
and the release under the Safe YOLO home. The exception is a group of that
same shape whose command runs a release under this Safe YOLO home's
`releases/` folder that verifies against the command's non-empty manifest pin
and lists the `antigravity_v3` entrypoint, through a bootstrap that exists,
with entry `antigravity_v3`. That is the old hand-made wiring. Install backs the
file up and replaces only that group. Uninstall removes only the `safe-yolo`
group. Deactivate restores the exact previous file.

### What happens when a hook fails

Antigravity runs a hook's decision only when the hook exits 0 and prints
JSON: `{"decision":"allow"}` passes the call on and
`{"decision":"deny","reason":"…"}` blocks it. A hook that exits non-zero is
ignored, so the call runs. For this entry the bootstrap therefore replies with
a deny and exit 0 when the release fails verification or is missing, or when
the adapter exits non-zero or prints no decision. It picks this behaviour only
from the value of `--entry`, and its stdout holds that one reply; usage and
help go to stderr. A hook that crashes before
it can reply, runs past its 10-second timeout, or prints garbage still fails
open, and Antigravity offers no fail-closed setting.

Doctor checks the group, the release and allow and deny canaries. The
canaries run the exact command in the hooks file the way Antigravity does:
split into words, no shell, the hook's timeout. A command that cannot start,
for example after its `python3` was moved, makes doctor unhealthy and is named.
Doctor cannot prove Antigravity loaded the hook. Start a new
Antigravity session, run `/hooks` and confirm the `safe-yolo` `PreToolUse`
hook is listed.

## Antigravity in T3 Code

T3 Code runs Antigravity from a profile folder of its own, under
`~/.t3/userdata/providers/antigravity/`, and passes it as `--gemini-dir`. That
folder has its own `config/hooks.json`, so one machine can have two.
`safe-yolo install --harness antigravity` covers both: `~/.gemini` as the
`antigravity` harness and the T3 Code profile as `antigravity-t3`. Each has its
own receipt, and doctor, update, rollback and uninstall act on both. When T3
Code has made no profile yet, only `~/.gemini` is covered; run the install
again after the first Antigravity thread in T3 Code. With more than one
profile, install names them and asks for
`--harness antigravity-t3 --config-home <profile>`. If T3 Code later moves to
a new profile folder, the new folder has no hook until install runs again;
doctor still checks the old one and does not notice.

## Agent documentation

- [Claude Code hooks](https://code.claude.com/docs/en/hooks)
- [Cursor hooks](https://cursor.com/docs/hooks)
- [OpenCode plugins](https://opencode.ai/docs/plugins/) and [server hooks](https://opencode.ai/docs/build/plugins/server/)
- [Grok plugins and hooks](https://docs.x.ai/build/features/skills-plugins-marketplaces)
- [Antigravity hooks](https://antigravity.google/docs/hooks)
