# Safe YOLO

**Maximum agency, minimal regret.**

Let your coding agent edit files, run tests, and push a branch without
stopping for approval at every step. Safe YOLO adds a local hook to the
agent you already use. When it sees a risky action like a force push, it
blocks that call and suggests a safer way to finish the job.

These defaults grew out of daily use. Start with them, then ask your agent
to help you decide what else you want to protect.

[Install Safe YOLO](docs/download-install.md) · [Check agent support](docs/harness-support.md) · [Download a release](https://github.com/Slaytek-Systems/safe-yolo/releases)

## What gets blocked?

Safe YOLO allows calls by default. A local hook checks each call against a
short list of rules. Here are a few examples from a project outside a temporary
directory.

| Task | Allowed | Blocked |
| --- | --- | --- |
| Publish a change | `git push origin feature` | `git push --force origin feature` |
| Search for a setting | `rg timeout src/` | `rg timeout /` |
| Clean up a file | `mv draft.md archive/` | `rm draft.md` |
| Merge a pull request | `gh pr merge 42 --squash` | `gh pr merge 42 --admin` |
| Check on a process | `ps -p 1148` | `kill 1148` |
| Check on a service | `systemctl --user status app` | `systemctl --user stop app` |

The rules also cover direct deployments and infrastructure changes, privileged
commands, interactive or hidden remote execution, public network listeners,
credential access, and changes to Safe YOLO itself. Some deletion commands
are allowed in designated scratch directories, by default `/tmp` and `~/tmp`.

**Safe YOLO is not a sandbox.** It checks what the agent sends to the hook.
It can't see inside arbitrary scripts or stop a tool call that never reaches
the hook. Keep access controls, branch protection, and backups in place.
[Read the policy and its limits](docs/architecture.md).

## Get started

Safe YOLO runs locally on Linux with Python 3.12 or newer. Hook checks use
the Python standard library and need no network connection or background
service.

| Integration | Support |
| --- | --- |
| Codex | Supported |
| Claude Code, Cursor, OpenCode V2, Antigravity, Antigravity in T3 Code | Beta |
| Devin, Grok | Adapter only, no installer |

1. [Check the requirements and install for one agent](docs/download-install.md).
   The installer changes that agent's settings across projects for your user.
2. [Activate the hook in your agent](docs/harness-support.md). Codex requires
   an existing unsandboxed configuration with native approvals disabled.
   Review the hook in `/hooks` after every install or update.
3. Run `safe-yolo doctor`. It checks the installed files and tests the hook
   directly. Confirm that your running agent loaded it, too.

## Make it yours

Ask your agent to review the defaults with you. Here's a starting prompt.

> Read the Safe YOLO policy and installation guide. Compare the defaults
> with how I work in this project. Explain what would still be allowed,
> suggest any extra tools or paths worth blocking, and draft a
> `customizations.json` file for me to review. Leave my settings unchanged.

[Local settings](docs/download-install.md#add-local-restrictions) can add
restrictions and survive updates. Apply them yourself outside the agent
session. To change a built-in rule, work with your agent in a separate
source checkout and build your own version.

## Learn more

- [Update, customize, roll back, or uninstall](docs/download-install.md#update)
- [See what Safe YOLO records locally about deletion attempts](docs/deletion-observation.md)
- [Troubleshoot an installation](https://github.com/Slaytek-Systems/safe-yolo/blob/main/docs/operational-handoff.md)
- [Build and verify a release](https://github.com/Slaytek-Systems/safe-yolo/blob/main/PUBLISHING.md)

## License

You can use and modify Safe YOLO for your own work, including commercial work.
You can share unmodified releases with the notice included. See the
[distribution terms](DISTRIBUTION-LICENSE.txt) for the full permission and warranty disclaimer.
