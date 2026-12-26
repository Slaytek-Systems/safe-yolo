# How Safe YOLO checks a tool call

Before a tool runs, the agent sends a request to its hook. An adapter
translates the request into a form the shared Python engine understands.
The engine checks the visible action. The adapter returns the decision in
the format the agent expects.

## Decisions

- `allow` lets the agent continue.
- `deny` stops the call and suggests a safer way to complete the task.

The default is `allow`. Unknown tools and unreadable payloads don't establish
a restricted action. A failure to start a hook is a separate case.
[Each agent handles hook failures differently](harness-support.md).

## What the rules cover

The engine checks for destructive file and Git operations, direct deployments,
infrastructure changes, privileged execution, public listeners, credential
access, and changes to Safe YOLO or its hooks. It also checks remote commands,
recursive searches, and commands that signal processes or stop services.

The v3 adapters allow `rm`, `unlink`, `rmdir`, `delete_file`, and `remove_file`
in designated scratch directories. The default roots are `/tmp` and `~/tmp`.
Providing `--scratch` to an adapter replaces the defaults. A project inside
a scratch directory shares that exception.

A pull request can merge in the current repository under its normal checks.
Safe YOLO blocks `gh pr merge --admin` and merges that select a different
repository through `-R` or `--repo`. Use the repository's release workflow
for deployments.

An ordinary push to `main` or a single named tag is allowed. The ref name
alone says nothing about whether the push rewrites history. Force pushes,
ref deletion and bulk `--tags` pushes remain restricted. GitHub API writes
and outbound HTTP requests, including authenticated requests, POSTs and
uploads, are routine development work. The engine does not infer the effect
of an API call from its method, URL or body. Credential path rules still apply.

## Disk, system and account commands

The engine reserves `dd`, `mkfs` and `mkfs.*`, `fdisk`, `diskutil`,
`launchctl` and `osascript` for operators. These tools can overwrite disks
or control the OS. Standalone help and version flags are allowed, as are
`fdisk -l` or `--list`, `diskutil list` or `info`, and `launchctl list` or
`print`. The engine does not try to interpret AppleScript.

Use `core-edge archive` to retain a record's history. The engine refuses
`core-edge delete` and `core-edge purge`. Reads, writes, tasks and notes work.

Railway variable listings and `railway environment config` can print secret
values, even in JSON. Use `railway status` or a check that reports only
whether a value exists. Status, logs and link commands remain available.

Global Codex `AGENTS.md` and the `rules` directory require operator
maintenance. This covers the default `~/.codex` and the Codex adapter's
configured directory. Reading guidance and editing project guidance work.

## Shell commands

Safe YOLO checks each visible command in a chain separated by `&&`, `||`,
`;`, `|`, `&`, a newline, or parentheses. A `cd` changes how later paths
resolve. Quoted text and heredoc bodies count as data. Shells disagree about
an apostrophe in `"${x:-it's}"`, and the hook isn't told which shell will run.
The engine reads such a command as bash, a POSIX `sh`, and zsh would, and
refuses it if any of those readings runs a restricted command.

The engine doesn't trace data through a script, interpreter, or wrapper.
It can miss effects hidden behind a variable or a tool it doesn't recognize.
Use operating system permissions and provider controls to limit what the
agent can do, even when a hook never runs. The rule for signals and services
below reads further into a command than the other rules do.

## Recursive searches

A search across an entire storage root can slow down other work on the
same machine. The engine checks `grep -r`, `rg`, and `find` at the start of a
simple command. It also checks the `path` field of native grep tools.

- For recursive grep and `rg`, the restricted roots include `/`, `/home`,
  `/Users`, the user's home, `/tmp`, `/var`, and `/var/tmp`. Under the user's
  home they include `.local`, `.local/state`, `.local/share`, `.cache`, and
  agent configuration directories.
- For `find`, the rule covers only `/`, `/home`, `/Users`, and the user's home.
  A maximum depth of three or less is allowed. An initial `-prune` also
  qualifies, optionally after one `-mindepth` of three or less, provided
  there's no `-depth` or later `-mindepth` above three. The parser only
  evaluates short ASCII numbers.

Shell paths can be absolute or start with `~` or `$HOME`. Unquoted `$HOME`
is ambiguous if the home path contains spaces or glob characters. Native
grep tools require an absolute path for this check. The rule allows named
subdirectories, relative paths, and searches it can't resolve.

## Signals and services

A process number is usually in a variable, so the engine can't tell a test run
from the manager that keeps every user service alive. It refuses `kill`,
`pkill`, and `killall` whatever the target. These forms still work:

- `kill -l` and `--help`, which only print.
- `kill -0`, which sends no signal.
- `kill $!` and `kill %1` after the same shell starts a job with `&`, until
  it runs `wait`. A number copied into a variable first is refused.

It refuses these service commands, with or without `--user`:

- `systemctl` with `stop`, `kill`, `isolate`, `exit`, `halt`, `poweroff`,
  `reboot`, `soft-reboot`, `kexec`, `default`, `rescue`, `emergency`, or
  `switch-root`.
- `systemctl disable --now`, `mask --now`, `start --job-mode=isolate`, and
  starting a unit such as `exit.target` that ends the session.
- `loginctl terminate-*` and `kill-*`.
- `halt`, `poweroff`, `reboot`, and `shutdown`.

Status, list, show, log, `start`, and `restart` commands work.

This rule finds the command in chains, loops, functions, and substitutions. It
also looks behind `command`, `builtin`, `exec`, `env`, `nohup`, `timeout`,
`xargs`, `find -exec`, `sh -c`, `eval`, `trap`, `ssh`, and similar wrappers.
If no shell could read a command to its end, it searches the text for these
commands and refuses what it finds.
It's a guard rail. A script file, another language, a launcher it doesn't
list, or a tool such as `fuser -k` can still send a signal.

`tests/unit/test_consequence_laws.py` checks these rules on generated shell
commands. It also lists each thing the first engine restricted that this one
allows, and fails if that list grows.

## SSH

The engine allows forwarding without a remote session and ordinary remote
commands it can read. It blocks interactive shells, subsystems, alternate
configuration files, and restricted commands on either end of the connection.
The Devbox maintenance exception requires an exact host and command match.
Options that can redirect the connection invalidate the exception.

## What persists between calls

Repeating a denied action receives the same decision under the same policy.
There are no approval tokens, timeouts that grant permission, or retry limits.

The [local deletion report](deletion-observation.md) records selected attempts
after the decision. The engine never reads the report to decide what to allow.
A logging failure leaves the decision unchanged.

## Installation and integrity

The installer records the release and configuration directory for each
agent. Each hook points to a bootstrap program in a versioned release.
The bootstrap checks the release against its pinned manifest and passes
the configured directories to the adapter so it can protect custom paths.

The installation record lets doctor verify the files and run sample calls.
It doesn't prove that a running agent has loaded the hook. Follow the
[activation instructions](harness-support.md) after installing or updating.

Run maintenance outside the agent session. The policy protects its own
configuration and runtime from direct changes by the agent.
