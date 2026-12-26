from __future__ import annotations

from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import shlex
from typing import Any, Literal

from engine import broad_search, process_stop
from engine.consequences_v2 import _RAILWAY_GROUP_VALUE_OPTIONS, _UNQUOTED, ConsequenceKernel, Decision as V2Decision


Outcome = Literal["allow", "deny"]

_SYSTEM_READS = {
    "dd": (),
    "mkfs": (),
    "fdisk": ("-l", "--list"),
    "diskutil": ("list", "info", "help"),
    "launchctl": ("list", "print", "help"),
    "osascript": (),
}


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    consequence: str | None = None
    display: str | None = None


class DenyOnlyKernel(ConsequenceKernel):
    """Default-open direct-consequence policy with no approval outcome.

    The proven v2 recognizers remain the narrow detection seam. This kernel
    collapses every recognized consequence into a final denial; no receipt or
    human-response state exists in this release or its adapters.
    """

    def __init__(self, *, observation_dir: str | Path | None = None,
                 observation_harness: str = "unknown", customizations_path: Path | None = None,
                 user_home: str | Path | None = None, **options: Any) -> None:
        super().__init__(**options)
        self.user_home = os.path.normpath(Path(user_home).expanduser() if user_home else Path.home())
        codex = Path(self.user_home) / ".codex"
        self.enforcement_paths += tuple(self._path(str(codex / name)) for name in ("AGENTS.md", "rules"))
        self.observation_dir = observation_dir
        self.observation_harness = observation_harness
        self.customization_error = False
        self.denied_tools: set[str] = set()
        if customizations_path is not None:
            try:
                with customizations_path.open('rb') as handle:
                    content = handle.read(65537)
                if len(content) > 65536:
                    raise ValueError('customizations too large')
                settings = json.loads(content)
                if not isinstance(settings, dict) or set(settings) - {'deny_tools', 'private_paths'}:
                    raise ValueError('unknown customization fields')
                for values in settings.values():
                    if not isinstance(values, list) or not all(isinstance(value, str) and value for value in values):
                        raise ValueError('customizations must be lists of nonempty strings')
                paths = settings.get('private_paths', [])
                if any(not Path(path).is_absolute() for path in paths):
                    raise ValueError('private paths must be absolute')
                # A private path that can't be resolved is an error, not a guess.
                self.private_paths = tuple(Path(os.path.realpath(path)) for path in paths)
                for path in self.private_paths:
                    try:
                        os.stat(path)
                    except OSError as error:
                        if error.errno == errno.ELOOP:
                            raise ValueError('private path is a symlink loop') from error
                self.credential_paths += self.private_paths
                self.denied_tools = {name.lower() for name in settings.get('deny_tools', [])}
            except FileNotFoundError:
                if customizations_path.is_symlink():
                    self.customization_error = True
            except (OSError, RecursionError, ValueError, TypeError):
                self.customization_error = True

    def evaluate(self, payload: dict[str, Any]) -> Decision:
        decision = self._evaluate(payload)
        if self.observation_dir is not None:
            try:
                from engine.deletion_observation import observe
                observe(payload, decision, self)
            except Exception:
                import sys
                try:
                    sys.stderr.write("Safe YOLO observation unavailable\n")
                except Exception:
                    pass
        return decision

    def _evaluate(self, payload: dict[str, Any]) -> Decision:
        tool_name = str(payload.get("tool_name") or "").lower()
        if self.customization_error:
            return Decision('deny', 'customization.invalid', 'repair customizations.json through operator maintenance')
        if tool_name in self.denied_tools:
            return Decision('deny', 'customization.tool', 'tool denied by your local customizations')
        if tool_name in {"stateful_shell", "write_to_process"}:
            return Decision(
                "deny",
                "interactive.process_write",
                "write to a process whose execution context cannot be classified",
            )
        recognized = super().evaluate(payload)
        if (
            self._direct_help_request(payload)
            and recognized.outcome == "approval_required"
        ):
            return Decision("allow")
        if recognized.outcome != "allow":
            return Decision("deny", recognized.consequence, recognized.display)
        try:
            stop = process_stop.inspect(payload)
        except Exception:  # a recognizer that cannot read the call has no decision to give
            stop = None
        if stop:
            return Decision("deny", stop.consequence, stop.display)
        try:
            search = broad_search.inspect(payload, self.user_home)
        except Exception:  # a recognizer that cannot read the call has no decision to give
            search = None
        if search:
            return Decision(
                "deny",
                "filesystem.broad_search",
                f"recursive {search.tool} search of the whole storage root {search.root}",
            )
        return Decision("allow")

    def _each_command(self, command: str, cwd: Path) -> V2Decision:
        """Judge the chain again as a shell splits it; the older splitter can lose a command.

        This reading only adds denials.
        """
        decision = super()._each_command(command, cwd)
        if decision.outcome != "allow":
            return decision
        try:
            commands = list(process_stop.visible_commands(command))
        except Exception:  # a reader that cannot read the call has no decision to give
            return decision
        for words, _, _ in commands:
            restricted = self._restricted_command(words)
            if restricted:
                return restricted
        try:
            judged = [words for words, _ in self._commands(self._chain_tokens(command)) if words]
        except ValueError:
            judged = []
        if [words + redirects for words, redirects, _ in commands] == [
            [word.translate(_UNQUOTED) for word in words] for words in judged
        ]:
            return decision
        directories: dict[Any, Path] = {}
        for words, redirects, subshell in commands:
            words = words + redirects
            around = subshell
            while around not in directories and around is not None:
                around = around.outer
            here = directories.setdefault(subshell, directories.get(around, cwd))
            if Path(words[0]).name == "cd":
                operands = self._cd_operands(words[1:])
                if len(operands) == 1:
                    directories[subshell] = self._resolve_from(operands[0], here)
                continue
            decision = self._shell(shlex.join(words), here)
            if decision.outcome != "allow":
                return decision
        return decision

    def _remote_shell(self, command: str, cwd: Path, *, residuals: bool = True) -> V2Decision:
        decision = super()._remote_shell(command, cwd, residuals=residuals)
        if decision.outcome == "allow":
            for words, _, _ in process_stop.visible_commands(command):
                restricted = self._restricted_command(words)
                if restricted:
                    return restricted
        return decision

    @classmethod
    def _restricted_command(cls, words: list[str]) -> V2Decision | None:
        name, args = Path(words[0]).name, words[1:]
        if name.startswith("mkfs."):
            name = "mkfs"
        if name in _SYSTEM_READS:
            if args in (["--help"], ["--version"], ["-h"]) or (args and args[0] in _SYSTEM_READS[name]):
                return None
            return V2Decision("operator_only", "system.modify", f"control disks or the operating system with {name}")
        if name == "core-edge":
            options, operands, after = cls._parse_options(args, "", ("--space",))
            if (operands + after)[:1] in (["delete"], ["purge"]) and not options & {"--help", "-h"}:
                return V2Decision("operator_only", "records.delete", "delete or purge Core records")
        if name == "railway":
            letters, values = _RAILWAY_GROUP_VALUE_OPTIONS
            options, operands, after = cls._parse_options(args, letters, (*values, "--team", "--workspace"))
            operands += after
            if not operands or options & {"--help", "-h"}:
                return None
            group = operands[0]
            verb = operands[1] if len(operands) > 1 else None
            setting = any(opt.partition("=")[0] in {"--set", "--set-from-stdin"} for opt in options)
            listing = verb in {"list", "ls", "get"} or (verb is None and not setting)
            if (group in {"variable", "variables", "var", "vars"} and listing) or (
                group in {"environment", "env"} and verb == "config"
            ):
                return V2Decision("operator_only", "credentials.access", "print Railway configuration or variable values")
        return None

    @staticmethod
    def _direct_help_request(payload: dict[str, Any]) -> bool:
        tool_name = str(payload.get("tool_name") or "").lower()
        tool_input = payload.get("tool_input")
        if tool_name not in {"bash", "shell", "exec_command"} or not isinstance(
            tool_input, dict
        ):
            return False
        command = tool_input.get("command") or tool_input.get("cmd")
        if not isinstance(command, str):
            return False
        if "\n" in command or any(
            marker in command for marker in ("$", "`", "(", ")", "{", "}", "#")
        ):
            return False
        try:
            lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;<>")
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = list(lexer)
        except ValueError:
            return False
        if any(token and set(token) <= set("|&;<>") for token in tokens):
            return False
        for token in tokens[1:]:
            if token == "--":
                break
            if token in {"-h", "--help", "-V", "--version"}:
                return True
        return False

    @staticmethod
    def _production_mutation(tokens: list[str]) -> bool:
        executable = tokens[0].rsplit("/", 1)[-1]
        args = tokens[1:]
        if executable == "gh":
            command = DenyOnlyKernel._gh_command_args(args)
            if command[:2] == ["pr", "merge"]:
                return DenyOnlyKernel._gh_repo_override(args) or any(
                    token == "--admin" or token.startswith("--admin=")
                    for token in command[2:]
                )
            return command[:2] in (
                ["release", "create"],
                ["release", "delete"],
                ["repo", "delete"],
            )
        return ConsequenceKernel._production_mutation(tokens)

    @staticmethod
    def _gh_repo_override(args: list[str]) -> bool:
        return any(
            token == "--repo"
            or token.startswith("--repo=")
            or token.startswith("-R")
            for token in args
        )

    @staticmethod
    def _gh_command_args(args: list[str]) -> list[str]:
        remaining = list(args)
        while remaining:
            token = remaining[0]
            if token in {"-R", "--repo", "--hostname"}:
                if len(remaining) < 2:
                    return []
                remaining = remaining[2:]
                continue
            if token.startswith("-R") and token != "-R":
                remaining = remaining[1:]
                continue
            if token.startswith(("--repo=", "--hostname=")):
                remaining = remaining[1:]
                continue
            break
        return remaining
