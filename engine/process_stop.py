"""Recognize a shell command that signals a process or stops user services.

A process number is usually in a variable, so its value can't be judged here.
Sending a signal is refused whatever the target, apart from forms that send
none and jobs the same script started. The reader finds the command word
wherever the shell would run one: in chains, loops and substitutions, and
behind the wrappers listed below. It never reads script files, other
languages or launchers it doesn't list. Words that are only data, such as an
`echo` argument or a quoted heredoc body, are not commands.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import islice, product
import re
from typing import Any, Iterator, NamedTuple

from engine.broad_search import _FIND as FIND_OPTIONS
from engine.consequences_v2 import ConsequenceKernel
from engine.ssh_command import parse_ssh_invocation

SIGNAL = "process.signal"
SERVICE = "service.stop"
MAX_DEPTH = 24  # scripts inside scripts; deeper ones are left unread
MAX_READINGS = 64  # values tried for the variables of one service command

# Private characters that stand for shell expansions inside a word.
_JOB = "\ue100"  # $!, the last job this shell started
_UNKNOWN = "\ue101"  # any other expansion; a plain variable's name follows, up to _END
_END = "\ue102"
_VARIABLE = re.compile(rf"{_UNKNOWN}(\w+){_END}")

_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "coproc", "!", "{", "}"})
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
_JOB_TARGET = re.compile(rf"{_JOB}|%(?:[0-9]+|[%+-])")
_HEREDOC = re.compile(r"[ \t]*((?:'[^']*'|\"[^\"]*\"|\\.|[^\s;&|<>()'\"\\])+)", re.S)
_ANSI_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|[uU]([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(.))", re.S)
_ANSI_LETTERS = {"n": "\n", "t": "\t", "r": "\r"}
_SIGNAL_OPTION = re.compile(r"-[A-Za-z0-9][A-Za-z0-9+-]*")
_EMPTY_PARENTHESES = re.compile(r"\(\s*\)")
# ${x:-word} and its kin. Inside double quotes, bash lets a ' in the word open a
# quote and dash reads it as a character, so a script with one is read both ways.
_DEFAULT = re.compile(r"\$\{!?(?:\w+|[@*#?$!-])(?:\[[^\]]*\])?:?[-=?+]")
_SEPARATOR = re.compile(r";;&|;;|;&|;|\|&|\||\n")
_REDIRECT = re.compile(r"<<<|<<-?|<>|<&|<|&>>?|>>|>&|>\||>")
_SHELLS = frozenset({"bash", "dash", "fish", "ksh", "sh", "zsh"})

_SIGNAL_SENDERS = frozenset({"kill", "pkill", "killall"})
# Sole first words that make each command print something and do nothing else.
_LISTINGS = {
    "kill": frozenset({"-l", "-L", "--list", "--table", "--help", "--version"}),
    "pkill": frozenset({"--help", "--version"}),
    "killall": frozenset({"-l", "--list", "--help", "--version"}),
}
# systemctl's own short names, with the arguments that stop nothing.
_POWER_COMMANDS = {
    "halt": frozenset({"--help"}),
    "poweroff": frozenset({"--help"}),
    "reboot": frozenset({"--help"}),
    "shutdown": frozenset({"--help", "--show", "-c"}),
}


class _Verbs(NamedTuple):
    stopping: frozenset[str]
    value_letters: str
    value_options: tuple[str, ...]


_ENDING = ("exit", "halt", "kexec", "poweroff", "reboot", "soft-reboot")
_CONTROLLERS = {
    # From `systemctl --help` (systemd 255).
    "systemctl": _Verbs(
        frozenset({"stop", "kill", "isolate", "default", "rescue", "emergency", "switch-root", *_ENDING}),
        "HMtpPsno",
        ("--host", "--machine", "--type", "--state", "--property", "--job-mode", "--check-inhibitors",
         "--kill-whom", "--kill-who", "--kill-value", "--signal", "--what", "--legend", "--preset-mode",
         "--root", "--image", "--image-policy", "--lines", "--output", "--boot-loader-menu",
         "--boot-loader-entry", "--reboot-argument", "--timestamp", "--drop-in", "--when", "--message"),
    ),
    # From `loginctl --help` (systemd 255).
    "loginctl": _Verbs(
        frozenset({"terminate-session", "terminate-user", "terminate-seat", "kill-session", "kill-user"}),
        "HMpPsno",
        ("--host", "--machine", "--property", "--kill-whom", "--kill-who", "--signal", "--lines", "--output"),
    ),
}
# Starting one of these units is how systemd itself carries out the verb.
_ENDING_UNITS = frozenset(f"{verb}.target" for verb in (*_ENDING, "shutdown"))


class _Wrapper(NamedTuple):
    """How to find the command another command runs."""

    value_letters: str = ""
    value_options: tuple[str, ...] = ()
    operands: int = 0  # words of its own before the command


_WRAPPERS = {
    "builtin": _Wrapper(),
    "command": _Wrapper(),
    "doas": _Wrapper("Cu"),
    "env": _Wrapper("uC", ("--unset", "--chdir")),
    "exec": _Wrapper("a"),
    "ionice": _Wrapper("cnpPu", ("--class", "--classdata", "--pid", "--pgid", "--uid")),
    "nice": _Wrapper("n", ("--adjustment",)),
    "nohup": _Wrapper(),
    "setsid": _Wrapper(),
    "stdbuf": _Wrapper("ioe", ("--input", "--output", "--error")),
    "sudo": _Wrapper(
        "CDghpRrTtUu",
        ("--close-from", "--chdir", "--group", "--host", "--prompt", "--chroot", "--role",
         "--command-timeout", "--type", "--other-user", "--user"),
    ),
    "systemd-run": _Wrapper(
        "HMupE",
        ("--host", "--machine", "--unit", "--property", "--description", "--slice", "--expand-environment",
         "--service-type", "--uid", "--gid", "--nice", "--working-directory", "--setenv", "--path-property",
         "--socket-property", "--timer-property", "--on-active", "--on-boot", "--on-startup",
         "--on-unit-active", "--on-unit-inactive", "--on-calendar"),
    ),
    "time": _Wrapper("fo", ("--format", "--output")),
    "timeout": _Wrapper("ks", ("--kill-after", "--signal"), operands=1),
    "xargs": _Wrapper(
        "adEILnPs",
        ("--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars", "--process-slot-var"),
    ),
}


_Variables = dict[str, set[str]]


class Hit(NamedTuple):
    consequence: str
    display: str


@dataclass
class _Command:
    words: list[str]
    after_job: bool  # an earlier command of this script went to the background
    stdin: str | None = None  # a here-string or heredoc body
    inputs: int = 0  # redirections of standard input so far; the last one counts


class _Reader:
    """Read one script into its simple commands, those in substitutions included.

    One pass over the text. Expansions become the private characters above,
    and the script of a substitution is read in place. Text the shell would
    reject ends the reading; commands already read are kept.
    """

    def __init__(self, text: str, depth: int = 0, job: bool = False, dash: bool = False) -> None:
        self.text = text
        self.at = 0
        self.commands: list[_Command] = []
        self.job = job
        self.depth = depth
        self.heredocs: list[tuple[_Command, int, str, bool, bool]] = []
        self.dash = dash  # read "${x:-it's}" as dash does
        self.ambiguous = False
        self.subshells = 0  # times `((` turned out to open two subshells

    def read(self) -> list[_Command]:
        self._script("")
        return self.commands

    def _next(self, offset: int = 0) -> str:
        return self.text[self.at + offset : self.at + offset + 1]

    def _script(self, closing: str) -> None:
        """Read commands up to the closing mark, which is left unread."""
        self.depth += 1
        command = _Command([], self.job)
        word: list[str] | None = None
        quoted = False
        redirect = ""
        head = ""  # the first word that is not a keyword
        testing = False  # inside [[ ]], where | and ( are not shell marks
        cases = 0
        groups: list[bool] = []  # open subshells, each with the job state around it

        def add(text: str) -> None:
            nonlocal word
            if word is None:
                word = []
            word.append(text)

        def end_word() -> None:
            nonlocal word, quoted, redirect, head, testing
            if word is not None:
                value = "".join(word)
                if redirect == "<<<":
                    command.stdin = value
                elif not redirect:
                    command.words.append(value)
                    if not head and value not in _KEYWORDS:
                        head = value
                        testing = value == "[["
                    elif value == "]]" and not quoted:
                        testing = False
                redirect = ""
            word, quoted = None, False

        def end_command() -> None:
            nonlocal command, redirect, head, testing, cases
            end_word()
            cases += (head == "case") - (head == "esac")
            self.job = self.job and head != "wait"  # a finished job's number can be reused
            if command.words:
                self.commands.append(command)
            command = _Command([], self.job)
            redirect, head, testing = "", "", False

        while self.at < len(self.text):
            char = self._next()
            if char == "\\":
                if self._next(1) != "\n":
                    add(self._next(1))
                    quoted = True
                self.at += 2
            elif char == "'":
                end = self.text.find("'", self.at + 1)
                if end < 0:
                    self.at = len(self.text)
                    break
                add(self.text[self.at + 1 : end])
                quoted = True
                self.at = end + 1
            elif char == '"':
                self.at += 1
                add(self._expansions('"'))
                quoted = True
                self.at += 1
            elif char == "$" and self._next(1) == "'":
                add(self._ansi_quote())
                quoted = True
            elif char == "$" and self._next(1) == '"':
                self.at += 1
            elif char in "$`":
                add(self._expansion())
            elif char in "<>" and self._next(1) == "(" and self.depth < MAX_DEPTH:
                self.at += 2
                self._script(")")
                self.at += 1
                add(_UNKNOWN)
            elif testing and char in "()|&<>;":
                end_word()
                self.at += 1
            elif char == "(":
                if word is None and head in {"", "for"} and self._arithmetic("(("):
                    continue
                empty = _EMPTY_PARENTHESES.match(self.text, self.at)
                if empty:  # name(): the body follows
                    self.at = empty.end()
                    word, head = None, ""
                    command = _Command([], self.job)
                elif word is None:
                    self.at += 1
                    groups.append(self.job)
                    end_command()
                else:
                    self.at += 1  # an array or an extended glob: data around any substitutions
                    add(self._expansions(")", comments=True))
                    self.at += 1
            elif char == ")":
                end_word()
                open_case = cases + (head == "case") - (head == "esac") > 0
                if closing == ")" and not groups and not open_case:
                    break
                if groups and not open_case:
                    self.job = groups.pop()  # its jobs are not the outer shell's
                end_command()
                self.at += 1
            elif char in ";|\n":
                mark = _SEPARATOR.match(self.text, self.at)
                assert mark is not None
                end_command()
                self.at = mark.end()
                if char == "\n":
                    self._heredoc_bodies()
            elif char == "&" and self._next(1) != ">":
                double = self._next(1) == "&"
                self.job = self.job or not double
                end_command()
                self.at += 2 if double else 1
            elif char in "<>&":
                descriptor = "".join(word) if word and not quoted else ""
                if descriptor.isdigit():
                    word = None  # the number in 2>file
                end_word()
                operator = _REDIRECT.match(self.text, self.at)
                assert operator is not None
                redirect = operator.group()
                self.at = operator.end()
                from_input = redirect[0] == "<" and (not descriptor.isdigit() or int(descriptor) == 0)
                if from_input:
                    command.inputs += 1
                    command.stdin = None
                marker = _HEREDOC.match(self.text, self.at) if redirect in {"<<", "<<-"} else None
                if marker:  # its word is never expanded
                    self.at = marker.end()
                    name = re.sub(r"\\(.)|['\"]", r"\1", marker.group(1))
                    self.heredocs.append(
                        (command, command.inputs if from_input else -1, name, redirect == "<<-", name != marker.group(1))
                    )
                    redirect = ""
                elif not from_input and redirect == "<<<":
                    redirect = "<"
            elif char in " \t\r":
                end_word()
                self.at += 1
            elif char == "#" and word is None:
                newline = self.text.find("\n", self.at)
                self.at = len(self.text) if newline < 0 else newline
            else:
                add(char)
                self.at += 1
        end_command()
        self.depth -= 1

    def _arithmetic(self, opening: str) -> bool:
        """Step over `((...))` or `$((...))`, which is data around any substitutions."""
        if self.subshells > 15 or not self.text.startswith(opening, self.at):
            return False
        start = self.at
        self.at += len(opening)
        self._expansions(")")
        if self.text.startswith("))", self.at):
            self.at += 2
            return True
        self.at = start
        self.subshells += 1  # each costs a second reading, so there is a limit
        return False

    def _ansi_quote(self) -> str:
        found = re.compile(r"\$'((?:[^'\\]|\\.)*)'?", re.S).match(self.text, self.at)
        assert found is not None
        self.at = found.end()
        return _ANSI_ESCAPE.sub(_ansi_character, found.group(1))

    def _expansions(self, closing: str, *, apostrophes: bool = False, comments: bool = False) -> str:
        """Text up to the closing mark, which is left unread, as inside double quotes.

        With `)` or `}` for a closing mark, inner pairs and quotes are followed,
        unless `apostrophes` says that ' is only a character here.
        """
        out: list[str] = []
        opening = {")": "(", "}": "{"}.get(closing)
        nested = 0
        self.depth += 1
        while self.at < len(self.text):
            char = self._next()
            if char == closing and not nested:
                break
            if char == "\\":
                following = self._next(1)
                out.append(following if following in '$`"\\' else "" if following == "\n" else char + following)
                self.at += 2
                continue
            if char in "$`":
                out.append(self._expansion(quoted=apostrophes or not opening))
                continue
            if opening and char == '"' and self.depth < MAX_DEPTH:
                self.at += 1
                out.append(self._expansions('"'))
                self.at += 1
                continue
            if comments and char == "#" and self.text[self.at - 1] in " \t\n(":
                newline = self.text.find("\n", self.at)
                self.at = len(self.text) if newline < 0 else newline
                continue
            if opening and char == "'" and not apostrophes:
                end = self.text.find("'", self.at + 1)
                end = len(self.text) if end < 0 else end
                out.append(self.text[self.at + 1 : end])
                self.at = end + 1
                continue
            nested += (char == opening) - (char == closing)
            out.append(char)
            self.at += 1
        self.depth -= 1
        return "".join(out)

    def _expansion(self, quoted: bool = False) -> str:
        """Read the `$` or backtick at this point and any script inside it."""
        if self.depth >= MAX_DEPTH:
            self.at += 1
            return _UNKNOWN
        if self._next() == "`":
            body = re.compile(r"`((?:[^`\\]|\\.)*)`?", re.S).match(self.text, self.at)
            assert body is not None
            self.at = body.end()
            script = re.sub(r"\\([$`\\])", r"\1", body.group(1))
            inner = _Reader(script, self.depth, self.job, self.dash)
            self.commands += inner.read()
            self.ambiguous |= inner.ambiguous
            return _UNKNOWN
        following = self._next(1)
        if following == "!":
            self.at += 2
            return _JOB
        if self._arithmetic("$(("):
            return _UNKNOWN
        if following == "(":
            self.at += 2
            job = self.job
            self._script(")")
            self.job = job  # its jobs are not this shell's
            self.at += 1
        elif following == "{":
            plain = re.compile(r"\$\{(\w+)\}").match(self.text, self.at)
            if plain:
                self.at = plain.end()
                return f"{_UNKNOWN}{plain.group(1)}{_END}"
            default = quoted and _DEFAULT.match(self.text, self.at) is not None
            self.ambiguous |= default
            self.at += 2
            self._expansions("}", apostrophes=default and self.dash)
            self.at += 1
        else:
            name = re.compile(r"\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$-])").match(self.text, self.at)
            if name is None:
                self.at += 1
                return "$"
            self.at = name.end()
            if name.group()[1:].isidentifier():
                return f"{_UNKNOWN}{name.group()[1:]}{_END}"
        return _UNKNOWN

    def _heredoc_bodies(self) -> None:
        waiting, self.heredocs = self.heredocs, []
        for command, order, marker, strip_tabs, literal in waiting:
            lines: list[str] = []
            while self.at < len(self.text):
                newline = self.text.find("\n", self.at)
                end = len(self.text) if newline < 0 else newline
                line = self.text[self.at : end]
                self.at = min(end + 1, len(self.text))
                line = line.lstrip("\t") if strip_tabs else line
                if line == marker:
                    break
                lines.append(line)
            body = "\n".join(lines)
            if not literal and self.depth < MAX_DEPTH:
                inner = _Reader(body, self.depth, self.job, self.dash)
                body = inner._expansions("")
                self.commands += inner.commands
                self.ambiguous |= inner.ambiguous
            if command.inputs == order:
                command.stdin = body


def _ansi_character(escape: re.Match[str]) -> str:
    hexadecimal, unicode, octal, letter = escape.groups()
    if letter:
        return _ANSI_LETTERS.get(letter, letter)
    code = int(octal, 8) if octal else int(hexadecimal or unicode, 16)
    return chr(code) if code < 0x110000 else ""


def _name(word: str) -> str:
    return word.rsplit("/", 1)[-1]


def _after_options(args: list[str], letters: str, options: tuple[str, ...]) -> list[str]:
    """The words from the first operand on, read as getopt does when it stops there."""
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word == "--":
            break
        if word.startswith("--"):
            index += "=" not in word and ConsequenceKernel._git_given(options, {word})
        elif word.startswith("-") and len(word) > 1:
            valued = next((place for place, letter in enumerate(word[1:], 1) if letter in letters), 0)
            index += valued == len(word) - 1
        elif word != "-":
            return args[index - 1 :]
    return args[index:]


def _shell_script(command: _Command, args: list[str]) -> str | None:
    """The script text a shell is given: after -c, or on its input."""
    index = 0
    given = from_input = False
    while index < len(args) and args[index][:1] in {"-", "+"} and args[index] not in {"-", "--"}:
        word = args[index]
        index += 1
        if word.startswith("--"):
            index += word in {"--rcfile", "--init-file"}
            continue
        if word[0] == "-" and "n" in word[1:]:
            return None  # only checks the syntax
        given = given or "c" in word[1:]
        from_input = from_input or "s" in word[1:]
        index += word[-1] in "oO"
    if args[index : index + 1] == ["--"]:
        index += 1
    if given:
        return args[index] if index < len(args) else None
    return command.stdin if from_input or index >= len(args) or args[index] == "-" else None


def _signal_hit(name: str, args: list[str], direct: bool, after_job: bool) -> Hit | None:
    """`direct` is False when find or xargs runs the command and adds words to it."""
    if direct and (not args or args[0] in _LISTINGS[name]):
        return None
    if name == "kill" and args and _harmless_kill(args, direct, after_job):
        return None
    return Hit(SIGNAL, f"send a signal with {name}")


def _harmless_kill(args: list[str], direct: bool, after_job: bool) -> bool:
    signal = ""
    if args[0] in {"-s", "-n"} and len(args) > 1:
        signal, args = args[1], args[2:]
    elif _SIGNAL_OPTION.fullmatch(args[0]):
        signal, args = args[0][1:], args[1:]
    if _UNKNOWN in signal or _JOB in signal:
        return False
    ended = args[:1] == ["--"]
    args = args[ended:]
    if signal == "0":  # without --, a later option can still change the signal
        return ended or (direct and bool(args) and not any(word.startswith("-") for word in args))
    return direct and after_job and bool(args) and all(_JOB_TARGET.fullmatch(word) for word in args)


def _controller_hit(name: str, args: list[str], variables: _Variables) -> Hit | None:
    """Judge the command with every value the script gives the variables in it."""
    choices = []
    for word in args:
        variable = _VARIABLE.fullmatch(word)
        values = variables.get(variable.group(1)) if variable else None
        choices.append([value.split() for value in sorted(values)] if values else [[word]])
    for reading in islice(product(*choices), MAX_READINGS):
        verb = _stopping_verb(name, [word for words in reading for word in words])
        if verb:
            return Hit(SERVICE, f"run {name} {verb}")
    return None


def _stopping_verb(name: str, args: list[str]) -> str | None:
    verbs = _CONTROLLERS[name]
    options, operands, after = ConsequenceKernel._parse_options(args, verbs.value_letters, verbs.value_options)
    if options & {"-h", "--help", "--version"}:
        return None
    operands += after
    if len(operands) > 1 and _UNKNOWN in operands[0]:
        operands = operands[1:]  # perhaps an option such as --user, so the verb is next
    verb, units = "".join(operands[:1]), operands[1:]
    stops = verb in verbs.stopping
    if name == "systemctl" and verb in {"disable", "mask"}:
        stops = ConsequenceKernel._git_given(("--now",), options)
    elif name == "systemctl" and verb == "start":
        isolates = re.search(r"--j[a-z-]*=isolate(?:=|$)", "=".join(args))
        stops = isolates is not None or not _ENDING_UNITS.isdisjoint(units)
    return verb if stops else None


def _assigned(commands: list[_Command], outer: _Variables) -> _Variables:
    """Every value a script gives each variable, by assignment or as a loop's list."""
    found = {name: set(values) for name, values in outer.items()}
    for command in commands:
        loop = command.words[_command_start(command.words) :]
        if loop[:1] == ["for"] and loop[2:3] == ["in"]:
            found.setdefault(loop[1], set()).update(loop[3:])
        for word in command.words:
            assigned = _ASSIGNMENT.match(word)
            if assigned:
                found.setdefault(assigned.group().rstrip("+="), set()).add(word[assigned.end() :])
    return found


def _command_start(words: list[str]) -> int:
    """Where the command itself begins, after keywords, assignments and `function name`."""
    index = 0
    while index < len(words):
        if words[index] == "function":
            index += 2
        elif words[index] in _KEYWORDS or _ASSIGNMENT.match(words[index]):
            index += 1
        else:
            break
    return index


def _command_hit(
    command: _Command, variables: _Variables, depth: int, direct: bool = True
) -> Hit | None:
    words = command.words if depth <= MAX_DEPTH else []
    while True:
        words = words[_command_start(words) :]
        if not words:
            return None
        name, args = _name(words[0]), words[1:]
        if name in _SIGNAL_SENDERS:
            return _signal_hit(name, args, direct, command.after_job)
        if name in _POWER_COMMANDS:
            return None if set(args) & _POWER_COMMANDS[name] else Hit(SERVICE, f"run {name}")
        if name in _CONTROLLERS:
            return _controller_hit(name, args, variables)
        for inner, after_job in _inner_scripts(name, args, command):
            hit = _inspect(inner, after_job, depth + 1, variables)
            if hit:
                return hit
        if name == "find":
            return _find_hit(args, command, variables, depth + 1)
        wrapper = _WRAPPERS.get(name)
        if wrapper is None:
            return None
        words = _after_options(args, wrapper.value_letters, wrapper.value_options)
        if name == "command" and re.search("[vV]", "".join(args[: len(args) - len(words)])):
            return None  # command -v only looks the name up
        words = words[wrapper.operands :]
        direct = direct and name != "xargs"


def _inner_scripts(name: str, args: list[str], command: _Command) -> Iterator[tuple[str, bool]]:
    """Scripts held in this command's own words, and whether they share its jobs."""
    if name in _SHELLS:
        script = _shell_script(command, args)
        if script:
            yield script, False
    elif name == "eval":
        yield " ".join(args), command.after_job
    elif name == "trap":
        operands = _after_options(args, "", ())
        if len(operands) > 1:
            yield operands[0], command.after_job
    elif name == "ssh":
        invocation = parse_ssh_invocation(args)
        for script in (*invocation.local_commands, *invocation.remote_commands):
            yield script, False
    elif name == "env":
        index = 0
        while index < len(args) and args[index].startswith("-"):
            word = args[index]
            index += 1
            found = re.match(r"(?:-[iv0]*S|--split-string(?:=|$))", word)
            if found:
                yield " ".join([word[found.end() :], *args[index:]]), False
                return
            index += word in {"-u", "-C", "--unset", "--chdir"}


def _find_hit(args: list[str], command: _Command, variables: _Variables, depth: int) -> Hit | None:
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word not in {"-exec", "-execdir", "-ok", "-okdir"}:
            index += FIND_OPTIONS.get(word, False)
            continue
        end = next((at for at in range(index, len(args)) if args[at] in {";", "+"}), len(args))
        inner = _Command(args[index:end], command.after_job)
        hit = _command_hit(inner, variables, depth, direct=False)
        if hit:
            return hit
        index = end
    return None


def _inspect(script: str, after_job: bool, depth: int, outer: _Variables) -> Hit | None:
    if depth > MAX_DEPTH:
        return None
    reader = _Reader(script, job=after_job)
    commands = reader.read()
    if reader.ambiguous:
        commands += _Reader(script, job=after_job, dash=True).read()
    variables = _assigned(commands, outer)
    return next(filter(None, (_command_hit(command, variables, depth) for command in commands)), None)


def inspect(payload: dict[str, Any]) -> Hit | None:
    """The first command in one tool call that signals a process or stops services."""
    tool_name = str(payload.get("tool_name") or "").lower()
    tool_input = payload.get("tool_input")
    if tool_name not in {"bash", "shell", "exec_command"} or not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command") or tool_input.get("cmd")
    return _inspect(command, False, 0, {}) if isinstance(command, str) else None
