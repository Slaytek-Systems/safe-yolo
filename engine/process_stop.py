"""Recognize a shell command that signals a process or stops user services.

A process number is usually in a variable, so its value can't be judged here.
Sending a signal is refused whatever the target, apart from forms that send
none and jobs the same script started. The reader finds the command word
wherever the shell would run one: in chains, loops and substitutions, and
behind the wrappers listed below. It never reads script files, other
languages or launchers it doesn't list. Words that are only data, such as an
`echo` argument or a quoted heredoc body, are not commands.

Doubt is refused. Where shells read a quote differently, each reading is
judged. A misread quote or bracket nearly always leaves something open at the
end of the script. When every reading does, none is trusted, and a plain search
of the text for these commands decides instead.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from itertools import islice, product
import re
from typing import Any, Iterator, NamedTuple

from engine.broad_search import _FIND as FIND_OPTIONS
from engine.consequences_v2 import ConsequenceKernel
from engine.ssh_command import parse_ssh_invocation

SIGNAL = "process.signal"
SERVICE = "service.stop"
MAX_DEPTH = 24  # scripts inside scripts; deeper ones are only searched
MAX_AMBIGUOUS = 3  # scripts inside one another that are each read as every shell would
MAX_READINGS = 64  # values tried for the variables of one service command

# Private characters that stand for shell expansions inside a word.
_JOB = "\ue100"  # $!, the last job this shell started
_UNKNOWN = "\ue101"  # any other expansion; a plain variable's name follows, up to _END
_END = "\ue102"
_VARIABLE = re.compile(rf"{_UNKNOWN}(\w+){_END}")

_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "coproc", "!", "{", "}"})
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
_JOB_TARGET = re.compile(rf"{_JOB}|%(?:[0-9]+|[%+-])")
_QUOTED = r"\$'(?:[^'\\]|\\.)*'|'[^']*'|\"(?:[^\"\\]|\\.)*\"|\\."
# A parameter up to an operator whose word is a value. After any other operator comes a pattern.
_VALUE_WORD = re.compile(r"\$\{[!#]?(?:\w+|[@*#?$!-])(?:\[[^\]]*\])?:?[-=+?]")
_HEREDOC = re.compile(rf"[ \t]*((?:{_QUOTED}|[^\s;&|<>()'\"\\])+)", re.S)
_ANSI_ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|[uU]([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(.))", re.S)
_ANSI_LETTERS = {"n": "\n", "t": "\t", "r": "\r"}
_SIGNAL_OPTION = re.compile(r"-[A-Za-z0-9][A-Za-z0-9+-]*")
_EMPTY_PARENTHESES = re.compile(r"\(\s*\)")
_SEPARATOR = re.compile(r";;&|;;|;&|;|\|&|\||\n")
_REDIRECT = re.compile(r"<<<|<<-?|<>|<&|<|&>>?|>>|>&|>\||>")
# The search that decides when a script can't be read to its end.
_PLAIN_START = r"(?:^|[;&|({`'\"]|\b(?:do|then|else|command|env|exec|nohup|xargs)\b)[ \t]*(?:[\w.~$/-]*/)?"
_PLAIN_SIGNAL = re.compile(_PLAIN_START + r"(kill|pkill|killall)[ \t]+(?!-(?:0|l|L)\b)\S", re.M)
_PLAIN_CONTROL = re.compile(_PLAIN_START + r"(systemctl|loginctl)\b([^\n;|&]{0,200})", re.M)
_PLAIN_POWER = re.compile(_PLAIN_START + r"(halt|poweroff|reboot|shutdown)(?![\w./=-])([^\n;|&]{0,200})", re.M)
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


class _Shell(Enum):
    """Which apostrophes open a quote inside a double-quoted `${...}`. The others are plain text."""

    BASH = "every one"
    POSIX = "those in patterns"  # sh, dash and bash --posix: plain in "${x:-it's}"
    ZSH = "none"


class _Scope(NamedTuple):
    """What a script says about the words it holds in variables."""

    values: dict[str, set[str]]  # every value given to each name, by assignment or as a loop's list
    arguments: frozenset[str]  # every word that is not a command's name
    shell: _Shell = _Shell.BASH  # the shell it was read as
    ambiguous: int = 0  # how many scripts, itself and those around it, shells read differently


class Hit(NamedTuple):
    consequence: str
    display: str


@dataclass(eq=False)
class _Subshell:
    outer: _Subshell | None = None
    job: bool = False  # the job state around it


@dataclass
class _Command:
    words: list[str]
    after_job: bool  # an earlier command of this script went to the background
    stdin: str = ""  # here-string and heredoc bodies
    redirects: list[str] = field(default_factory=list)
    subshell: _Subshell | None = None  # the innermost `( )` around it
    substituted: bool = False  # it is inside a `$( )`, backticks or `<( )`


class _Reader:
    """Read one script into its simple commands, those in substitutions included.

    One pass over the text. Expansions become the private characters above,
    and the script of a substitution is read in place. Text the shell would
    reject ends the reading; commands already read are kept.
    """

    def __init__(self, text: str, depth: int = 0, job: bool = False, shell: _Shell = _Shell.BASH) -> None:
        self.text = text
        self.at = 0
        self.commands: list[_Command] = []
        self.job = job
        self.depth = depth
        self.heredocs: list[tuple[_Command, str, bool, bool]] = []
        self.shell = shell
        self.certain = True  # nothing was left open or unread
        self.ambiguous = False  # another shell would read this text differently
        self.subshells = 0  # times `((` turned out to open two subshells

    def read(self) -> list[_Command]:
        self._script("")
        return self.commands

    def _absorb(self, inner: _Reader) -> None:
        self.commands += inner.commands
        self.certain &= inner.certain
        self.ambiguous |= inner.ambiguous

    def _next(self, offset: int = 0) -> str:
        return self.text[self.at + offset : self.at + offset + 1]

    def _script(self, closing: str) -> None:
        """Read commands up to the closing mark, which is left unread."""
        self.depth += 1
        subshell = _Subshell()
        substituted = self.depth > 1

        def new_command() -> _Command:
            return _Command([], self.job, subshell=subshell, substituted=substituted)

        command = new_command()
        word: list[str] | None = None
        quoted = False
        redirect = descriptor = ""
        head = ""  # the first word that is not a keyword
        testing = False  # inside [[ ]], where | and ( are not shell marks
        frames: list[_Subshell | None] = []  # open subshells, and None for a case
        clause = False  # a case pattern comes next
        pattern = False  # these words are a case pattern

        def add(text: str) -> None:
            nonlocal word
            if word is None:
                word = []
            word.append(text)

        def end_word() -> None:
            nonlocal word, quoted, redirect, descriptor, head, testing, clause, pattern
            if word is not None:
                value = "".join(word)
                if redirect == "<<<":
                    command.stdin += value + "\n"
                elif redirect:
                    command.redirects.append(descriptor + redirect + value)
                else:
                    pattern = pattern or (clause and value != "esac")
                    clause = False
                    command.words.append(value)
                    if head == "function":
                        head = ""  # that was its name; a command follows
                    elif head == "case" and command.words[-2:] == ["in", "esac"]:
                        head = ""  # it has no clauses, so it is already over
                    elif not head and value not in _KEYWORDS and value not in {"time", "-p", "--"}:
                        head = value
                        testing = value == "[["
                    elif value == "]]" and not quoted:
                        testing = False
                redirect = descriptor = ""
            word, quoted = None, False

        def end_command() -> None:
            nonlocal command, redirect, descriptor, head, testing, clause, pattern
            end_word()
            if head == "case":
                frames.append(None)
                clause = True
            elif head == "esac" and frames and frames[-1] is None:
                frames.pop()
            self.job = self.job and "wait" not in command.words  # a finished job's number can be reused
            if command.words and not pattern:
                self.commands.append(command)
            command = new_command()
            redirect = descriptor = head = ""
            testing = pattern = False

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
                    self.certain = False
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
            elif char == "(" and word is None and (clause or head == "case"):
                self.at += 1  # the optional mark before a case pattern
            elif char == "(":
                if word is None and head in {"", "for"} and self._arithmetic("(("):
                    continue
                empty = _EMPTY_PARENTHESES.match(self.text, self.at)
                if empty:  # name(): the body follows
                    self.at = empty.end()
                    word, head = None, ""
                    command = new_command()
                elif word is None:
                    self.at += 1
                    subshell = _Subshell(subshell, self.job)
                    frames.append(subshell)
                    end_command()
                else:
                    self.at += 1  # an array or an extended glob: data around any substitutions
                    add(self._expansions(")", comments=True))
                    self.at += 1
            elif char == ")":
                end_word()
                if head in {"case", "esac"}:
                    self.at += head == "case"  # its pattern ends here; an esac leaves the mark to what is around it
                    end_command()
                    clause = False
                    continue
                if not frames and closing == ")":
                    break
                if not frames:
                    self.certain = False
                elif frames[-1] is not None:
                    self.job = subshell.job  # its jobs are not the outer shell's
                    subshell = subshell.outer or subshell
                    frames.pop()
                end_command()
                clause = False
                self.at += 1
            elif char in ";|\n":
                mark = _SEPARATOR.match(self.text, self.at)
                assert mark is not None
                end_word()
                alternatives = pattern and mark.group() == "|"
                end_command()
                clause = clause or alternatives or mark.group() in {";;", ";&", ";;&"}
                self.at = mark.end()
                if char == "\n":
                    self._heredoc_bodies()
            elif char == "&" and self._next(1) != ">":
                double = self._next(1) == "&"
                self.job = self.job or not double
                end_command()
                self.at += 2 if double else 1
            elif char in "<>&":
                number = "".join(word) if word and not quoted else ""
                if number.isdigit():
                    word = None  # the number in 2>file
                end_word()
                descriptor = number if number.isdigit() else ""
                operator = _REDIRECT.match(self.text, self.at)
                assert operator is not None
                redirect = operator.group()
                self.at = operator.end()
                marker = _HEREDOC.match(self.text, self.at) if redirect in {"<<", "<<-"} else None
                if marker:  # its word is never expanded
                    self.at = marker.end()
                    name = re.sub(_QUOTED, _unquote, marker.group(1), flags=re.S)
                    self.heredocs.append((command, name, redirect == "<<-", name != marker.group(1)))
                    redirect = ""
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
        self.certain = self.certain and not frames and self._next() == closing
        self.depth -= 1

    def _arithmetic(self, opening: str) -> bool:
        """Step over `((...))` or `$((...))`, which is data around any substitutions."""
        if self.subshells > 15 or not self.text.startswith(opening, self.at):
            return False
        start, certain = self.at, self.certain
        self.at += len(opening)
        self._expansions(")")
        if self.text.startswith("))", self.at):
            self.at += 2
            return True
        self.at, self.certain = start, certain
        self.subshells += 1  # each costs a second reading, so there is a limit
        return False

    def _ansi_quote(self) -> str:
        found = re.compile(r"\$'((?:[^'\\]|\\.)*)('?)", re.S).match(self.text, self.at)
        assert found is not None
        self.at = found.end()
        self.certain = self.certain and bool(found.group(2))
        return _ANSI_ESCAPE.sub(_ansi_character, found.group(1))

    def _expansions(self, closing: str, *, comments: bool = False, quoted: bool = False, plain: bool = False) -> str:
        """Text up to the closing mark, which is left unread, as inside double quotes.

        With `)` or `}` for a closing mark, inner quotes are followed, and so are
        inner pairs of `( )`. An inner `{` pairs with nothing. `quoted` means
        double quotes or a heredoc hold this text, and `plain` that this shell
        gives an apostrophe in it no meaning.
        """
        out: list[str] = []
        follows = closing in {")", "}"}
        quoted = quoted or not follows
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
            if follows and not plain and char == "$" and self._next(1) == "'":
                self.ambiguous |= quoted
                out.append(self._ansi_quote())
                continue
            if char in "$`":
                out.append(self._expansion(quoted, direct=closing == '"'))
                continue
            if follows and char == '"' and self.depth < MAX_DEPTH:
                self.at += 1
                out.append(self._expansions('"'))
                self.at += 1
                continue
            if comments and char == "#" and self.text[self.at - 1] in " \t\n(":
                newline = self.text.find("\n", self.at)
                self.at = len(self.text) if newline < 0 else newline
                continue
            if follows and char == "'":
                self.ambiguous |= quoted
            if follows and char == "'" and not plain:
                end = self.text.find("'", self.at + 1)
                end = len(self.text) if end < 0 else end
                out.append(self.text[self.at + 1 : end])
                self.at = end + 1
                continue
            if closing == ")":
                nested += (char == "(") - (char == ")")
            out.append(char)
            self.at += 1
        self.certain = self.certain and self._next() == closing
        self.depth -= 1
        return "".join(out)

    def _expansion(self, quoted: bool = False, *, direct: bool = False) -> str:
        """Read the `$` or backtick at this point and any script inside it.

        `direct` means the nearest marks around it are double quotes.
        """
        if self.depth >= MAX_DEPTH:
            self.at += 1
            self.certain = False
            return _UNKNOWN
        if self._next() == "`":
            body = re.compile(r"`((?:[^`\\]|\\.)*)(`?)", re.S).match(self.text, self.at)
            assert body is not None
            self.at = body.end()
            script = body.group(1)
            self.ambiguous |= quoted and not direct and '\\"' in script
            unquotes = direct or (quoted and self.shell is not _Shell.BASH)
            script = re.sub(r'\\([$`\\"])' if unquotes else r"\\([$`\\])", r"\1", script)
            inner = _Reader(script, self.depth, self.job, self.shell)
            inner.read()
            self._absorb(inner)
            self.certain = self.certain and bool(body.group(2))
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
            value = _VALUE_WORD.match(self.text, self.at) is not None
            plain_text = self.shell is _Shell.ZSH or (self.shell is _Shell.POSIX and value)
            self.at += 2
            self._expansions("}", quoted=quoted, plain=quoted and plain_text)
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
        for command, marker, strip_tabs, literal in waiting:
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
            else:
                self.certain = False
            body = "\n".join(lines)
            if not literal and self.depth < MAX_DEPTH:
                inner = _Reader(body, self.depth, self.job, self.shell)
                body = inner._expansions("")
                self._absorb(inner)
            command.stdin += body + "\n"


def _ansi_character(escape: re.Match[str]) -> str:
    hexadecimal, unicode, octal, letter = escape.groups()
    if letter:
        return _ANSI_LETTERS.get(letter, letter)
    code = int(octal, 8) if octal else int(hexadecimal or unicode, 16)
    return chr(code) if code < 0x110000 else ""


def _unquote(quoted: re.Match[str]) -> str:
    text = quoted.group()
    if text[0] == "$":
        return _ANSI_ESCAPE.sub(_ansi_character, text[2:-1])
    if text[0] == '"':
        return re.sub(r"\\([$`\"\\])", r"\1", text[1:-1])
    return text[1:] if text[0] == "\\" else text[1:-1]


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


def _controller_hit(name: str, args: list[str], scope: _Scope) -> Hit | None:
    """Judge the command with every value the script gives the variables in it."""
    choices = [[value.split() for value in sorted(_values(word, scope))] for word in args]
    for reading in islice(product(*choices), MAX_READINGS):
        verb = _stopping_verb(name, [word for words in reading for word in words], scope)
        if verb:
            return Hit(SERVICE, f"run {name} {verb}")
    return None


def _values(word: str, scope: _Scope) -> set[str]:
    """The word itself, or what its variable may hold, through copies of variables."""
    found: set[str] = set()
    waiting, seen = [word], set()
    while waiting:
        value = waiting.pop()
        variable = _VARIABLE.fullmatch(value)
        if variable is None or variable.group(1) not in scope.values:
            found.add(value)
        elif variable.group(1) not in seen:
            seen.add(variable.group(1))
            waiting.extend(scope.values[variable.group(1)])
    return found


def _stopping_verb(name: str, args: list[str], scope: _Scope) -> str | None:
    verbs = _CONTROLLERS[name]
    options, operands, after = ConsequenceKernel._parse_options(args, verbs.value_letters, verbs.value_options)
    if options & {"-h", "--help", "--version"}:
        return None
    operands += after
    if operands and _UNKNOWN in operands[0]:
        # A function's $1, or an option such as --user. Any stopping verb the script mentions may be meant.
        return min(verbs.stopping & {*operands, *scope.arguments}, default=None)
    verb, units = "".join(operands[:1]), operands[1:]
    stops = verb in verbs.stopping
    if name == "systemctl" and verb in {"disable", "mask"}:
        stops = ConsequenceKernel._git_given(("--now",), options)
    elif name == "systemctl" and verb == "start":
        isolates = re.search(r"--j[a-z-]*=isolate(?:=|$)", "=".join(args))
        stops = isolates is not None or not _ENDING_UNITS.isdisjoint(units)
    return verb if stops else None


def _scope(commands: list[_Command], outer: _Scope) -> _Scope:
    values = {name: set(given) for name, given in outer.values.items()}
    arguments = set(outer.arguments)
    for command in commands:
        start = _command_start(command.words)
        rest = command.words[start:]
        arguments.update(rest[1:])
        if rest[:1] == ["for"] and rest[2:3] == ["in"]:
            values.setdefault(rest[1], set()).update(rest[3:])
        for word in command.words:
            assigned = _ASSIGNMENT.match(word)
            if assigned:
                value = word[assigned.end() :]
                values.setdefault(assigned.group().rstrip("+="), set()).add(value)
                arguments.update(value.split())
    return _Scope(values, frozenset(arguments))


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


def _command_hit(command: _Command, scope: _Scope, depth: int, direct: bool = True) -> Hit | None:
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
            return _controller_hit(name, args, scope)
        for inner, after_job in _inner_scripts(name, args, command):
            hit = _inspect(inner, after_job, depth + 1, scope)
            if hit:
                return hit
        if name == "find":
            return _find_hit(args, command, scope, depth + 1)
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
        script = _env_script(args)
        if script:
            yield script, False


def _env_script(args: list[str]) -> str | None:
    """The command line that env -S splits into words."""
    index = 0
    while index < len(args) and args[index].startswith("-") and args[index] != "--":
        word = args[index]
        index += 1
        if word.startswith("--"):
            name, equals, value = word.partition("=")
            splits = "--split-string".startswith(name)
            valued = ConsequenceKernel._git_given(_WRAPPERS["env"].value_options, {word})
        else:
            cluster = re.match(r"-[^uCS]*([uCS]?)(.*)", word, re.S)
            assert cluster is not None
            letter, value = cluster.groups()
            splits, valued, equals = letter == "S", bool(letter), value
        if splits:
            return " ".join([value, *args[index:]])
        index += valued and not equals
    return None


def _find_hit(args: list[str], command: _Command, scope: _Scope, depth: int) -> Hit | None:
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word not in {"-exec", "-execdir", "-ok", "-okdir"}:
            index += FIND_OPTIONS.get(word, False)
            continue
        end = next((at for at in range(index, len(args)) if args[at] in {";", "+"}), len(args))
        inner = _Command(args[index:end], command.after_job)
        hit = _command_hit(inner, scope, depth, direct=False)
        if hit:
            return hit
        index = end
    return None


def _readings(script: str, after_job: bool, depth: int, outer: _Scope) -> list[_Reader]:
    """The script as bash reads it, and as other shells do where that differs.

    The hook isn't told which shell will run the command.
    """
    if depth > MAX_DEPTH:
        return []
    first = _Reader(script, job=after_job, shell=outer.shell)
    first.read()
    readings = [first]
    if first.ambiguous and outer.ambiguous >= MAX_AMBIGUOUS:
        first.certain = False  # each further script would triple the work
    elif first.ambiguous:
        for shell in _Shell:
            if shell is not outer.shell:
                readings.append(_Reader(script, job=after_job, shell=shell))
                readings[-1].read()
    return readings


def _inspect(script: str, after_job: bool, depth: int, outer: _Scope) -> Hit | None:
    readings = _readings(script, after_job, depth, outer)
    for reader in readings:
        scope = _scope(reader.commands, outer)._replace(shell=reader.shell, ambiguous=outer.ambiguous + reader.ambiguous)
        hit = next(filter(None, (_command_hit(command, scope, depth) for command in reader.commands)), None)
        if hit:
            return hit
    # A shell that can't read the script to its end rejects it, so one that can settles the matter.
    return None if any(reader.certain for reader in readings) else _plain_hit(script)


def visible_commands(script: str) -> Iterator[tuple[list[str], list[str], _Subshell | None]]:
    """The commands of a script's visible chain, each with the subshell it runs in.

    Keywords and assignments are dropped and redirects returned separately. A
    variable is written `$name` again, and any other expansion `$_`. Text
    that no shell can read to its end has none.
    """
    for reader in _readings(script, False, 0, _Scope({}, frozenset())):
        for command in reader.commands if reader.certain else ():
            words = command.words[_command_start(command.words) :]
            while words[:1] == ["time"]:
                wrapper = _WRAPPERS["time"]
                words = _after_options(words[1:], wrapper.value_letters, wrapper.value_options)
                words = words[_command_start(words) :]
            if words and not command.substituted:
                yield list(map(_written, words)), list(map(_written, command.redirects)), command.subshell


def _written(word: str) -> str:
    return _VARIABLE.sub(r"$\1", word).replace(_JOB, "$!").replace(_UNKNOWN, "$_")


def _plain_hit(script: str) -> Hit | None:
    """Look for the commands in text that could not be read to its end."""
    signal = _PLAIN_SIGNAL.search(script)
    if signal:
        return Hit(SIGNAL, f"send a signal with {signal.group(1)}")
    for control in _PLAIN_CONTROL.finditer(script):
        name, words = control.group(1), re.split(r"[\s'\"]+", control.group(2).strip())
        verb = min(_CONTROLLERS[name].stopping & set(words), default=None)
        verb = verb or _stopping_verb(name, words, _Scope({}, frozenset()))
        if verb:
            return Hit(SERVICE, f"run {name} {verb}")
    for power in _PLAIN_POWER.finditer(script):
        name, words = power.group(1), re.split(r"[\s'\"]+", power.group(2))
        if not _POWER_COMMANDS[name] & set(words):
            return Hit(SERVICE, f"run {name}")
    return None


def inspect(payload: dict[str, Any]) -> Hit | None:
    """The first command in one tool call that signals a process or stops services."""
    tool_name = str(payload.get("tool_name") or "").lower()
    tool_input = payload.get("tool_input")
    if tool_name not in {"bash", "shell", "exec_command"} or not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command") or tool_input.get("cmd")
    if not isinstance(command, str):
        return None
    try:
        return _inspect(command, False, 0, _Scope({}, frozenset()))
    except Exception:  # a fault in the reader is doubt too
        return _plain_hit(command)
