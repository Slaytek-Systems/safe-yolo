"""Judge command text and hook payloads only. Nothing here sends a signal or runs a service command."""
import itertools
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from adapters import antigravity_v3, claude_code_v3, codex_v3, cursor_v3, devin_v3, grok_v3, opencode_v3


ROOT = Path(__file__).resolve().parents[2]
HOME = "/home/test"
# Complete commands whose quotes, brackets and comments must not swallow what follows them.
CONSTRUCTS = (
    """echo "it's" """, """echo '"'""", 'x=$(echo "a)b")', "x=$(echo ')')", 'echo "${x:-$(echo "}")}"', r"echo `echo \`date\``",
    "echo $((1+(2*3)))", "((x=(1+2)))", r"echo $'\''", r"echo a\"b", "case a in a) :;; b) :;; esac",
    'x=$(case a in a) echo ")";; esac)', "f() { :; }", """a=(1 "2)" ')')""", "a=(\n # don't\n x\n)", "[[ a =~ (b|c) ]]",
    "cat <<'E'\n\"'`$(\nE", "cat <<E\n'\"\nE", "cat <<-E\n\tx'\n\tE", "echo \"$(cat <<E\nit's )\nE\n)\"",
    'echo "a # b"', "echo a#b", ": # it's", r"echo ${x//\//\'}", r'echo "${x//\"/\\\"}"', "x=${y%%(*}",
    "for ((i=0;i<2;i++)); do :; done", 'cat <(echo ")")', r'echo "\`"', 'let "x=1<<2"', 'echo "$((1<<2))"', """cat <<<"it's" """,
    "echo >&2 a", "{ :; } 2>&1", "if :; then :; fi", r"echo \\", """x="a\nb'c" """, """echo ${x:+"}"}""", """echo "${x:-"a'b"}" """,
    """echo "${x#'a'}" """, """echo $"it's" """, "x+=(a b)", "echo [a-z]*(x)", "echo ${#x} $# $$",
    'x="$(case a in (a) echo 1;; (b) echo 2;; esac)"', r"a=($'it\\'s')", 'cat <<"E\\\\F"\n\'\nE\\F',
    "((true); :)", "(( n<<2 ))", "(((n<<2)); :)", "cat <<$END\n'\n$END", "cat 3<<'E' <<E\n'\nE\n\"\nE", "echo '1'>/dev/null", r"echo $'\x27'",
)
SIGNAL, SERVICE = "process.signal", "service.stop"
INCIDENT = 'for p in $(pgrep -f "some name"); do pp=$(ps -o ppid= $p); kill $pp $p; done'


def payload(command):
    return {
        "hook_event_name": "PreToolUse",
        "cwd": "/workspace",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    }


class ProcessStopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.kernel = claude_code_v3.build_kernel(
            safe_yolo_home=Path(cls.temp.name) / "safe-yolo", claude_home=f"{HOME}/.claude", user_home=HOME
        )
        corpus = (ROOT / "tests" / "corpus" / "process_stop.jsonl").read_text()
        cls.cases = [json.loads(line) for line in corpus.splitlines() if line]

    def judge(self, command):
        decision = self.kernel.evaluate(payload(command))
        return decision.outcome, decision.consequence

    @staticmethod
    def recognize(command):
        """Ask the recognizer itself: the kernel swallows its errors and allows the call."""
        from engine import process_stop

        return process_stop.inspect(payload(command))

    def reason(self, command):
        response = claude_code_v3.handle_pre_tool(payload(command), self.kernel)
        return response["hookSpecificOutput"]["permissionDecisionReason"]

    def test_corpus(self):
        failures = []
        for case in self.cases:
            actual = self.judge(case["command"])
            if actual != (case["expected"], case.get("consequence")):
                failures.append(f'{case["id"]}: expected {case["expected"]}, got {actual}')
        self.assertEqual([], failures, "\n" + "\n".join(failures))
        self.assertGreater(sum(case["expected"] == "deny" for case in self.cases), 130)
        self.assertGreater(sum(case["expected"] == "allow" for case in self.cases), 80)

    def test_reader_raises_on_no_corpus_command(self):
        for case in self.cases:
            command = case["command"]
            for end in range(len(command) + 1):
                self.recognize(command[:end])

    def test_no_construct_hides_a_later_signal(self):
        for first, second in itertools.product(CONSTRUCTS, repeat=2):
            command = f"{first}\n{second}\nkill 1148"
            hit = self.recognize(command)
            self.assertEqual((SIGNAL, None), (hit and hit.consequence, self.recognize(f"{first}\n{second}")), command)

    def test_doubt_is_refused(self):
        # A misread quote or bracket leaves something open. That must never hide a later command.
        for opening in ("'", '"', "$'", "`", "(", "$(", "$((", "<(", "${x", "a=(", "cat <<X", "case x in (", "case x in a)", ")"):
            for command, consequence in (("kill $pid", SIGNAL), ("systemctl --user stop x", SERVICE)):
                with self.subTest(opening=opening, command=command):
                    hit = self.recognize(f"echo {opening} it\n{command}")
                    self.assertEqual(consequence, hit and hit.consequence)

    def test_a_fault_in_the_reader_still_refuses_the_incident(self):
        with mock.patch("engine.process_stop._Reader.read", side_effect=RecursionError):
            self.assertEqual(("deny", SIGNAL), self.judge(INCIDENT))
            self.assertEqual(("deny", SERVICE), self.judge("systemctl --user stop x"))
            self.assertEqual("allow", self.judge("git status")[0])

    def test_refusal_names_the_safe_route_and_repeats_unchanged(self):
        reason = self.reason(INCIDENT)
        self.assertEqual(reason, self.reason(INCIDENT))
        self.assertIn("[process.signal]: send a signal with kill", reason)
        self.assertIn("your harness's own stop tool", reason)
        self.assertIn("report its PID to a person or your coordinator", reason)
        reason = self.reason("systemctl --user stop x")
        self.assertIn("[service.stop]: run systemctl stop", reason)
        self.assertIn("ask a person or your coordinator", reason)

    def test_refusals_hint_at_no_way_round(self):
        for consequence in (SIGNAL, SERVICE):
            text = codex_v3.SAFE_METHODS[consequence]
            for hint in ("kill", "$!", "%1", "python", "script", "restart", "systemctl", "pkill"):
                self.assertNotIn(hint, text)

    def test_every_adapter_shares_the_guidance(self):
        for adapter in (antigravity_v3, claude_code_v3, cursor_v3, devin_v3, grok_v3, opencode_v3):
            with self.subTest(adapter=adapter.__name__):
                self.assertIs(codex_v3.SAFE_METHODS, adapter.SAFE_METHODS)

    def test_existing_denials_keep_their_consequence(self):
        for command, consequence in (
            ("sudo kill 1148", "privilege.modify"),
            ("sudo systemctl stop nginx", "privilege.modify"),
            ("rm -rf build; kill 1148", "filesystem.delete"),
        ):
            with self.subTest(command=command):
                self.assertEqual(("deny", consequence), self.judge(command))

    def test_only_shell_tools_are_read(self):
        for tool_name, tool_input in (
            ("Write", {"file_path": "/workspace/stop.sh", "content": "kill 1148"}),
            ("Grep", {"pattern": "kill", "path": "/workspace"}),
        ):
            decision = self.kernel.evaluate({**payload(""), "tool_name": tool_name, "tool_input": tool_input})
            self.assertEqual("allow", decision.outcome)

    def test_deep_nesting_is_read_without_an_error(self):
        for opening in ("(", "((", "$(", "$((", "${x:-", '"$(', "<(", "`", "a=(", "{ ", "! ", "sh -c '", "find -exec "):
            with self.subTest(opening=opening):
                self.recognize(opening * 3000 + "kill 1148")
                hit = self.recognize("kill 1148; " + opening * 3000)
                self.assertEqual(SIGNAL, hit.consequence)


if __name__ == "__main__":
    unittest.main()
