"""The README steps, followed as written: the check really denies, the copied files are where the hook
looks for them, and the history scan runs from an empty folder. No shell command from the README runs here."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW = "https://raw.githubusercontent.com/Marcello00921/cc-windows-guards/main/"

with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
    README = f.read()


def section(title):
    m = re.search(r"^(#+) %s\n(.*?)(?=^#{1,3} |\Z)" % re.escape(title), README, re.M | re.S)
    if not m:
        raise AssertionError("README has no section %r" % title)
    return m.group(2)


def blocks(text, lang):
    return re.findall(r"^```%s\n(.*?)^```" % lang, text, re.M | re.S)


class ReadmeTest(unittest.TestCase):
    def test_check_command_is_denied_and_harmless(self):
        m = re.search(r"^> [^`\n]*`([^`\n]+)`", section("Check that it is on"), re.M)
        self.assertIsNotNone(m, "no prompt to paste")
        command = m.group(1)
        # Harmless when the guards are off: it names a process that does not exist.
        self.assertRegex(command, r"^pkill no-such-process-\w+$")
        for tool in ("Bash", "PowerShell"):
            with tempfile.TemporaryDirectory() as cwd:
                event = {"tool_name": tool, "cwd": cwd, "tool_input": {"command": command}}
                run = subprocess.run([sys.executable, os.path.join(ROOT, "guard.py")], input=json.dumps(event),
                                     capture_output=True, text=True, timeout=60, cwd=cwd)
            out = json.loads(run.stdout)["hookSpecificOutput"]
            self.assertEqual(out["permissionDecision"], "deny", tool)
            shown = re.search(r"starts with `([^`]+)`", section("Check that it is on")).group(1)
            self.assertTrue(out["permissionDecisionReason"].startswith(shown), tool)

    def test_copy_route_names_the_settings_file_and_matches_the_hook_path(self):
        text = section("Copy into one project")
        self.assertIn(".claude/settings.json", text.split("```json")[0])
        hook = json.loads(blocks(text, "json")[0])["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        path = re.search(r"\$CLAUDE_PROJECT_DIR/([^\"]+)", hook).group(1)
        loop = blocks(text, "sh")[0]
        names = re.search(r"for f in ([^;]+);", loop).group(1).split()
        folder = re.search(r'-o "([^"$]+)\$f"', loop).group(1)
        self.assertIn(path, [folder + n for n in names])
        for n in names:
            self.assertTrue(os.path.exists(os.path.join(ROOT, n)), n)

    def test_history_scan_runs_from_an_empty_folder(self):
        lines = blocks(section("Check it against your own history"), "sh")[0].strip().splitlines()
        with tempfile.TemporaryDirectory() as cwd:
            for line in lines:
                got = re.match(r"curl -fsSL -o (\S+) (\S+)$", line)
                if got:  # the download, without the network
                    self.assertTrue(got.group(2).startswith(RAW), line)
                    shutil.copy(os.path.join(ROOT, got.group(2)[len(RAW):]), os.path.join(cwd, got.group(1)))
                    continue
                self.assertTrue(line.startswith("python "), line)
                env = dict(os.environ, CLAUDE_CONFIG_DIR=cwd)
                run = subprocess.run([sys.executable] + line.split()[1:], cwd=cwd, env=env,
                                     capture_output=True, text=True, timeout=60)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn("scanned 0 unique commands", run.stdout)


if __name__ == "__main__":
    unittest.main()
