"""The plugin install path: manifests agree and the hook command in hooks.json really denies."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return json.load(f)


class PluginTest(unittest.TestCase):
    def test_marketplace_matches_plugin(self):
        entry = load(".claude-plugin", "marketplace.json")["plugins"][0]
        self.assertEqual(entry["name"], load(".claude-plugin", "plugin.json")["name"])
        self.assertEqual(entry["source"], "./")

    def test_hook_command_denies(self):
        group = load("hooks", "hooks.json")["hooks"]["PreToolUse"][0]
        self.assertEqual(group["matcher"], "Bash|PowerShell")
        command = group["hooks"][0]["command"]
        script = command.split('"')[1].replace("${CLAUDE_PLUGIN_ROOT}", ROOT)
        with tempfile.TemporaryDirectory() as cwd:
            event = {"tool_name": "Bash", "cwd": cwd,
                     "tool_input": {"command": 'rm -rf "$NOT_SET_ANYWHERE/"'}}
            run = subprocess.run([sys.executable, script], input=json.dumps(event),
                                 capture_output=True, text=True, timeout=60, cwd=cwd)
        self.assertEqual(run.returncode, 0, run.stderr)
        out = json.loads(run.stdout)["hookSpecificOutput"]
        self.assertEqual(out["permissionDecision"], "deny")


if __name__ == "__main__":
    unittest.main()
