"""Exercise the real CLI and Git hooks using only disposable local repositories."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "pushcheck.py"
FAKE = "ghp_" + "a" * 24


class PushCheckTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "test repo"
        self.root.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_ALLOW_PROTOCOL="file", PYTHONUTF8="1")
        self.git("init", "-q")
        self.git("config", "user.name", "PushCheck Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / ".gitignore").write_text(".env\n", encoding="utf-8")

    def command(self, *args, expected=0):
        result = subprocess.run(args, cwd=self.root, env=self.env, capture_output=True,
                                text=True, encoding="utf-8", errors="replace", timeout=30)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def git(self, *args, **kwargs):
        return self.command("git", *args, **kwargs)

    def cli(self, *args, **kwargs):
        return self.command(sys.executable, str(SCRIPT), *args, **kwargs)

    def test_ignored_file_is_only_on_disk(self):
        (self.root / ".env").touch()
        self.git("add", ".")
        self.assertIn("SENSITIVE_FILENAME", self.cli(expected=1))
        self.assertEqual(json.loads(self.cli("--staged", "--json"))["warning_count"], 0)

    def test_staged_content_and_redaction(self):
        path = self.root / "config.txt"
        path.write_text("first line\n" + FAKE, encoding="utf-8")
        self.git("add", "config.txt")
        path.write_text("clean", encoding="utf-8")
        self.cli()
        output = self.cli("--staged", "--json", expected=1)
        self.assertNotIn(FAKE, output)
        finding, = json.loads(output)["findings"]
        self.assertEqual((finding["code"], finding["path"], finding["line"]),
                         ("POSSIBLE_SECRET", "config.txt", 2))

    def test_missing_ignore_counts_separately(self):
        (self.root / ".gitignore").unlink()
        report = json.loads(self.cli("--staged", "--json", expected=1))
        self.assertFalse(report["gitignore_found"])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["warning_count"], 1)

    def test_invalid_limit(self):
        self.assertIn("greater than zero", self.cli("--max-scan-mb", "0", expected=2))

    def test_unrelated_hook_is_preserved(self):
        hook = self.root / ".git/hooks/pre-push"
        hook.parent.mkdir(exist_ok=True)
        hook.write_bytes(b"#!/bin/sh\nexit 0\n")
        for action in ("--install-hook", "--uninstall-hook"):
            self.cli(action, expected=2)
            self.assertEqual(hook.read_bytes(), b"#!/bin/sh\nexit 0\n")

    def test_hook_blocks_earlier_version_even_after_deletion(self):
        remote = "../remote.git"
        self.git("init", "--bare", remote)
        self.git("remote", "add", "origin", remote)
        self.cli("--install-hook")
        self.git("add", ".gitignore")
        self.git("commit", "-m", "Clean baseline")
        push = ("push", "origin", "HEAD:refs/heads/main")
        self.assertIn("Push allowed", self.git(*push))
        (self.root / "config.txt").write_text(FAKE, encoding="utf-8")
        self.git("add", "config.txt")
        self.git("commit", "-m", "Add synthetic fixture")
        self.git("rm", "config.txt")
        self.git("commit", "-m", "Remove fixture")
        output = self.git(*push, expected=1)
        self.assertIn("POSSIBLE_SECRET", output)
        self.assertIn("Push blocked", output)
        self.assertNotIn(FAKE, output)
        self.cli("--uninstall-hook")
        self.assertFalse((self.root / ".git/hooks/pre-push").exists())
        self.assertFalse((self.root / ".git/pushcheck/pushcheck.py").exists())


if __name__ == "__main__":
    unittest.main()
