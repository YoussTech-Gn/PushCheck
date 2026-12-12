import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pushcheck


SCRIPT = Path(pushcheck.__file__).resolve()


class PushCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        (self.root / ".gitignore").write_text("*.local\n")
        self.commit("initial")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD")

    def scan_push(self, *args):
        sha = self.git("rev-parse", "HEAD")
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.root), "--pre-push", *args],
            input=f"refs/heads/main {sha} refs/heads/main {'0' * 40}\n",
            capture_output=True, text=True,
        )

    def test_real_values_containing_null_or_none_are_not_placeholders(self):
        for middle in ("nUlL", "nOnE"):
            secret = "R9xQ" + middle + "7vB2pZ"
            findings = pushcheck.inspect_text(f'api_key="{secret}"'.encode(), "config.py")
            self.assertTrue(findings)
            self.assertNotIn(secret, str(findings))

    def test_secret_removed_from_tip_is_still_blocked(self):
        secret = "Z8kP" + "7mV2qW9rT6"
        config = self.root / "config.py"
        config.write_text(f'api_key="{secret}"\n')
        self.commit("add configuration")
        config.write_text("# removed\n")
        self.commit("remove configuration")
        result = self.scan_push()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("POSSIBLE_SECRET", result.stdout)
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_unscanned_large_content_blocks_push(self):
        (self.root / "payload.txt").write_text("q" * 1024)
        self.commit("add payload")
        result = self.scan_push("--max-scan-mb", "0.0001")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("CONTENT_SCAN_SKIPPED", result.stdout)

    def test_clean_push_is_allowed(self):
        (self.root / "readme.md").write_text("Hello\n")
        self.commit("add readme")
        result = self.scan_push()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_staged_scan_reads_index_not_clean_worktree(self):
        secret = "Y7dF" + "9qP2mN6rS8"
        config = self.root / "config.py"
        config.write_text(f'api_key="{secret}"\n')
        self.git("add", "config.py")
        config.write_text("# clean working copy\n")
        result = subprocess.run([sys.executable, str(SCRIPT), str(self.root), "--staged"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("POSSIBLE_SECRET", result.stdout)
        self.assertNotIn(secret, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
