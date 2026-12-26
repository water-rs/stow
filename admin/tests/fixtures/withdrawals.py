"""Run the withdrawal installer with a job-local curl double."""

import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class Withdrawals(unittest.TestCase):
    url = "https://github.com/water-rs/stow/releases/download/withdrawals-abcd/withdrawals.txt"
    policy = b"sha256:" + b"1" * 64 + b"\n"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.env = self.root / "env"

    def install(self, expected, received, failed=False):
        def download(cmd, *, check):
            self.assertTrue(check)
            self.assertEqual(cmd[0], "curl")
            self.assertEqual(cmd[-1], self.url)
            self.assertIn("--retry-all-errors", cmd)
            self.assertEqual(cmd[cmd.index("--retry") + 1], "3")
            self.assertEqual(cmd[cmd.index("--proto") + 1], "=https")
            path = Path(cmd[cmd.index("--output") + 1])
            self.assertEqual(path.parent, self.root)
            path.write_bytes(received)
            if failed:
                raise subprocess.CalledProcessError(28, cmd)

        pin = dict(url=self.url, sha256=hashlib.sha256(expected).hexdigest())
        with patch.dict(os.environ, POLICY=json.dumps(pin), RUNNER_TEMP=str(self.root),
                        GITHUB_ENV=str(self.env)), patch.object(subprocess, "run", download):
            runpy.run_path(".github/actions/withdrawals/install.py", run_name="__main__")

    def test_verified_file(self):
        self.install(self.policy, self.policy)
        key, path = self.env.read_text().strip().split("=", 1)
        self.assertEqual(key, "STOW_WITHDRAWAL_FILE")
        self.assertEqual(Path(path).read_bytes(), self.policy)

    def test_failed_transfer(self):
        with self.assertRaises(subprocess.CalledProcessError):
            self.install(self.policy, self.policy, failed=True)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_invalid_asset(self):
        for expected in (self.policy, b"invalid"):
            with self.assertRaises(ValueError):
                self.install(expected, b"invalid")
            self.assertEqual(list(self.root.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
