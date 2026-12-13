"""Exercise the release fast path with paired manifest and lock snapshots."""

import copy
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

version_only = runpy.run_path(str(Path(__file__).with_name("version-only.py")))["version_only"]


def release(version):
    return {
        "Cargo.toml": {
            "workspace": {
                "members": ["types"],
                "dependencies": {"stow-types": {"path": "types", "version": version}},
            }
        },
        "types/Cargo.toml": {"package": {"name": "stow-types", "version": version}},
        "Cargo.lock": {"package": [{"name": "stow-types", "version": version}]},
    }


class VersionOnly(unittest.TestCase):
    def check(self, head):
        snapshots = {"base": release("0.22.0"), "head": head}
        changes = [p for p in head if head[p] != snapshots["base"].get(p)]
        with patch.dict(
            version_only.__globals__,
            changed_files=lambda *_: changes,
            load=lambda rev, file: copy.deepcopy(snapshots[rev].get(file)),
        ):
            return version_only("base", "head")

    def test_synchronized_release(self):
        self.assertTrue(self.check(release("0.23.0")))

    def test_stale_or_incompatible_reference(self):
        for version in ["0.22.0", "0.23.0", ">=0.24"]:
            with self.subTest(version=version):
                head = release("0.23.0" if version == "0.22.0" else "0.22.0")
                head["Cargo.toml"]["workspace"]["dependencies"]["stow-types"]["version"] = version
                self.assertFalse(self.check(head))

    def test_unsynchronized_lock(self):
        for manifest, lock in [("0.23.0", "0.22.0"), ("0.22.0", "0.23.0")]:
            head = release(manifest)
            head["Cargo.lock"] = release(lock)["Cargo.lock"]
            self.assertFalse(self.check(head))

    def test_only_changelogs_are_exempt(self):
        self.assertTrue(self.check({**release("0.22.0"), "types/CHANGELOG.md": "release"}))
        self.assertFalse(self.check({**release("0.22.0"), "cli/SKILL.md": "change"}))


if __name__ == "__main__":
    unittest.main()
