"""Check which cgroup members may live across measurement samples."""

import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

other_pids = runpy.run_path(str(Path(__file__).with_name("measure-acceleration.py")))["other_pids"]


class CacheServiceTests(unittest.TestCase):
    def test_keep_only_the_active_mount_and_daemon_between_samples(self):
        commands = {
            1: ["stow-cli", "daemon"],
            2: ["/proc/self/exe", "__serve-fuse", "/work/cache-8"],
            3: ["/proc/self/exe", "__serve-fuse", "/work/cache-9"],
            4: ["rustc", "--version"],
            5: ["cargo", "__serve-fuse", "/work/cache-8"],
            6: [],
        }
        with (
            patch.object(Path, "read_text", return_value="1 2 3 4 5 6"),
            patch("os.getpid", return_value=6),
            patch.dict(other_pids.__globals__, cmdline_argv=commands.__getitem__),
        ):
            self.assertEqual(other_pids(keep_cache="/work/cache-8"), [3, 4, 5])
            self.assertEqual(other_pids(), [1, 2, 3, 4, 5])
