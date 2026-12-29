"""Check which cgroup members may live across measurement samples."""

import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

measure = runpy.run_path(str(Path(__file__).with_name("measure-acceleration.py")))
other_pids = measure["other_pids"]


class HitSourcesTests(unittest.TestCase):
    def test_cold_and_warm_samples_share_a_rotating_log(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {"STOW_DAEMON_DIR": directory}
            log = Path(directory) / "daemon.log"
            position = measure["daemon_log_position"]
            counts = measure["hit_sources"]
            cold = position(env)
            log.write_bytes(
                b"INFO stow_cli: served rustc invocation from downloaded stow artifact cache crate_name=libc\n"
                b"INFO stow_cli::prefetch: downloaded=7\n"
            )
            self.assertEqual(counts(cold, 1), {"downloaded": 1, "local": 0, "local semantic": 0})
            warm = position(env)
            with log.open("ab") as output:
                output.write(b"INFO stow_cli: served rustc invocation from local stow artifact cache crate_name=libc\n")
            log.rename(log.with_name("daemon.log.1"))
            log.write_bytes(b"INFO stow_cli: served rustc invocation from local semantic stow artifact cache crate_name=syn\n")
            self.assertEqual(counts(warm, 2), {"downloaded": 0, "local": 1, "local semantic": 1})
            self.assertEqual(sum(counts(position(env), 0).values()), 0)
            with self.assertRaisesRegex(SystemExit, "incomplete daemon"):
                counts(warm, 3)
            self.assertIsNone(position({}))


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
