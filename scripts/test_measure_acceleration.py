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
            events = measure["lookup_events"]
            cold = position(env)
            log.write_bytes(
                b"INFO stow_cli: served rustc invocation from downloaded stow artifact cache crate_name=libc provenance=remote\n"
                b"INFO stow_cli::prefetch: downloaded=7\n"
                b"INFO stow_cli: served rustc invocation from local stow artifact cache crate_name=serde provenance=remote\n"
            )
            hits = events(cold, 2)
            self.assertEqual(hits["hit_sources"], {"downloaded": 1, "local": 1, "local semantic": 0})
            self.assertEqual(hits["hit_provenance"], {"remote": 2, "local": 0})
            self.assertEqual(hits["download_deadlines"], [])
            warm = position(env)
            with log.open("ab") as output:
                output.write(b"INFO stow_cli: served rustc invocation from local stow artifact cache crate_name=libc provenance=local\n")
            log.rename(log.with_name("daemon.log.1"))
            log.write_bytes(b"INFO stow_cli: served rustc invocation from local semantic stow artifact cache crate_name=syn provenance=remote\n")
            hits = events(warm, 2)
            self.assertEqual(hits["hit_sources"], {"downloaded": 0, "local": 1, "local semantic": 1})
            self.assertEqual(hits["hit_provenance"], {"remote": 1, "local": 1})
            self.assertEqual(sum(events(position(env), 0)["hit_sources"].values()), 0)
            with self.assertRaisesRegex(SystemExit, "incomplete daemon"):
                events(warm, 3)
            self.assertIsNone(position({}))

    def test_invalid_hit_provenance_fails_the_sample(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "daemon.log"
            for origin in (b"", b" provenance=unknown", b" provenance=local"):
                log.write_bytes(
                    b"INFO stow_cli: served rustc invocation from downloaded stow artifact cache crate_name=libc"
                    + origin + b"\n"
                )
                with self.assertRaisesRegex(SystemExit, "invalid hit provenance"):
                    measure["lookup_events"]((log, None), 1)

    def test_download_deadlines_keep_repeated_waits_separate_from_hits(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {"STOW_DAEMON_DIR": directory}
            log = Path(directory) / "daemon.log"
            position = measure["daemon_log_position"]
            events = measure["lookup_events"]
            cold = position(env)
            log.write_bytes(
                b"INFO stow_cli: exact bundle download exceeded unit compile-cost deadline; compiling locally "
                b"crate_name=demo c_metadata=fa1c compile_millis=80 deadline_ms=500\n"
                b"INFO stow_cli: in-flight prefetch exceeded unit compile-cost deadline; compiling locally "
                b'crate_name="demo" c_metadata=fa1c compile_millis=80 deadline_ms=500\n'
            )
            hits = events(cold, 0)
            waits = hits["download_deadlines"]
            self.assertEqual(sum(hits["hit_sources"].values()), 0)
            self.assertEqual(sum(hits["hit_provenance"].values()), 0)
            self.assertEqual([wait["source"] for wait in waits], ["exact bundle download", "in-flight prefetch"])
            self.assertEqual(waits[0], {
                "crate_name": "demo", "source": "exact bundle download", "c_metadata": "fa1c",
                "compile_millis": 80, "deadline_ms": 500,
            })
            self.assertEqual(waits[1], dict(waits[0], source="in-flight prefetch"))
            warm = position(env)
            log.rename(log.with_name("daemon.log.1"))
            log.write_bytes(
                b"INFO stow_cli: semantic bundle download exceeded unit compile-cost deadline; compiling locally "
                b"crate_name=demo c_metadata=fa1c compile_millis=80 deadline_ms=500\n"
            )
            self.assertEqual(events(warm, 0)["download_deadlines"], [dict(waits[0], source="semantic bundle download")])
            with log.open("ab") as output:
                output.write(b"INFO stow_cli: malformed event exceeded unit compile-cost deadline\n")
            with self.assertRaisesRegex(SystemExit, "unrecognized download deadline"):
                events(warm, 0)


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
