#!/usr/bin/env python3
"""Measure what a developer gains from stow on one project (stow#627).

Builds the project several times under plain cargo and under stow, each
arm in a fresh target directory, and records every sample: wall clock,
CPU time of everything the command started, compiled units, and how many
dependencies stow served.

The arms, run in this order in every round:

  cargo        `cargo build` with the runner's linker
  cargo-mold   `cargo build` with the linker selection `stow setup` writes,
               so the linker's share is separated from the cache's
  stow-miss    `stow build` with a fresh local cache and the registry and
               the edge refused: every unit compiles under stow's wrapper
  stow-cold    `stow build` with a fresh local cache against the public cache
  stow-warm    `stow build` again with stow-cold's local cache and a fresh
               target/build directory (keeping the daemon and FUSE CoW mount
               warm)

After the full build of cargo, cargo-mold and stow-warm, the incremental
round touches one workspace source file and rebuilds in the same target
directory, `--increments` times.

Linux only. CPU time is read from a cgroup the script moves itself into,
so a process a command leaves behind (including `stow daemon`) is counted
too: a sample's `cpu_ms` is what ran until the command returned,
`settle_cpu_ms` what ran after that while settling or stopping the daemon.

The plain-cargo arms and the stow arms use separate `CARGO_HOME`s:
`stow setup --no-install-skill --yes` writes its `rustc-wrapper`, linker
selection, and default `build.build-dir` into the global cargo config,
and a cargo arm sharing that file would not be plain cargo. Each stow
arm isolates `STOW_CACHE_DIR`, `STOW_DAEMON_DIR`, and
`CARGO_BUILD_BUILD_DIR` (under `<cache>/build-dir/{workspace-path-hash}`
so Linux FUSE virtual copy-on-write activates as it does by default) and
sets `STOW_NO_ANALYTICS=1`.
"""

import argparse
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import tomllib

CGROUP = pathlib.Path("/sys/fs/cgroup/stow-measure")
SETTLE_DEADLINE_S = 120
SETTLE_POLL_S = 0.05
BUILD_DEADLINE_S = 4 * 3600
SERVED = re.compile(r"stow: served (\d+) of (\d+) cacheable dependencies")
COMPILING = re.compile(r"^\s+Compiling ", re.MULTILINE)
LINUX_TABLE = 'cfg(target_os = "linux")'
DAEMON_BINS = frozenset({"stow", "stow-cli", "cargo-stow"})
# What a developer's shell does not carry but a CI job's environment does:
# each of these changes what the build compiles or how, so none may leak
# from the runner into an arm.
SCRUBBED = (
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_INCREMENTAL",
    "CARGO_PROFILE_DEV_DEBUG",
    "CARGO_TARGET_DIR",
    "RUST_LOG",
)


def die(message):
    sys.exit(f"measure-acceleration: {message}")


def daemon_log_position(env):
    """Each arm owns its daemon. Warm samples share the preceding arm's log."""
    if "STOW_DAEMON_DIR" not in env:
        return None
    path = pathlib.Path(env["STOW_DAEMON_DIR"]) / "daemon.log"
    return path, path.stat() if path.exists() else None


def lookup_events(position, served):
    """Count each hit by lookup path and bundle origin after timing."""
    path, before = position
    counts = {"local": 0, "local semantic": 0, "downloaded": 0}
    origins = {"local": 0, "remote": 0}
    deadlines = []
    for segment in (path.with_name("daemon.log.1"), path):
        if not segment.exists():
            continue
        stat = segment.stat()
        offset = 0
        if before is not None:
            if not os.path.samestat(stat, before):
                continue
            offset = before.st_size
            before = None
        with segment.open("rb") as log:
            log.seek(offset)
            for line in log:
                if b"stow_cli: served rustc invocation from " in line:
                    # An exact or semantic disk hit can serve a public bundle
                    # even on a cold build. Prefetch itself is never a hit.
                    hit = re.search(
                        rb"stow_cli: served rustc invocation from (local|local semantic|downloaded) "
                        rb"stow artifact cache .*?\bprovenance=(remote|local)(?:\s|$)",
                        line,
                    )
                    if not hit or (hit[1] == b"downloaded" and hit[2] != b"remote"):
                        die(f"invalid hit provenance in {segment}")
                    counts[hit[1].decode("ascii")] += 1
                    origins[hit[2].decode("ascii")] += 1
                elif b"exceeded unit compile-cost deadline" in line:
                    event = re.search(
                        rb"stow_cli: (exact bundle download|semantic bundle download|in-flight prefetch) "
                        rb"exceeded unit compile-cost deadline; compiling locally "
                        rb'crate_name="?([\w-]+)"? c_metadata=([a-f0-9]+) compile_millis=(\d+) deadline_ms=(\d+)$',
                        line,
                    )
                    if not event:
                        die(f"unrecognized download deadline in {segment}")
                    deadlines.append({
                        "source": event[1].decode("ascii"),
                        "crate_name": event[2].decode("ascii"),
                        "c_metadata": event[3].decode("ascii"),
                        "compile_millis": int(event[4]),
                        "deadline_ms": int(event[5]),
                    })
    if before is not None or sum(counts.values()) != served:
        die(f"incomplete daemon hit accounting for {path}: {counts}, expected {served}")
    return {"hit_sources": counts, "hit_provenance": origins, "download_deadlines": deadlines}


def enter_cgroup():
    """Move this process into its own cgroup; every child inherits it."""
    subprocess.run(["sudo", "mkdir", "-p", str(CGROUP)], check=True)
    subprocess.run(
        ["sudo", "tee", str(CGROUP / "cgroup.procs")],
        input=f"{os.getpid()}\n",
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    membership = pathlib.Path("/proc/self/cgroup").read_text().strip()
    if not membership.endswith("/" + CGROUP.name):
        die(f"not in {CGROUP}: {membership}")


def cpu_usec():
    """`(user, system)` microseconds the cgroup has consumed so far."""
    fields = dict(line.split() for line in (CGROUP / "cpu.stat").read_text().splitlines())
    return int(fields["user_usec"]), int(fields["system_usec"])


def cmdline_argv(pid):
    try:
        raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return []
    return [part.decode(errors="replace") for part in raw.split(b"\0") if part]


def command_line(pid):
    return " ".join(cmdline_argv(pid))


def is_cache_service(pid, cache):
    argv = cmdline_argv(pid)
    # FuseMount re-execs the CLI with the canonical cache path. Killing
    # that child disconnects build-dir under the live daemon.
    if argv == ["/proc/self/exe", "__serve-fuse", cache]:
        return True
    return len(argv) >= 2 and os.path.basename(argv[0]) in DAEMON_BINS and argv[1] == "daemon"


def other_pids(keep_cache=None):
    own = os.getpid()
    pids = []
    for token in (CGROUP / "cgroup.procs").read_text().split():
        pid = int(token)
        if pid == own:
            continue
        if keep_cache is not None and is_cache_service(pid, keep_cache):
            continue
        pids.append(pid)
    return pids


def settle(keep_cache=None):
    """Wait for everything the last command started to exit.

    When a cache is reused, its daemon and FUSE server stay running
    for warm follow-up builds and increments.
    Returns the seconds waited and the command lines of what was still
    running at the deadline; those processes are killed so they cannot
    run into the next sample.
    """
    started = time.monotonic()
    while other_pids(keep_cache=keep_cache):
        if time.monotonic() - started > SETTLE_DEADLINE_S:
            leftovers = {pid: command_line(pid) for pid in other_pids(keep_cache=keep_cache)}
            for pid in leftovers:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            while other_pids(keep_cache=keep_cache):
                time.sleep(SETTLE_POLL_S)
            return time.monotonic() - started, sorted(leftovers.values())
        time.sleep(SETTLE_POLL_S)
    return time.monotonic() - started, []


def is_fuse_mounted(mountpoint):
    """Whether `mountpoint` is currently mounted with a FUSE filesystem."""
    target = str(mountpoint.resolve())
    try:
        mounts = pathlib.Path("/proc/mounts").read_text(errors="replace").splitlines()
    except OSError:
        return False
    for line in mounts:
        parts = line.split()
        if len(parts) >= 3 and parts[1].replace("\\040", " ") == target and parts[2].startswith("fuse"):
            return True
    return False


def clean_build_dir_contents(cache):
    """Clear build artifacts under `<cache>/build-dir/` without unmounting FUSE."""
    build_dir = cache / "build-dir"
    if not build_dir.is_dir():
        return
    for entry in build_dir.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()


def touch_source(path):
    """Advance `path`'s mtime strictly forward so Cargo recompiles its crate."""
    st = path.stat()
    new_ns = max(time.time_ns(), st.st_mtime_ns + 1_000_000)
    os.utime(path, ns=(new_ns, new_ns))


class Lab:
    def __init__(self, args):
        self.stow = args.stow
        self.project = pathlib.Path(args.project).resolve()
        self.cargo_args = args.cargo_args
        self.touch = self.project / args.touch
        if not self.touch.is_file():
            die(f"--touch names no file: {self.touch}")
        self.increments = args.increments
        self.out = pathlib.Path(args.out).resolve()
        self.logs = self.out / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.work = self.out / "work"
        self.work.mkdir()
        self.samples = (self.out / "samples.jsonl").open("w")
        self.rows = []

        base = dict(os.environ)
        for name in list(base):
            if name in SCRUBBED or name.startswith("STOW_"):
                del base[name]
        base["RUSTUP_TOOLCHAIN"] = args.rustc
        base["CARGO_TERM_COLOR"] = "never"
        self.base = base
        self.cargo_home = self.work / "cargo-home-plain"
        self.stow_home = self.work / "cargo-home-stow"
        self.counter = 0

    def fresh(self, label):
        self.counter += 1
        path = self.work / f"{label}-{self.counter}"
        path.mkdir(mode=0o700)
        path.chmod(0o700)
        return path

    def env(self, cargo_home, target, **extra):
        return dict(self.base, CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target), **extra)

    def stow_env(self, target, cache, daemon_dir, **extra):
        return self.env(
            self.stow_home,
            target,
            CARGO_BUILD_BUILD_DIR=str(cache / "build-dir" / "{workspace-path-hash}"),
            STOW_CACHE_DIR=str(cache),
            STOW_DAEMON_DIR=str(daemon_dir),
            STOW_NO_ANALYTICS="1",
            **extra,
        )

    def stop_daemon(self, daemon_dir, cache, check=True):
        """Drain and stop the isolated stow daemon, unmounting its FUSE layer."""
        env = dict(
            self.base,
            CARGO_HOME=str(self.stow_home),
            STOW_CACHE_DIR=str(cache),
            STOW_DAEMON_DIR=str(daemon_dir),
            STOW_NO_ANALYTICS="1",
        )
        result = subprocess.run(
            [self.stow, "daemon", "stop"],
            cwd=self.project,
            env=env,
            check=False,
            timeout=120,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        if check and result.returncode != 0:
            if result.stderr:
                sys.stderr.write(result.stderr)
            raise subprocess.CalledProcessError(
                result.returncode, result.args, stderr=result.stderr
            )

    def prepare(self):
        """Everything a sample must not pay for: sources and stow's setup."""
        for home in (self.cargo_home, self.stow_home):
            home.mkdir()
            subprocess.run(
                ["cargo", "fetch"],
                cwd=self.project,
                env=dict(self.base, CARGO_HOME=str(home)),
                check=True,
                timeout=1800,
            )
        setup_cache = self.fresh("setup-cache")
        setup_daemon = self.fresh("setup-daemon")
        try:
            subprocess.run(
                [self.stow, "setup", "--no-install-skill", "--no-schedule", "--yes"],
                cwd=self.project,
                env=dict(
                    self.base,
                    CARGO_HOME=str(self.stow_home),
                    STOW_CACHE_DIR=str(setup_cache),
                    STOW_DAEMON_DIR=str(setup_daemon),
                    STOW_NO_ANALYTICS="1",
                ),
                check=True,
                timeout=900,
            )
        finally:
            self.stop_daemon(setup_daemon, setup_cache, check=False)
            settle()
            shutil.rmtree(setup_cache, ignore_errors=True)
            shutil.rmtree(setup_daemon, ignore_errors=True)

        config = tomllib.loads((self.stow_home / "config.toml").read_text())
        rustflags = config["target"][LINUX_TABLE]["rustflags"]
        compiler_path = config["env"]["COMPILER_PATH"]
        # The linker selection `stow setup` wrote, handed to the
        # cargo-mold arm on its command line: the same flags and the same
        # mold, without stow's wrapper.
        self.mold_config = [
            "--config",
            f"target.'{LINUX_TABLE}'.rustflags={json.dumps(rustflags)}",
            "--config",
            f"env.COMPILER_PATH.value={json.dumps(compiler_path['value'])}",
            "--config",
            f"env.COMPILER_PATH.force={json.dumps(compiler_path['force'])}",
        ]

    def facts(self, args):
        def output(argv, **kwargs):
            return subprocess.run(
                argv, capture_output=True, text=True, check=True, timeout=120, **kwargs
            ).stdout.strip()

        env = dict(self.base, CARGO_HOME=str(self.cargo_home))
        return {
            "project": args.project_name,
            "project_commit": output(["git", "rev-parse", "HEAD"], cwd=self.project),
            "cargo_args": self.cargo_args,
            "touch": args.touch,
            "rounds": args.rounds,
            "increments": args.increments,
            "cpus": os.cpu_count(),
            "rustc": output(["rustc", "-vV"], env=env),
            "cargo": output(["cargo", "-V"], env=env),
            "stow": output([self.stow, "--version"]),
            "stow_commit": os.environ.get("GITHUB_SHA", ""),
            "mold_config": self.mold_config,
            "runner": output(["uname", "-srm"]),
        }

    def sample(
        self,
        arm,
        kind,
        round_number,
        index,
        argv,
        env,
        keep_daemon=False,
        stop_daemon_fn=None,
        fuse_check_dir=None,
    ):
        name = f"{arm}-{kind}-r{round_number}-{index}"
        stdout_path = self.logs / f"{name}.stdout"
        stderr_path = self.logs / f"{name}.stderr"
        log_position = daemon_log_position(env)
        user_before, system_before = cpu_usec()
        with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
            # The exit is waited for with a blocking wait under a timer, not
            # `subprocess.run(timeout=…)`: that one polls for the exit with
            # sleeps of up to 50 ms, and every wall time would carry the
            # quantum.
            overdue = threading.Event()
            started = time.monotonic_ns()
            build = subprocess.Popen(
                argv,
                cwd=self.project,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
            )
            deadline = threading.Timer(BUILD_DEADLINE_S, lambda: (overdue.set(), build.kill()))
            deadline.start()
            exit_code = build.wait()
            ended = time.monotonic_ns()
            deadline.cancel()
        if overdue.is_set():
            die(f"{name} was killed at its {BUILD_DEADLINE_S} s deadline")
        user_after, system_after = cpu_usec()
        fuse_mounted = is_fuse_mounted(fuse_check_dir) if fuse_check_dir is not None else None
        if stop_daemon_fn is not None:
            stop_daemon_fn()
        keep_cache = os.path.realpath(env["STOW_CACHE_DIR"]) if keep_daemon else None
        settle_seconds, leftovers = settle(keep_cache=keep_cache)
        user_settled, system_settled = cpu_usec()
        stdout_text = stdout_path.read_text(errors="replace")
        stderr_text = stderr_path.read_text(errors="replace")
        served = SERVED.search(stdout_text)
        cpu_user_ms = (user_after - user_before) / 1e3
        cpu_system_ms = (system_after - system_before) / 1e3
        row = {
            "arm": arm,
            "kind": kind,
            "round": round_number,
            "index": index,
            "exit_code": exit_code,
            "wall_ms": (ended - started) / 1e6,
            "cpu_user_ms": cpu_user_ms,
            "cpu_system_ms": cpu_system_ms,
            "cpu_ms": cpu_user_ms + cpu_system_ms,
            "settle_ms": settle_seconds * 1e3,
            "settle_cpu_ms": (user_settled + system_settled - user_after - system_after) / 1e3,
            "left_running": leftovers,
            "compiling_lines": len(COMPILING.findall(stderr_text)),
            "served": int(served[1]) if served else None,
            "cacheable": int(served[2]) if served else None,
            "fuse_mounted": fuse_mounted,
        }
        if log_position is not None and served and exit_code == 0:
            row.update(lookup_events(log_position, row["served"]))
        self.samples.write(json.dumps(row) + "\n")
        self.samples.flush()
        self.rows.append(row)
        print(json.dumps(row), flush=True)
        if exit_code != 0:
            sys.stderr.write(stderr_text[-4000:])
            die(f"{name} failed with exit code {exit_code}")
        return row

    def full_then_incremental(
        self,
        arm,
        round_number,
        argv,
        env,
        increments,
        keep_daemon_between=False,
        stop_daemon_at_end=None,
        fuse_check_dir=None,
    ):
        final_is_full = increments == 0
        self.sample(
            arm,
            "full",
            round_number,
            0,
            argv,
            env,
            keep_daemon=keep_daemon_between and not (final_is_full and stop_daemon_at_end is not None),
            stop_daemon_fn=stop_daemon_at_end if final_is_full else None,
            fuse_check_dir=fuse_check_dir,
        )
        for index in range(1, increments + 1):
            touch_source(self.touch)
            is_last = index == increments
            self.sample(
                arm,
                "incremental",
                round_number,
                index,
                argv,
                env,
                keep_daemon=keep_daemon_between and not (is_last and stop_daemon_at_end is not None),
                stop_daemon_fn=stop_daemon_at_end if is_last else None,
                fuse_check_dir=fuse_check_dir,
            )

    def round(self, number):
        cargo = ["cargo", "build", *self.cargo_args]
        stow = [self.stow, "build", *self.cargo_args]

        target = self.fresh("target")
        self.full_then_incremental(
            "cargo", number, cargo, self.env(self.cargo_home, target), self.increments
        )
        shutil.rmtree(target)

        target = self.fresh("target")
        self.full_then_incremental(
            "cargo-mold",
            number,
            cargo + self.mold_config,
            self.env(self.cargo_home, target),
            self.increments,
        )
        shutil.rmtree(target)

        target = self.fresh("target")
        cache = self.fresh("cache")
        daemon_dir = self.fresh("daemon")
        refused = refused_origin()
        try:
            self.full_then_incremental(
                "stow-miss",
                number,
                stow,
                self.stow_env(
                    target,
                    cache,
                    daemon_dir,
                    STOW_EDGE_URL=refused,
                    STOW_REGISTRY_BASE_URL=refused,
                ),
                0,
                keep_daemon_between=False,
                stop_daemon_at_end=lambda: self.stop_daemon(daemon_dir, cache),
                fuse_check_dir=cache / "build-dir",
            )
        finally:
            self.stop_daemon(daemon_dir, cache, check=False)
            settle()
            shutil.rmtree(target, ignore_errors=True)
            shutil.rmtree(cache, ignore_errors=True)
            shutil.rmtree(daemon_dir, ignore_errors=True)

        cache = self.fresh("cache")
        daemon_dir = self.fresh("daemon")
        target = self.fresh("target")
        try:
            self.full_then_incremental(
                "stow-cold",
                number,
                stow,
                self.stow_env(target, cache, daemon_dir),
                0,
                keep_daemon_between=True,
                stop_daemon_at_end=None,
                fuse_check_dir=cache / "build-dir",
            )
            shutil.rmtree(target)
            clean_build_dir_contents(cache)

            target = self.fresh("target")
            self.full_then_incremental(
                "stow-warm",
                number,
                stow,
                self.stow_env(target, cache, daemon_dir),
                self.increments,
                keep_daemon_between=True,
                stop_daemon_at_end=lambda: self.stop_daemon(daemon_dir, cache),
                fuse_check_dir=cache / "build-dir",
            )
        finally:
            self.stop_daemon(daemon_dir, cache, check=False)
            settle()
            shutil.rmtree(target, ignore_errors=True)
            shutil.rmtree(cache, ignore_errors=True)
            shutil.rmtree(daemon_dir, ignore_errors=True)


def refused_origin():
    """An origin nothing listens on: every connection is refused at once."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{sock.getsockname()[1]}"


def format_served(served, cacheable):
    if served is None:
        return "—"
    return f"{served} / {cacheable}"


def format_fuse(fuse_mounted):
    if fuse_mounted is None:
        return "—"
    return "yes" if fuse_mounted else "no"


def summary(rows, facts):
    """Summary medians plus every individual sample as Markdown tables."""
    cargo_cmd = "cargo build"
    if facts["cargo_args"]:
        cargo_cmd = f"cargo build {shlex.join(facts['cargo_args'])}"
    lines = [
        f"## {facts['project']} at `{facts['project_commit'][:12]}`",
        "",
        f"`{cargo_cmd}` on {facts['cpus']} CPUs, "
        f"{facts['rustc'].splitlines()[0]}, {facts['stow']}.",
        "",
        "### Summary (medians)",
        "",
        "| arm | build | samples | wall s (median) | wall s (min–max) | CPU s (median) | CPU s after return | compiled | served / cacheable |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    groups = {}
    for row in rows:
        groups.setdefault((row["arm"], row["kind"]), []).append(row)
    for (arm, kind), group in groups.items():
        walls = [row["wall_ms"] / 1e3 for row in group]
        cpus = [(row["cpu_user_ms"] + row["cpu_system_ms"]) / 1e3 for row in group]
        settles = [row["settle_cpu_ms"] / 1e3 for row in group]
        compiled = sorted({row["compiling_lines"] for row in group})
        served = sorted({(row["served"], row["cacheable"]) for row in group if row["served"] is not None})
        lines.append(
            f"| {arm} | {kind} | {len(group)} | {statistics.median(walls):.2f} | "
            f"{min(walls):.2f}–{max(walls):.2f} | {statistics.median(cpus):.2f} | "
            f"{statistics.median(settles):.2f} | "
            f"{', '.join(str(count) for count in compiled)} | "
            f"{', '.join(f'{have} / {total}' for have, total in served) or '—'} |"
        )

    def median_cpu_ms(arm):
        group = groups.get((arm, "full"), [])
        if not group:
            return None
        return statistics.median(row["cpu_user_ms"] + row["cpu_system_ms"] for row in group)

    def median_units(arm):
        group = groups.get((arm, "full"), [])
        if not group:
            return None
        return statistics.median(row["compiling_lines"] for row in group)

    miss_cpu = median_cpu_ms("stow-miss")
    mold_cpu = median_cpu_ms("cargo-mold")
    cargo_cpu = median_cpu_ms("cargo")
    miss_units = median_units("stow-miss")
    if miss_cpu is not None and mold_cpu is not None and miss_units:
        overhead = (miss_cpu - mold_cpu) / miss_units
        miss_per_unit = miss_cpu / miss_units
        mold_units = median_units("cargo-mold") or miss_units
        mold_per_unit = mold_cpu / mold_units
        cargo_note = ""
        if cargo_cpu is not None:
            cargo_units = median_units("cargo") or miss_units
            cargo_note = f", plain `cargo` {cargo_cpu / cargo_units:.1f} ms/unit"
        lines += [
            "",
            f"CPU per compiled unit (#610): `stow-miss` {miss_per_unit:.1f} ms/unit vs "
            f"`cargo-mold` {mold_per_unit:.1f} ms/unit{cargo_note} "
            f"(overhead {overhead:+.1f} ms CPU/unit over `cargo-mold`, {miss_units:.0f} units).",
        ]

    lines += [
        "",
        "### All samples",
        "",
        "| round | arm | build | idx | wall s | CPU s | user s | sys s | settle CPU s | compiled | served / cacheable | public hits | FUSE |",
        "| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in rows:
        cpu_s = (row["cpu_user_ms"] + row["cpu_system_ms"]) / 1e3
        lines.append(
            f"| {row['round']} | {row['arm']} | {row['kind']} | {row['index']} | "
            f"{row['wall_ms'] / 1e3:.3f} | {cpu_s:.3f} | "
            f"{row['cpu_user_ms'] / 1e3:.3f} | {row['cpu_system_ms'] / 1e3:.3f} | "
            f"{row['settle_cpu_ms'] / 1e3:.3f} | {row['compiling_lines']} | "
            f"{format_served(row['served'], row['cacheable'])} | "
            f"{row['hit_provenance']['remote'] if 'hit_provenance' in row else '—'} | "
            f"{format_fuse(row.get('fuse_mounted'))} |"
        )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stow", required=True, help="path of the stow-cli binary")
    parser.add_argument("--project", required=True, help="checkout of the project to build")
    parser.add_argument("--project-name", required=True, help="owner/name or URL, for the report")
    parser.add_argument("--rustc", required=True, help="toolchain every arm builds with")
    parser.add_argument("--touch", required=True, help="source file touched per incremental build")
    parser.add_argument("--rounds", type=int, required=True)
    parser.add_argument("--increments", type=int, required=True)
    parser.add_argument("--out", required=True, help="directory for samples, logs and work dirs")
    parser.add_argument("--summary", help="file the Markdown summary is appended to")
    parser.add_argument("--cargo-args", type=shlex.split, default=[], help="arguments after `cargo build`")
    args = parser.parse_args()

    if sys.platform != "linux":
        die("Linux only: CPU time is read from a cgroup")
    enter_cgroup()
    lab = Lab(args)
    lab.prepare()
    facts = lab.facts(args)
    (lab.out / "facts.json").write_text(json.dumps(facts, indent=2) + "\n")
    for number in range(1, args.rounds + 1):
        lab.round(number)
    report = summary(lab.rows, facts)
    (lab.out / "summary.md").write_text(report)
    if args.summary:
        with open(args.summary, "a") as sink:
            sink.write(report)
    print(report)
    shutil.rmtree(lab.work)


if __name__ == "__main__":
    main()
