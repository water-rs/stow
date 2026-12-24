#!/usr/bin/env python3
"""Resolve whether a target rustc version is shipped or an upcoming pre-release.

Shared by `.github/actions/build-environment`, `.github/workflows/build-crate.yml`,
and `.github/workflows/index-publish.yml` (stow#282):

1. Probes `<static>/dist/channel-rust-<rustc_version>.toml`:
   - HTTP 200 -> shipped stable release. Refuses any non-empty `--dist-server`,
     verifies `--expected-rustc-full-version` when supplied, and exports
     `STOW_PROVISIONAL_BUILD=0`, `STOW_EXPECTED_RUSTC_FULL_VERSION`,
     `IS_PROVISIONAL=false`, `RUSTC_FULL_VERSION`.
   - HTTP 404 -> upcoming pre-release on `dev-static.rust-lang.org`. Validates
     `--dist-server` (when supplied) is `https://dev-static.rust-lang.org`,
     confirms `dev-static`'s `channel-rust-stable.toml` serves `<rustc_version>`
     and is strictly newer in semver than `static`'s live stable release,
     verifies `--expected-rustc-full-version` when supplied, and exports
     `RUSTUP_DIST_SERVER=https://dev-static.rust-lang.org`,
     `STOW_PROVISIONAL_BUILD=1`, `STOW_EXPECTED_RUSTC_FULL_VERSION`,
     `IS_PROVISIONAL=true`, `RUSTC_FULL_VERSION`.
   - Any other status or mismatch fails fast with a non-zero exit code.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
import urllib.error
import urllib.request

CANONICAL_STATIC = "https://static.rust-lang.org"
CANONICAL_DEV_STATIC = "https://dev-static.rust-lang.org"
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")
SHORT_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$")


def parse_semver(version: str) -> tuple[int, int, int]:
    match = SEMVER_RE.fullmatch(version)
    if not match:
        raise ValueError(f"version `{version}` is not a stable X.Y.Z release")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def parse_channel_release(toml_bytes: bytes, source: str) -> tuple[str, str]:
    doc = tomllib.loads(toml_bytes.decode("utf-8"))
    pkg = doc.get("pkg")
    if not isinstance(pkg, dict) or not isinstance(pkg.get("rustc"), dict):
        raise ValueError(f"{source} has no [pkg.rustc] table")
    rustc = pkg["rustc"]
    raw_version = rustc.get("version")
    if not isinstance(raw_version, str) or not raw_version.strip():
        raise ValueError(f"{source} has no pkg.rustc.version")
    raw_version = raw_version.strip()
    parts = raw_version.split(" ", 1)
    if len(parts) != 2 or not (parts[1].startswith("(") and parts[1].endswith(")")):
        raise ValueError(f"{source} pkg.rustc.version `{raw_version}` lacks commit metadata")
    version = parts[0]
    parse_semver(version)
    meta = parts[1][1:-1].split()
    if len(meta) < 2 or not SHORT_HASH_RE.fullmatch(meta[0]):
        raise ValueError(f"{source} pkg.rustc.version `{raw_version}` has invalid commit hash")
    short_hash = meta[0]
    git_hash = rustc.get("git_commit_hash")
    if isinstance(git_hash, str):
        git_hash = git_hash.strip()
        if not SHORT_HASH_RE.fullmatch(git_hash) or not git_hash.startswith(short_hash):
            raise ValueError(
                f"{source} git_commit_hash `{git_hash}` disagrees with short hash `{short_hash}`"
            )
    return version, f"rustc {raw_version}"


def fetch(url: str) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "stow-toolchain-resolver"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, b""


def append_github_env(path: str, values: dict[str, str]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                raise ValueError(f"newline in env value for {key}")
            handle.write(f"{key}={value}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    compiler = parser.add_mutually_exclusive_group(required=True)
    compiler.add_argument("--rustc-version")
    compiler.add_argument("--current-stable", action="store_true")
    parser.add_argument("--dist-server", default="")
    parser.add_argument("--expected-rustc-full-version", default="")
    parser.add_argument("--github-env", default=os.environ.get("GITHUB_ENV", ""))
    parser.add_argument("--static-dist-server", default=CANONICAL_STATIC)
    parser.add_argument("--dev-dist-server", default=CANONICAL_DEV_STATIC)
    args = parser.parse_args()

    dist_server = args.dist_server.strip().rstrip("/")
    expected_full = args.expected_rustc_full_version.strip()
    static_base = args.static_dist_server.rstrip("/")
    dev_base = args.dev_dist_server.rstrip("/")

    target_version = "stable" if args.current_stable else args.rustc_version.strip()
    if not args.current_stable:
        parse_semver(target_version)
    pinned_url = f"{static_base}/dist/channel-rust-{target_version}.toml"
    status, body = fetch(pinned_url)
    if status == 200:
        if dist_server:
            print(
                f"::error::dist_server `{dist_server}` cannot be set for shipped stable rustc {target_version}",
                file=sys.stderr,
            )
            return 1
        version, full_version = parse_channel_release(body, pinned_url)
        if not args.current_stable and version != target_version:
            print(
                f"::error::{pinned_url} advertised rustc {version}, expected {target_version}",
                file=sys.stderr,
            )
            return 1
        if expected_full and expected_full != full_version:
            print(
                f"::error::expected `{expected_full}`, but {pinned_url} serves `{full_version}`",
                file=sys.stderr,
            )
            return 1
        append_github_env(
            args.github_env,
            {
                "STOW_PROVISIONAL_BUILD": "0",
                "STOW_EXPECTED_RUSTC_FULL_VERSION": full_version,
                "IS_PROVISIONAL": "false",
                "RUSTC_FULL_VERSION": full_version,
            },
        )
        print(f"shipped {full_version}")
        return 0

    if status != 404 or args.current_stable:
        print(
            f"::error::probe {pinned_url} returned unexpected HTTP {status}",
            file=sys.stderr,
        )
        return 1

    if dist_server and dist_server != CANONICAL_DEV_STATIC:
        print(
            f"::error::unsupported pre-release dist_server `{dist_server}` (must be {CANONICAL_DEV_STATIC})",
            file=sys.stderr,
        )
        return 1

    stable_url = f"{static_base}/dist/channel-rust-stable.toml"
    stable_status, stable_body = fetch(stable_url)
    if stable_status != 200:
        print(
            f"::error::fetch {stable_url} returned HTTP {stable_status}",
            file=sys.stderr,
        )
        return 1
    stable_version, _ = parse_channel_release(stable_body, stable_url)
    stable_semver = parse_semver(stable_version)

    dev_url = f"{dev_base}/dist/channel-rust-stable.toml"
    dev_status, dev_body = fetch(dev_url)
    if dev_status != 200:
        print(
            f"::error::fetch {dev_url} returned HTTP {dev_status}",
            file=sys.stderr,
        )
        return 1
    dev_version, dev_full = parse_channel_release(dev_body, dev_url)
    dev_semver = parse_semver(dev_version)

    if dev_version != target_version:
        print(
            f"::error::rustc {target_version} is not shipped on {CANONICAL_STATIC} and "
            f"{CANONICAL_DEV_STATIC} currently serves {dev_version}",
            file=sys.stderr,
        )
        return 1
    if dev_semver <= stable_semver:
        print(
            f"::error::pre-release rustc {dev_version} is not newer than live stable {stable_version}",
            file=sys.stderr,
        )
        return 1
    if expected_full and expected_full != dev_full:
        print(
            f"::error::expected `{expected_full}`, but {dev_url} serves `{dev_full}` (pre-release respin)",
            file=sys.stderr,
        )
        return 1

    append_github_env(
        args.github_env,
        {
            "RUSTUP_DIST_SERVER": CANONICAL_DEV_STATIC,
            "STOW_PROVISIONAL_BUILD": "1",
            "STOW_EXPECTED_RUSTC_FULL_VERSION": dev_full,
            "IS_PROVISIONAL": "true",
            "RUSTC_FULL_VERSION": dev_full,
        },
    )
    print(f"provisional {dev_full}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"::error::{exc}", file=sys.stderr)
        raise SystemExit(1)
