#!/usr/bin/env python3
"""Print whether a diff only bumps this workspace's own versions.

Usage: version-only.py BASE HEAD

Only synchronized workspace version changes and changelogs are eligible.
An edited path constraint must name the actual package version at each
revision, and each such package must match the corresponding lock entry.

Exits non-zero only on a failure of its own, so a caller never reads a
crash as either answer.
"""

import functools
import posixpath
import subprocess
import sys
import tomllib

DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def changed_files(base: str, head: str) -> list[str]:
    out = git("diff", "--no-renames", "--name-only", "-z", base, head)
    return [p for p in out.split("\0") if p]


@functools.cache
def read_toml(rev: str, file: str) -> str | None:
    """The file's TOML at `rev`, or None when it does not exist there."""
    result = subprocess.run(
        ["git", "show", f"{rev}:{file}"], capture_output=True, text=True
    )
    if result.returncode != 0:
        exists = git("ls-tree", "--name-only", rev, "--", file).strip()
        if exists:
            sys.exit(f"git show {rev}:{file} failed: {result.stderr.strip()}")
        return None
    return result.stdout


def load(rev: str, file: str) -> dict | None:
    raw = read_toml(rev, file)
    return tomllib.loads(raw) if raw is not None else None


def member_versions(rev: str) -> dict[str, str] | None:
    """Only a self-consistent workspace can take the release fast path."""
    workspace = load(rev, "Cargo.toml")["workspace"]
    versions = {}
    packages = {}
    for directory in workspace["members"]:
        file = posixpath.join(directory, "Cargo.toml")
        manifest = load(rev, file)
        if manifest is None:
            return None
        package = manifest["package"]
        version = package["version"]
        if version == {"workspace": True}:
            version = workspace["package"]["version"]
        versions[file] = version
        packages[package["name"]] = version
    lock = load(rev, "Cargo.lock")
    if lock is None:
        return None
    local = [p for p in lock["package"] if "source" not in p]
    if len(local) != len(packages) or any(
        packages.get(p["name"]) != p["version"] for p in local
    ):
        return None
    return versions


def strip_dependency_versions(tables: dict, versions: dict, file: str) -> bool:
    for kind in DEPENDENCY_TABLES:
        for spec in tables.get(kind, {}).values():
            if isinstance(spec, dict) and "path" in spec:
                target = posixpath.normpath(
                    posixpath.join(posixpath.dirname(file), spec["path"], "Cargo.toml")
                )
                if "version" in spec:
                    if target not in versions or spec["version"] != versions[target]:
                        return False
                    spec["version"] = {"member": target}
    return True


def normalize_manifest(manifest: dict, versions: dict, file: str) -> dict | None:
    package = manifest.get("package", {})
    if file in versions and isinstance(package.get("version"), str):
        del package["version"]
    workspace = manifest.get("workspace", {})
    for tables in (manifest, workspace, *manifest.get("target", {}).values()):
        if not strip_dependency_versions(tables, versions, file):
            return None
    return manifest


def normalize_lock(lock: dict) -> dict:
    members = {p["name"]: p["version"] for p in lock["package"] if "source" not in p}
    for package in lock.get("package", []):
        if "source" not in package:
            del package["version"]
        package["dependencies"] = [
            strip_member_reference(dep, members)
            for dep in package.get("dependencies", [])
        ]
    return lock


def strip_member_reference(dep: str, members: dict[str, str]) -> str:
    """`name version` of a member becomes `name`; a reference that names a
    source is a registry or git package, whatever its name."""
    name, *rest = dep.split(" ")
    if name in members and rest == [members[name]]:
        return name
    return dep


def version_only(base: str, head: str) -> bool:
    files = {p for p in changed_files(base, head) if posixpath.basename(p) != "CHANGELOG.md"}
    if not files:
        return True
    if any(posixpath.basename(p) != "Cargo.toml" and p != "Cargo.lock" for p in files):
        return False
    old, new = member_versions(base), member_versions(head)
    if old is None or new is None or old.keys() != new.keys():
        return False
    # An unchanged path constraint can become invalid after a member bump.
    for file in {"Cargo.toml", *old, *files}:
        before, after = load(base, file), load(head, file)
        if before is None or after is None:
            return False
        if file == "Cargo.lock":
            before, after = normalize_lock(before), normalize_lock(after)
        else:
            before = normalize_manifest(before, old, file)
            after = normalize_manifest(after, new, file)
        if before is None or before != after:
            print(f"{file}: changes more than workspace versions", file=sys.stderr)
            return False
    return True


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    print("true" if version_only(sys.argv[1], sys.argv[2]) else "false")


if __name__ == "__main__":
    main()
