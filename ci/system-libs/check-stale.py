#!/usr/bin/env python3
"""Compare a committed system-libs lock against a freshly resolved lock.

Prints a Markdown report to stdout when any locked package moved version,
was added, or was removed; prints nothing when every package matches.
"""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import unquote


def parse_lock(path: Path) -> tuple[str, dict[tuple[str, str, str], str]]:
    snapshot = ""
    packages: dict[tuple[str, str, str], str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("# snapshot: "):
            snapshot = line.removeprefix("# snapshot: ").strip()
            continue
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 4:
            raise SystemExit(f"{path}: malformed lock line: {line!r}")
        set_name, _sha, filename, _url = parts
        stem = filename.removesuffix(".deb")
        deb_parts = stem.split("_")
        if len(deb_parts) != 3 or not filename.endswith(".deb"):
            raise SystemExit(f"{path}: unexpected deb filename: {filename!r}")
        pkg, version, arch = deb_parts[0], unquote(deb_parts[1]), deb_parts[2]
        packages[(set_name, pkg, arch)] = version
    if not snapshot:
        raise SystemExit(f"{path}: missing '# snapshot: <T>' header")
    return snapshot, packages


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} <committed-lock> <latest-lock>")

    old_snap, old_pkgs = parse_lock(Path(sys.argv[1]))
    new_snap, new_pkgs = parse_lock(Path(sys.argv[2]))

    changed = sorted(
        (k, old_pkgs[k], new_pkgs[k])
        for k in old_pkgs.keys() & new_pkgs.keys()
        if old_pkgs[k] != new_pkgs[k]
    )
    added = sorted((k, new_pkgs[k]) for k in new_pkgs.keys() - old_pkgs.keys())
    removed = sorted((k, old_pkgs[k]) for k in old_pkgs.keys() - new_pkgs.keys())

    if not changed and not added and not removed:
        return

    lines = [
        f"`ci/system-libs/lock.txt` is pinned to snapshot `{old_snap}`, which is behind `{new_snap}`.",
        "",
    ]
    if changed:
        lines.append("### Updated packages")
        lines.append("")
        lines.append("| Set | Package | Arch | Locked | Latest |")
        lines.append("| --- | --- | --- | --- | --- |")
        for (set_name, pkg, arch), old_v, new_v in changed:
            lines.append(f"| `{set_name}` | `{pkg}` | `{arch}` | `{old_v}` | `{new_v}` |")
        lines.append("")
    if added:
        lines.append("### Added packages")
        lines.append("")
        for (set_name, pkg, arch), ver in added:
            lines.append(f"- `{set_name}`: `{pkg}` ({arch}) `{ver}`")
        lines.append("")
    if removed:
        lines.append("### Removed packages")
        lines.append("")
        for (set_name, pkg, arch), ver in removed:
            lines.append(f"- `{set_name}`: `{pkg}` ({arch}) `{ver}`")
        lines.append("")
    lines.extend(
        [
            "Regenerate and open a PR with:",
            "",
            "```sh",
            f"gh workflow run system-libs-lock.yml -f snapshot={new_snap}",
            "```",
        ]
    )
    print("\n".join(lines))


if __name__ == "__main__":
    main()
