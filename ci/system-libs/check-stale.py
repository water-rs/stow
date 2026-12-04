#!/usr/bin/env python3
"""Compare a committed system-libs lock against a freshly resolved lock.

Prints a Markdown report to stdout when any locked package moved version,
was added, or was removed; prints nothing when every package matches.
"""

from __future__ import annotations

import sys
from pathlib import Path
from urllib.parse import unquote

# GitHub's 65,536-character issue body limit (HTTP 422); enforcing UTF-8 bytes
# <= 65,536 strictly guarantees both Unicode scalar and UTF-16 lengths fit.
GITHUB_BODY_MAX_BYTES = 65_536


def truncate_utf8(text: str, max_bytes: int) -> str:
    data = text.encode("utf-8")
    if len(data) <= max_bytes:
        return text
    end = max_bytes
    while end > 0 and (data[end] & 0xC0) == 0x80:
        end -= 1
    return data[:end].decode("utf-8")


def render_report(
    old_snap: str,
    new_snap: str,
    changed: list[tuple[tuple[str, str, str], str, str]],
    added: list[tuple[tuple[str, str, str], str]],
    removed: list[tuple[tuple[str, str, str], str]],
    max_bytes: int = GITHUB_BODY_MAX_BYTES,
) -> str:
    # Reserve 1 byte for `print(...)`'s trailing newline so the emitted file
    # stays strictly within `max_bytes`.
    budget = max(0, max_bytes - 1)
    header_lines = [
        f"`ci/system-libs/lock.txt` is pinned to snapshot `{old_snap}`, which is behind `{new_snap}`.",
        "",
    ]
    footer_lines = [
        "Regenerate and open a PR with:",
        "",
        "```sh",
        f"gh workflow run system-libs-lock.yml -f snapshot={new_snap}",
        "```",
    ]

    sections: list[tuple[list[str], list[str]]] = []
    if changed:
        sections.append(
            (
                [
                    "### Updated packages",
                    "",
                    "| Set | Package | Arch | Locked | Latest |",
                    "| --- | --- | --- | --- | --- |",
                ],
                [
                    f"| `{set_name}` | `{pkg}` | `{arch}` | `{old_v}` | `{new_v}` |"
                    for (set_name, pkg, arch), old_v, new_v in changed
                ],
            )
        )
    if added:
        sections.append(
            (
                ["### Added packages", ""],
                [
                    f"- `{set_name}`: `{pkg}` ({arch}) `{ver}`"
                    for (set_name, pkg, arch), ver in added
                ],
            )
        )
    if removed:
        sections.append(
            (
                ["### Removed packages", ""],
                [
                    f"- `{set_name}`: `{pkg}` ({arch}) `{ver}`"
                    for (set_name, pkg, arch), ver in removed
                ],
            )
        )

    full_lines = list(header_lines)
    for sec_header, rows in sections:
        full_lines.extend(sec_header)
        full_lines.extend(rows)
        full_lines.append("")
    full_lines.extend(footer_lines)
    full_text = "\n".join(full_lines)
    if len(full_text.encode("utf-8")) <= budget:
        return full_text

    total_rows = sum(len(rows) for _, rows in sections)

    def build_prefix(keep: int) -> str:
        remaining = keep
        out = list(header_lines)
        for sec_header, rows in sections:
            if remaining == 0:
                break
            take = min(remaining, len(rows))
            remaining -= take
            out.extend(sec_header)
            out.extend(rows[:take])
            out.append("")
        omitted = total_rows - keep
        out.append(
            f"_… omitted {omitted} package change(s) to stay within GitHub's "
            "65,536-character issue limit; see the workflow run log for the full diff._"
        )
        out.append("")
        out.extend(footer_lines)
        return "\n".join(out)

    best = build_prefix(0)
    if len(best.encode("utf-8")) > budget:
        return truncate_utf8(best, budget)

    lo = 0
    hi = total_rows - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        candidate = build_prefix(mid)
        if len(candidate.encode("utf-8")) <= budget:
            lo = mid
            best = candidate
        else:
            hi = mid - 1
    return best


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

    print(render_report(old_snap, new_snap, changed, added, removed))


if __name__ == "__main__":
    main()
