#!/usr/bin/env python3
"""Derive per-job scope outputs from a lexoliu/affected-crates JSON report.

Reads the JSON report emitted by `affected-crates` and writes `GITHUB_OUTPUT`
variables for `test.yml`, filtering doc-test targets to packages that actually
declare a library target.

Any missing or malformed report fails loudly rather than silently narrowing.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

LIB_KINDS = {"lib", "rlib", "proc-macro"}


def library_packages(manifest_path: str) -> set[str]:
    raw = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", manifest_path],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    meta = json.loads(raw)
    member_ids = set(meta["workspace_members"])
    libs: set[str] = set()
    for pkg in meta["packages"]:
        if pkg["id"] not in member_ids:
            continue
        for target in pkg.get("targets", []):
            if any(kind in LIB_KINDS for kind in target.get("kind", [])):
                libs.add(pkg["name"])
                break
    return libs


def bool_str(value: bool) -> str:
    return "true" if value else "false"


def emit(outputs: dict[str, str]) -> None:
    github_output = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{k}={v}" for k, v in outputs.items()]
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
    else:
        for line in lines:
            print(line)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-file", default="")
    parser.add_argument("--manifest-path", default="Cargo.toml")
    parser.add_argument("--version-only", default="false")
    parser.add_argument("--packages", default="")
    args = parser.parse_args()

    if args.version_only == "true":
        emit(
            {
                "packages": "",
                "package-args": "",
                "doc-package-args": "",
                "mock-verify-args": "",
                "mock-verify-cli": "false",
                "mock-compile": "false",
                "workspace": "false",
                "has-scope": "false",
                "wasm-edge": "false",
                "edge-idle": "false",
            }
        )
        return

    explicit_packages = [pkg for pkg in args.packages.split() if pkg]
    if explicit_packages:
        workspace = False
        affected = explicit_packages
        packages = " ".join(affected)
        package_args = " ".join(f"-p {pkg}" for pkg in affected)
    else:
        if not args.report_file:
            sys.exit("--report-file is required when --packages is empty")
        report_text = Path(args.report_file).read_text(encoding="utf-8").strip()
        if not report_text:
            sys.exit("empty affected-crates report")
        report = json.loads(report_text)

        workspace = bool(report["workspace"])
        affected = list(report.get("affected", []))
        packages = str(report.get("packages", ""))
        package_args = str(report.get("package_args", ""))

    affected_set = set(affected)

    if workspace:
        doc_package_args = ""
    else:
        libs = library_packages(args.manifest_path)
        doc_pkgs = [pkg for pkg in affected if pkg in libs]
        doc_package_args = " ".join(f"-p {pkg}" for pkg in doc_pkgs)

    has_scope = workspace or bool(affected)
    wasm_edge = workspace or ("stow-edge" in affected_set)
    edge_idle = wasm_edge
    mock_verify_pkgs = ["stow-oci", "stow-cli"] if workspace else [
        pkg for pkg in ("stow-oci", "stow-cli") if pkg in affected_set
    ]
    mock_verify_args = " ".join(f"-p {pkg}" for pkg in mock_verify_pkgs)
    mock_verify_cli = workspace or ("stow-cli" in affected_set)
    mock_compile = workspace or ("stow-build" in affected_set)

    emit(
        {
            "packages": packages,
            "package-args": package_args,
            "doc-package-args": doc_package_args,
            "mock-verify-args": mock_verify_args,
            "mock-verify-cli": bool_str(mock_verify_cli),
            "mock-compile": bool_str(mock_compile),
            "workspace": bool_str(workspace),
            "has-scope": bool_str(has_scope),
            "wasm-edge": bool_str(wasm_edge),
            "edge-idle": bool_str(edge_idle),
        }
    )


if __name__ == "__main__":
    main()
