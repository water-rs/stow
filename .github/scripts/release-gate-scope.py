#!/usr/bin/env python3
"""Derive per-job scope outputs for `release-gate.yml`.

Implements on-demand certification triggering:
- `component=cli`: certifies `stow-cli` alone (unit/integration tests for
  `stow-cli` plus `mock-e2e`, and `release-flow` only if release scripts
  changed), skipping all scheduler/preheat/production-wave cost legs, and
  records `Certified (cli)` with `--package stow-cli`.
- `component=full` (or `component=all` with no certified base commit): runs
  every certification leg unconditionally and records `Certified`.
- `component=all` with a certified base commit: inspects the `affected-crates`
  report and changed paths against that base, running only the legs affected by
  what changed since the last certification.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import sys
from pathlib import Path

TRAFFIC_COST_PATTERNS = (
    "launch-model.toml",
    "scripts/traffic-cost.sh",
    "scripts/traffic-cost/**",
    "scripts/gate-tools.sh",
    "edge/**",
    ".github/actions/install-skyzen-cli/**",
    ".github/actions/gate-tools/**",
    ".github/workflows/release-gate.yml",
)

PREHEAT_COST_PATTERNS = (
    "launch-model.toml",
    "preheat/**",
    "ci/**",
    "scripts/preheat-cost.sh",
    "scripts/gate-tools.sh",
    "edge/**",
    ".github/actions/install-skyzen-cli/**",
    ".github/actions/gate-tools/**",
    ".github/workflows/release-gate.yml",
)

PRODUCTION_WAVE_PATTERNS = (
    "launch-model.toml",
    "preheat/**",
    "scripts/production-wave.sh",
    "scripts/gate-tools.sh",
    ".github/workflows/preheat-admin.yml",
    ".github/actions/gate-tools/**",
    ".github/workflows/release-gate.yml",
)

MOCK_E2E_PATTERNS = (
    "scripts/mock-e2e.sh",
    "scripts/gate-tools.sh",
    "ci/glibc-sysroot/**",
    "ci/glibc-sysroot-debs.txt",
    ".github/actions/nix-linux-toolchain/**",
    ".github/actions/install-skyzen-cli/**",
    ".github/actions/gate-tools/**",
    ".github/workflows/release-gate.yml",
)

RELEASE_FLOW_PATTERNS = (
    "scripts/release-pr.sh",
    "scripts/release-resolve.sh",
    "scripts/release-flow-e2e.sh",
    "scripts/gate-tools.sh",
    "release-plz.toml",
    "ci/src/local_release.rs",
    "ci/src/local_server.rs",
    ".github/workflows/release-plz.yml",
    ".github/workflows/release-gate.yml",
    ".github/actions/gate-tools/**",
)


def bool_str(value: bool) -> str:
    return "true" if value else "false"


def matches_pattern(path: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        prefix = pattern[:-3]
        return path == prefix or path.startswith(prefix + "/")
    return fnmatch.fnmatch(path, pattern)


def matches_any(paths: list[str], patterns: tuple[str, ...]) -> bool:
    return any(matches_pattern(path, pat) for path in paths for pat in patterns)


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


def read_changed_files(path_str: str) -> list[str]:
    if not path_str:
        return []
    path = Path(path_str)
    if not path.exists():
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def build_tools_variants(
    *,
    run_mock_e2e: bool,
    run_traffic_cost: bool,
    run_preheat_cost: bool,
    run_production_wave: bool,
    run_projection: bool,
    run_release_flow: bool,
) -> list[str]:
    variants: list[str] = []
    if run_traffic_cost or run_production_wave or run_projection or run_release_flow:
        variants.append("production")
    if run_preheat_cost:
        variants.append("preheat")
    if run_mock_e2e:
        variants.append("mock")
    return variants


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--component", choices=("all", "cli", "full"), default="all")
    parser.add_argument("--base", default="")
    parser.add_argument("--report-file", default="")
    parser.add_argument("--changed-files-file", default="")
    args = parser.parse_args()

    changed_files = read_changed_files(args.changed_files_file)

    if args.component == "cli":
        run_test = True
        test_full = False
        test_packages = "stow-cli"
        run_mock_e2e = True
        run_traffic_cost = False
        run_preheat_cost = False
        run_production_wave = False
        run_projection = False
        run_release_flow = (not args.base) or matches_any(changed_files, RELEASE_FLOW_PATTERNS)
        status_context = "Certified (cli)"
        release_plz_args = "--package stow-cli"
    elif args.component == "full" or not args.base:
        run_test = True
        test_full = True
        test_packages = ""
        run_mock_e2e = True
        run_traffic_cost = True
        run_preheat_cost = True
        run_production_wave = True
        run_projection = True
        run_release_flow = True
        status_context = "Certified"
        release_plz_args = ""
    else:
        if not args.report_file:
            sys.exit("--report-file is required when component=all and --base is set")
        report_text = Path(args.report_file).read_text(encoding="utf-8").strip()
        if not report_text:
            sys.exit("empty affected-crates report")
        report = json.loads(report_text)

        workspace = bool(report["workspace"])
        affected = set(report.get("affected", []))

        run_test = workspace or bool(affected)
        test_full = workspace
        test_packages = ""

        traffic_affected = (
            workspace
            or bool(affected & {"stow-edge", "stow-admin", "stow-mock-registry"})
            or matches_any(changed_files, TRAFFIC_COST_PATTERNS)
        )
        preheat_affected = (
            workspace
            or bool(affected & {"stow-edge", "stow-admin", "stow-resolver", "stow-mock-registry"})
            or matches_any(changed_files, PREHEAT_COST_PATTERNS)
        )
        wave_affected = (
            workspace
            or bool(affected & {"stow-admin", "stow-resolver"})
            or matches_any(changed_files, PRODUCTION_WAVE_PATTERNS)
        )
        # Monthly projection combines traffic-cost, preheat-cost, and
        # production-wave artifacts against launch-model.toml, so any cost
        # surface change runs the full cost/projection group while CLI/site/docs
        # changes skip all four.
        cost_affected = traffic_affected or preheat_affected or wave_affected
        run_traffic_cost = cost_affected
        run_preheat_cost = cost_affected
        run_production_wave = cost_affected
        run_projection = cost_affected

        run_mock_e2e = (
            workspace
            or bool(affected & {"stow-cli", "stow-build", "stow-edge", "stow-admin", "stow-mock-registry"})
            or matches_any(changed_files, MOCK_E2E_PATTERNS)
        )
        run_release_flow = workspace or matches_any(changed_files, RELEASE_FLOW_PATTERNS)
        status_context = "Certified"
        release_plz_args = ""

    tools_variants = build_tools_variants(
        run_mock_e2e=run_mock_e2e,
        run_traffic_cost=run_traffic_cost,
        run_preheat_cost=run_preheat_cost,
        run_production_wave=run_production_wave,
        run_projection=run_projection,
        run_release_flow=run_release_flow,
    )

    emit(
        {
            "base": args.base,
            "run-test": bool_str(run_test),
            "test-full": bool_str(test_full),
            "test-packages": test_packages,
            "run-mock-e2e": bool_str(run_mock_e2e),
            "run-traffic-cost": bool_str(run_traffic_cost),
            "run-preheat-cost": bool_str(run_preheat_cost),
            "run-production-wave": bool_str(run_production_wave),
            "run-projection": bool_str(run_projection),
            "run-release-flow": bool_str(run_release_flow),
            "run-tools": bool_str(bool(tools_variants)),
            "tools-variants": json.dumps(tools_variants),
            "status-context": status_context,
            "release-plz-args": release_plz_args,
        }
    )


if __name__ == "__main__":
    main()
