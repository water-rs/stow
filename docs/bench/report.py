#!/usr/bin/env python3
"""Render the benchmark summary in results.jsonl as a table."""
from pathlib import Path
import json
import statistics
import sys

path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("results.jsonl")
rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
hdr = (
    f"{'project':<12}{'cargo':>8}{'cold':>8}{'warm':>8}{'floor':>8}"
    f"   {'cold gain':>10}{'warm gain':>10}"
)
print(hdr)
print("-" * len(hdr))
# A build that fails exits early and looks fast. Never let that read as a win.
failed = [
    r for r in rows if any(r.get(k, 0) for k in ("plain_rc", "floor_rc", "cold_rc", "warm_rc"))
]
ok = [r for r in rows if r not in failed]
for r in ok:
    cg = r["plain_s"] / r["cold_s"] if r["cold_s"] else 0.0
    wg = r["plain_s"] / r["warm_s"] if r["warm_s"] else 0.0
    print(
        f"{r['project']:<12}{r['plain_s']:>8.2f}{r['cold_s']:>8.2f}"
        f"{r['warm_s']:>8.2f}{r['floor_s']:>8.2f}   {cg:>9.2f}x{wg:>9.2f}x"
    )
for r in failed:
    which = ", ".join(
        k[:-3] for k in ("plain_rc", "floor_rc", "cold_rc", "warm_rc") if r.get(k, 0)
    )
    print(f"{r['project']:<12}{'':>32}   BUILD FAILED ({which})")
if ok:
    print("-" * len(hdr))
    print(
        f"{'median':<12}{statistics.median(r['plain_s'] for r in ok):>8.2f}"
        f"{statistics.median(r['cold_s'] for r in ok):>8.2f}"
        f"{statistics.median(r['warm_s'] for r in ok):>8.2f}"
        f"{statistics.median(r['floor_s'] for r in ok):>8.2f}"
        f"   {statistics.median(r['plain_s'] / r['cold_s'] for r in ok):>9.2f}x"
        f"{statistics.median(r['plain_s'] / r['warm_s'] for r in ok):>9.2f}x"
    )
