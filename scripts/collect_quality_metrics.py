#!/usr/bin/env python3
"""Collect test count and line coverage into benchmarks/results/quality_metrics.json.

Reproduce:
  python scripts/collect_quality_metrics.py --output benchmarks/results/quality_metrics.json
"""

from __future__ import annotations

import argparse
import json
import platform
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect pytest count and coverage metrics")
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "results" / "quality_metrics.json",
    )
    args = parser.parse_args()

    collect = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if collect.returncode != 0:
        print(collect.stdout)
        print(collect.stderr, file=sys.stderr)
        return collect.returncode

    match = re.search(r"(\d+)\s+tests?\s+collected", collect.stdout)
    if not match:
        print(collect.stdout, file=sys.stderr)
        print("Could not parse pytest collection count", file=sys.stderr)
        return 1
    test_count = int(match.group(1))

    with tempfile.NamedTemporaryFile(suffix="-coverage.json", delete=False) as tmp_cov:
        cov_json_path = Path(tmp_cov.name)

    try:
        coverage = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "--cov=keyhold",
                f"--cov-report=json:{cov_json_path}",
                "--cov-report=term",
                "-q",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if coverage.returncode != 0:
            print(coverage.stdout)
            print(coverage.stderr, file=sys.stderr)
            return coverage.returncode

        cov_data = json.loads(cov_json_path.read_text(encoding="utf-8"))
        line_pct = round(float(cov_data["totals"]["percent_covered"]), 2)
    finally:
        cov_json_path.unlink(missing_ok=True)

    payload = {
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "command": "python scripts/collect_quality_metrics.py",
        "runner": {
            "platform": platform.platform(),
            "python": platform.python_version(),
        },
        "metrics": {
            "automated_tests": test_count,
            "line_coverage_percent": line_pct,
            "coverage_package": "src/keyhold",
        },
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload["metrics"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
