#!/usr/bin/env python3
"""Render latency bar chart from benchmarks/results/latency.json."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import matplotlib.pyplot as plt

REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description="Render benchmark latency chart PNG")
    parser.add_argument(
        "--input",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "results" / "latency.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "assets" / "benchmark_latency_chart.png",
    )
    args = parser.parse_args()

    data = json.loads(args.input.read_text(encoding="utf-8"))
    metrics = data["metrics"]
    labels = ["vault_open (p50)", "vault_get (p50)", "release_allow (p50)"]
    values = [
        metrics["vault_open"]["p50_ms"],
        metrics["vault_get"]["p50_ms"],
        metrics["vault_release_allow"]["p50_ms"],
    ]

    fig, ax = plt.subplots(figsize=(7, 4))
    bars = ax.bar(labels, values, color=["#58a6ff", "#3fb950", "#d29922"])
    ax.set_ylabel("Latency (ms)")
    ax.set_title("keyhold local operation latency (p50)")
    ax.bar_label(bars, fmt="%.3f ms", padding=3)
    fig.tight_layout()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(args.output, dpi=150)
    plt.close(fig)
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
