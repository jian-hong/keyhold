#!/usr/bin/env python3
"""Measure local vault operation latency and write JSON results.

Reproduce:
  python scripts/benchmark_latency.py --output benchmarks/results/latency.json
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC = REPO_ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from keyhold.crypto import DEFAULT_PBKDF2_ITERATIONS  # noqa: E402
from keyhold.vault import Vault  # noqa: E402


def _percentile(samples_ms: list[float], pct: float) -> float:
    if not samples_ms:
        return 0.0
    ordered = sorted(samples_ms)
    index = max(0, min(len(ordered) - 1, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


def _bench(fn, *, iterations: int = 200) -> dict[str, float]:
    samples_ms: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        samples_ms.append((time.perf_counter() - start) * 1000.0)
    return {
        "iterations": float(iterations),
        "p50_ms": round(_percentile(samples_ms, 50), 4),
        "p95_ms": round(_percentile(samples_ms, 95), 4),
        "mean_ms": round(statistics.fmean(samples_ms), 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark keyhold vault latency")
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "results" / "latency.json",
        help="JSON output path",
    )
    parser.add_argument("--iterations", type=int, default=200, help="Iterations for get/release")
    parser.add_argument(
        "--open-iterations",
        type=int,
        default=5,
        help="Iterations for vault_open (PBKDF2-heavy)",
    )
    args = parser.parse_args()

    import tempfile

    with tempfile.TemporaryDirectory(prefix="keyhold-bench-") as tmp_vault_dir:
        vault_dir = Path(tmp_vault_dir)
        passphrase = "benchmark-offline-passphrase"
        Vault.init(
            vault_dir,
            passphrase=passphrase,
            iterations=DEFAULT_PBKDF2_ITERATIONS,
            actor="benchmark",
        )
        seed = Vault.open(vault_dir, passphrase=passphrase)
        seed.put(
            "bench-key",
            "kh_benchmark_placeholder_secret_value",
            allow_destinations=["api.example.com"],
            actor="benchmark",
        )

        open_stats = _bench(
            lambda: Vault.open(vault_dir, passphrase=passphrase),
            iterations=args.open_iterations,
        )
        opened = Vault.open(vault_dir, passphrase=passphrase)
        get_stats = _bench(
            lambda: opened.get("bench-key", actor="benchmark"),
            iterations=args.iterations,
        )
        release_stats = _bench(
            lambda: opened.release(
                "bench-key",
                destination="api.example.com",
                purpose="benchmark-release",
                actor="benchmark",
            ),
            iterations=args.iterations,
        )

        payload = {
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "command": " ".join(sys.argv),
            "runner": {
                "platform": platform.platform(),
                "python": platform.python_version(),
                "processor": platform.processor() or "unknown",
                "note": (
                    "Run on ubuntu-latest in CI or locally; "
                    "compare only within the same runner class."
                ),
            },
            "workload": {
                "pbkdf2_iterations": DEFAULT_PBKDF2_ITERATIONS,
                "vault_dir": "<temporary>",
            },
            "metrics": {
                "vault_open": open_stats,
                "vault_get": get_stats,
                "vault_release_allow": release_stats,
            },
        }

        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(payload["metrics"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
