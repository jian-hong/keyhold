# Benchmarks and quality metrics

All numbers cited in the root `README.md` come from JSON files in this directory and are reproduced by committed scripts.

## Latency (local vault operations)

```bash
python scripts/benchmark_latency.py --output benchmarks/results/latency.json
# Optional: fewer PBKDF2-heavy open iterations (default --open-iterations 5)
python scripts/render_benchmark_chart.py \
  --input benchmarks/results/latency.json \
  --output assets/benchmark_latency_chart.png
```

Notes:

- Uses offline placeholder secrets only (`kh_benchmark_placeholder_secret_value`).
- `MIN_PBKDF2_ITERATIONS` is used to keep benchmark runs fast in CI; production defaults remain 600,000 in `Vault.init()`.
- Compare latency only on the same runner class (see `runner.platform` inside the JSON).

## Test count and coverage

```bash
python scripts/collect_quality_metrics.py --output benchmarks/results/quality_metrics.json
```

This runs `pytest --collect-only` for the test count and `pytest --cov=keyhold` for line coverage of `src/keyhold`.