# Contributing to keyhold

Thanks for helping improve `keyhold`. This project is maintained by **Jian Hong (Gerald) Oo**.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip "setuptools>=77.0"
pip install -e ".[dev]"
```

## Quality gates (must pass locally and in CI)

```bash
ruff check src tests scripts
ruff format --check src tests scripts
mypy
pytest --cov=keyhold --cov-report=term-missing -v
python -m build
bash scripts/smoke_readme_quickstart.sh
```

## Recording the demo GIF

The hero GIF is generated from a real terminal session:

```bash
asciinema rec -y --overwrite -c "bash scripts/demo_session.sh" /tmp/keyhold_demo.cast
agg /tmp/keyhold_demo.cast assets/demo.gif
```

Alternatively, `vhs scripts/record_demo.tape` after installing `ttyd` and `vhs`.

## Guidelines

1. **No secrets in git:** Use `kh_test_*` placeholder values only.
2. **Offline-first:** Features must work in CI without API keys or network services.
3. **Tests:** Add coverage for allow and deny paths and audit side effects.
4. **Docs punctuation:** Use ASCII hyphens only in markdown prose.
5. **Measured README numbers:** Update `benchmarks/results/*.json` via the scripts in `scripts/` when changing performance-sensitive code.

## Good first issues

Look for issues labeled [`good first issue`](https://github.com/jian-hong/keyhold/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/jian-hong/keyhold/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22). Strong starter tasks:

- Document the threat model (ROADMAP item 13)
- Add fuzz/property tests for destination normalization (ROADMAP item 14)
- Extend YAML policy validation and examples

Open a draft PR early if you want feedback on approach.