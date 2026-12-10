## Summary

<!-- What changed and why? Keep scope focused. -->

## Test plan

- [ ] `ruff check` / `ruff format --check`
- [ ] `mypy`
- [ ] `pytest --cov=keyhold` (>=80%)
- [ ] `bash scripts/smoke_readme_quickstart.sh` (if CLI or README quickstart touched)
- [ ] No secrets or real API keys in diff

## Checklist

- [ ] Docs updated if user-visible behavior changed
- [ ] `benchmarks/results/*.json` regenerated if performance numbers in README should change