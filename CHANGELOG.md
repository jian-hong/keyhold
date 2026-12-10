# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-10

### Added

- Encrypted local vault (`init`, `put`, `get`, `list`, `delete`) with passphrase or OS keyring custody.
- Leave-machine `release` gate with default-deny destination policy and explicit deny rules.
- Append-only SHA-256 hash-chained `audit.jsonl` with verification.
- Click CLI and typed `Vault` Python API for local integrations.
- YAML policy import/export (`keyhold policy apply`, `keyhold policy export`).
- GitHub Actions CI: `ruff`, `mypy`, `pytest` with >=80% coverage gate, `python -m build`, README quickstart smoke test.
- Benchmark and quality metric scripts with committed JSON results under `benchmarks/results/`.
- Documentation: README architecture diagram, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, issue/PR templates.