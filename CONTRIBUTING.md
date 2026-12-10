# Contributing to keyhold

Contributions, bug reports, and security improvements are welcome.

## Development Setup

Clone the repository and install editable dependencies in a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip "setuptools>=77.0"
pip install -e ".[dev]"
```

## Quality Checks

Run both linter/formatter checks and the test suite before opening a pull request:

```bash
ruff check src tests
ruff format --check src tests
pytest -v
```

## Guidelines

1. **Never commit real secrets:** Use clearly synthetic placeholder strings (such as `kh_test_placeholder_01`) in tests, docs, and examples. Never include real API keys, tokens, or private data.
2. **Keep dependencies minimal:** Prefer the Python 3.11+ standard library alongside `cryptography` and `click`. Optional integrations belong under `[project.optional-dependencies]`.
3. **Preserve security invariants:**
   - Secrets must remain encrypted at rest and bound to their `key_id`.
   - `release` must evaluate leave-machine policy before decrypting secret material.
   - Audit events must remain append-only and never contain plaintext secrets.
4. **Add tests for behavior changes:** Cover both allow and deny paths as well as error handling.
5. **Plain ASCII punctuation in docs:** Use standard ASCII hyphens (`-` or `--`) rather than typographic dashes in markdown files.
