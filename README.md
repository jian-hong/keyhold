# keyhold

A tiny local key custody vault with a leave-machine gate and an audit log.

![keyhold demo](assets/demo.gif)

[![CI](https://github.com/jian-hong/keyhold/actions/workflows/ci.yml/badge.svg)](https://github.com/jian-hong/keyhold/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

**Author:** Jian Hong (Gerald) Oo

## Why

Developers and agent toolchains store LLM API keys in `.env` files where any library can read them and exfiltrate them over the network. `keyhold` keeps secrets encrypted on disk, applies a default-deny destination gate before release, and writes an append-only audit trail for every access attempt. It stays local-only: no cloud dependency, no API keys required for the core workflow.

## 60-second quickstart (offline)

Requires Python 3.11+ and `pip install -e .` (see [Installation](#installation)).

```bash
export KEYHOLD_DIR="$(mktemp -d)/vault"
export KEYHOLD_PASSPHRASE="quickstart-offline-passphrase"

keyhold init
printf '%s\n' "kh_quickstart_placeholder" | keyhold put openai --stdin --allow api.openai.com
keyhold list
keyhold get openai --redact
keyhold release openai --to api.openai.com --purpose "quickstart-smoke" --actor demo-app --quiet
keyhold audit --verify
```

CI runs these commands exactly via [`scripts/smoke_readme_quickstart.sh`](scripts/smoke_readme_quickstart.sh).

## Features

- **Encrypted at rest:** Per-vault Fernet DEK wrapped with `PBKDF2-HMAC-SHA256` (600,000 iterations) or OS keyring (`pip install keyhold[keyring]`).
- **Leave-machine gate:** `release` requires `destination` + `purpose`; deny-by-default hostname allowlists.
- **Policy as code:** Import/export YAML via `keyhold policy apply|export` (see [`examples/policy.yaml`](examples/policy.yaml)).
- **Tamper-evident audit:** Hash-chained `audit.jsonl` with `who`, `key_id`, `destination`, and `decision`.
- **Library API:** `Vault` class for `routevault` and local Python apps (no network server in v0.1).

## Architecture

```mermaid
flowchart LR
  subgraph local["Your machine"]
    CLI["keyhold CLI"]
    LIB["Vault Python API"]
    VAULT[("vault.json ciphertext")]
    POLICY[("policy.json + seal")]
    AUDIT[("audit.jsonl chain")]
    GATE{{"Leave-machine policy"}}
    CLI --> LIB
    LIB --> GATE
    GATE -->|allow| VAULT
    GATE -->|deny| AUDIT
    LIB --> POLICY
    LIB --> AUDIT
  end
  APP["App / routevault"] -->|release + destination| GATE
  GATE -->|secret on allow| APP
```

## Measured results

Reproduce everything in [`benchmarks/README.md`](benchmarks/README.md).

| Metric | Value | Evidence |
| --- | ---: | --- |
| Automated tests | 49 | [`benchmarks/results/quality_metrics.json`](benchmarks/results/quality_metrics.json) |
| Line coverage (`src/keyhold`) | 90.01% | [`benchmarks/results/quality_metrics.json`](benchmarks/results/quality_metrics.json) |
| `Vault.open` p50 (600k PBKDF2, 5 runs) | 70.3467 ms | [`benchmarks/results/latency.json`](benchmarks/results/latency.json) |
| `Vault.get` p50 (200 runs) | 1.3022 ms | [`benchmarks/results/latency.json`](benchmarks/results/latency.json) |
| `release` allow p50 (200 runs) | 3.4129 ms | [`benchmarks/results/latency.json`](benchmarks/results/latency.json) |

Latency chart (from the same JSON):

![Latency chart](assets/benchmark_latency_chart.png)

Recorded on `Linux-6.18.67+-x86_64-with-glibc2.39`, Python 3.12.3 (`runner` block in `latency.json`). Regenerate with:

```bash
python scripts/benchmark_latency.py
python scripts/render_benchmark_chart.py
python scripts/collect_quality_metrics.py
```

## Comparison (honest)

| Tool | What it does well | Where `keyhold` differs |
| --- | --- | --- |
| **macOS Keychain / `keyring`** | OS-backed secret storage | No per-destination leave-machine gate, no hash-chained audit of releases |
| **`pass` / git-secret** | Git-friendly encrypted files | Not built for runtime `release` requests with destination policy + structured audit |
| **HashiCorp Vault** | Enterprise secret platform | Heavy server/cluster; `keyhold` is intentionally local-only for laptops and agent dev boxes |

## Installation

```bash
git clone https://github.com/jian-hong/keyhold.git
cd keyhold
pip install -e ".[dev]"
```

Build a wheel/sdist:

```bash
python -m build
```

## Policy YAML example

```bash
keyhold policy apply --file examples/policy.yaml
keyhold policy export --file /tmp/my-policy.yaml
```

## Python library API

```python
from keyhold import ReleaseDeniedError, Vault

vault = Vault.init("~/.keyhold", passphrase="change-me-locally")
vault.put("openai", "kh_example_credential", allow_destinations=["api.openai.com"])

vault = Vault.open("~/.keyhold", passphrase="change-me-locally")
token = vault.release(
    "openai",
    destination="api.openai.com",
    purpose="chat completion",
    actor="routevault",
)
```

## Roadmap

See [ROADMAP.md](ROADMAP.md) and [GitHub Issues](https://github.com/jian-hong/keyhold/issues). Items tagged `good first issue` or `help wanted` are great starting points (for example YAML policy wildcards, backup export, or benchmark harness improvements).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md). Pick a [`good first issue`](https://github.com/jian-hong/keyhold/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/jian-hong/keyhold/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) issue, open a PR with tests, and keep secrets out of commits.

## License

MIT. See [LICENSE](LICENSE).