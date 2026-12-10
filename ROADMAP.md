# Roadmap

`keyhold` v0.1 ships encrypted local custody, a default-deny leave-machine gate, hash-chained audit logging, and YAML policy import/export. Track work in [GitHub Issues](https://github.com/jian-hong/keyhold/issues).

Label guide:

- `good first issue`: docs, small parsers, examples
- `help wanted`: larger features needing design input
- `enhancement`: all items below

## Custody and Cryptography

1. **OS keyring backends** (`help wanted`): macOS Keychain, Windows Credential Locker, Linux `libsecret` CI matrices and setup docs.
2. **Age / age-plugin compatibility** (`enhancement`): optional `age` recipient format alongside Fernet.
3. **TPM / Secure Enclave notes** (`good first issue`): threat-boundary documentation for hardware-backed keys.
4. **Encrypted backup export** (`help wanted`): `export`/`import` portable passphrase-armored bundles.
5. **Key rotation workflow** (`enhancement`): atomic DEK re-wrap and versioned secret rotation.

## Policy and Access Control

6. **Allowlist wildcards and expiry** (`enhancement`): strict subdomain patterns and TTL grants.
7. **Policy as code (YAML)** (partially shipped in v0.1): wildcards, schema validation, and `policy diff` (`good first issue` for schema/docs).
8. **Multi-user POSIX permissions model** (`help wanted`): separate operator custody from audit readers.
9. **Opt-in deny notifications** (`enhancement`): webhook/Slack on denied `release` without leaking secrets.

## Ecosystem and Verification

10. **Local HTTP agent (`127.0.0.1` only)** (`help wanted`): loopback agent with local auth for non-Python callers.
11. **Integration tests with `routevault`** (`help wanted`): end-to-end contract tests.
12. **Latency benchmarks** (baseline in `benchmarks/results/latency.json`): expand harness and historical tracking (`good first issue`).
13. **Threat model documentation** (`good first issue`): explicit assumptions and non-goals.
14. **CLI and parser fuzzing** (`good first issue`): property-based tests for normalization and audit verification.
15. **Packaging** (`enhancement`): verified `pipx` flows and Homebrew formula sketch.