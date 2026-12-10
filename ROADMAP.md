# Roadmap

`keyhold` v0.1 focuses on encrypted local key custody, a default-deny leave-machine gate, a hash-chained audit log, and a clean Python + CLI surface. Planned follow-up milestones are listed below.

## Custody and Cryptography

1. **OS keyring backends:** First-class verification and setup guides across macOS Keychain, Windows Credential Locker, and Linux `libsecret` / Secret Service.
2. **Age and age-plugin compatibility:** Optional `age` recipient encryption format and hardware plugin support alongside Fernet.
3. **TPM and Secure Enclave notes:** Documentation and threat boundaries for hardware-backed master keys (plus opt-in tests where hardware runners are available).
4. **Encrypted backup export:** Export and restore portable, passphrase-armored vault archives with audit continuity metadata.
5. **Key rotation workflow:** Atomic re-keying of the vault data encryption key and versioned secret rotation helpers.

## Policy and Access Control

6. **Allowlist wildcards and expiry:** Scoped subdomain patterns (such as `*.openai.com` with strict label boundaries) and time-bounded release grants.
7. **Policy as code (YAML):** Declarative YAML policy import, diff, and validation alongside the authenticated policy seal.
8. **Multi-user POSIX permissions model:** Group-readable policy/audit workflows with strict separation from operator custody keys.
9. **Opt-in deny notifications:** Optional Slack or webhook alerts when a leave-machine `release` request is denied.

## Ecosystem, Operations, and Verification

10. **Local HTTP agent (`127.0.0.1` only):** Opt-in loopback-only agent with local peer authentication for non-Python callers.
11. **Integration tests with `routevault`:** End-to-end contract tests verifying key release, header injection, and destination enforcement with `routevault`.
12. **Latency benchmarks:** Microbenchmarks tracking `get` and `release` overhead across PBKDF2 and keyring custody paths.
13. **Threat model documentation:** Explicit security assumptions, local attacker boundaries, and non-goals.
14. **CLI and parser fuzzing:** Property-based and fuzz tests over destination normalization, policy parsing, and audit verification.
15. **Standalone packaging:** `pipx` installation verification and a Homebrew formula sketch.
