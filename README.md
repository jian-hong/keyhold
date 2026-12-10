# keyhold

[![CI](https://github.com/jian-hong/keyhold/actions/workflows/ci.yml/badge.svg)](https://github.com/jian-hong/keyhold/actions/workflows/ci.yml)

A tiny local key custody vault with a leave-machine gate and an audit log.

`keyhold` stores API keys and credentials encrypted at rest on your machine and enforces an explicit destination gate before any caller sends a secret over the network. Inspired by the key-custody half of OpenVault, it works standalone from the terminal or as a small Python library paired with `routevault` and local agent toolchains.

![keyhold demo](assets/demo.gif)

## Features

- **Encrypted at rest:** Random per-vault data encryption key wrapped via `PBKDF2-HMAC-SHA256` (600,000 iterations) + `Fernet`, or stored in the OS keyring (`keyhold[keyring]`). Each secret ciphertext is cryptographically bound to its `key_id`.
- **Leave-machine gate (deny by default):** Callers requesting `release` must declare both `destination` and `purpose`. Policy is evaluated before touching ciphertext; unauthorized destinations are rejected without decrypting the secret.
- **Authenticated policy seal:** `policy.json` is sealed under the vault encryption key so unauthenticated local edits on disk are caught when unlocking the vault.
- **Tamper-evident audit log:** Every `init`, `put`, `get`, `policy`, and `release` (`allow` or `deny`) appends a `SHA-256` hash-chained JSONL entry recording `who`, `key_id`, `destination`, `purpose`, and `decision`.
- **Local only:** Zero network listeners or background daemons in the MVP.

## Installation

Requires Python 3.11+.

```bash
git clone https://github.com/jian-hong/keyhold.git
cd keyhold
pip install .
```

Optional OS keyring support:

```bash
pip install ".[keyring]"
```

Development setup (`pytest` + `ruff`):

```bash
pip install -e ".[dev]"
```

## Quickstart

Initialize an encrypted vault (defaults to `~/.keyhold`, or override with `--vault-dir` / `$KEYHOLD_DIR`):

```bash
export KEYHOLD_DIR="$HOME/.keyhold"
keyhold init
```

Store a key and allow it to leave the machine only for `api.openai.com`:

```bash
printf '%s\n' "your-placeholder-credential" | keyhold put openai \
  --stdin \
  --allow api.openai.com \
  --description "OpenAI API credential"
```

List stored keys and their allowlists (never decrypts secret values):

```bash
keyhold list
```

Retrieve a key locally as an operator:

```bash
keyhold get openai --redact
```

## Leave-Machine Gate Demo

Run the full allow + deny + audit flow offline in a temporary directory:

```bash
export KEYHOLD_DIR="$(mktemp -d)/vault"
export KEYHOLD_PASSPHRASE="local-demo-passphrase"

# 1. Initialize vault and store a key scoped to api.openai.com
keyhold init --actor jian
printf '%s\n' "kh_demo_placeholder_9842" | keyhold put openai \
  --stdin \
  --allow api.openai.com \
  --actor jian

# 2. App requests release to an allowed destination -> ALLOW (exit 0)
keyhold release openai \
  --to api.openai.com \
  --purpose "chat-completions" \
  --actor routevault \
  --redact

# 3. App requests release to an unlisted destination -> DENY (exit 2)
keyhold release openai \
  --to evil.example.com \
  --purpose "background-sync" \
  --actor untrusted-app

# 4. Inspect and verify the hash-chained audit trail
keyhold audit
keyhold audit --verify
```

Sample `keyhold audit` output:

```text
SEQ  TIMESTAMP             WHO            ACTION   KEY            DESTINATION          DECISION DETAIL
1    2026-12-10T08:17:58Z  jian           init     -              local                allow    initialized vault (passphrase custody)
2    2026-12-10T08:17:58Z  jian           put      openai         local                allow    stored secret; allowed: api.openai.com
3    2026-12-10T08:17:58Z  routevault     release  openai         api.openai.com       allow    purpose=chat-completions; destination 'api.openai.com' is on allowlist
4    2026-12-10T08:17:58Z  untrusted-app  release  openai         evil.example.com     deny     purpose=background-sync; destination 'evil.example.com' is not on allowlist
```

## Policy Management

Update destination rules after storing a key:

```bash
# Add another allowed destination
keyhold policy allow openai api.anthropic.com

# Revoke a previously allowed destination
keyhold policy revoke openai api.anthropic.com

# Explicitly block a destination (overrides allowlists)
keyhold policy deny openai telemetry.example.com

# Inspect active rules
keyhold policy show
```

## Python Library API (`routevault` and Local Apps)

```python
from keyhold import ReleaseDeniedError, Vault

vault = Vault.init("~/.keyhold", passphrase="change-me-locally")
vault.put(
    "openai",
    "kh_example_credential",
    allow_destinations=["api.openai.com"],
    actor="operator",
)

# Later, in routevault or an application worker:
vault = Vault.open("~/.keyhold", passphrase="change-me-locally")

token = vault.release(
    "openai",
    destination="api.openai.com",
    purpose="chat completion request",
    actor="routevault",
)

try:
    vault.release(
        "openai",
        destination="untrusted.example.org",
        purpose="analytics",
        actor="plugin",
    )
except ReleaseDeniedError as err:
    print(err)

for entry in vault.audit():
    print(entry.seq, entry.who, entry.key_id, entry.destination, entry.decision)
```

For OS keyring custody, pass `use_keyring=True` to `Vault.init(...)` (or inject any custom `KeyringBackend` implementing `get_password` and `set_password`).

## Vault File Layout

Inside `$KEYHOLD_DIR` (created with `0700` directory permissions and `0600` file permissions on POSIX):

- `vault.json`: Key-derivation header (or keyring reference), per-key `Fernet` ciphertexts, and the authenticated policy seal.
- `policy.json`: Human-readable destination allowlists and denylists, verified against `policy_seal` on every vault unlock.
- `audit.jsonl`: Append-only `SHA-256` hash-chained audit records (`seq`, `timestamp`, `who`, `action`, `key_id`, `destination`, `purpose`, `decision`, `reason`, `prev_hash`, `entry_hash`).

## Roadmap and Contributing

- Upcoming work is tracked in [ROADMAP.md](ROADMAP.md) and GitHub Issues.
- Contribution and test guidelines are in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
