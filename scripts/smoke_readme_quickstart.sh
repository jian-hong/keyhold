#!/usr/bin/env bash
# Smoke test: runs the README "60-second quickstart" block verbatim (offline, zero API keys).
set -euo pipefail

export KEYHOLD_DIR="$(mktemp -d)/vault"
export KEYHOLD_PASSPHRASE="quickstart-offline-passphrase"

keyhold init
printf '%s\n' "kh_quickstart_placeholder" | keyhold put openai --stdin --allow api.openai.com
keyhold list
keyhold get openai --redact
keyhold release openai --to api.openai.com --purpose "quickstart-smoke" --actor demo-app --quiet
keyhold audit --verify