#!/usr/bin/env bash
set -euo pipefail
export PATH="/workspace/.venv/bin:${PATH:-}"
export KEYHOLD_DIR="$(mktemp -d)/vault"
export KEYHOLD_PASSPHRASE="demo-asciinema-offline-passphrase"

keyhold init --actor demo
printf '%s\n' 'kh_demo_placeholder_9842' | keyhold put openai --stdin --allow api.openai.com --actor demo
keyhold release openai --to api.openai.com --purpose chat --actor routevault --redact
keyhold release openai --to evil.example.com --purpose sync --actor untrusted-app || true
keyhold audit --verify