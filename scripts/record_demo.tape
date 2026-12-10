# Record with: vhs scripts/record_demo.tape
# Requires keyhold on PATH (e.g. .venv/bin) and offline credentials only.

Output assets/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1040
Set Height 540
Set Theme "Catppuccin Mocha"
Set Padding 20

Hide
Type "cd /workspace && export PATH=/workspace/.venv/bin:$PATH"
Enter
Type "export KEYHOLD_DIR=$(mktemp -d)/vault KEYHOLD_PASSPHRASE=demo-vhs-offline-passphrase"
Enter
Type "keyhold init --actor demo"
Enter
Sleep 400ms
Type "printf '%s\\n' 'kh_demo_placeholder_9842' | keyhold put openai --stdin --allow api.openai.com --actor demo"
Enter
Sleep 500ms
Type "keyhold release openai --to api.openai.com --purpose chat --actor routevault --redact"
Enter
Sleep 400ms
Type "keyhold release openai --to evil.example.com --purpose sync --actor untrusted-app || true"
Enter
Sleep 400ms
Type "keyhold audit --verify"
Enter
Sleep 800ms

Show