#!/usr/bin/env bash
set -euo pipefail

# Resolve script directory and navigate to project root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "==> Building agent-hook-cli in release mode..."
cd "$PROJECT_ROOT"
cargo build --release -p agent-hook-cli

CLI_BIN="$PROJECT_ROOT/target/release/agent-hook-cli"

echo "==> Installing hooks for supported local clients (codex, antigravity, opencode)..."
if [ "$#" -eq 0 ]; then
  set -- codex antigravity opencode
fi
for client in "$@"; do
  "$CLI_BIN" install "$client" --auth-env-file "$PROJECT_ROOT/.env"
done

echo "==> Successfully installed all hooks globally!"
