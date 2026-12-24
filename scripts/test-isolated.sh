#!/usr/bin/env bash
# Run Rust tests with disposable state instead of daily-use memory folders.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
TEST_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ai-memory-tests.XXXXXX")"
trap 'rm -rf "$TEST_ROOT"' EXIT
mkdir -p "$TEST_ROOT/tmp" "$TEST_ROOT/state" "$TEST_ROOT/sync" "$TEST_ROOT/audit"
export TMPDIR="$TEST_ROOT/tmp"
export AGENT_HOOKD_STATE_DIR="$TEST_ROOT/state"
export SYNC_OUTPUT_DIR="$TEST_ROOT/sync"
export SYNC_STATE_PATH="$TEST_ROOT/sync-state.json"
export AGENT_HOOKD_RISK_AUDIT_DIR="$TEST_ROOT/audit"
export AGENT_HOOKD_JEV_MODE=off SYNC_ENABLED=false
export QDRANT_URL=http://127.0.0.1:9 OLLAMA_BASE_URL=http://127.0.0.1:9
if [ "$#" -eq 0 ]; then set -- --workspace; fi
if [ "$(uname -s)" = Darwin ]; then
  sandbox-exec -p "(version 1) (allow default) (deny file-write* (subpath \"$HOME/.agent-hookd\") (subpath \"$ROOT_DIR/data\") (subpath \"/memory-sync\") (subpath \"/data\")) (deny network*) (allow network* (local ip \"localhost:*\") (remote ip \"localhost:*\"))" \
    cargo test "$@" -- --test-threads=1
else
  cargo test "$@" -- --test-threads=1
fi
