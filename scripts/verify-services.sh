#!/usr/bin/env bash
# Read-only live checks; behavioral tests use isolated state.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/verify-services.py" "$@"
