# AGENTS.md

Guidance for coding agents working in `ai-memory-rust`. See `ARCHITECTURE.md` for component details and request flows.

## Repository Layout

- `crates/policy-core`: Shared hook types, adapters, runtime config, risk audit, and policy rules.
- `crates/hermes-guard`: Hermes native argument translation, policy HTTP server, and standalone `hermes-guard` binary.
- `crates/memory-server`: Global memory (`core/current.md`), Qdrant/Ollama sync, local hook HTTP server, and `memory-mcp` stdio server.
- `crates/agent-hook-cli`: Client CLI (`hook-http`, `install`, `serve --policy-only`).
- `deploy/hermes-bridge`: Python Telegram one-shot approval bridge and unit tests.
- `deploy/hermes-unified`: Policy service packaging, static ARM64 musl Dockerfile, installer, and unit tests.
- `scripts/`: Isolated test runner (`test-isolated.sh`), end-to-end disposable probe (`test-experience.py`), hook installer, and build/verification helpers.

## Architecture & Security Invariants

1. **Crate decoupling**:
   - Keep `crates/policy-core` free of `axum`, `reqwest`, and memory-server dependencies.
   - Keep `crates/hermes-guard` and `crates/agent-hook-cli` independent of `crates/memory-server`, Qdrant, and Ollama so static musl builds stay self-contained.
2. **Policy fail-open vs. fail-closed boundaries**:
   - `LocalMinimal` profile (`codex`, `antigravity`, `opencode`) blocks only hard catastrophes and fails open if the local daemon is unreachable.
   - `PolicyProfile::HermesGuard` is strictly fail-closed; do not introduce permanent tool allowlists or bypass one-shot approval bindings in `agent-hook-cli` or `deploy/hermes-bridge/`.
3. **Secret & privacy hygiene**:
   - Memory ingestion must continue enforcing `sanitize::contains_likely_secret` to reject credentials.
   - Never log tokens, approval codes, or credentialed URLs.
   - Never commit `.env`, runtime data (`data/`, `.remember/`), local notes, or real hostnames/user paths. Use generic placeholders in new tests and docs.

## Verification Commands

Run tests in isolation and serially (several Rust tests mutate process environment variables):

- **Full Rust workspace (recommended)**:
  ```bash
  ./scripts/test-isolated.sh --workspace
  ```
- **Targeted Rust crate**:
  ```bash
  ./scripts/test-isolated.sh -p policy-core
  ./scripts/test-isolated.sh -p hermes-guard
  ./scripts/test-isolated.sh -p memory-server
  ./scripts/test-isolated.sh -p agent-hook-cli
  ```
- **Python bridge & unified installer tests**:
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/hermes-bridge -p 'test_*.py' -q
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/hermes-unified -p 'test_*.py' -q
  ```
- **Disposable end-to-end probe** (requires compiled binaries; uses temporary state/ports):
  ```bash
  python3 scripts/test-experience.py
  ```

Run the full Rust workspace suite whenever modifying `crates/policy-core`, `crates/memory-server`, shared manifests (`Cargo.toml`/`Cargo.lock`), or Dockerfiles.

## Cloud / Sandbox Notes

- Do not attempt to connect to live Qdrant, Ollama, Telegram, or remote deployment hosts during offline/cloud development; unit tests and `./scripts/test-isolated.sh` are self-contained and offline-safe.
- Do not run installer cutover/upgrade commands (`deploy/*/install.py`) against live systems in automated tasks.
