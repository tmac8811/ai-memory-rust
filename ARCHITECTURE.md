# Architecture Overview

## Purpose
`ai-memory-rust` provides two cleanly decoupled capabilities for personal AI workflows:
1. **Local Global Memory & Minimal Guard (`memory-server` + `memory-mcp`)**:
   - One global source of truth (`core/current.md`) synced into Qdrant via Ollama embeddings, with automatic offline lexical fallback when Ollama or Qdrant is unreachable.
   - `LocalMinimal` profile for local clients (`codex`, `antigravity`, `opencode`) blocks only hard catastrophes (`rm -rf /`, `rm -rf ~`, raw disk `dd`, fork bombs, `mkfs`/`diskutil eraseDisk`), fails open if the daemon is unreachable, and respects `AGENT_HOOKD_COMMAND_RISK_MODE=off`.
2. **Independent Cloud Hermes Guard (`hermes-guard` + `agent-hook-cli`)**:
   - Runs independently on `or-sgarm` (`--policy-only`, `/hermes/*`) with zero dependency on `memory-server`, Qdrant, or Ollama.
   - Always enforces `PolicyProfile::HermesGuard` with native Hermes argument translation (`skill_manage`, V4A `patch`, `execute_code`), hybrid sensitive-path + command-risk evaluation, one-shot Telegram confirmations (`deploy/hermes-bridge/`, `deploy/hermes-unified/`), and fail-closed transport safety.

## Workspace Crates
```text
crates/policy-core      # Shared hook types, adapters, runtime config, risk audit, policy rules (no axum/reqwest/memory)
crates/hermes-guard     # Hermes native input translation + policy HTTP server + standalone `hermes-guard` binary
crates/memory-server    # Global memory (`core/current.md`), Qdrant/Ollama sync, local hook HTTP server, `memory-mcp`
crates/agent-hook-cli   # Client CLI (`hook-http`, `install`, `serve --policy-only`); depends on policy-core + hermes-guard only
```

## Binaries
- `memory-server`: Axum HTTP server (`GET /healthz`, `POST /{codex,antigravity,opencode}/*`, `POST /search`, `POST /memory/add`, `POST /memory/consolidate`) + background `core/current.md` SHA-256 sync loop.
- `memory-mcp`: Stdio MCP server exposing 3 global memory tools (`memory_search`, `memory_add`, `memory_consolidate`).
- `hermes-guard`: Standalone policy-only HTTP daemon for Hermes (`GET /healthz`, `POST /hermes/:event`, `POST /policy/:source/:event`, `POST /approve`, `--healthcheck`, `--version`).
- `agent-hook-cli`: Client CLI for `hook-http`, `install` (`codex`, `antigravity`, `opencode`), and `serve --policy-only` (delegating to `hermes-guard`).

## Memory Flow
1. Explicit save (`memory_add`, `POST /memory/add`, or prompt prefix `记住：` / `以后都这样：` / `我的偏好是：` / `remember:` / `always:`):
   - Secret check (`sanitize::contains_likely_secret`) rejects credentials immediately.
   - Deduplicates against existing facts in `core/current.md` and appends immediately under the target section.
   - Re-indexes `core/current.md` into Qdrant (degrading gracefully if Ollama/Qdrant is offline).
2. Recall (`memory_search`, `POST /search`, or non-trivial prompts on `UserPrompt`):
   - Vector search over `core/current.md` points in Qdrant with lexical overlap reranking; falls back to in-process lexical search over `core/current.md` if vector search fails or times out.

## Deployment Topology
- Local runtime (`Dockerfile`): statically linked `musl` binary of `memory-server` into `FROM scratch` (does not compile `hermes-guard` or `agent-hook-cli`). All configuration lives in root `.env` passed via `docker-compose.yml`.
- Cloud `or-sgarm` (`deploy/hermes-unified/Dockerfile`, `scripts/build-hermes-arm64.sh`): statically linked `aarch64-unknown-linux-musl` binaries of `agent-hook-cli` and `hermes-guard` (zero glibc/OpenSSL runtime dependencies, zero `memory-server` dependency), deployed via `deploy/hermes-unified/install.py --upgrade`.
