# ai-memory-rust

A personal, local-first **global memory** and **selective interception** layer for AI coding agents — one shared memory across tools, and a guard that only stops real catastrophes locally while staying fail-closed for a cloud agent.

## Why

AI agents forget everything between sessions, and each tool keeps its own silo. `ai-memory-rust` keeps **one global source of truth** (`core/current.md`, plain Markdown you can read and edit) and serves it to every agent you use — Codex, Antigravity, OpenCode locally, and a Hermes agent on a cloud host.

The guard half follows the same philosophy: **interception should be selective, not total**. Locally it blocks only hard catastrophes (`rm -rf /`, `rm -rf ~`, raw-disk `dd`, fork bombs, `mkfs`) and fails open if the daemon is down — a false positive that interrupts your flow is worse than a missed block. For the cloud Hermes agent, where nobody is watching, the same engine runs fail-closed with one-shot Telegram approvals for risky actions.

## Architecture

```mermaid
flowchart LR
    subgraph Local["Local machine"]
        A[Codex / Antigravity / OpenCode] -->|hooks| MS[memory-server]
        MCP[memory-mcp<br/>stdio MCP] --> CORE
        MS --> CORE[(core/current.md<br/>global memory)]
        MS -->|embeddings| OL[Ollama]
        MS -->|vectors| QD[(Qdrant)]
        MS -.->|offline fallback| LEX[lexical search<br/>over current.md]
    end
    subgraph Cloud["Cloud host"]
        H[Hermes agent] --> HG[hermes-guard<br/>fail-closed policy]
        HG -->|one-shot approval| TG[Telegram bridge]
    end
    PC[policy-core<br/>shared risk engine] -.-> MS
    PC -.-> HG
```

If Ollama or Qdrant is unreachable, recall automatically degrades to in-process lexical search over `core/current.md` — memory keeps working offline.

## Crates

| Crate | Role |
| --- | --- |
| `crates/policy-core` | Shared hook types, tool adapters, runtime config, and the policy/risk rule engine. No HTTP or memory dependencies. |
| `crates/memory-server` | Global memory service: `core/current.md` sync to Qdrant via Ollama embeddings, local hook HTTP server, and the `memory-mcp` stdio MCP server (`memory_search`, `memory_add`, `memory_consolidate`). |
| `crates/hermes-guard` | Standalone, fail-closed policy daemon for the cloud Hermes agent, with native Hermes argument translation. Zero dependency on the memory stack. |
| `crates/agent-hook-cli` | Client CLI: `hook-http`, `install` (wire hooks into Codex / Antigravity / OpenCode), and `serve --policy-only`. |

Deployment helpers live in `deploy/hermes-bridge/` (Telegram one-shot approval bridge) and `deploy/hermes-unified/` (static ARM64 musl packaging for the cloud host).

## Quick start

### Docker (memory server + Qdrant)

```bash
cp .env.example .env
# edit .env and set a random MEMORY_API_TOKEN
docker compose up -d --build
curl http://127.0.0.1:37241/healthz
```

Embeddings come from a local [Ollama](https://ollama.com) instance (`OLLAMA_BASE_URL`, default model `bge-m3`). Without Ollama/Qdrant the server still runs and falls back to lexical search.

### From source

```bash
cargo build --release --workspace
./target/release/memory-server      # HTTP memory + local hooks
./target/release/memory-mcp         # stdio MCP server
./target/release/hermes-guard       # cloud policy daemon
./target/release/agent-hook-cli install codex   # wire up an agent's hooks
```

### Tests

```bash
./scripts/test-isolated.sh --workspace   # Rust, isolated state, serial
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/hermes-bridge -p 'test_*.py' -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/hermes-unified -p 'test_*.py' -q
```

## How memory works

- **Save** explicitly via `memory_add`, `POST /memory/add`, or a prompt prefix (`remember:`, `always:`, `记住：`, …). Likely secrets are rejected on ingestion; facts are deduplicated and appended to `core/current.md` immediately, then re-indexed.
- **Recall** via `memory_search`, `POST /search`, or automatically on non-trivial prompts: vector search over Qdrant with lexical reranking, lexical-only fallback when the vector stack is down.
- **Global, not per-project**: one memory for everything you do. No project silos to manage.

## Design principles

1. **Personal and local-first.** Optimized for one person's daily flow, not multi-tenancy.
2. **Global memory.** A single Markdown file is the source of truth; vectors are just an index.
3. **Selective interception.** Block catastrophes, approve the risky, ignore the rest. Low friction beats total coverage locally; the cloud agent gets the strict profile.
4. **Decoupled halves.** The cloud guard has zero dependency on the memory stack and ships as a static musl binary.
5. **Degrade gracefully.** Ollama down, Qdrant down, daemon down — the system gets dumber, not broken (except the cloud guard, which fails closed on purpose).

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for component details and [`AGENTS.md`](AGENTS.md) for contributor/agent guidance.
