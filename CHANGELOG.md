# Changelog

## 2026-12-28 — auto-detect local models (default: Muse Glimmer)

- `llm.discover_models` parses `/v1/models` (load state + context) with
  Ollama `/api/tags` fallback; `discover_local` probes env, all
  non-loopback IPs on `:9090`, and loopback ports in parallel, preferring
  servers with human model IDs over bare llama-server path IDs.
- `choose_default` ranks Glimmer first (on-demand load), then loaded,
  then largest context. `ask_llm` auto-resolves base URL/model when not
  given. New `GET /api/models`; UI auto-loads a model picker on open with
  manual entry only as fallback.
- Verified live: `/api/models` found 13 llama-swap models at
  `172.17.0.1:9090`, default `muse-glimmer-1.5-30b-96k`; a real
  `use_llm: true` request returned `source: llm` advice.

## 2026-12-28 — v0.1.0 initial build

- Fast staged-hash duplicate detection (size → sample → SHA-256) with
  validated hash cache; parallel hashing.
- Algorithmic kind/risk classifier (duplicate/unique × low/medium/high/
  forbidden) and deterministic keeper selection.
- Local-LLM advice via OpenAI-compatible API, metadata-only, validated and
  safety-capped; algorithmic fallback when the LLM is unreachable.
- Web UI + API: instant file search, duplicate groups, advice grouped by
  risk/kind, one-click safe singles, confirm dialog for bulk/risky, and
  generated POSIX/PowerShell delete commands.
- Verified: 16 unit tests pass; live server smoke test — bulk delete
  rejected 409 without confirmation, single low-risk duplicate deleted.

## Failed approaches (do not repeat)

- `if cache:` in the full-hash stage: an empty dict is falsy, so the hash
  cache was never written. Fixed with `cache is not None`.
