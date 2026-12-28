# Changelog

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
