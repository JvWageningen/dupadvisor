# Changelog

## 2026-12-29 — `/mnt/shared` scan speed: dynamic parallel walk, sample-hash cache; fold-out Folders view

- **Parallel walk**: `walk_files` now hands directories out one level at
  a time from a shared queue instead of a single-threaded `os.scandir`
  walk. Measured on `/mnt/shared` (204,945 entries): 49.2 s → 23.4 s.
  A coarse top-level split only reached 40.5 s (one huge directory
  dominated); per-directory jobs fix the imbalance.
- **Sample-hash caching**: `find_duplicates` now caches head+tail
  sample hashes alongside full SHA-256, keyed by `path\0size\0mtime_ns`.
  Warm re-scans skip re-reading ~24 GB of samples: 61 s → 9.9 s for
  `/mnt/shared`. Cold hashing is 153.5 s (was 179.7 s). CLI now uses
  the same persistent `$TMPDIR` hash cache as the server.
- **Fold-out Folders view**: the folder table defaults to roots +
  top folders only; ▸/▾ chevrons expand and collapse subtrees locally
  (the tree endpoint already returns complete children). Verified in
  headless Chrome: 7 rows collapsed, 7→15→18 expanding, back to 7.

## 2026-12-28 — Tree View showed nothing: stale server process

- Root cause: the supervised `dupadvisor` server process predated the
  WizTree batch, so the new `index.html` (read from disk per request)
  called `/api/tree` and `/api/extensions`, which the old process did
  not implement (404), and `loadTree` swallowed the error silently.
- Fix: restart the server. Verified in headless Chrome (CDP): folder
  table 4,865 rows, extension table 176 rows, treemap populated.
- Hardening: `loadTree` now surfaces load failures in the folder
  table / treemap instead of leaving an empty view.

## 2026-12-28 — WizTree-style UI, template safeguard, min-size, bundles

- **Template/session safeguard**: duplicate groups spanning distinct
  Codex `YYYY-MM-DD/<id>` session roots (or identical suffixes below a
  single diverging directory level) are `medium` with `template: true` —
  never one-click. Verified on real Documents/Downloads (`--min-size
  100k`): 199 template candidates, 654.0 MB, all confirm-gated.
- **Min-size filter**: `--min-size` CLI flag (`100k`, `1M`, `1G`) and
  `min_size_bytes` in `POST /api/scan`; excludes sub-threshold
  candidates only — files stay visible in listings. 15,696 → 848
  candidates on Documents/Downloads at 100 KiB.
- **Two-phase scan**: walk publishes entries instantly (`running` →
  `hashing` → `done`); tree/extensions/file views work while hashing
  runs. New `GET /api/tree` (depth-limited directory aggregation) and
  `GET /api/extensions`; `GET /api/files` gains `sort=size`.
- **Bundles**: `build_bundles` groups candidates into directory bundles
  (≥3 candidates or ≥1 MiB) plus all-low-duplicates and superseded
  bundles; `GET /api/results` includes them for batch delete.
- **LLM factor evaluation**: prompt requires a `factors` object per
  item (regenerable, user_content, only_copy, superseded,
  template_copy) evaluated before deciding; validated through the
  unchanged algorithmic safety caps; `Advice` carries `factors` and
  `template`.
- **WizTree-style UI**: dark theme; top Select/Scan bar with
  min-size input; Selection summary; Tree View (folder table with
  % of Parent bars, extension table with swatches, squarified treemap)
  / File View / Advice / About tabs; status bar; template badges and
  bundle batch delete.
- Verified: 40 tests pass, JS syntax check OK, live HTTP scan of
  Documents + Downloads reproduced CLI counts exactly.

## 2026-12-28 — flag superseded versions and extracted installers

- `find_superseded`: installer/archive files with a dotted version whose
  newer version exists anywhere in the scan are flagged medium with the
  newer path in the reason (e.g. Pi-Desktop 0.2.3 → 0.2.4).
- `find_extracted_installers`: an `.AppImage` next to a `squashfs-root/`
  tree is flagged medium — the extracted copy makes the installer
  redundant unless re-extraction is needed.
- Both are medium/confirm-gated candidates, never auto-deleted.
  Verified on real Documents/Downloads: exactly the two Pi-Desktop
  AppImages flagged, 34 tests pass.

## 2026-12-28 — classify AppImages, extracted installers, caches, build output

- `.appimage` added to low-risk re-downloadable installers (was invisible
  as high-risk). Unique 142 MB Pi-Desktop AppImages now surface as medium.
- Generated-directory rules (parent dirs only): `squashfs-root/` and
  `cache/` → low (regenerable); `dist/`/`build/`/`.next/` → medium.
- `~` and `#` name suffixes treated as temp leftovers (e.g. `notes.docx#`).
- Verified on real `~/Documents` + `~/Downloads`: unique candidates
  492.7 MB → 1,125.0 MB (6,092 new low-risk), duplicates unchanged
  (1,263.7 MB). 31 tests pass.

## 2026-12-28 — media integrity checks, MB sizes, agent-folder trimming

- `integrity.py`: structural checks for JPEG/PNG/GIF/WebP/BMP/MP4/MOV/
  WebM/MKV, run once per duplicate group (copies are byte-identical, so
  one representative speaks for all). Corrupt groups are flagged
  "⚠ CORRUPT in all copies" in groups, advice, and candidate reasons.
- UI sizes now show in MB (`mb()`); counts still use plain formatting.
- Agent folders (`~/.codex`, `~/.claude`): cache/`.tmp`/staging files →
  low, SQLite journals/locks and old (90+ day) session transcripts →
  medium, edit history → medium; config/credentials fall through to
  generic high-risk rules. `agent_summary` in `/api/results` shows a
  single trim figure for agent folders in the UI summary.
- Verified live: good JPEG group `ok`, truncated group `corrupt`;
  seeded `.codex`/`.claude` junk classified as expected, `auth.json`
  excluded. 28 tests pass.

## 2026-12-28 — faster advice (parallel batches, ambiguous-only) + keep newest duplicate

- `ask_llm` runs batches concurrently (`workers=4`) with per-batch
  fallback: one failed batch no longer discards all LLM results.
- By default the LLM only sees ambiguous (non-low) candidates — duplicate
  extras are hash-proven identical and low-risk uniques regenerable, so
  algorithmic advice is already certain. UI toggle to ask about all.
- `reasoning_effort: low` + raised `max_tokens` cap: Glimmer previously
  burned the token budget on reasoning and returned empty content.
- Progress: `status.advice_progress` (done/total batches) polled by the
  UI; progress bar + text while advising.
- Duplicate keeper is now the **most recent** copy (mtime), ties broken
  visible-over-hidden then shortest path; UI marks "keep (most recent)"
  in duplicate groups and "Keep (most recent)" on advice items.
- Verified live: 3 old `.docx` → `source: llm` in ~6 s; low-risk
  duplicates → `source: algorithmic` with keeper shown.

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
