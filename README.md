# dupadvisor

Fast local disk-cleanup advisor. Scan directories Everything-style, find
exact duplicates, and get deletion advice from your local LLM — **advice
only: the LLM never deletes anything.**

## How it works

1. **Algorithmic scan** (`src/dupadvisor/scanner.py`) — `os.scandir` walk,
   symlinks skipped, common junk dirs excluded (`.git`, `node_modules`,
   `.venv`, …). Duplicates use staged hashing: group by size → head+tail
   sample hash → full SHA-256 only for sample collisions, in parallel,
   with a size+mtime-validated hash cache. Most files are never read.
2. **Algorithmic classification** (`classify.py`) — every candidate gets a
   `kind` (`duplicate` extra copy / `unique` only copy) and a `risk`:
   `low` (temp, cache, `.pyc`, duplicate extra), `medium` (old /
   re-downloadable), `high` (only-copy document/code/photo), `forbidden`
   (system paths — never candidates). Per duplicate group the most recent
   copy is kept (ties: visible over hidden, then shortest path); the UI
   marks it "keep (most recent)".
3. **LLM advice** (`llm.py`) — OpenAI-compatible `/v1/chat/completions`
   (llama-swap, LM Studio, Ollama, …). Metadata only, never file contents.
   Responses are validated against the scan; unknown paths dropped,
   keepers protected, high-risk unique deletes downgraded to `review`.
   Unreachable LLM → algorithmic advice, flagged in the UI. Batches run
   in parallel (a failed batch falls back individually), and by default
   only ambiguous (non-low-risk) candidates are sent — duplicates and
   low-risk files already have certain algorithmic advice. Progress is
   reported per batch via `/api/status` and shown as a bar in the UI.
   **Model auto-detection:** the UI and `ask_llm` probe local endpoints
   (`/v1/models`, Ollama `/api/tags`) in parallel — env override first,
   then every non-loopback interface IP on `:9090` (llama-swap often binds
   a Docker bridge IP), then loopback ports 9090/5805/8080/11434/1234/8000.
   The default prefers a Glimmer model (it loads on demand), then loaded
   models, then the largest context. Manual base URL/model entry remains
   as a fallback when nothing is detected.
4. **Gated deletion** (`server.py`) — single low-risk deletes run on one
   click. Bulk, medium/high-risk, and last-copy deletes require
   `confirm: true` after a confirmation dialog. Delete commands are also
   generated as POSIX `rm` / PowerShell `Remove-Item` for manual use.

## Run

```bash
cd dupadvisor
PYTHONPATH=src python3 -m dupadvisor serve --port 8765
# Models are auto-detected; optionally pin one:
# export DUPADVISOR_LLM_BASE_URL=http://127.0.0.1:8080 DUPADVISOR_LLM_MODEL=<id>
# open http://127.0.0.1:8765
```

Pure standard library, Python 3.11+ — same code on Windows and Linux
(bind defaults to `127.0.0.1`). CLI: `scan`, `duplicates`, `advise`
(offline with `--no-llm`).

## Tests

```bash
ruff check src tests && ruff format --check src tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Inspiration

Staged hashing from `michaelkrisper/duplicate-file-finder`; 4-tier risk
and read-only-first safety from `YANZHANLIN/disk-cleanup-skill` and
`unfyt/ai-disk-cleanup` (DiskContext); instant name search from
Everything-style indexers (Sift / Anything). This tool is an independent
implementation borrowing those patterns, not a fork.
