"""Local web server: scan API, advice API, and gated delete execution.

Binds to 127.0.0.1 by default. Deletion is only ever performed by an
explicit POST /api/delete from a user click. Bulk deletes, non-low-risk
deletes, and deleting every copy of a duplicate group require
``confirm: true`` (the UI shows a confirmation dialog first).
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from dupadvisor.classify import (
    agent_summary,
    build_bundles,
    build_candidates,
    is_system_path,
)
from dupadvisor.commands import delete_commands, preferred_shell
from dupadvisor.integrity import annotate_integrity
from dupadvisor.llm import algorithmic_advice, ask_llm, discover_local
from dupadvisor.scanner import (
    DuplicateGroup,
    FileEntry,
    find_duplicates,
    load_cache,
    save_cache,
    walk_files,
)


class AppState:
    def __init__(self, cache_path: str | None = None) -> None:
        self.lock = threading.Lock()
        self.status: dict = {"scan": "idle", "advice": "idle"}
        self.roots: list[str] = []
        self.entries: list[FileEntry] = []
        self.groups: list[DuplicateGroup] = []
        self.candidates = []
        self.advice: list[dict] = []
        self.advice_error: str | None = None
        self.scanned_at: str | None = None
        self.cache_path = cache_path or os.path.join(
            tempfile.gettempdir(), "dupadvisor-hash-cache.json"
        )
        self.min_age_days = 0.0
        self.min_size = 0

    def start_scan(self, roots, excludes, min_age_days, workers, min_size=0):
        with self.lock:
            if self.status["scan"] in ("running", "hashing"):
                return False
            self.status.update({"scan": "running", "advice": "idle"})
            self.roots, self.entries, self.groups, self.candidates, self.advice = (
                list(roots),
                [],
                [],
                [],
                [],
            )
            self.advice_error = None
            self.min_age_days, self.min_size = min_age_days, min_size
        threading.Thread(
            target=self._scan,
            args=(list(roots), excludes, min_age_days, workers, min_size),
            daemon=True,
        ).start()
        return True

    def _scan(self, roots, excludes, min_age_days, workers, min_size=0):
        # Phase 1: walk only (WizTree-style instant listing, no hashing).
        # Entries are published as soon as the walk finishes so the file
        # view and treemap work while duplicate hashing runs in phase 2.
        try:
            entries = walk_files(roots, excludes, workers=workers)
            with self.lock:
                self.entries = entries
                self.scanned_at = datetime.now().isoformat(timespec="seconds")
                self.status["scan"] = "hashing"
        except Exception as exc:  # surfaced to UI, not swallowed
            with self.lock:
                self.status.update({"scan": "error", "error": str(exc)})
            return
        try:
            cache = load_cache(self.cache_path)
            groups = find_duplicates(entries, workers=workers, cache=cache)
            annotate_integrity(groups)
            save_cache(self.cache_path, cache)
            with self.lock:
                self.groups = groups
                self.candidates = build_candidates(entries, groups, min_age_days, min_size=min_size)
                self.status["scan"] = "done"
        except Exception as exc:  # surfaced to UI, not swallowed
            with self.lock:
                self.status.update({"scan": "error", "error": str(exc)})

    def rebuild_candidates(self) -> None:
        """Recompute candidates after deletes, with the scan's filters."""
        with self.lock:
            entries, groups = list(self.entries), list(self.groups)
            min_age_days, min_size = self.min_age_days, self.min_size
        self.candidates = build_candidates(entries, groups, min_age_days, min_size=min_size)

    def start_advise(self, use_llm, base_url, model, only_ambiguous=True):
        with self.lock:
            if not self.candidates or self.status["advice"] == "running":
                return False
            self.status["advice"] = "running"
            self.status["advice_progress"] = {"done": 0, "total": 0}
        threading.Thread(
            target=self._advise, args=(use_llm, base_url, model, only_ambiguous), daemon=True
        ).start()
        return True

    def _advise(self, use_llm, base_url, model, only_ambiguous=True):
        def on_progress(done: int, total: int) -> None:
            with self.lock:
                self.status["advice_progress"] = {"done": done, "total": total}

        try:
            with self.lock:
                candidates = list(self.candidates)
            if use_llm:
                advice, error = ask_llm(
                    candidates,
                    base_url=base_url or None,
                    model=model or None,
                    only_ambiguous=only_ambiguous,
                    on_progress=on_progress,
                )
            else:
                advice, error = algorithmic_advice(candidates), None
            with self.lock:
                self.advice = [a.to_dict() for a in advice]
                self.advice_error = error
                self.status["advice"] = "done"
        except Exception as exc:
            with self.lock:
                self.status.update({"advice": "error", "error": str(exc)})


def build_tree(entries: list[FileEntry], roots: list[str], max_depth: int = 3) -> list[dict]:
    """Directory tree aggregated from entry sizes.

    Each node: {path, name, bytes, count, folders, children, files}.
    ``children`` are subdirectories down to ``max_depth``; at that depth
    ``files`` holds individual files (largest first, capped at 200) so
    the treemap can render large single files as their own rectangles.
    """

    def new_node(path: str, name: str) -> dict:
        return {
            "path": path,
            "name": name,
            "bytes": 0,
            "count": 0,
            "folders": 0,
            "children": [],
            "files": [],
            "_dirs": {},
        }

    def convert(node: dict, depth: int) -> dict:
        folders = 0
        children = []
        for child in node["_dirs"].values():
            converted = convert(child, depth + 1)
            folders += 1 + converted["folders"]
            children.append(converted)
        children.sort(key=lambda c: -c["bytes"])
        out = {k: v for k, v in node.items() if k != "_dirs"}
        out["folders"] = folders
        out["children"] = children
        out["bytes"] += sum(c["bytes"] for c in children)
        out["count"] += sum(c["count"] for c in children)
        if depth < max_depth:
            out.pop("files", None)
        else:
            out["files"] = sorted(out.get("files", []), key=lambda f: -f["bytes"])[:200]
        return out

    result = []
    for root in roots:
        root_node = new_node(root, Path(root).name or root)
        for entry in entries:
            try:
                rel = Path(entry.path).relative_to(root).parts
            except ValueError:
                continue
            node = root_node
            for part in rel[:-1]:
                node = node["_dirs"].setdefault(
                    str(Path(node["path"]) / part), new_node(str(Path(node["path"]) / part), part)
                )
            node["bytes"] += entry.size
            node["count"] += 1
            if len(rel) - 1 >= max_depth:
                node["files"].append({"path": entry.path, "name": rel[-1], "bytes": entry.size})
        result.append(convert(root_node, 0))
    return result


def _requires_confirm(state: AppState, paths: list[str]) -> tuple[bool, str]:
    if len(paths) > 1:
        return True, "Bulk delete of multiple files."
    by_path = {c.path: c for c in state.candidates}
    for path in paths:
        cand = by_path.get(path)
        if cand is None:
            return True, "File is not an algorithmic deletion candidate."
        if cand.risk != "low":
            return True, f"Risk class is {cand.risk!r}, not low."
    for group in state.groups:
        group_paths = {f.path for f in group.files}
        if group_paths and group_paths <= set(paths):
            return True, "This deletes every copy of a duplicate group (last copy)."
    return False, ""


def execute_delete(state: AppState, paths: list[str], confirm: bool) -> tuple[int, dict]:
    with state.lock:
        scanned = {e.path for e in state.entries}
    unknown = [p for p in paths if p not in scanned]
    if unknown:
        return 400, {"error": "Paths not in current scan.", "unknown": unknown}
    if any(is_system_path(p) for p in paths):
        return 400, {"error": "Refusing to delete system paths."}
    needed, reason = _requires_confirm(state, paths)
    if needed and not confirm:
        return 409, {
            "error": "confirmation_required",
            "reason": reason,
            "requires_confirm": True,
            "paths": paths,
            "commands": delete_commands(paths),
        }
    results = []
    for path in paths:
        try:
            if not os.path.isfile(path):
                raise FileNotFoundError(path)
            os.remove(path)
            results.append({"path": path, "ok": True})
        except OSError as exc:
            results.append({"path": path, "ok": False, "error": str(exc)})
    deleted = {r["path"] for r in results if r["ok"]}
    if deleted:
        with state.lock:
            state.entries = [e for e in state.entries if e.path not in deleted]
            state.groups = [
                DuplicateGroup(g.sha256, g.size, [f for f in g.files if f.path not in deleted])
                for g in state.groups
            ]
            state.groups = [g for g in state.groups if len(g.files) > 1]
            state.advice = []
        if deleted:
            state.rebuild_candidates()
    return 200, {"results": results, "commands": delete_commands(paths), "shell": preferred_shell()}


class Handler(BaseHTTPRequestHandler):
    state: AppState

    def log_message(self, fmt, *args):  # keep stdout clean
        pass

    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return {}

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/":
            try:
                data = (Path(__file__).parent / "static" / "index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except OSError as exc:
                self._json(500, {"error": str(exc)})
            return
        if parsed.path == "/api/health":
            return self._json(200, {"ok": True, "status": dict(self.state.status)})
        if parsed.path == "/api/config":
            return self._json(
                200,
                {
                    "llm_base_url": os.environ.get(
                        "DUPADVISOR_LLM_BASE_URL", "http://127.0.0.1:8080"
                    ),
                    "llm_model": os.environ.get("DUPADVISOR_LLM_MODEL", ""),
                    "has_api_key": bool(os.environ.get("DUPADVISOR_LLM_API_KEY")),
                    "preferred_shell": preferred_shell(),
                },
            )
        if parsed.path == "/api/models":
            return self._json(200, discover_local())
        if parsed.path == "/api/status":
            return self._json(
                200,
                {
                    "status": dict(self.state.status),
                    "files": len(self.state.entries),
                    "roots": self.state.roots,
                    "scanned_at": self.state.scanned_at,
                    "advice_error": self.state.advice_error,
                },
            )
        if parsed.path == "/api/results":
            with self.state.lock:
                return self._json(
                    200,
                    {
                        "roots": self.state.roots,
                        "scanned_at": self.state.scanned_at,
                        "file_count": len(self.state.entries),
                        "total_bytes": sum(e.size for e in self.state.entries),
                        "duplicate_groups": [g.to_dict() for g in self.state.groups],
                        "duplicate_reclaimable": sum(g.reclaimable for g in self.state.groups),
                        "candidates": [c.to_dict() for c in self.state.candidates],
                        "bundles": build_bundles(self.state.candidates),
                        "advice": list(self.state.advice),
                        "agent_summary": agent_summary(self.state.candidates),
                    },
                )
        if parsed.path == "/api/tree":
            # Directory tree aggregated from entry sizes, depth-limited.
            # Node: {path, name, bytes, count, files, folders, children}.
            try:
                max_depth = max(1, min(5, int(query.get("depth", ["3"])[0])))
            except ValueError:
                max_depth = 3
            with self.state.lock:
                entries = list(self.state.entries)
                roots = list(self.state.roots)
            tree = build_tree(entries, roots, max_depth)
            return self._json(200, {"roots": tree})
        if parsed.path == "/api/extensions":
            with self.state.lock:
                entries = list(self.state.entries)
            by_ext: dict[str, dict] = {}
            for entry in entries:
                slot = by_ext.setdefault(entry.ext or "(no extension)", {"bytes": 0, "count": 0})
                slot["bytes"] += entry.size
                slot["count"] += 1
            total = sum(e.size for e in entries) or 1
            rows = [
                {
                    "extension": ext,
                    "percent": round(100 * slot["bytes"] / total, 1),
                    "bytes": slot["bytes"],
                    "count": slot["count"],
                }
                for ext, slot in by_ext.items()
            ]
            rows.sort(key=lambda r: -r["bytes"])
            return self._json(
                200, {"total_bytes": sum(e.size for e in entries), "extensions": rows}
            )
        if parsed.path == "/api/files":
            needle = query.get("q", [""])[0].lower()
            try:
                offset = max(0, int(query.get("offset", ["0"])[0]))
                limit = min(1000, max(1, int(query.get("limit", ["200"])[0])))
            except ValueError:
                offset, limit = 0, 200
            with self.state.lock:
                files = [
                    e.to_dict()
                    for e in self.state.entries
                    if not needle or needle in e.path.lower()
                ]
            if query.get("sort", ["path"])[0] == "size":
                files.sort(key=lambda f: -f["size"])
            return self._json(
                200,
                {
                    "total": len(files),
                    "offset": offset,
                    "limit": limit,
                    "files": files[offset : offset + limit],
                },
            )
        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        body = self._body()
        if parsed.path == "/api/scan":
            roots = body.get("roots") or ([body["root"]] if body.get("root") else [])
            if not roots or not all(isinstance(r, str) and os.path.isdir(r) for r in roots):
                return self._json(
                    400, {"error": "roots must be a non-empty list of existing directories."}
                )
            if not self.state.start_scan(
                roots,
                body.get("excludes"),
                float(body.get("min_age_days", 0)),
                int(body.get("workers", 8)),
                min_size=int(body.get("min_size_bytes", 0)),
            ):
                return self._json(409, {"error": "Scan already running."})
            return self._json(202, {"status": "running"})
        if parsed.path == "/api/advise":
            if not self.state.start_advise(
                bool(body.get("use_llm", True)),
                body.get("base_url"),
                body.get("model"),
                bool(body.get("only_ambiguous", True)),
            ):
                return self._json(409, {"error": "No candidates, or advice already running."})
            return self._json(202, {"status": "running"})
        if parsed.path == "/api/commands":
            paths = [p for p in body.get("paths", []) if isinstance(p, str)]
            return self._json(200, delete_commands(paths, body.get("shell", "auto")))
        if parsed.path == "/api/delete":
            paths = [p for p in body.get("paths", []) if isinstance(p, str)]
            if not paths:
                return self._json(400, {"error": "paths must be non-empty."})
            code, payload = execute_delete(self.state, paths, bool(body.get("confirm", False)))
            return self._json(code, payload)
        return self._json(404, {"error": "not found"})


def make_server(host: str, port: int, state: AppState | None = None) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    Handler.state = state or AppState()
    return server
