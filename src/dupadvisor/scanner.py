"""Fast directory scanner and duplicate detection.

Algorithmic only: no LLM involvement. Two-stage hashing keeps the common
case cheap: only files sharing a size are hashed, and only files sharing a
head+tail sample hash get a full SHA-256. Results are validated against
size+mtime so a stale cache entry can never mislabel a changed file.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path

SAMPLE_BYTES = 64 * 1024
DEFAULT_EXCLUDES = [
    ".git",
    "__pycache__",
    ".venv",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".cache",
]
TEMP_SUFFIXES = {".tmp", ".temp", ".swp", ".swo", "~"}
TEMP_NAMES = {"thumbs.db", ".ds_store", "desktop.ini"}
REGENERABLE_SUFFIXES = {".pyc", ".pyo"}


@dataclass(frozen=True)
class FileEntry:
    """One regular file found by a scan."""

    path: str
    size: int
    mtime_ns: int
    ext: str
    sha256: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def age_days(self) -> float:
        import time

        return max(0.0, (time.time_ns() - self.mtime_ns) / 1e9 / 86400.0)


@dataclass
class DuplicateGroup:
    sha256: str
    size: int
    files: list[FileEntry] = field(default_factory=list)
    # Set by dupadvisor.integrity.annotate_integrity (media groups only).
    integrity: str = "unknown"
    integrity_detail: str = ""

    @property
    def reclaimable(self) -> int:
        return self.size * max(0, len(self.files) - 1)

    def to_dict(self) -> dict:
        return {
            "sha256": self.sha256,
            "size": self.size,
            "reclaimable": self.reclaimable,
            "integrity": self.integrity,
            "integrity_detail": self.integrity_detail,
            "files": [f.to_dict() for f in self.files],
        }


def _is_excluded(rel_parts: tuple[str, ...], patterns: list[str]) -> bool:
    for part in rel_parts:
        if part in patterns:
            return True
    return False


def walk_files(roots: list[str], excludes: list[str] | None = None) -> list[FileEntry]:
    """Walk roots with os.scandir; symlinks and special files are skipped."""
    patterns = list(DEFAULT_EXCLUDES if excludes is None else excludes)
    entries: list[FileEntry] = []
    for root in roots:
        stack = [Path(root)]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    children = list(it)
            except OSError:
                continue
            for child in children:
                try:
                    if child.is_symlink():
                        continue
                    if child.is_dir(follow_symlinks=False):
                        if child.name not in patterns:
                            stack.append(Path(child.path))
                    elif child.is_file(follow_symlinks=False):
                        st = child.stat(follow_symlinks=False)
                        rel = Path(child.path).relative_to(Path(root)).parts
                        if _is_excluded(rel, patterns):
                            continue
                        entries.append(
                            FileEntry(
                                path=child.path,
                                size=st.st_size,
                                mtime_ns=st.st_mtime_ns,
                                ext=Path(child.name).suffix.lower(),
                            )
                        )
                except OSError:
                    continue
    entries.sort(key=lambda e: e.path)
    return entries


def _sample_hash(path: str, size: int) -> str | None:
    try:
        with open(path, "rb") as fh:
            head = fh.read(SAMPLE_BYTES)
            if size > SAMPLE_BYTES:
                fh.seek(max(SAMPLE_BYTES, size - SAMPLE_BYTES))
                tail = fh.read(SAMPLE_BYTES)
            else:
                tail = b""
        return hashlib.sha256(head + b"\0" + tail).hexdigest()
    except OSError:
        return None


def _full_hash(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def find_duplicates(
    entries: list[FileEntry],
    workers: int = 8,
    cache: dict[str, dict] | None = None,
) -> list[DuplicateGroup]:
    """Group entries by full SHA-256. Only size-collision candidates are read."""
    by_size: dict[int, list[FileEntry]] = defaultdict(list)
    for e in entries:
        if e.size > 0:
            by_size[e.size].append(e)
    candidates = [e for group in by_size.values() if len(group) > 1 for e in group]
    if not candidates:
        return []

    def hashed(entry: FileEntry) -> FileEntry:
        sample = _sample_hash(entry.path, entry.size)
        if sample is None:
            return entry
        # Full hash only if another file of same size shares the sample hash.
        return FileEntry(**{**entry.to_dict(), "sha256": sample})

    with ThreadPoolExecutor(max_workers=workers) as pool:
        sampled = list(pool.map(hashed, candidates))
    by_sample: dict[tuple[int, str], list[FileEntry]] = defaultdict(list)
    for e in sampled:
        if e.sha256:
            by_sample[(e.size, e.sha256)].append(e)
    full_candidates = [e for group in by_sample.values() if len(group) > 1 for e in group]
    if not full_candidates:
        return []

    def full(entry: FileEntry) -> FileEntry:
        key = f"{entry.path}\0{entry.size}\0{entry.mtime_ns}"
        if cache is not None and (hit := cache.get(key)):
            return FileEntry(**{**entry.to_dict(), "sha256": hit["sha256"]})
        digest = _full_hash(entry.path)
        if digest and cache is not None:
            cache[f"{entry.path}\0{entry.size}\0{entry.mtime_ns}"] = {"sha256": digest}
        return FileEntry(**{**entry.to_dict(), "sha256": digest})

    with ThreadPoolExecutor(max_workers=workers) as pool:
        hashed_entries = list(pool.map(full, full_candidates))
    by_hash: dict[str, list[FileEntry]] = defaultdict(list)
    for e in hashed_entries:
        if e.sha256:
            by_hash[e.sha256].append(e)
    groups = [
        DuplicateGroup(sha256=h, size=files[0].size, files=sorted(files, key=lambda f: f.path))
        for h, files in by_hash.items()
        if len(files) > 1
    ]
    return sorted(groups, key=lambda g: -g.reclaimable)


def load_cache(path: str) -> dict[str, dict]:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def save_cache(path: str, cache: dict[str, dict]) -> None:
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except OSError:
        pass


def fnmatch_any(name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(name.lower(), p.lower()) for p in patterns)
