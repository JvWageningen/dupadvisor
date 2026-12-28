"""Algorithmic risk classification. The LLM never assigns risk or kind.

Kind:   ``duplicate`` (extra copy; one keeper stays) or ``unique`` (only copy).
Risk:   ``low`` = readily deletable / regenerable, ``medium`` = probably safe
        but only if the user still needs it, ``high`` = deleting may lose
        irreplaceable or needed data.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from dupadvisor.scanner import (
    REGENERABLE_SUFFIXES,
    TEMP_NAMES,
    TEMP_SUFFIXES,
    DuplicateGroup,
    FileEntry,
)

# Extensions whose loss is usually painful and whose contents are not
# reliably re-downloadable: documents, code, databases, keys, photos.
HIGH_UNIQUE_EXTS = {
    ".doc",
    ".docx",
    ".odt",
    ".rtf",
    ".pdf",
    ".xls",
    ".xlsx",
    ".ods",
    ".ppt",
    ".pptx",
    ".py",
    ".js",
    ".ts",
    ".java",
    ".c",
    ".cpp",
    ".h",
    ".rs",
    ".go",
    ".rb",
    ".php",
    ".sh",
    ".ps1",
    ".sql",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".tif",
    ".tiff",
    ".raw",
    ".cr2",
    ".nef",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".bak",
}
# Usually re-downloadable / regenerable media and installers.
LOW_UNIQUE_EXTS = {
    ".mp3",
    ".flac",
    ".ogg",
    ".wav",
    ".mp4",
    ".mkv",
    ".avi",
    ".mov",
    ".webm",
    ".iso",
    ".img",
    ".appimage",
    ".msi",
    ".exe",
    ".dmg",
    ".pkg",
    ".apk",
}
# Directory names whose contents are regenerated from source/installer.
GENERATED_DIRS_LOW = {"squashfs-root", "cache"}
GENERATED_DIRS_MEDIUM = {"dist", "build", ".next"}
SYSTEM_NAMES = {".gitignore", ".env", "id_rsa", "id_ed25519", "authorized_keys"}
RECENT_DAYS = 30
OLD_DAYS = 180


@dataclass(frozen=True)
class Candidate:
    """One file that might be deleted, with algorithmic justification."""

    path: str
    size: int
    ext: str
    age_days: float
    kind: str  # "duplicate" | "unique"
    risk: str  # "low" | "medium" | "high"
    reason: str
    reclaimable: int = 0
    sha256: str | None = None
    keeper: str | None = None
    integrity: str = "unknown"
    template: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def choose_keeper(files: list[FileEntry]) -> FileEntry:
    """Keep the most recent copy; ties: visible over hidden, then shortest path."""
    return sorted(
        files,
        key=lambda f: (-f.mtime_ns, Path(f.path).name.startswith("."), len(f.path)),
    )[0]


FORBIDDEN_NAMES = {"pagefile.sys", "hiberfil.sys", "swapfile.sys"}
FORBIDDEN_PARTS = {"windows", "program files", "$recycle.bin", "system volume information"}


AGENT_ROOTS = {".codex", ".claude"}
AGENT_JUNK_DIRS = {
    "cache",
    ".tmp",
    "tmp",
    "paste-cache",
    "shell-snapshots",
    "session-env",
}
TRANSCRIPT_OLD_DAYS = 90


def _agent_parts(path: str) -> list[str] | None:
    """Lowercased path parts below an agent root, or None if not agent data."""
    parts = [p for p in Path(path).parts]
    for i, part in enumerate(parts):
        if part in AGENT_ROOTS:
            return [p.lower() for p in parts[i + 1 :]]
    return None


def _classify_agent(entry: FileEntry, rel: list[str]) -> Candidate | None:
    """Classify regenerable agent-folder junk; None falls through to generic rules.

    Config/credentials (auth.json, settings, *.toml) deliberately fall
    through so the generic rules keep them high-risk.
    """
    name = rel[-1] if rel else ""
    dirs = rel[:-1]
    base = {
        "path": entry.path,
        "size": entry.size,
        "ext": entry.ext,
        "age_days": entry.age_days,
        "kind": "unique",
    }
    if any(d in AGENT_JUNK_DIRS for d in dirs) or (
        dirs and dirs[-1] in {"cache", ".remote-plugin-install-staging"}
    ):
        return Candidate(**base, risk="low", reason="Agent cache/temp — regenerable.")
    if "file-history" in dirs:
        return Candidate(
            **base, risk="medium", reason="Agent edit history — usually safe to trim old entries."
        )
    if name.endswith((".bak", ".tmp")):
        return Candidate(**base, risk="low", reason="Agent backup/temp file.")
    if name.endswith(("-wal", "-shm", "-journal")) or name.endswith(".lock"):
        return Candidate(
            **base,
            risk="medium",
            reason="SQLite journal / lock — only safe when the agent app is closed.",
        )
    if name.startswith("logs_") or name.endswith(".log") or name.endswith((".sqlite", ".db")):
        return Candidate(
            **base, risk="medium", reason="Agent log/database — trim only when app is closed."
        )
    if name.endswith(".jsonl") and "projects" in dirs and entry.age_days >= TRANSCRIPT_OLD_DAYS:
        return Candidate(
            **base,
            risk="medium",
            reason="Old agent session transcript — trim when no longer needed.",
        )
    return None


def _classify_unique(entry: FileEntry) -> Candidate:
    agent_rel = _agent_parts(entry.path)
    if agent_rel is not None:
        agent_cand = _classify_agent(entry, agent_rel)
        if agent_cand is not None:
            return agent_cand
    name = Path(entry.path).name.lower()
    parts = {p.lower() for p in Path(entry.path).parts}
    dir_parts = {p.lower() for p in Path(entry.path).parent.parts}
    if name in FORBIDDEN_NAMES or parts & FORBIDDEN_PARTS or is_system_path(entry.path):
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "forbidden",
            "System path; never a deletion candidate.",
        )
    if entry.size == 0:
        return Candidate(
            entry.path, 0, entry.ext, entry.age_days, "unique", "low", "Empty file; holds no data."
        )
    if name in TEMP_NAMES or entry.ext in TEMP_SUFFIXES or name.endswith(("~", "#")):
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "low",
            "Temporary / OS metadata file.",
        )
    if entry.ext in REGENERABLE_SUFFIXES:
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "low",
            "Regenerated automatically from source code.",
        )
    if dir_parts & GENERATED_DIRS_LOW:
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "low",
            "Extracted installer or cache content; regenerable.",
        )
    if dir_parts & GENERATED_DIRS_MEDIUM:
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "medium",
            "Build output; regenerable from source, but may be the only artifact.",
        )
    config_suffixes = (".ini", ".cfg", ".conf", ".toml", ".yaml", ".yml", ".json")
    if name in SYSTEM_NAMES or name.endswith(config_suffixes):
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "high",
            "Configuration or credential file; deleting may break setup.",
        )
    if entry.ext in HIGH_UNIQUE_EXTS:
        risk = "high" if entry.age_days < OLD_DAYS else "medium"
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            risk,
            "Only copy of document/code/photo/archive; not safely re-downloadable.",
        )
    if entry.ext in LOW_UNIQUE_EXTS:
        risk = "low" if entry.age_days >= RECENT_DAYS else "medium"
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            risk,
            "Media/installer; usually re-downloadable.",
        )
    if entry.age_days >= OLD_DAYS:
        return Candidate(
            entry.path,
            entry.size,
            entry.ext,
            entry.age_days,
            "unique",
            "medium",
            "Only copy, untouched for 180+ days.",
        )
    return Candidate(
        entry.path,
        entry.size,
        entry.ext,
        entry.age_days,
        "unique",
        "high",
        "Only copy, recently used; keep by default.",
    )


SUPERSEDED_EXTS = {
    ".appimage",
    ".exe",
    ".msi",
    ".dmg",
    ".pkg",
    ".iso",
    ".img",
    ".apk",
    ".zip",
    ".tar",
    ".gz",
    ".7z",
    ".rar",
    ".whl",
    ".deb",
    ".rpm",
    ".run",
}
_VERSION_RE = re.compile(r"^(.+?)[-_.]v?(\d+(?:\.\d+)+)(.*)$", re.IGNORECASE)


def _version_key(name: str) -> tuple[str, tuple[int, ...]] | None:
    """(version-stripped key, version tuple) for names like Foo-1.2.3-bar.zip."""
    match = _VERSION_RE.match(name)
    if not match:
        return None
    key = (match.group(1) + match.group(3)).lower()
    return key, tuple(int(part) for part in match.group(2).split("."))


def find_superseded(entries: list[FileEntry]) -> dict[str, str]:
    """Map older versioned installers/archives to the newest version found.

    Only installer/archive extensions; same key = same product with the
    version token removed, so ``Foo-1.2.zip`` and ``Foo-2.0.zip`` group
    together. Ties on version go to the most recent file.
    """
    groups: dict[str, list[FileEntry]] = {}
    for entry in entries:
        if entry.ext not in SUPERSEDED_EXTS:
            continue
        parsed = _version_key(Path(entry.path).name)
        if parsed is None:
            continue
        groups.setdefault(parsed[0], []).append(entry)
    superseded: dict[str, str] = {}
    for members in groups.values():
        versions = {_version_key(Path(m.path).name)[1] for m in members}
        if len(versions) < 2:
            continue
        newest = max(members, key=lambda m: (_version_key(Path(m.path).name)[1], m.mtime_ns))
        newest_version = _version_key(Path(newest.path).name)[1]
        for member in members:
            if _version_key(Path(member.path).name)[1] < newest_version:
                superseded[member.path] = newest.path
    return superseded


def find_extracted_installers(entries: list[FileEntry]) -> set[str]:
    """AppImages whose parent directory holds an extracted squashfs-root/ tree."""
    extracted_roots = set()
    for entry in entries:
        parts = Path(entry.path).parts
        if "squashfs-root" in parts[:-1]:
            idx = parts.index("squashfs-root")
            extracted_roots.add(str(Path(*parts[:idx])))
    return {
        e.path
        for e in entries
        if e.ext == ".appimage" and str(Path(e.path).parent) in extracted_roots
    }


_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _session_root(path: str) -> str | None:
    """Session-instance root: directory after a YYYY-MM-DD component.

    Codex sessions live under ``Codex/<date>/<session-id>/``. The session
    root is everything up to and including the session id.
    """
    parts = Path(path).parts
    for i, part in enumerate(parts[:-1]):
        if _DATE_RE.match(part):
            return str(Path(*parts[: i + 2]))
    return None


def is_template_group(files: list[FileEntry]) -> bool:
    """True when identical copies belong to separate project instances.

    Two triggers: copies spanning distinct session roots (Codex
    ``<date>/<id>``), or copies that share an identical suffix below a
    single diverging directory level (``a/repo/x.py`` vs ``b/repo/x.py``).
    Deleting such a copy can break that instance's project even though
    the bytes are identical, so these are never one-click deletions.
    """
    roots = {_session_root(f.path) for f in files}
    roots.discard(None)
    if len(roots) >= 2:
        return True
    parts = [Path(f.path).parts for f in files]
    if len({len(p) for p in parts}) != 1:
        return False
    lcp_len = 0
    for seg in zip(*parts):
        if len(set(seg)) == 1:
            lcp_len += 1
        else:
            break
    # Paths diverge at lcp_len; identical suffixes below the diverging
    # component (at least the filename) mark sibling project instances.
    suffixes = [p[lcp_len + 1 :] for p in parts]
    return len(suffixes[0]) >= 1 and len(set(suffixes)) == 1


def build_candidates(
    entries: list[FileEntry],
    groups: list[DuplicateGroup],
    min_age_days: float = 0.0,
    min_size: int = 0,
) -> list[Candidate]:
    """Duplicate extras (keeper excluded) + notable unique files.

    Unique candidates are only reported when they look deletable: temp /
    regenerable / empty, old, or re-downloadable media. Fresh unique
    documents are deliberately not candidates.
    """
    seen_hashes: set[str] = set()
    candidates: list[Candidate] = []
    for group in groups:
        keeper = choose_keeper(group.files)
        seen_hashes.add(group.sha256)
        template = is_template_group(group.files)
        for entry in group.files:
            if entry.path == keeper.path or entry.size < min_size:
                continue
            candidates.append(
                Candidate(
                    path=entry.path,
                    size=entry.size,
                    ext=entry.ext,
                    age_days=entry.age_days,
                    kind="duplicate",
                    risk="medium" if template else "low",
                    reason=(
                        "Template/session copy: identical file exists in "
                        "another project instance; deleting may break that "
                        f"session's project. Most recent kept: {keeper.path} "
                        f"(SHA-256 {group.sha256[:12]}…)"
                        if template
                        else f"Exact duplicate; most recent kept: {keeper.path} "
                        f"(SHA-256 {group.sha256[:12]}…)"
                    )
                    + (
                        " — ⚠ CORRUPT in all copies (byte-identical)."
                        if group.integrity == "corrupt"
                        else ""
                    ),
                    reclaimable=group.size,
                    sha256=group.sha256,
                    keeper=keeper.path,
                    integrity=group.integrity,
                    template=template,
                )
            )
    hashed_paths = {e.path for g in groups for e in g.files}
    superseded = find_superseded(entries)
    extracted = find_extracted_installers(entries)
    for entry in entries:
        if entry.path in hashed_paths:
            continue
        if entry.path in superseded:
            cand = Candidate(
                entry.path,
                entry.size,
                entry.ext,
                entry.age_days,
                "unique",
                "medium",
                f"Superseded by newer version: {superseded[entry.path]}",
            )
        elif entry.path in extracted:
            cand = Candidate(
                entry.path,
                entry.size,
                entry.ext,
                entry.age_days,
                "unique",
                "medium",
                "Extracted copy exists (squashfs-root/ next to it); "
                "installer only needed to re-extract.",
            )
        else:
            cand = _classify_unique(entry)
        # High/forbidden uniques are not deletion candidates; the rules keep them.
        if (
            cand.risk in ("high", "forbidden")
            or entry.age_days < min_age_days
            or entry.size < min_size
        ):
            continue
        candidates.append(cand)
    return sort_candidates(candidates)


def build_bundles(
    candidates: list[Candidate],
    min_bundle_files: int = 3,
    min_bundle_bytes: int = 1024 * 1024,
) -> list[dict]:
    """Group candidates into batch-delete bundles for one-click review.

    Directory bundles cover every parent directory holding at least
    ``min_bundle_files`` candidates or ``min_bundle_bytes`` of reclaimable
    data. Two cross-cutting bundles cover the safe bulk cases: low-risk
    duplicate extras (hash-proven identical) and superseded/extracted
    installers. Bundles may overlap; the delete endpoint tolerates
    already-removed paths and reports per-file results.
    """
    by_dir: dict[str, list[Candidate]] = {}
    for cand in candidates:
        by_dir.setdefault(str(Path(cand.path).parent), []).append(cand)

    def bundle(bundle_id: str, kind: str, label: str, members: list[Candidate]) -> dict:
        risks: dict[str, int] = {}
        for member in members:
            risks[member.risk] = risks.get(member.risk, 0) + 1
        return {
            "id": bundle_id,
            "kind": kind,
            "label": label,
            "count": len(members),
            "bytes": sum(m.size for m in members),
            "risks": risks,
            "paths": [m.path for m in members],
        }

    bundles: list[dict] = []
    for directory, members in by_dir.items():
        if len(members) >= min_bundle_files or sum(m.size for m in members) >= min_bundle_bytes:
            bundles.append(bundle(f"dir:{directory}", "directory", directory, members))
    low_dups = [c for c in candidates if c.kind == "duplicate" and c.risk == "low"]
    if len(low_dups) >= min_bundle_files:
        bundles.append(
            bundle("all-low-duplicates", "duplicates", "All low-risk duplicate extras", low_dups)
        )
    superseded = [
        c
        for c in candidates
        if c.reason.startswith(("Superseded by newer version", "Extracted copy exists"))
    ]
    if superseded:
        bundles.append(
            bundle("superseded", "superseded", "Superseded & extracted installers", superseded)
        )
    return sorted(bundles, key=lambda b: (-b["bytes"], b["label"]))


def agent_summary(candidates: list[Candidate]) -> dict:
    """Counts/bytes of candidates under agent roots, split by risk.

    Gives the UI a single "trim the agent folders" figure instead of
    burying cache/temp/log junk among ordinary duplicates.
    """
    counts: dict[str, int] = {}
    reclaimable: dict[str, int] = {}
    for cand in candidates:
        if _agent_parts(cand.path) is None:
            continue
        counts[cand.risk] = counts.get(cand.risk, 0) + 1
        reclaimable[cand.risk] = reclaimable.get(cand.risk, 0) + cand.size
    return {
        "candidates": sum(counts.values()),
        "by_risk": counts,
        "reclaimable_by_risk": reclaimable,
    }


def risk_rank(candidate: Candidate) -> int:
    return {"low": 0, "medium": 1, "high": 2, "forbidden": 3}[candidate.risk]


def sort_candidates(candidates: list[Candidate]) -> list[Candidate]:
    return sorted(candidates, key=lambda c: (risk_rank(c), -c.size, c.path))


def reclaimable_bytes(candidates: list[Candidate]) -> int:
    return sum(c.size for c in candidates)


def is_system_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    return os.path.isabs(path) and normalized.startswith(
        ("/etc/", "/usr/", "/bin/", "/sbin/", "/windows/", "c:/windows/")
    )
