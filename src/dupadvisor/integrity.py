"""Structural integrity checks for photo/video files.

Only used for duplicate groups: every copy is byte-identical (SHA-256),
so checking one representative speaks for the whole group. A corrupt
verdict means *all* copies are corrupt — the UI warns instead of
picking a "good" copy that cannot exist.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

MEDIA_EXTS = {
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".bmp",
    ".mp4",
    ".m4v",
    ".mov",
    ".webm",
    ".mkv",
}


@dataclass(frozen=True)
class IntegrityResult:
    status: str  # "ok" | "corrupt" | "unknown"
    detail: str = ""


def _corrupt(detail: str) -> IntegrityResult:
    return IntegrityResult("corrupt", detail)


def _ok(detail: str = "") -> IntegrityResult:
    return IntegrityResult("ok", detail)


def _check_jpeg(path: Path) -> IntegrityResult:
    try:
        with path.open("rb") as fh:
            if fh.read(2) != b"\xff\xd8":
                return _corrupt("missing JPEG SOI marker")
            tail = fh.read()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))
    # Walk header segments until SOS; a truncated segment is corruption.
    pos = 2
    while pos + 4 <= len(tail):
        if tail[pos] != 0xFF:
            break
        marker = tail[pos + 1]
        if marker == 0xDA:  # Start of Scan: image data follows
            break
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        seg_len = struct.unpack(">H", tail[pos + 2 : pos + 4])[0]
        if seg_len < 2 or pos + 2 + seg_len > len(tail):
            return _corrupt("truncated JPEG segment")
        pos += 2 + seg_len
    if tail[-2:] != b"\xff\xd9":
        return _corrupt("missing JPEG EOI marker (truncated?)")
    return _ok()


def _check_png(path: Path) -> IntegrityResult:
    try:
        with path.open("rb") as fh:
            if fh.read(8) != b"\x89PNG\r\n\x1a\n":
                return _corrupt("missing PNG signature")
            while True:
                header = fh.read(8)
                if len(header) < 8:
                    return _corrupt("truncated PNG chunk header")
                length, ctype = struct.unpack(">I4s", header)
                data = fh.read(length + 4)
                if len(data) < length + 4:
                    return _corrupt(f"truncated PNG chunk {ctype!r}")
                if (
                    zlib.crc32(ctype + data[:length]) & 0xFFFFFFFF
                    != struct.unpack(">I", data[length : length + 4])[0]
                ):
                    return _corrupt(f"bad CRC in PNG chunk {ctype!r}")
                if ctype == b"IEND":
                    return _ok()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))


def _check_gif(path: Path) -> IntegrityResult:
    try:
        with path.open("rb") as fh:
            if fh.read(6) not in (b"GIF87a", b"GIF89a"):
                return _corrupt("missing GIF header")
            fh.seek(-1, 2)
            if fh.read(1) != b";":
                return _corrupt("missing GIF trailer (truncated?)")
        return _ok()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))


def _check_webp(path: Path) -> IntegrityResult:
    try:
        with path.open("rb") as fh:
            head = fh.read(12)
            if len(head) < 12 or head[:4] != b"RIFF" or head[8:12] != b"WEBP":
                return _corrupt("missing RIFF/WEBP header")
            size = struct.unpack("<I", head[4:8])[0]
            actual = Path(path).stat().st_size
            if actual < size + 8:
                return _corrupt("file shorter than RIFF size")
        return _ok()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))


def _check_bmp(path: Path) -> IntegrityResult:
    try:
        with path.open("rb") as fh:
            head = fh.read(26)
            if len(head) < 26 or head[:2] != b"BM":
                return _corrupt("missing BMP header")
            declared = struct.unpack("<I", head[2:6])[0]
            if declared != Path(path).stat().st_size:
                return _corrupt("declared size does not match file size")
        return _ok()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))


def _check_mp4(path: Path) -> IntegrityResult:
    """Walk top-level boxes; require ftyp and moov (mdat skipped by size)."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            offset, seen_ftyp, seen_moov = 0, False, False
            while offset + 8 <= size:
                fh.seek(offset)
                header = fh.read(16)
                if len(header) < 8:
                    return _corrupt("truncated MP4 box header")
                box_size, box_type = struct.unpack(">I4s", header[:8])
                header_len = 8
                if box_size == 1:  # largesize
                    if len(header) < 16:
                        return _corrupt("truncated MP4 largesize box")
                    box_size = struct.unpack(">Q", header[8:16])[0]
                    header_len = 16
                elif box_size == 0:
                    box_size = size - offset
                if box_size < header_len:
                    return _corrupt(f"invalid MP4 box size for {box_type!r}")
                seen_ftyp |= box_type == b"ftyp"
                seen_moov |= box_type == b"moov"
                offset += box_size
            if not seen_ftyp:
                return _corrupt("no ftyp box")
            if not seen_moov:
                return _corrupt("no moov box (metadata/index missing or truncated)")
        return _ok()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))


def _check_ebml(path: Path) -> IntegrityResult:
    try:
        with path.open("rb") as fh:
            head = fh.read(65536)
        if not head.startswith(b"\x1a\x45\xdf\xa3"):
            return _corrupt("missing EBML magic")
        if b"\x18\x53\x80\x67" not in head:  # Segment element id
            return _corrupt("no Segment element in EBML header")
        return _ok()
    except OSError as exc:
        return IntegrityResult("unknown", str(exc))


_CHECKERS = {
    ".jpg": _check_jpeg,
    ".jpeg": _check_jpeg,
    ".png": _check_png,
    ".gif": _check_gif,
    ".webp": _check_webp,
    ".bmp": _check_bmp,
    ".mp4": _check_mp4,
    ".m4v": _check_mp4,
    ".mov": _check_mp4,
    ".webm": _check_ebml,
    ".mkv": _check_ebml,
}


def check_media(path: str | Path) -> IntegrityResult:
    """Return structural integrity of one media file; unknown for non-media."""
    p = Path(path)
    checker = _CHECKERS.get(p.suffix.lower())
    if checker is None:
        return IntegrityResult("unknown", "not a media extension")
    return checker(p)


def annotate_integrity(groups: list) -> list:
    """Check one representative per media duplicate group, in place.

    Returns the same list. Non-media groups stay ``"unknown"``.
    """
    for group in groups:
        if not group.files:
            continue
        representative = group.files[0]
        if representative.ext.lower() not in MEDIA_EXTS:
            continue
        result = check_media(representative.path)
        group.integrity = result.status
        group.integrity_detail = result.detail
    return groups
