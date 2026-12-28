"""Render delete commands for the user to copy or run.

Commands are generated, never executed here. The server executes deletions
only via its explicit POST endpoint, after the same safety gates.
"""

from __future__ import annotations

import os


def _posix_quote(path: str) -> str:
    return "'" + path.replace("'", "'\\''") + "'"


def _powershell_quote(path: str) -> str:
    return "'" + path.replace("'", "''") + "'"


def delete_commands(paths: list[str], shell: str = "auto") -> dict[str, str]:
    """Return {'posix': ..., 'powershell': ...} for one or many paths."""
    if not paths:
        return {"posix": "", "powershell": ""}
    posix = "rm -- " + " ".join(_posix_quote(p) for p in paths)
    ps = "Remove-Item -LiteralPath " + ", ".join(_powershell_quote(p) for p in paths) + " -Force"
    if shell == "posix":
        return {"posix": posix, "powershell": ""}
    if shell == "powershell":
        return {"posix": "", "powershell": ps}
    return {"posix": posix, "powershell": ps}


def preferred_shell() -> str:
    return "powershell" if os.name == "nt" else "posix"
