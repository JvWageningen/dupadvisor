"""Local-LLM advice. Advisory only: the model never deletes anything.

The server sends metadata only (path, size, age, extension, algorithmic
kind/risk, keeper) -- never file contents. Every response is validated
against the scan: unknown paths are dropped, keepers can never be advised
for deletion, and an LLM ``delete`` on a high-risk unique file is downgraded
to ``review``. Risk and kind always come from the algorithmic classifier.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass

from dupadvisor.classify import Candidate

SYSTEM_PROMPT = (
    "You advise on deleting files to save disk space. You NEVER delete "
    "anything yourself and you do not see file contents. Base your advice "
    "only on the metadata given. Prefer keeping unique documents, code and "
    "photos; deleting exact duplicate extras, temp/cache files and old "
    "re-downloadable media is usually safe. Reply with ONLY a JSON array: "
    '[{"path": str, "action": "delete"|"keep"|"review", "reason": str, '
    '"confidence": 0.0-1.0}]. One item per input file, using its exact path.'
)


@dataclass(frozen=True)
class Advice:
    path: str
    action: str  # "delete" | "keep" | "review"
    reason: str
    confidence: float
    kind: str
    risk: str
    size: int
    source: str  # "llm" | "algorithmic"
    keeper: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def algorithmic_advice(candidates: list[Candidate]) -> list[Advice]:
    """Deterministic fallback advice from the classifier alone."""
    out: list[Advice] = []
    for cand in candidates:
        if cand.kind == "duplicate" or cand.risk == "low":
            action = "delete"
        elif cand.risk == "medium":
            action = "review"
        else:
            action = "keep"
        out.append(
            Advice(
                cand.path,
                action,
                cand.reason,
                0.9 if action == "delete" else 0.7,
                cand.kind,
                cand.risk,
                cand.size,
                "algorithmic",
                cand.keeper,
            )
        )
    return out


def _validate(
    raw: object,
    _candidates: list[Candidate],
    by_path: dict[str, Candidate],
) -> list[Advice]:
    if not isinstance(raw, list):
        return []
    out: list[Advice] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        path = item.get("path")
        if not isinstance(path, str) or path not in by_path or path in seen:
            continue
        seen.add(path)
        cand = by_path[path]
        action = item.get("action")
        if action not in ("delete", "keep", "review"):
            action = "review"
        # Safety caps: the LLM cannot override algorithmic facts.
        if action == "delete" and cand.kind == "unique" and cand.risk == "high":
            action = "review"
        if action == "delete" and cand.keeper and path == cand.keeper:
            action = "review"
        try:
            confidence = min(1.0, max(0.0, float(item.get("confidence", 0.5))))
        except (TypeError, ValueError):
            confidence = 0.5
        reason = str(item.get("reason", ""))[:500]
        out.append(
            Advice(
                path,
                action,
                reason,
                confidence,
                cand.kind,
                cand.risk,
                cand.size,
                "llm",
                cand.keeper,
            )
        )
    return out


def _default_transport(payload: dict, base_url: str, api_key: str, timeout: float) -> dict:
    req = urllib.request.Request(
        base_url.rstrip("/") + "/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            **({"Authorization": f"Bearer {api_key}"} if api_key else {}),
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def ask_llm(
    candidates: list[Candidate],
    *,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    timeout: float = 120.0,
    batch_size: int = 25,
    transport=None,
) -> tuple[list[Advice], str | None]:
    """Return (advice, error). On any failure, returns algorithmic advice + error."""
    base_url = base_url or os.environ.get("DUPADVISOR_LLM_BASE_URL", "http://127.0.0.1:8080")
    model = model or os.environ.get("DUPADVISOR_LLM_MODEL", "")
    api_key = api_key if api_key is not None else os.environ.get("DUPADVISOR_LLM_API_KEY", "")
    if not model:
        return algorithmic_advice(candidates), "No LLM model configured (DUPADVISOR_LLM_MODEL)."
    transport = transport or _default_transport
    by_path = {c.path: c for c in candidates}
    collected: list[Advice] = []
    try:
        for start in range(0, len(candidates), batch_size):
            batch = candidates[start : start + batch_size]
            user = json.dumps(
                [
                    {
                        "path": c.path,
                        "size_bytes": c.size,
                        "ext": c.ext,
                        "age_days": round(c.age_days, 1),
                        "kind": c.kind,
                        "risk": c.risk,
                        "keeper": c.keeper,
                        "algorithmic_reason": c.reason,
                    }
                    for c in batch
                ]
            )
            payload = {
                "model": model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user},
                ],
            }
            resp = transport(payload, base_url, api_key, timeout)
            content = resp["choices"][0]["message"]["content"]
            collected.extend(_validate(json.loads(content), batch, by_path))
    except (
        urllib.error.URLError,
        KeyError,
        IndexError,
        json.JSONDecodeError,
        ValueError,
        TimeoutError,
        OSError,
    ) as exc:
        return algorithmic_advice(candidates), f"LLM unavailable, using algorithmic advice: {exc}"
    # Anything the model skipped keeps algorithmic advice rather than vanishing.
    advised = {a.path for a in collected}
    collected.extend(a for a in algorithmic_advice(candidates) if a.path not in advised)
    return collected, None
