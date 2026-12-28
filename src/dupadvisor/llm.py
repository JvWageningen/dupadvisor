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
import socket
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass

from dupadvisor.classify import Candidate

SYSTEM_PROMPT = (
    "You advise on deleting files to save disk space. You NEVER delete "
    "anything yourself and you do not see file contents. Base your advice "
    "only on the metadata given. First evaluate each file factor by factor, "
    "then decide. Prefer keeping unique documents, code and photos; "
    "deleting exact duplicate extras, temp/cache files and old "
    "re-downloadable media is usually safe. Template/session copies "
    "(identical bytes in another project instance) may break that project "
    "when deleted, so prefer review for them. Reply with ONLY a JSON array: "
    '[{"path": str, "action": "delete"|"keep"|"review", "reason": str, '
    '"confidence": 0.0-1.0, "factors": {"regenerable": bool, '
    '"user_content": bool, "only_copy": bool, "superseded": bool, '
    '"template_copy": bool}}]. One item per input file, using its exact path.'
)
_FACTOR_KEYS = ("regenerable", "user_content", "only_copy", "superseded", "template_copy")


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
    factors: dict | None = None
    template: bool = False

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
                None,
                cand.template,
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
        raw_factors = item.get("factors")
        factors = None
        if isinstance(raw_factors, dict):
            factors = {
                key: bool(raw_factors[key])
                for key in _FACTOR_KEYS
                if key in raw_factors and isinstance(raw_factors[key], bool)
            }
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
                factors,
                cand.template,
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


def _get_json(url: str, timeout: float) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        data = json.load(resp)
    return data if isinstance(data, dict) else {}


def discover_models(base_url: str, timeout: float = 3.0, get=None) -> list[dict]:
    """List models from an OpenAI-compatible ``/v1/models`` (llama-swap etc.).

    Falls back to Ollama's ``/api/tags``. Returns dicts with ``id``, plus
    ``loaded`` / ``context_length`` when the server reports them.
    """
    get = get or _get_json
    base = base_url.rstrip("/")
    try:
        data = get(base + "/v1/models", timeout)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        data = {}
    entries = data.get("data") if isinstance(data, dict) else None
    if isinstance(entries, list) and entries:
        models = []
        for item in entries:
            if not isinstance(item, dict) or not item.get("id"):
                continue
            status = item.get("status")
            models.append(
                {
                    "id": item["id"],
                    "loaded": status.get("value") == "loaded" if isinstance(status, dict) else None,
                    "context_length": item.get("context_length") or item.get("context_window"),
                }
            )
        return models
    try:
        tags = get(base + "/api/tags", timeout)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        return []
    return [
        {"id": m["name"], "loaded": None, "context_length": None}
        for m in tags.get("models", [])
        if isinstance(m, dict) and m.get("name")
    ]


def _local_ips() -> list[str]:
    """All non-loopback IPv4 addresses (UDP route, hostname, `ip` on Linux)."""
    ips: list[str] = []

    def add(ip: str) -> None:
        if ip and not ip.startswith("127.") and ip not in ips:
            ips.append(ip)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            add(sock.getsockname()[0])
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            add(info[4][0])
    except OSError:
        pass
    try:  # Linux: covers Docker bridge IPs (e.g. 172.17.0.1)
        import re
        import subprocess

        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=3
        )
        for ip in re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", out.stdout):
            add(ip)
    except (OSError, subprocess.SubprocessError):
        pass
    return ips


def candidate_base_urls() -> list[str]:
    urls = []
    if os.environ.get("DUPADVISOR_LLM_BASE_URL"):
        urls.append(os.environ["DUPADVISOR_LLM_BASE_URL"])
    urls.extend(f"http://{ip}:9090" for ip in _local_ips())  # llama-swap may bind a bridge IP
    urls.extend(f"http://127.0.0.1:{port}" for port in (9090, 5805, 8080, 11434, 1234, 8000))
    seen: set[str] = set()
    return [u for u in urls if not (u in seen or seen.add(u))]


def choose_default(models: list[dict]) -> str | None:
    """Default model: Glimmer first (loads on demand), then loaded, then largest context."""
    if not models:
        return None

    def rank(m: dict) -> tuple:
        return (
            0 if "glimmer" in m["id"].lower() else 1,
            0 if m.get("loaded") else 1,
            -(m.get("context_length") or 0),
        )

    return sorted(models, key=rank)[0]["id"]


def discover_local(timeout: float = 3.0, get=None) -> dict:
    """Probe candidate endpoints in parallel; return the first (by priority)
    that lists models, with its default model chosen."""
    results: dict[str, list[dict]] = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(discover_models, url, timeout, get): url for url in candidate_base_urls()
        }
        for future, url in futures.items():
            try:
                found = future.result()
            except Exception:
                found = []
            if found:
                results[url] = found

    def named(url: str) -> bool:
        # Prefer servers with human model ids (llama-swap) over a bare
        # llama-server, whose only id is a filesystem path.
        return any("/" not in m["id"] for m in results.get(url, []))

    for want_named in (True, False):
        for url in candidate_base_urls():
            if results.get(url) and named(url) == want_named:
                return {
                    "base_url": url,
                    "models": results[url],
                    "default": choose_default(results[url]),
                }
    return {"base_url": None, "models": [], "default": None}


def ask_llm(
    candidates: list[Candidate],
    *,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    timeout: float = 120.0,
    batch_size: int = 25,
    workers: int = 4,
    only_ambiguous: bool = True,
    on_progress=None,
    transport=None,
) -> tuple[list[Advice], str | None]:
    """Return (advice, error).

    Only ambiguous candidates (non-low risk) go to the LLM by default:
    duplicate extras are hash-proven identical and low-risk uniques are
    regenerable, so algorithmic advice is already certain for them.
    Batches run concurrently; a failed batch falls back to algorithmic
    advice for its items instead of discarding all LLM results.
    ``on_progress(done_batches, total_batches)`` fires as batches finish.
    """
    api_key = api_key if api_key is not None else os.environ.get("DUPADVISOR_LLM_API_KEY", "")
    if not base_url:
        base_url = os.environ.get("DUPADVISOR_LLM_BASE_URL", "")
    if not model:
        model = os.environ.get("DUPADVISOR_LLM_MODEL", "")
    if not base_url or not model:
        found = discover_local()
        if found["default"]:
            base_url = base_url or found["base_url"]
            model = model or found["default"]
    if not model or not base_url:
        return algorithmic_advice(candidates), "No local LLM model detected."
    transport = transport or _default_transport
    by_path = {c.path: c for c in candidates}
    targets = [c for c in candidates if not only_ambiguous or c.risk != "low"]
    if not targets:
        return algorithmic_advice(candidates), None
    batches = [targets[i : i + batch_size] for i in range(0, len(targets), batch_size)]

    def ask_batch(batch: list[Candidate]) -> list[Advice]:
        payload = {
            "model": model,
            "temperature": 0,
            # Advice is short JSON; heavy reasoning only burns time/tokens.
            "reasoning_effort": "low",
            "max_tokens": min(16384, 512 + 256 * len(batch)),
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {
                    "role": "user",
                    "content": json.dumps(
                        [
                            {
                                "path": c.path,
                                "size_bytes": c.size,
                                "ext": c.ext,
                                "age_days": round(c.age_days, 1),
                                "kind": c.kind,
                                "risk": c.risk,
                                "keeper": c.keeper,
                                "template_copy": c.template,
                                "algorithmic_reason": c.reason,
                            }
                            for c in batch
                        ]
                    ),
                },
            ],
        }
        resp = transport(payload, base_url, api_key, timeout)
        return _validate(json.loads(resp["choices"][0]["message"]["content"]), batch, by_path)

    collected: list[Advice] = []
    failed = 0
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(ask_batch, batch): batch for batch in batches}
        for future in as_completed(futures):
            done += 1
            try:
                collected.extend(future.result())
            except Exception:  # this batch only; others keep their LLM advice
                failed += 1
            if on_progress:
                on_progress(done, len(batches))
    if failed == len(batches):
        return algorithmic_advice(candidates), "LLM unavailable, using algorithmic advice."
    # Anything the model skipped (or a failed batch) keeps algorithmic advice.
    advised = {a.path for a in collected}
    collected.extend(a for a in algorithmic_advice(candidates) if a.path not in advised)
    error = f"{failed}/{len(batches)} LLM batch(es) failed; algorithmic fallback for those."
    return collected, error if failed else None
