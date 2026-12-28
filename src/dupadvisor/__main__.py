"""CLI: serve the web app, or run scan / duplicates / advice offline."""

from __future__ import annotations

import argparse
import json
import sys

from dupadvisor.classify import build_candidates
from dupadvisor.integrity import annotate_integrity
from dupadvisor.llm import algorithmic_advice, ask_llm
from dupadvisor.scanner import find_duplicates, walk_files


def _emit(payload) -> None:
    sys.stdout.write(json.dumps(payload, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dupadvisor")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    for name in ("scan", "duplicates", "advise"):
        p = sub.add_parser(name)
        p.add_argument("roots", nargs="+")
        p.add_argument("--workers", type=int, default=8)
        p.add_argument("--min-age-days", type=float, default=0.0)
        if name == "advise":
            p.add_argument("--no-llm", action="store_true")
            p.add_argument("--model", default=None)
            p.add_argument("--base-url", default=None)
    args = parser.parse_args(argv)

    if args.command == "serve":
        from dupadvisor.server import AppState, make_server

        server = make_server(args.host, args.port, AppState())
        sys.stdout.write(
            f"dupadvisor on http://{args.host}:{server.server_address[1]} (Ctrl+C to stop)\n"
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            server.shutdown()
        return 0

    entries = walk_files(args.roots)
    groups = find_duplicates(entries, workers=args.workers)
    annotate_integrity(groups)
    if args.command == "scan":
        _emit(
            {
                "file_count": len(entries),
                "total_bytes": sum(e.size for e in entries),
                "files": [e.to_dict() for e in entries],
            }
        )
    elif args.command == "duplicates":
        _emit(
            {
                "groups": [g.to_dict() for g in groups],
                "reclaimable": sum(g.reclaimable for g in groups),
            }
        )
    else:
        candidates = build_candidates(entries, groups, args.min_age_days)
        advice, error = (
            (algorithmic_advice(candidates), None)
            if args.no_llm
            else ask_llm(candidates, model=args.model, base_url=args.base_url)
        )
        _emit({"advice": [a.to_dict() for a in advice], "error": error})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
