from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from typing import Iterable, List

from .core import Scrubber

TEXT_LIMIT = 50 * 1024 * 1024


def _files(paths: Iterable[str]) -> Iterable[str]:
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d not in {".git", "node_modules", ".venv", "__pycache__"}]
                for n in sorted(names):
                    yield os.path.join(root, n)
        else:
            yield p


def _read(path: str):
    try:
        if os.path.getsize(path) > TEXT_LIMIT:
            return None
        with open(path, "rb") as f:
            raw = f.read()
        if b"\x00" in raw[:4096]:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None


def cmd_scan(args) -> int:
    sc = Scrubber()
    total, per_kind, rows = 0, Counter(), []
    for path in _files(args.paths):
        text = _read(path)
        if text is None:
            continue
        for h in sc.find(text):
            line = text.count("\n", 0, h.start) + 1
            total += 1
            per_kind[h.kind] += 1
            rows.append({"file": path, "line": line, "kind": h.kind, "fingerprint": h.fingerprint})
    if args.json:
        print(json.dumps({"total": total, "by_kind": dict(per_kind), "hits": rows}, indent=2))
    else:
        for r in rows:
            print(f"{r['file']}:{r['line']}: {r['kind']} [{r['fingerprint']}]")
        print(f"{total} credential(s) found" + (": " + ", ".join(f"{k}={v}" for k, v in sorted(per_kind.items())) if total else ""))
    return 1 if total else 0


def cmd_redact(args) -> int:
    sc = Scrubber(fingerprint=not args.no_fingerprint)
    text = _read(args.input) if args.input != "-" else sys.stdin.read()
    if text is None:
        print("cannot read input", file=sys.stderr)
        return 2
    out, hits = sc.scrub_text(text)
    if args.output and args.output != "-":
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(out)
    else:
        sys.stdout.write(out)
    print(f"redacted {len(hits)} credential(s)", file=sys.stderr)
    return 0


def main(argv: List[str] = None) -> int:
    ap = argparse.ArgumentParser(prog="keyscrub", description="Find and redact API keys in LLM traces, logs and exports.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="report credentials in files or folders (never prints the key); exit 1 if any")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)
    r = sub.add_parser("redact", help="write a redacted copy of a file (or - for stdin)")
    r.add_argument("input")
    r.add_argument("-o", "--output")
    r.add_argument("--no-fingerprint", action="store_true")
    r.set_defaults(fn=cmd_redact)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
