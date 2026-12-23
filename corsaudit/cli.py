"""corsaudit: probe | replay | config."""
from __future__ import annotations

import argparse
import sys

from .analyze import analyze
from .config import review_paths
from .model import SEVERITIES, sev_rank
from .probe import probe
from .report import load_observations, to_json, to_markdown


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="corsaudit", description="Audit CORS on APIs you own.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("probe", help="send test origins to your own API endpoints")
    p.add_argument("urls", nargs="+")
    p.add_argument("--trusted", required=True, help="the origin that should be allowed, e.g. https://app.example.com")
    p.add_argument("--timeout", type=float, default=10.0)
    r = sub.add_parser("replay", help="analyze saved observations (JSON from a previous --json run)")
    r.add_argument("file")
    c = sub.add_parser("config", help="review CORS settings in Python source")
    c.add_argument("paths", nargs="+")
    for s in (p, r, c):
        s.add_argument("--md")
        s.add_argument("--json")
        s.add_argument("--fail-on", choices=list(SEVERITIES) + ["none"], default="high")
    a = ap.parse_args(argv)

    obs = None
    try:
        if a.cmd == "probe":
            obs = []
            for u in a.urls:
                obs += probe(u, a.trusted, a.timeout)
            findings = analyze(obs)
        elif a.cmd == "replay":
            obs = load_observations(a.file)
            findings = analyze(obs)
        else:
            findings = review_paths(a.paths)
    except (OSError, ValueError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    md = to_markdown(findings, obs)
    if a.md:
        open(a.md, "w", encoding="utf-8").write(md)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(to_json(findings, obs))
    if not a.md and not a.json:
        print(md)
    if a.fail_on != "none" and any(sev_rank(f.severity) >= sev_rank(a.fail_on) for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
