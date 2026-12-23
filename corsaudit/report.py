from __future__ import annotations

import json

from .model import Finding, Observation, SEVERITIES, sev_rank


def summary(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}


def to_markdown(findings: list[Finding], observations: list[Observation] | None = None) -> str:
    s = summary(findings)
    lines = ["# CORS audit", "", "Findings: " + ", ".join(f"{k} {v}" for k, v in s.items() if v) if findings
             else "No findings.", ""]
    if findings:
        lines += ["| Rule | Severity | Where | Issue | Evidence |", "|---|---|---|---|---|"]
        for f in sorted(findings, key=lambda f: (-sev_rank(f.severity), f.rule, f.target)):
            ev = f.evidence.replace("|", "\\|")
            lines.append(f"| {f.rule} | {f.severity} | {f.target} | {f.title} | {ev} |")
        lines += ["", "## Fixes", ""]
        seen = set()
        for f in findings:
            if f.rule not in seen:
                seen.add(f.rule)
                lines.append(f"- **{f.rule}**: {f.fix}")
    if observations:
        lines += ["", "## Probe matrix", "", "| URL | Probe | Method | Status | Allow-Origin | Credentials |",
                  "|---|---|---|---:|---|---|"]
        for o in observations:
            lines.append(f"| {o.url} | {o.probe} | {o.method} | {o.status} | "
                         f"{o.h('access-control-allow-origin') or '-'} | "
                         f"{o.h('access-control-allow-credentials') or '-'} |")
    return "\n".join(lines) + "\n"


def to_json(findings: list[Finding], observations: list[Observation] | None = None) -> str:
    return json.dumps({
        "summary": summary(findings),
        "findings": [f.to_dict() for f in findings],
        "observations": [vars(o) for o in observations or []],
    }, indent=2) + "\n"


def load_observations(path: str) -> list[Observation]:
    raw = json.loads(open(path, encoding="utf-8").read())
    items = raw["observations"] if isinstance(raw, dict) else raw
    out = []
    for i in items:
        i = dict(i)
        i["headers"] = {k.lower(): v for k, v in i.get("headers", {}).items()}
        out.append(Observation(**i))
    return out
