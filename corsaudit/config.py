"""Static review of CORS settings in Python source (FastAPI/Starlette and flask-cors).

Reads source with ``ast`` only; nothing is imported or executed. Only literal
values are understood; settings built at runtime are reported as unknown and skipped.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from .model import Finding

_HOST = re.compile(r"[a-z0-9-]+(?:\\?\.[a-z0-9-]+)+", re.I)


def _lit(node):
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return _UNKNOWN


class _Unknown:
    def __repr__(self):
        return "<non-literal>"


_UNKNOWN = _Unknown()


def _name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def regex_bypasses(pattern: str, matcher: str) -> list[str]:
    """Attacker origins the regex accepts. matcher: 'fullmatch' (Starlette) or 'match' (flask-cors)."""
    try:
        rx = re.compile(pattern, re.I)
    except re.error:
        return []
    m = _HOST.search(pattern)
    host = m.group(0).replace("\\.", ".") if m else "example.com"
    labels = host.split(".")
    candidates = [
        "https://attacker.invalid",
        f"https://not{host}",
        f"https://{host}.attacker.invalid",
        f"https://api.{host}.attacker.invalid",
        # unescaped dot: example.com -> examplexcom
        "https://" + "x".join(labels) if len(labels) > 1 else "",
        "https://api." + "x".join(labels) if len(labels) > 1 else "",
        "null",
    ]
    fn = rx.fullmatch if matcher == "fullmatch" else rx.match
    return [c for c in candidates if c and fn(c)]


def _kw(call: ast.Call) -> dict:
    return {k.arg: _lit(k.value) for k in call.keywords if k.arg}


def _as_list(v):
    if isinstance(v, str):
        return [v]
    if isinstance(v, (list, tuple, set)):
        return [x for x in v if isinstance(x, str)]
    return None


def review_source(text: str, path: str) -> list[Finding]:
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as e:
        return [Finding("CFG00", "info", path, "Could not parse file", str(e), "Fix the syntax error.")]
    out: list[Finding] = []

    def add(rule, sev, node, title, ev, fix):
        out.append(Finding(rule, sev, f"{path}:{node.lineno}", title, ev, fix))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fname = _name(node.func)
        kind = None
        kw = _kw(node)
        if fname == "add_middleware" and node.args and _name(node.args[0]) == "CORSMiddleware":
            kind = "starlette"
        elif fname == "CORSMiddleware":
            kind = "starlette"
        elif fname in ("CORS", "cross_origin"):
            kind = "flask"
        if not kind:
            continue

        if kind == "starlette":
            origins = _as_list(kw.get("allow_origins", []))
            creds = kw.get("allow_credentials") is True
            regex = kw.get("allow_origin_regex")
            methods = _as_list(kw.get("allow_methods", ["GET"])) or []
            matcher = "fullmatch"
        else:
            raw = kw.get("origins", "*")
            res = kw.get("resources")
            if "origins" not in kw and isinstance(res, dict):
                # per-path options: {r"/api/*": {"origins": [...]}}
                vals = [v.get("origins", "*") for v in res.values() if isinstance(v, dict)]
                raw = [o for v in vals for o in (_as_list(v) or [])]
            origins = _as_list(raw)
            creds = kw.get("supports_credentials") is True
            regex = None
            methods = _as_list(kw.get("methods", ["*"])) or []
            matcher = "match"
            # flask-cors treats every origin string as a regex unless it is a plain literal
            if origins:
                for o in origins:
                    if re.search(r"[\\*+?\[\](){}|^$]", o) and o != "*":
                        regex = o
                        break

        if origins is None:
            continue  # dict resources or non-literal: not understood statically
        if "*" in origins and creds:
            add("CFG01", "critical", node,
                "Wildcard origins with credentials: the library reflects ANY origin with cookies",
                f"{kind}: origins={origins!r}, credentials=True",
                "List the exact trusted origins. Both Starlette and flask-cors echo the caller's "
                "Origin in this setup instead of sending '*'.")
        elif "*" in origins and fname != "cross_origin" and kind == "flask" and "origins" not in kw:
            add("CFG02", "low", node, "flask-cors default allows every origin",
                f"{fname}(...) without origins=", "Pass origins=[...] explicitly.")
        if "null" in origins:
            add("CFG03", "high" if creds else "medium", node, "'null' origin allowed",
                f"origins={origins!r}", "Remove 'null'.")
        for o in origins:
            if o.startswith("http://") and not re.match(r"http://(localhost|127\.0\.0\.1)(:\d+)?$", o):
                add("CFG04", "low", node, "Plain-http origin allowed", o, "Use https origins only.")
        if isinstance(regex, str):
            hits = regex_bypasses(regex, matcher)
            if hits:
                add("CFG05", "high" if creds else "medium", node,
                    "Origin regex accepts attacker-controlled origins",
                    f"pattern {regex!r} ({matcher}) accepts: {', '.join(hits)}",
                    "Escape dots, avoid leading '.*', anchor with ^ and $, or use an exact list.")
        if creds and ("*" in methods):
            add("CFG06", "medium", node, "All methods allowed on a credentialed CORS policy",
                f"methods={methods!r}", "List only the methods browsers need.")
    return out


def review_paths(paths: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for p in paths:
        pp = Path(p)
        files = sorted(pp.rglob("*.py")) if pp.is_dir() else [pp]
        for f in files:
            if any(part in {".venv", "venv", "site-packages", "node_modules", ".git"} for part in f.parts):
                continue
            out.extend(review_source(f.read_text(encoding="utf-8", errors="replace"), str(f)))
    return out
