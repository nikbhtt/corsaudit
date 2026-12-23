"""Turn observations into findings."""
from __future__ import annotations

from .model import Finding, Observation

UNSAFE_METHODS = {"PUT", "PATCH", "DELETE"}
MAX_AGE_LIMIT = 86400

_FIX_ALLOWLIST = ("Compare the Origin header against an exact allow-list of full origins "
                  "(scheme://host[:port]); never use substring, prefix or suffix matching.")


def _allowed(o: Observation) -> bool:
    acao = o.h("access-control-allow-origin")
    return acao is not None and (acao == "*" or acao == o.origin)


def _creds(o: Observation) -> bool:
    return (o.h("access-control-allow-credentials") or "").strip().lower() == "true"


def _ev(o: Observation) -> str:
    keys = ["access-control-allow-origin", "access-control-allow-credentials",
            "access-control-allow-methods", "access-control-allow-headers"]
    shown = ", ".join(f"{k}: {o.h(k)}" for k in keys if o.h(k) is not None)
    return f"{o.method} Origin: {o.origin} -> {o.status}; {shown or 'no CORS headers'}"


def analyze(observations: list[Observation]) -> list[Finding]:
    found: dict[tuple[str, str], Finding] = {}

    def add(rule, sev, o, title, fix):
        key = (rule, o.url)
        if key not in found:
            found[key] = Finding(rule, sev, o.url, title, _ev(o), fix)

    by_url: dict[str, list[Observation]] = {}
    for o in observations:
        by_url.setdefault(o.url, []).append(o)

    for url, obs in by_url.items():
        for o in obs:
            acao = o.h("access-control-allow-origin")
            if acao == "*" and _creds(o):
                add("CORS01", "medium", o, "Wildcard origin sent together with credentials",
                    "Browsers refuse '*' with credentials, which usually means someone will 'fix' it "
                    "by reflecting the origin. Use an explicit allow-list.")
            if o.probe == "trusted" or not _allowed(o) or acao == "*":
                continue
            # an untrusted test origin was echoed back
            c = _creds(o)
            if o.probe == "arbitrary":
                add("CORS02" if c else "CORS03", "critical" if c else "medium", o,
                    "Any origin is reflected" + (" with credentials" if c else ""),
                    _FIX_ALLOWLIST)
            elif o.probe == "null":
                add("CORS04", "high" if c else "medium", o,
                    "The 'null' origin is allowed (sandboxed iframes and file:// pages can use it)",
                    "Remove 'null' from the allow-list.")
            elif o.probe == "suffix":
                add("CORS05", "high" if c else "medium", o,
                    "Origin check matches on suffix: a look-alike domain is accepted", _FIX_ALLOWLIST)
            elif o.probe == "prefix":
                add("CORS06", "high" if c else "medium", o,
                    "Origin check matches on prefix: trusted.host.attacker domains are accepted",
                    _FIX_ALLOWLIST + " Anchor any regex with ^ and $ and escape dots.")
            elif o.probe == "http-downgrade":
                add("CORS07", "medium" if c else "low", o,
                    "Plain-http version of the trusted origin is accepted",
                    "Allow only https origins; a network attacker can inject script into an http page.")
            elif o.probe == "subdomain":
                add("CORS08", "low", o,
                    "Any subdomain of the trusted host is accepted",
                    "List the subdomains that need access; one vulnerable subdomain otherwise "
                    "exposes this API.")

        dynamic = any(_allowed(o) and o.h("access-control-allow-origin") not in (None, "*")
                      for o in obs)
        if dynamic:
            for o in obs:
                if o.method == "GET" and _allowed(o) and "origin" not in (o.h("vary") or "").lower():
                    add("CORS09", "medium", o,
                        "Origin-dependent response without 'Vary: Origin'",
                        "Send 'Vary: Origin' whenever Access-Control-Allow-Origin depends on the "
                        "request, or shared caches can serve one origin's CORS headers to another.")
                    break

        for o in obs:
            if o.method != "OPTIONS" or not _allowed(o) or o.probe == "trusted":
                continue
            methods = {m.strip().upper() for m in (o.h("access-control-allow-methods") or "").split(",")
                       if m.strip()}
            if "*" in methods or methods & UNSAFE_METHODS:
                add("CORS10", "high" if _creds(o) else "medium", o,
                    "State-changing methods allowed for an untrusted origin",
                    "Allow PUT/PATCH/DELETE only for trusted origins that need them.")
            hdrs = (o.h("access-control-allow-headers") or "").lower()
            if "*" in hdrs or "authorization" in hdrs:
                add("CORS11", "medium" if _creds(o) else "low", o,
                    "Authorization header (or '*') allowed for an untrusted origin",
                    "Restrict Access-Control-Allow-Headers to what trusted clients send.")
            if (o.h("access-control-allow-private-network") or "").lower() == "true":
                add("CORS12", "high", o,
                    "Private Network Access granted to an untrusted origin",
                    "Only answer Access-Control-Allow-Private-Network: true for trusted origins; "
                    "otherwise public sites can reach this internal service from a browser.")
        for o in obs:
            ma = o.h("access-control-max-age")
            if ma and ma.strip().lstrip("-").isdigit() and int(ma) > MAX_AGE_LIMIT:
                add("CORS13", "low", o, f"Preflight cached for {ma}s (over a day)",
                    "Keep Access-Control-Max-Age at or below 86400 so policy fixes take effect.")
                break

    return sorted(found.values(), key=lambda f: (f.target, f.rule))
