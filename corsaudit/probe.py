"""Build test origins and send probes to an API you own.

Only point this at systems you are allowed to test. It sends a handful of GET
and OPTIONS requests per URL and never sends credentials.
"""
from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .model import Observation

ATTACKER = "attacker.invalid"


def test_origins(trusted: str) -> list[tuple[str, str]]:
    """Origins that a correct allow-list must reject, plus the trusted one."""
    parts = urlsplit(trusted)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"trusted origin must look like https://app.example.com, got {trusted!r}")
    host = parts.netloc
    bare = parts.hostname
    out = [
        ("trusted", f"{parts.scheme}://{host}"),
        ("arbitrary", f"https://{ATTACKER}"),
        ("null", "null"),
        ("suffix", f"{parts.scheme}://not{bare}"),  # endswith(example.com) check
        ("prefix", f"{parts.scheme}://{bare}.{ATTACKER}"),  # startswith check
        ("subdomain", f"{parts.scheme}://zz-probe.{bare}"),
    ]
    if parts.scheme == "https":
        out.append(("http-downgrade", f"http://{host}"))
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # report the redirect itself, don't follow
        return None


def _send(url: str, method: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str]]:
    req = urllib.request.Request(url, method=method, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}


def probe(url: str, trusted: str, timeout: float = 10.0,
          preflight_method: str = "DELETE",
          preflight_headers: str = "authorization, content-type") -> list[Observation]:
    obs: list[Observation] = []
    for name, origin in test_origins(trusted):
        status, hdrs = _send(url, "GET", {"Origin": origin, "User-Agent": "corsaudit"}, timeout)
        obs.append(Observation(url, "GET", origin, name, status, hdrs))
        status, hdrs = _send(url, "OPTIONS", {
            "Origin": origin,
            "Access-Control-Request-Method": preflight_method,
            "Access-Control-Request-Headers": preflight_headers,
            "Access-Control-Request-Private-Network": "true",
            "User-Agent": "corsaudit",
        }, timeout)
        obs.append(Observation(url, "OPTIONS", origin, name, status, hdrs, preflight_method))
    return obs
