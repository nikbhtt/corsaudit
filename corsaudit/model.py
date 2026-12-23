from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITIES = ("info", "low", "medium", "high", "critical")


def sev_rank(s: str) -> int:
    return SEVERITIES.index(s)


@dataclass
class Observation:
    """One request with an Origin header and the CORS headers that came back."""
    url: str
    method: str  # GET or OPTIONS
    origin: str
    probe: str  # which test origin this was: trusted, arbitrary, null, suffix, ...
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased names
    request_method: str | None = None  # Access-Control-Request-Method on preflight

    def h(self, name: str) -> str | None:
        return self.headers.get(name.lower())


@dataclass
class Finding:
    rule: str
    severity: str
    target: str
    title: str
    evidence: str
    fix: str

    def to_dict(self) -> dict:
        return asdict(self)
