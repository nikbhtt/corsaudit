# corsaudit

[![CI](https://github.com/nikbhtt/corsaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/nikbhtt/corsaudit/actions/workflows/ci.yml)

Find CORS misconfigurations in **your own** APIs before someone else does. corsaudit checks two ways:

1. **`probe`** sends GET and preflight (OPTIONS) requests with a set of crafted `Origin` headers and records which ones your API accepts.
2. **`config`** reads FastAPI/Starlette `CORSMiddleware` and flask-cors settings straight from Python source with `ast`. Nothing is imported or run.

Both produce a Markdown or JSON report, and both have a `--fail-on` gate for CI.

## Why

A broken CORS policy lets any website make your users' browsers call your API with their cookies and read the response. The usual mistakes:

- reflecting whatever `Origin` arrives;
- checking `endswith("example.com")`, which also accepts `notexample.com`;
- an unescaped or unanchored regex;
- allowing `null`.

Two library defaults are easy to miss. I checked both locally against the current releases:

- **Starlette / FastAPI:** `allow_origins=["*"]` with `allow_credentials=True` does not send `*`. It echoes the caller's Origin together with `Access-Control-Allow-Credentials: true`. `test_real_starlette_wildcard_with_credentials_reflects` checks this against Starlette itself.
- **flask-cors:** `CORS(app, supports_credentials=True)` with the default origins also reflects any Origin. Its origin regexes are matched with `re.match`, which is anchored at the start only. So `https://partner\.example\.com` also accepts `https://partner.example.com.attacker.invalid`.

## Install

```bash
pip install -e .          # no runtime dependencies
pip install -e ".[dev]"   # pytest, starlette and httpx for the test suite
```

## Probe a running API

```bash
corsaudit probe https://api.example.com/v1/me --trusted https://app.example.com --md report.md
```

For each URL, it tries these origins:

| Probe | Origin sent | A correct API should |
|---|---|---|
| trusted | `https://app.example.com` | allow |
| arbitrary | `https://attacker.invalid` | reject |
| null | `null` | reject |
| suffix | `https://notapp.example.com` | reject |
| prefix | `https://app.example.com.attacker.invalid` | reject |
| subdomain | `https://zz-probe.app.example.com` | usually reject |
| http-downgrade | `http://app.example.com` | reject |

The preflight asks for `DELETE` with the `authorization` header and Private Network Access. corsaudit never sends cookies or tokens, and it doesn't follow redirects. **Only probe systems you own or are allowed to test.**

`--json run.json` saves every request and response, so you can analyse the run again later with `corsaudit replay run.json`.

### Probe rules

| Rule | Severity | What it means |
|---|---|---|
| CORS01 | medium | `*` sent together with credentials. Browsers reject it, and the usual "fix" is reflection. |
| CORS02 / CORS03 | critical / medium | Any origin is reflected, with credentials (critical) or without (medium). |
| CORS04 | high / medium | The `null` origin is allowed. Sandboxed iframes and `file://` pages can send it. |
| CORS05 | high / medium | Suffix match: look-alike domains are accepted. |
| CORS06 | high / medium | Prefix match: `trusted.host.attacker` domains are accepted. |
| CORS07 | medium / low | The plain-http version of the trusted origin is accepted. |
| CORS08 | low | Any subdomain is accepted. |
| CORS09 | medium | The origin-dependent response has no `Vary: Origin`, a cache-poisoning risk. |
| CORS10 | high / medium | PUT, PATCH or DELETE (or `*`) is allowed for an untrusted origin. |
| CORS11 | medium / low | `Authorization` (or `*`) is an allowed header for an untrusted origin. |
| CORS12 | high | Private Network Access is granted to an untrusted origin. |
| CORS13 | low | The preflight cache (`Access-Control-Max-Age`) is longer than a day. |

Where two severities are given, the higher one applies when credentials are allowed.

## Review config in source

```bash
corsaudit config src/ --fail-on high
```

| Rule | Severity | What it means |
|---|---|---|
| CFG01 | critical | Wildcard origins with credentials. Both libraries then reflect every origin. |
| CFG02 | low | flask-cors `CORS(app)` without `origins=` allows every origin. |
| CFG03 | high / medium | `null` is in the allowed origins. |
| CFG04 | low | A plain-http origin other than localhost is allowed. |
| CFG05 | high / medium | The origin regex accepts attacker origins. corsaudit checks with each library's own matcher: `fullmatch` for Starlette, `re.match` for flask-cors. |
| CFG06 | medium | All methods are allowed on a credentialed policy. flask-cors allows them all by default. |

Only literal values are understood. If origins come from a variable or the environment, the check is skipped rather than guessed. Probe the running service to cover those.

## Examples

- [examples/config-report.md](examples/config-report.md) is `corsaudit config examples`, run on the deliberately bad [FastAPI](examples/api_fastapi_bad.py) and [flask](examples/api_flask_bad.py) files. [api_good.py](examples/api_good.py) produces no findings.
- [examples/probe-report.md](examples/probe-report.md) is the replay of [probe-sample.json](examples/probe-sample.json). That sample was recorded against a local demo server that checks `origin.endswith("example.com")`. corsaudit found the suffix bypass, DELETE allowed for the look-alike origin, the http downgrade, the missing `Vary` and the open subdomains.

## Exit codes

- `0`: no finding at or above `--fail-on` (default `high`). Use `--fail-on none` to only report.
- `1`: the gate failed.
- `2`: input error.

## Tests

```bash
pytest -q
```

The tests cover:
- test origin generation;
- every probe rule on recorded observations;
- live probes against three local servers (reflecting, suffix-matching and strict). The strict one must come back clean;
- a real Starlette app with the risky setting;
- regex matching semantics per library;
- config review on the example files and edge cases;
- the CLI and its exit codes.

MIT licensed.
