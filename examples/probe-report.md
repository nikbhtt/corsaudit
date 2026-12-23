# CORS audit

Findings: high 2, medium 3, low 1

| Rule | Severity | Where | Issue | Evidence |
|---|---|---|---|---|
| CORS05 | high | http://127.0.0.1:8080/api | Origin check matches on suffix: a look-alike domain is accepted | GET Origin: https://notapp.example.com -> 200; access-control-allow-origin: https://notapp.example.com, access-control-allow-credentials: true |
| CORS10 | high | http://127.0.0.1:8080/api | State-changing methods allowed for an untrusted origin | OPTIONS Origin: https://notapp.example.com -> 204; access-control-allow-origin: https://notapp.example.com, access-control-allow-credentials: true, access-control-allow-methods: GET, POST, DELETE, access-control-allow-headers: authorization, content-type |
| CORS07 | medium | http://127.0.0.1:8080/api | Plain-http version of the trusted origin is accepted | GET Origin: http://app.example.com -> 200; access-control-allow-origin: http://app.example.com, access-control-allow-credentials: true |
| CORS09 | medium | http://127.0.0.1:8080/api | Origin-dependent response without 'Vary: Origin' | GET Origin: https://app.example.com -> 200; access-control-allow-origin: https://app.example.com, access-control-allow-credentials: true |
| CORS11 | medium | http://127.0.0.1:8080/api | Authorization header (or '*') allowed for an untrusted origin | OPTIONS Origin: https://notapp.example.com -> 204; access-control-allow-origin: https://notapp.example.com, access-control-allow-credentials: true, access-control-allow-methods: GET, POST, DELETE, access-control-allow-headers: authorization, content-type |
| CORS08 | low | http://127.0.0.1:8080/api | Any subdomain of the trusted host is accepted | GET Origin: https://zz-probe.app.example.com -> 200; access-control-allow-origin: https://zz-probe.app.example.com, access-control-allow-credentials: true |

## Fixes

- **CORS05**: Compare the Origin header against an exact allow-list of full origins (scheme://host[:port]); never use substring, prefix or suffix matching.
- **CORS07**: Allow only https origins; a network attacker can inject script into an http page.
- **CORS08**: List the subdomains that need access; one vulnerable subdomain otherwise exposes this API.
- **CORS09**: Send 'Vary: Origin' whenever Access-Control-Allow-Origin depends on the request, or shared caches can serve one origin's CORS headers to another.
- **CORS10**: Allow PUT/PATCH/DELETE only for trusted origins that need them.
- **CORS11**: Restrict Access-Control-Allow-Headers to what trusted clients send.

## Probe matrix

| URL | Probe | Method | Status | Allow-Origin | Credentials |
|---|---|---|---:|---|---|
| http://127.0.0.1:8080/api | trusted | GET | 200 | https://app.example.com | true |
| http://127.0.0.1:8080/api | trusted | OPTIONS | 204 | https://app.example.com | true |
| http://127.0.0.1:8080/api | arbitrary | GET | 200 | - | - |
| http://127.0.0.1:8080/api | arbitrary | OPTIONS | 204 | - | - |
| http://127.0.0.1:8080/api | null | GET | 200 | - | - |
| http://127.0.0.1:8080/api | null | OPTIONS | 204 | - | - |
| http://127.0.0.1:8080/api | suffix | GET | 200 | https://notapp.example.com | true |
| http://127.0.0.1:8080/api | suffix | OPTIONS | 204 | https://notapp.example.com | true |
| http://127.0.0.1:8080/api | prefix | GET | 200 | - | - |
| http://127.0.0.1:8080/api | prefix | OPTIONS | 204 | - | - |
| http://127.0.0.1:8080/api | subdomain | GET | 200 | https://zz-probe.app.example.com | true |
| http://127.0.0.1:8080/api | subdomain | OPTIONS | 204 | https://zz-probe.app.example.com | true |
| http://127.0.0.1:8080/api | http-downgrade | GET | 200 | http://app.example.com | true |
| http://127.0.0.1:8080/api | http-downgrade | OPTIONS | 204 | http://app.example.com | true |
