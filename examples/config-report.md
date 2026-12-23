# CORS audit

Findings: critical 2, high 1, medium 4

| Rule | Severity | Where | Issue | Evidence |
|---|---|---|---|---|
| CFG01 | critical | examples/api_fastapi_bad.py:6 | Wildcard origins with credentials: the library reflects ANY origin with cookies | starlette: origins=['*'], credentials=True |
| CFG01 | critical | examples/api_flask_bad.py:6 | Wildcard origins with credentials: the library reflects ANY origin with cookies | flask: origins=['*'], credentials=True |
| CFG05 | high | examples/api_fastapi_bad.py:15 | Origin regex accepts attacker-controlled origins | pattern 'https://.*example.com' (fullmatch) accepts: https://notexample.com, https://examplexcom, https://api.examplexcom |
| CFG03 | medium | examples/api_flask_bad.py:9 | 'null' origin allowed | origins=['https://partner\\.example\\.com', 'null'] |
| CFG05 | medium | examples/api_flask_bad.py:9 | Origin regex accepts attacker-controlled origins | pattern 'https://partner\\.example\\.com' (match) accepts: https://partner.example.com.attacker.invalid |
| CFG06 | medium | examples/api_fastapi_bad.py:6 | All methods allowed on a credentialed CORS policy | methods=['*'] |
| CFG06 | medium | examples/api_flask_bad.py:6 | All methods allowed on a credentialed CORS policy | methods=['*'] |

## Fixes

- **CFG01**: List the exact trusted origins. Both Starlette and flask-cors echo the caller's Origin in this setup instead of sending '*'.
- **CFG06**: List only the methods browsers need.
- **CFG05**: Escape dots, avoid leading '.*', anchor with ^ and $, or use an exact list.
- **CFG03**: Remove 'null'.
