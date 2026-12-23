import json
from pathlib import Path

import pytest

from corsaudit.analyze import analyze
from corsaudit.cli import main
from corsaudit.config import regex_bypasses, review_source
from corsaudit.model import Observation
from corsaudit.probe import probe, test_origins as make_origins

from servers import TRUSTED, Server

EX = Path(__file__).parent.parent / "examples"
U = "https://api.example.com/v1/me"


def ob(probe_name, origin, method="GET", **hdrs):
    return Observation(U, method, origin, probe_name, 200,
                       {k.replace("_", "-").lower(): v for k, v in hdrs.items()})


def rules(findings):
    return {f.rule: f.severity for f in findings}


def test_test_origins_cover_bypass_shapes():
    o = dict(make_origins("https://app.example.com"))
    assert o["trusted"] == "https://app.example.com"
    assert o["suffix"] == "https://notapp.example.com"
    assert o["prefix"] == "https://app.example.com.attacker.invalid"
    assert o["http-downgrade"] == "http://app.example.com"
    assert "http-downgrade" not in dict(make_origins("http://localhost:3000"))
    with pytest.raises(ValueError):
        make_origins("app.example.com")


def test_trusted_only_is_clean_and_reflection_is_critical():
    ok = [ob("trusted", TRUSTED, access_control_allow_origin=TRUSTED,
             access_control_allow_credentials="true", vary="Origin")]
    assert analyze(ok) == []
    bad = ok + [ob("arbitrary", "https://attacker.invalid",
                   access_control_allow_origin="https://attacker.invalid",
                   access_control_allow_credentials="true", vary="Origin")]
    assert rules(analyze(bad)) == {"CORS02": "critical"}
    no_creds = [ob("arbitrary", "https://attacker.invalid",
                   access_control_allow_origin="https://attacker.invalid", vary="Origin")]
    assert rules(analyze(no_creds)) == {"CORS03": "medium"}


def test_null_suffix_prefix_downgrade_and_wildcard_creds():
    c = {"access_control_allow_credentials": "true", "vary": "Origin"}
    obs = [
        ob("null", "null", access_control_allow_origin="null", **c),
        ob("suffix", "https://notapp.example.com", access_control_allow_origin="https://notapp.example.com", **c),
        ob("prefix", "https://app.example.com.attacker.invalid",
           access_control_allow_origin="https://app.example.com.attacker.invalid", **c),
        ob("http-downgrade", "http://app.example.com", access_control_allow_origin="http://app.example.com", **c),
        ob("arbitrary", "https://attacker.invalid", access_control_allow_origin="*", **c),
    ]
    assert rules(analyze(obs)) == {"CORS01": "medium", "CORS04": "high", "CORS05": "high",
                                   "CORS06": "high", "CORS07": "medium"}


def test_missing_vary_on_dynamic_origin():
    obs = [ob("trusted", TRUSTED, access_control_allow_origin=TRUSTED)]
    assert "CORS09" in rules(analyze(obs))
    static = [ob("trusted", TRUSTED, access_control_allow_origin="*")]
    assert "CORS09" not in rules(analyze(static))  # '*' does not vary


def test_preflight_methods_headers_private_network_and_max_age():
    pre = ob("arbitrary", "https://attacker.invalid", "OPTIONS",
             access_control_allow_origin="*", access_control_allow_methods="GET, DELETE",
             access_control_allow_headers="Authorization",
             access_control_allow_private_network="true", access_control_max_age="604800")
    r = rules(analyze([pre]))
    assert r["CORS10"] == "medium" and r["CORS11"] == "low"
    assert r["CORS12"] == "high" and r["CORS13"] == "low"
    trusted_pre = ob("trusted", TRUSTED, "OPTIONS", access_control_allow_origin=TRUSTED,
                     access_control_allow_methods="DELETE", vary="Origin")
    assert analyze([trusted_pre]) == []


def test_regex_semantics_differ_between_libraries():
    loose = r"https://.*example\.com"
    assert "https://notexample.com" in regex_bypasses(loose, "fullmatch")
    # re.match is not end-anchored, so flask-cors also accepts the prefix trick
    assert "https://example.com.attacker.invalid" in regex_bypasses(loose, "match")
    assert "https://example.com.attacker.invalid" not in regex_bypasses(loose, "fullmatch")
    assert "https://examplexcom" in regex_bypasses(r"https://example.com", "fullmatch")
    safe = r"https://(app|admin)\.example\.com"
    assert regex_bypasses(safe, "fullmatch") == []
    assert regex_bypasses(safe + "$", "match") == []


def test_config_review_on_examples():
    fa = rules(review_source((EX / "api_fastapi_bad.py").read_text(), "fa.py"))
    assert fa["CFG01"] == "critical" and fa["CFG05"] == "high" and fa["CFG06"] == "medium"
    fl = review_source((EX / "api_flask_bad.py").read_text(), "fl.py")
    assert {f.rule for f in fl} >= {"CFG01", "CFG03", "CFG05"}
    assert review_source((EX / "api_good.py").read_text(), "good.py") == []


def test_config_review_edge_cases():
    src = "app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_credentials=True)\n"
    assert review_source(src, "x.py") == []  # non-literal origins: not guessed
    res = 'CORS(app, resources={r"/api/*": {"origins": "*"}}, supports_credentials=True)\n'
    # flask-cors allows every method by default, so CFG06 also fires
    assert rules(review_source(res, "r.py")) == {"CFG01": "critical", "CFG06": "medium"}
    assert review_source("def broken(:\n", "b.py")[0].rule == "CFG00"


def test_live_probe_against_local_servers():
    with Server("reflect") as s:
        r = rules(analyze(probe(s.url, TRUSTED, timeout=5)))
    assert r["CORS02"] == "critical" and r["CORS10"] == "high" and "CORS09" in r
    with Server("endswith") as s:
        r = rules(analyze(probe(s.url, TRUSTED, timeout=5)))
    assert "CORS05" in r and "CORS02" not in r and "CORS06" not in r
    with Server("strict") as s:
        assert analyze(probe(s.url, TRUSTED, timeout=5)) == []


def test_real_starlette_wildcard_with_credentials_reflects():
    pytest.importorskip("httpx")
    starlette = pytest.importorskip("starlette")  # noqa: F841
    from starlette.applications import Starlette
    from starlette.middleware.cors import CORSMiddleware
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    app = Starlette(routes=[Route("/", lambda r: PlainTextResponse("ok"))])
    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
    client = TestClient(app)
    obs = []
    for name, origin in make_origins(TRUSTED):
        resp = client.get("/", headers={"Origin": origin, "Cookie": "session=1"})
        obs.append(Observation("starlette", "GET", origin, name, resp.status_code,
                               {k.lower(): v for k, v in resp.headers.items()}))
    assert rules(analyze(obs))["CORS02"] == "critical"


def test_cli_replay_config_and_exit_codes(tmp_path, capsys):
    with Server("reflect") as s:
        out = tmp_path / "run.json"
        assert main(["probe", s.url, "--trusted", TRUSTED, "--json", str(out)]) == 1
    data = json.loads(out.read_text())
    assert data["summary"]["critical"] == 1 and len(data["observations"]) == 14
    md = tmp_path / "r.md"
    assert main(["replay", str(out), "--md", str(md), "--fail-on", "none"]) == 0
    assert "Probe matrix" in md.read_text()
    assert main(["config", str(EX / "api_good.py")]) == 0
    assert main(["config", str(EX), "--fail-on", "critical", "--json", str(tmp_path / "c.json")]) == 1
    capsys.readouterr()
    assert main(["replay", str(tmp_path / "missing.json")]) == 2
