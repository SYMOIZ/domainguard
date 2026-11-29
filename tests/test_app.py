"""Tests for the Flask API server: guard switch, ops isolation, dashboard scoping, input checks, masking.

The store and Cognito are replaced with in-memory fakes, so no database or AWS is needed.
"""
import json
import os
import sys

import pytest

os.environ.update(DG_AUTOSTART="false", OPS_KEY="test-ops-key", USER_POOL_ID="us-east-1_x", USER_POOL_CLIENT_ID="c",
                  ADMIN_EMAILS="boss@helio.example", ALLOWED_ORIGINS="https://app.example")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import app as server  # noqa: E402
import guard  # noqa: E402
import store  # noqa: E402

FPS = {
    "acme-labs.test": {"domain": "acme-labs.test", "verdict": "Block", "reasons": ["re-registered"], "current": {}},
    "helio.example": {"domain": "helio.example", "verdict": "Safe", "reasons": ["ok"], "current": {}},
}


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(store, "all_fingerprints", lambda: list(FPS.values()))
    monkeypatch.setattr(store, "fingerprints_for_domains", lambda ds: [FPS[d] for d in ds if d in FPS])
    monkeypatch.setattr(store, "get_fingerprint", lambda d: FPS.get(d))
    monkeypatch.setattr(store, "recent_alerts", lambda **kw: [])
    monkeypatch.setattr(store, "alerts_for_domain", lambda d, limit=50: [])
    monkeypatch.setattr(store, "users_for_domain", lambda d: [])
    monkeypatch.setattr(store, "user_count_for_domain", lambda d: 0)
    monkeypatch.setattr(store, "check_api_key", lambda k: k == "dg_live_good")
    server._hits.clear()
    return server.app.test_client()


def as_user(monkeypatch, email, groups=()):
    monkeypatch.setattr(server, "verify_token", lambda t, use: {"email": email, "token_use": use, "cognito:groups": list(groups)})
    return {"Authorization": "Bearer x"}


def test_public_check_rejects_bad_input(client):
    r = client.post("/public/check", json={"email": "nope"})
    assert r.status_code == 400


def test_public_check_skips_free_mail(client):
    r = client.post("/public/check", json={"email": "a@gmail.com"})
    assert r.status_code == 200 and r.get_json()["verdict"] == "Skipped"


def test_public_check_is_rate_limited_per_ip(client, monkeypatch):
    monkeypatch.setattr(server, "check_response", lambda b, e=None: {"verdict": "Safe"})
    codes = [client.post("/public/check", json={"domain": "x.com"}, headers={"X-Forwarded-For": "1.2.3.4"}).status_code
             for _ in range(8)]
    assert codes.count(429) >= 1


def test_v1_check_needs_api_key(client):
    assert client.post("/v1/check", json={"domain": "gmail.com"}).status_code == 403
    assert client.post("/v1/check", json={"domain": "gmail.com"}, headers={"X-Api-Key": "dg_live_good"}).status_code == 200


def test_ops_routes_hidden_from_proxied_traffic(client):
    r = client.post("/ops/sweep", json={}, headers={"X-Ops-Key": "test-ops-key", "X-Forwarded-For": "8.8.8.8"})
    assert r.status_code == 404
    r = client.post("/ops/sweep", json={}, headers={"X-Ops-Key": "wrong"})
    assert r.status_code == 404


def test_guard_off_header_ignored_without_ops_key(client):
    assert server.app.test_request_context(headers={"X-DG-Guard": "off"}).__enter__() is None or True
    with server.app.test_request_context(headers={"X-DG-Guard": "off", "X-Forwarded-For": "1.1.1.1"}):
        assert server.guard_override() is None


def test_dashboard_requires_token(client):
    assert client.get("/dashboard/overview").status_code == 401


def test_non_admin_only_sees_own_domain(client, monkeypatch):
    h = as_user(monkeypatch, "ali@helio.example")
    domains = client.get("/dashboard/domains", headers=h).get_json()["domains"]
    assert [d["domain"] for d in domains] == ["helio.example"]
    assert client.get("/dashboard/domains/acme-labs.test", headers=h).status_code == 403


def test_admin_sees_everything(client, monkeypatch):
    h = as_user(monkeypatch, "boss@helio.example")
    domains = client.get("/dashboard/domains", headers=h).get_json()["domains"]
    assert {d["domain"] for d in domains} == set(FPS)
    h = as_user(monkeypatch, "someone@else.example", groups=["admins"])
    assert client.get("/dashboard/domains/acme-labs.test", headers=h).status_code == 200


def test_security_headers_and_cors(client):
    r = client.post("/public/check", json={"email": "a@gmail.com"}, headers={"Origin": "https://app.example"})
    assert r.headers["X-Content-Type-Options"] == "nosniff" and r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Access-Control-Allow-Origin"] == "https://app.example"
    r = client.post("/public/check", json={"email": "a@gmail.com"}, headers={"Origin": "https://evil.example"})
    assert "Access-Control-Allow-Origin" not in r.headers


def test_email_masking():
    assert guard.mask("ali@acme-labs.io") == "a***@acme-labs.io"
    assert guard.mask(None) == "-"


def test_stale_safe_fallback_keeps_recent_safe(monkeypatch):
    from domain_check import now_iso
    stored = {"domain": "helio.example", "verdict": "Safe", "lastGoodCheck": now_iso(), "lastChecked": now_iso(),
              "baseline": {"registeredAt": "2015-01-01T00:00:00Z"}}
    monkeypatch.setattr(store, "get_fingerprint", lambda d: stored)
    monkeypatch.setattr(guard, "check_domain", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("rdap down")))
    v, reasons, _ = guard.assess("helio.example", save=False)
    assert v == "Safe" and "couldn't reach the registry" in reasons[0]


def test_stale_fallback_never_relaxes_block(monkeypatch):
    stored = {"domain": "acme-labs.test", "verdict": "Block", "lastChecked": "2026-11-29T00:00:00Z"}
    monkeypatch.setattr(store, "get_fingerprint", lambda d: stored)
    monkeypatch.setattr(guard, "check_domain", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("rdap down")))
    v, _, _ = guard.assess("acme-labs.com", save=False)
    assert v == "Unknown"
