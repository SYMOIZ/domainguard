"""Unit tests for every verdict branch, domain extraction, RDAP parsing and fingerprints. No network."""
import json
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import domain_check  # noqa: E402
from domain_check import (LookupError_, build_fingerprint, check_domain, extract_domain,  # noqa: E402
                          fingerprint_hash, is_skipped, parse_rdap)
from verdict import (BLOCK, FAIL_CLOSED, FREEZE, SAFE, SKIPPED, UNKNOWN, WATCH, evaluate,  # noqa: E402
                     skipped_result, worst)

NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def iso(dt):
    return dt.isoformat().replace("+00:00", "Z")


def fp(**over):
    base = {
        "domain": "acme-labs.io",
        "registeredAt": "2014-03-02T10:00:00Z",
        "expiresAt": iso(NOW + timedelta(days=300)),
        "status": ["client transfer prohibited"],
        "nameservers": ["ns1.oldhost.net", "ns2.oldhost.net"],
        "mx": ["aspmx.l.google.com"],
        "resolves": True,
        "source": "rdap+dns",
    }
    base.update(over)
    return base


def stored_with(baseline=None, current=None):
    baseline = baseline or fp()
    return {"domain": "acme-labs.io", "baseline": baseline, "current": current or baseline, "verdict": SAFE}


# --------------------------------------------------------------------------- verdicts

def test_unknown_when_lookup_failed():
    v, reasons = evaluate(stored_with(), None, NOW)
    assert v == UNKNOWN and reasons
    assert UNKNOWN in FAIL_CLOSED


def test_safe_when_nothing_changed():
    v, reasons = evaluate(stored_with(), fp(), NOW)
    assert v == SAFE
    assert "match what we saw before" in reasons[0]


def test_safe_first_time_seen():
    v, reasons = evaluate(None, fp(), NOW)
    assert v == SAFE and "isn't close to expiring" in reasons[0]


def test_safe_dns_only_mentions_limitation():
    v, reasons = evaluate(None, fp(registeredAt=None, expiresAt=None, status=[], source="dns-only"), NOW)
    assert v == SAFE
    assert any("no RDAP" in r for r in reasons)


def test_block_when_registration_date_changed():
    live = fp(registeredAt="2026-11-20T08:00:00Z", nameservers=["ns1.parking.example"], mx=["mx.attacker.example"])
    v, reasons = evaluate(stored_with(), live, NOW)
    assert v == BLOCK
    assert "registered again" in reasons[0] and "new owner" in reasons[0]


def test_block_compares_against_baseline_not_latest():
    # Once re-registered, it stays Block even after the new data becomes "current".
    new = fp(registeredAt="2026-11-20T08:00:00Z")
    v, _ = evaluate(stored_with(current=new), new, NOW)
    assert v == BLOCK


def test_same_day_registration_timestamp_noise_is_not_block():
    v, _ = evaluate(stored_with(), fp(registeredAt="2014-03-02T23:59:00Z"), NOW)
    assert v == SAFE


@pytest.mark.parametrize("status", ["redemption period", "pending delete"])
def test_freeze_when_dying(status):
    v, reasons = evaluate(stored_with(), fp(status=[status]), NOW)
    assert v == FREEZE and status in reasons[0]


def test_freeze_when_domain_does_not_resolve():
    v, reasons = evaluate(stored_with(), fp(resolves=False, nameservers=[], mx=[]), NOW)
    assert v == FREEZE
    assert any("no longer resolves" in r for r in reasons)


def test_watch_when_expiring_within_30_days():
    v, reasons = evaluate(stored_with(), fp(expiresAt=iso(NOW + timedelta(days=12))), NOW)
    assert v == WATCH and "expires in 12 days" in reasons[0]


def test_not_watch_when_expiry_beyond_30_days():
    v, _ = evaluate(stored_with(), fp(expiresAt=iso(NOW + timedelta(days=31, hours=1))), NOW)
    assert v == SAFE


def test_watch_when_already_expired_but_not_yet_redemption():
    v, reasons = evaluate(stored_with(), fp(expiresAt=iso(NOW - timedelta(days=5))), NOW)
    assert v == WATCH and "expired 5 days ago" in reasons[0]


def test_watch_when_in_grace_status():
    v, reasons = evaluate(stored_with(), fp(status=["auto renew period"]), NOW)
    assert v == WATCH and "grace" in reasons[0]


def test_watch_when_nameservers_change_alone():
    v, reasons = evaluate(stored_with(), fp(nameservers=["ns1.newhost.net", "ns2.newhost.net"]), NOW)
    assert v == WATCH
    assert "Possible ownership change" in reasons[0] and "nameservers changed" in reasons[0]


def test_watch_when_mx_change_alone():
    v, reasons = evaluate(stored_with(), fp(mx=["mx.newmail.example"]), NOW)
    assert v == WATCH and "mail servers (MX) changed" in reasons[0]


def test_ns_mx_change_compares_against_latest_not_baseline():
    moved = fp(nameservers=["ns1.newhost.net"])
    v, _ = evaluate(stored_with(current=moved), moved, NOW)
    assert v == SAFE  # the move was already reported last time


def test_block_outranks_freeze_and_watch_and_keeps_all_reasons():
    live = fp(registeredAt="2026-11-20T08:00:00Z", status=["pending delete"],
              expiresAt=iso(NOW + timedelta(days=3)), nameservers=["ns.x"])
    v, reasons = evaluate(stored_with(), live, NOW)
    assert v == BLOCK
    assert len(reasons) >= 4


def test_freeze_outranks_watch():
    v, _ = evaluate(stored_with(), fp(status=["redemption period"], expiresAt=iso(NOW - timedelta(days=40))), NOW)
    assert v == FREEZE


def test_worst_ordering():
    assert worst(SAFE, WATCH) == WATCH
    assert worst(WATCH, UNKNOWN) == UNKNOWN
    assert worst(UNKNOWN, FREEZE) == FREEZE
    assert worst(FREEZE, BLOCK) == BLOCK
    assert worst(SKIPPED, SAFE) == SAFE


def test_fail_closed_set():
    assert FAIL_CLOSED == {FREEZE, BLOCK, UNKNOWN}
    assert SAFE not in FAIL_CLOSED and WATCH not in FAIL_CLOSED


# --------------------------------------------------------------------------- skip list and extraction

@pytest.mark.parametrize("d", ["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
                               "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "zoho.com"])
def test_skip_list(d):
    assert is_skipped(d)
    v, reasons = skipped_result(d)
    assert v == SKIPPED and reasons


def test_company_domain_not_skipped():
    assert not is_skipped("acme-labs.io")


@pytest.mark.parametrize("value,expected", [
    ("Ali@Acme-Labs.io", "acme-labs.io"),
    ("ali@mail.acme-labs.io", "acme-labs.io"),
    ("someone@dept.acme.co.uk", "acme.co.uk"),
    ("acme.com.au", "acme.com.au"),
    ("  x@Example.ORG. ", "example.org"),
    ("ali@hr.acme-labs.test", "acme-labs.test"),
])
def test_extract_domain(value, expected):
    assert extract_domain(value) == expected


@pytest.mark.parametrize("bad", ["", "nodomain", "ali@", "a b@c d"])
def test_extract_domain_rejects_garbage(bad):
    with pytest.raises(ValueError):
        extract_domain(bad)


# --------------------------------------------------------------------------- RDAP + fingerprint

RDAP_SAMPLE = {
    "events": [
        {"eventAction": "registration", "eventDate": "2014-03-02T10:00:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-03-02T10:00:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-03-01T09:00:00Z"},
        {"eventAction": "last update of RDAP database", "eventDate": "2026-11-29T00:00:00Z"},
    ],
    "status": ["client transfer prohibited", "Active"],
    "nameservers": [{"ldhName": "NS2.OLDHOST.NET"}, {"ldhName": "ns1.oldhost.net."}],
}


def test_parse_rdap():
    p = parse_rdap(RDAP_SAMPLE)
    assert p["registeredAt"] == "2014-03-02T10:00:00Z"
    assert p["expiresAt"] == "2027-03-02T10:00:00Z"
    assert p["lastChangedAt"] == "2026-03-01T09:00:00Z"
    assert p["status"] == ["active", "client transfer prohibited"]
    assert p["rdapNameservers"] == ["ns1.oldhost.net", "ns2.oldhost.net"]


def test_fingerprint_hash_is_stable_and_ignores_check_time():
    a = build_fingerprint("acme-labs.io", parse_rdap(RDAP_SAMPLE), {"resolves": True, "nameservers": ["b", "a"], "mx": []})
    b = dict(a, checkedAt="2030-01-01T00:00:00Z")
    assert fingerprint_hash(a) == fingerprint_hash(b) == a["hash"]
    assert len(a["hash"]) == 64
    assert a["nameservers"] == ["a", "b"] and a["source"] == "rdap+dns"


def test_fingerprint_hash_changes_when_owner_changes():
    a = build_fingerprint("x.io", parse_rdap(RDAP_SAMPLE), {"resolves": True, "nameservers": ["a"], "mx": []})
    rdap2 = dict(parse_rdap(RDAP_SAMPLE), registeredAt="2026-11-20T00:00:00Z")
    b = build_fingerprint("x.io", rdap2, {"resolves": True, "nameservers": ["a"], "mx": []})
    assert a["hash"] != b["hash"]


def test_dns_only_fallback_when_rdap_has_no_data(monkeypatch):
    monkeypatch.setattr(domain_check, "fetch_rdap", lambda *a, **k: None)
    monkeypatch.setattr(domain_check, "resolve_dns", lambda *a, **k: {"resolves": True, "nameservers": ["ns"], "mx": ["mx"]})
    out = check_domain("example.xyz")
    assert out["source"] == "dns-only" and out["registeredAt"] is None


def test_rdap_failure_with_resolving_dns_is_a_lookup_failure(monkeypatch):
    def boom(*a, **k):
        raise LookupError_("rdap down")
    monkeypatch.setattr(domain_check, "fetch_rdap", boom)
    monkeypatch.setattr(domain_check, "resolve_dns", lambda *a, **k: {"resolves": True, "nameservers": ["ns"], "mx": []})
    with pytest.raises(LookupError_):
        check_domain("example.com")


def test_rdap_failure_and_nxdomain_is_freeze(monkeypatch):
    def boom(*a, **k):
        raise LookupError_("rdap down")
    monkeypatch.setattr(domain_check, "fetch_rdap", boom)
    monkeypatch.setattr(domain_check, "resolve_dns", lambda *a, **k: {"resolves": False, "nameservers": [], "mx": []})
    live = check_domain("gone.com")
    assert evaluate(stored_with(), live, NOW)[0] == FREEZE


def test_fixture_domains_never_touch_network(monkeypatch):
    monkeypatch.setattr(domain_check, "fetch_rdap", lambda *a, **k: pytest.fail("network used"))
    monkeypatch.setattr(domain_check, "resolve_dns", lambda *a, **k: pytest.fail("network used"))
    live = check_domain("acme-labs.test", fixture_loader=lambda d: {"registeredAt": "2026-11-20T00:00:00Z",
                                                                     "nameservers": ["ns.x"], "status": []})
    assert live["source"] == "fixture" and live["registeredAt"] == "2026-11-20T00:00:00Z"
    with pytest.raises(LookupError_):
        check_domain("missing.test", fixture_loader=lambda d: None)


def test_fetch_rdap_retries_then_fails(monkeypatch):
    calls = []

    def fake_urlopen(req, timeout):
        calls.append(timeout)
        raise domain_check.urllib.error.URLError("timeout")
    monkeypatch.setattr(domain_check.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(domain_check.time, "sleep", lambda s: None)
    with pytest.raises(LookupError_):
        domain_check.fetch_rdap("example.com", timeout=5, retries=2)
    assert calls == [5, 5, 5]  # 1 try + 2 retries, 5s timeout each


# --------------------------------------------------------------------------- owner-change signals without a baseline

def test_known_since_detects_reregistration_without_baseline():
    live = fp(registeredAt="2026-11-20T08:00:00Z")
    v, reasons = evaluate(None, live, NOW, known_since="2022-03-03")
    assert v == BLOCK and "after your users started using it" in reasons[0]


def test_known_since_older_registration_is_safe():
    v, _ = evaluate(None, fp(), NOW, known_since="2022-03-03")
    assert v == SAFE


def test_recently_registered_unknown_domain_is_watch():
    v, reasons = evaluate(None, fp(registeredAt=iso(NOW - timedelta(days=12))), NOW)
    assert v == WATCH and "registered only 12 days ago" in reasons[0]


def test_recent_registrar_transfer_is_watch():
    v, reasons = evaluate(None, fp(transferredAt=iso(NOW - timedelta(days=10))), NOW)
    assert v == WATCH and "new registrar" in reasons[0]


def test_old_transfer_is_ignored():
    v, _ = evaluate(None, fp(transferredAt=iso(NOW - timedelta(days=400))), NOW)
    assert v == SAFE


def test_registrar_change_against_previous_is_watch():
    v, reasons = evaluate(stored_with(fp(registrar="Namecheap")), fp(registrar="GoDaddy.com, LLC"), NOW)
    assert v == WATCH and "registrar changed" in reasons[0]


def test_unregistered_domain_is_freeze_with_clear_reason():
    live = fp(registeredAt=None, expiresAt=None, status=[], nameservers=[], mx=[], resolves=False, source="dns-only")
    v, reasons = evaluate(None, live, NOW)
    assert v == FREEZE and "isn't registered" in reasons[0]


def test_servfail_falls_back_to_doh_not_freeze(monkeypatch):
    import dns.resolver

    class R:
        lifetime = timeout = 0

        def resolve(self, d, t):
            raise dns.resolver.NoNameservers()
    monkeypatch.setattr(dns.resolver, "Resolver", R)
    monkeypatch.setattr(domain_check, "_doh", lambda d, t, timeout: ((["ns1.example"] if t == "NS" else ["mx.example"]), True))
    out = domain_check.resolve_dns("example.com")
    assert out == {"resolves": True, "nameservers": ["ns1.example"], "mx": ["mx.example"]}


def test_servfail_everywhere_is_lookup_failure(monkeypatch):
    import dns.resolver

    class R:
        lifetime = timeout = 0

        def resolve(self, d, t):
            raise dns.resolver.NoNameservers()

    def doh_fail(d, t, timeout):
        raise LookupError_("doh down")
    monkeypatch.setattr(dns.resolver, "Resolver", R)
    monkeypatch.setattr(domain_check, "_doh", doh_fail)
    with pytest.raises(LookupError_):
        domain_check.resolve_dns("example.com")


def test_tld_without_official_rdap_falls_back_to_dns_only(monkeypatch):
    monkeypatch.setattr(domain_check, "registry_rdap_url", lambda d: None)

    def busy(url, timeout):
        raise domain_check.urllib.error.HTTPError(url, 429, "Too Many Requests", {}, None)
    monkeypatch.setattr(domain_check, "_fetch_once", busy)
    assert domain_check.fetch_rdap("yahoo.co.jp") is None
