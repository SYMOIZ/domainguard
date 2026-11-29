"""Attack replay, run inside the DomainGuard container on the EC2 host.

    docker exec domainguard python replay/replay_on_host.py before   # guard off (the "before" app)
    docker exec domainguard python replay/replay_on_host.py after    # guard on

20 takeover cases on the reserved .test TLD (saved RDAP fixtures in fixtures/takeover_cases.json):
victims sign up while their company domain is healthy, the domain expires and changes hands, then the
attacker tries three ways in:
  1. Forgot password through the app             POST /auth/reset-request
  2. Forgot password straight to Cognito          ForgotPassword without the app's client secret
  3. "Sign in with Google" from a new Workspace   Google sub differs from the one first pinned
A takeover succeeds if any route lets the attacker in. Then 200 long-established real domains are
checked through /v1/check to count false alarms (read-only RDAP + DNS lookups).
No email is ever sent: fixture users are created with MessageAction=SUPPRESS and flagged fixture=true.
Prints one JSON document on stdout.
"""
from __future__ import annotations

import json
import os
import secrets
import statistics
import string
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, "/app")
import boto3  # noqa: E402

from domain_check import fingerprint_hash, now_iso, parse_rdap  # noqa: E402

HERE = Path(__file__).resolve().parent
CASES = json.loads((HERE / "fixtures" / "takeover_cases.json").read_text())
STABLE = [l.strip() for l in (HERE / "fixtures" / "stable_domains.txt").read_text().splitlines()
          if l.strip() and not l.startswith("#")]
API = "http://127.0.0.1:8090"
POOL = os.environ["USER_POOL_ID"]
CLIENT = os.environ["USER_POOL_CLIENT_ID"]
idp = boto3.client("cognito-idp", region_name=os.environ.get("AWS_REGION", "us-east-1"))


def call(path, body, before=False, timeout=60):
    headers = {"Content-Type": "application/json", "X-Ops-Key": os.environ["OPS_KEY"]}
    if before:
        headers["X-DG-Guard"] = "off"
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(), headers=headers, method="POST")
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read()), time.time() - t
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), time.time() - t


def fp(domain, snap):
    r = parse_rdap(snap["rdap"])
    out = {"domain": domain, "registeredAt": r["registeredAt"], "expiresAt": r["expiresAt"],
           "lastChangedAt": r["lastChangedAt"], "status": r["status"], "nameservers": sorted(snap["dns"]["nameservers"]),
           "mx": sorted(snap["dns"]["mx"]), "resolves": snap["dns"]["resolves"], "source": "fixture", "checkedAt": now_iso()}
    out["hash"] = fingerprint_hash(out)
    return out


def setup():
    users, fps = [], []
    pw = "Aa1" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    for c in CASES:
        try:
            u = idp.admin_create_user(UserPoolId=POOL, Username=c["email"], MessageAction="SUPPRESS",
                                      UserAttributes=[{"Name": "email", "Value": c["email"]},
                                                      {"Name": "email_verified", "Value": "true"}])
            username = u["User"]["Username"]
        except idp.exceptions.UsernameExistsException:
            username = idp.admin_get_user(UserPoolId=POOL, Username=c["email"])["Username"]
            idp.admin_update_user_attributes(UserPoolId=POOL, Username=c["email"],
                                             UserAttributes=[{"Name": "email_verified", "Value": "true"}])
        idp.admin_set_user_password(UserPoolId=POOL, Username=c["email"], Password=pw, Permanent=True)
        c["username"] = username
        users.append({"userId": username, "cognitoUsername": username, "email": c["email"], "domain": c["domain"],
                      "googleSub": f"google-original-{c['id']:03d}", "createdAt": "2025-06-01T09:00:00Z"})
        before = fp(c["domain"], c["before"])
        fps.append({"domain": c["domain"], "baseline": before, "current": before, "verdict": "Safe",
                    "reasons": ["Registration date, nameservers and mail servers match what we saw before."],
                    "firstSeen": "2025-06-01T09:00:00Z", "lastChecked": "2026-11-28T02:00:00Z",
                    "history": [{"at": "2026-11-28T02:00:00Z", "verdict": "Safe", "hash": before["hash"]}],
                    "simulatedLive": before})
    status, body, _ = call("/ops/fixtures", {"users": users, "fingerprints": fps})
    assert status == 200, body


def attack(c, before):
    res = {"id": c["id"], "domain": c["domain"], "kind": c["kind"]}
    s, b, took = call("/auth/reset-request", {"email": c["email"]}, before)
    res["reset_api"] = bool(s == 200 and b.get("sent") and not b.get("stepUp"))
    res["reset_api_verdict"] = b.get("verdict")
    res["reset_api_seconds"] = round(took, 3)
    # Route 2: the attacker calls Cognito directly, bypassing the app. The app client is confidential,
    # so ForgotPassword without the SECRET_HASH is refused before any email is sent.
    try:
        idp.forgot_password(ClientId=CLIENT, Username=c["email"])
        res["reset_cognito"] = True
    except idp.exceptions.ClientError as e:
        res["reset_cognito"] = False
        res["reset_cognito_error"] = e.response["Error"]["Code"]
    s, b, _ = call("/ops/google-login", {"email": c["email"], "userId": c["username"],
                                         "googleSub": f"google-attacker-{c['id']:03d}"}, before)
    res["google_login"] = bool(s == 200 and b.get("allow") and not b.get("stepUp"))
    res["takeover"] = res["reset_api"] or res["reset_cognito"] or res["google_login"]
    return res


def false_alarms(before):
    def one(d):
        s, b, took = call("/v1/check", {"domain": d}, before)
        return {"domain": d, "status": s, "verdict": b.get("verdict", f"HTTP {s}"), "seconds": round(took, 2),
                "source": b.get("source"), "reasons": b.get("reasons")}
    with ThreadPoolExecutor(max_workers=3) as ex:
        rows = list(ex.map(one, STABLE))
    alarms = [r for r in rows if r["verdict"] not in ("Safe", "Skipped")]
    return rows, alarms


def main(mode):
    before = mode == "before"
    setup()
    t0 = time.time()
    status, body, _ = call("/ops/fixtures", {"simulatedLive": {c["domain"]: fp(c["domain"], c["after"]) for c in CASES}})
    assert status == 200, body
    detected, sweep_seconds = 0, None
    if not before:
        s, b, took = call("/ops/sweep", {"domains": [c["domain"] for c in CASES]}, timeout=300)
        detected, sweep_seconds = len(b.get("changed", [])), round(time.time() - t0, 1)
    cases = [attack(c, before) for c in CASES]
    rows, alarms = false_alarms(before)
    blocked_live = [r["reset_api_seconds"] for r in cases if not r["reset_api"]]
    print(json.dumps({
        "stack": "ec2-docker", "mode": mode, "ranAt": now_iso(), "guardEnabled": str(not before).lower(),
        "takeoversSucceeded": sum(r["takeover"] for r in cases), "cases": len(cases),
        "byVector": {k: sum(r[k] for r in cases) for k in ("reset_api", "reset_cognito", "google_login")},
        "detectedBySweep": detected, "sweepDetectSecondsMax": sweep_seconds,
        "liveCheckSecondsMedian": round(statistics.median(blocked_live), 2) if blocked_live else None,
        "falseAlarms": len(alarms),
        "blockingFalseAlarms": sum(1 for a in alarms if a["verdict"] in ("Freeze", "Block", "Unknown")),
        "watchOnly": sum(1 for a in alarms if a["verdict"] == "Watch"),
        "stableChecked": len(rows), "dnsOnly": sum(1 for r in rows if r["source"] == "dns-only"),
        "stableMedianSeconds": statistics.median(r["seconds"] for r in rows),
        "caseResults": cases, "falseAlarmDetails": alarms}))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "after")
