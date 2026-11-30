"""End-to-end test of the live DomainGuard deployment.

    python scripts/live_test.py signup                 # QA user on a public test inbox; prints the address
    python scripts/live_test.py confirm <code>         # email OTP -> sign in -> API key -> SDKs -> reset email
    python scripts/live_test.py reset <code>           # reset code from email -> new password -> sign in again
    python scripts/live_test.py totp                   # enrol TOTP, then sign in with a TOTP code
    python scripts/live_test.py admin-session          # admin test user (no email) -> web/public/dev-session.json
    python scripts/live_test.py cleanup                # delete the QA user (its inbox is public)

Passwords are generated here and kept in a git-ignored state file; they are never printed.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import string
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
API = os.environ.get("DG_API", "https://d1g7b71o0m6jbk.cloudfront.net/api")
STATE = Path(os.environ.get("DG_STATE", ROOT / "web" / ".env.live-test.json"))
POOL = os.environ.get("DG_USER_POOL_ID", "")


def call(method, path, body=None, token=None, key=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if key:
        headers["x-api-key"] = key
    req = urllib.request.Request(API + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def pw():
    return "Qa1" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(21))


def load():
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save(s):
    STATE.write_text(json.dumps(s, indent=1))


def ok(label, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {label}" + (f"  ({detail})" if detail else ""))
    return cond


def totp(secret: str, at: float | None = None) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    counter = int((at or time.time()) // 30)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000).zfill(6)


def dev_session(tokens):
    (ROOT / "web" / "public" / "dev-session.json").write_text(json.dumps(tokens))


def signup():
    s = {"email": f"domainguard-qa-{secrets.token_hex(3)}@{os.environ.get('DG_INBOX_DOMAIN', 'maildrop.cc')}", "password": pw()}
    st, b = call("POST", "/auth/signup", s)
    ok("sign-up accepted, OTP email sent", st == 200, b.get("message") or b.get("error"))
    st2, b2 = call("POST", "/auth/login", s)
    ok("sign-in refused before email is confirmed", st2 == 403 and b2.get("code") == "UserNotConfirmedException", b2.get("error"))
    save(s)
    print("INBOX", s["email"].split("@")[0])


def sdk_tests(key):
    node = subprocess.run(["node", "--input-type=module", "-e", f"""
import {{ DomainGuard }} from "{(ROOT / 'sdk/node/index.mjs').as_uri()}";
const g = new DomainGuard({{ apiKey: process.env.K, baseUrl: "{API}" }});
const a = await g.check("someone@sapcotechnology.com");
const b = await g.check("someone@gmail.com");
const c = await g.check("someone@sapcotechnologies.com", {{ knownSince: "2016-01-01" }});
let bad = "none"; try {{ await new DomainGuard({{ apiKey: "dg_live_wrong", baseUrl: "{API}" }}).check("x@amazon.com"); }} catch (e) {{ bad = e.status; }}
console.log(JSON.stringify({{ a: [a.verdict, a.shouldBlockEmailRecovery], b: b.verdict, c: c.verdict, bad }}));
"""], capture_output=True, text=True, env={**os.environ, "K": key})
    out = json.loads(node.stdout or "{}")
    ok("Node SDK: expired domain -> Freeze + block recovery", out.get("a") == ["Freeze", True], str(out.get("a")))
    ok("Node SDK: gmail.com -> Skipped", out.get("b") == "Skipped")
    ok("Node SDK: knownSince before registration -> Block", out.get("c") == "Block")
    ok("Node SDK: wrong key -> 403 error", out.get("bad") == 403)
    sys.path.insert(0, str(ROOT / "sdk" / "python"))
    from domainguard import DomainGuard, DomainGuardError
    g = DomainGuard(api_key=key, base_url=API)
    r = g.check("someone@sapcotechnology.com")
    ok("Python SDK: expired domain -> Freeze + block recovery", r.verdict == "Freeze" and r.should_block_email_recovery)
    r = g.check("amazon.com")
    ok("Python SDK: amazon.com -> Safe", r.verdict == "Safe" and not r.should_block_email_recovery)
    try:
        DomainGuard(api_key="dg_live_wrong", base_url=API).check("amazon.com")
        ok("Python SDK: wrong key -> error", False)
    except DomainGuardError as e:
        ok("Python SDK: wrong key -> 403 error", e.status == 403)


def confirm(code):
    s = load()
    st, b = call("POST", "/auth/confirm", {"email": s["email"], "code": "000000"})
    ok("wrong OTP rejected", st == 400, b.get("error"))
    st, b = call("POST", "/auth/confirm", {"email": s["email"], "code": code})
    ok("email OTP confirmed", st == 200, b.get("error"))
    st, b = call("POST", "/auth/login", {"email": s["email"], "password": s["password"] + "x"})
    ok("wrong password rejected", st == 401)
    st, t = call("POST", "/auth/login", {"email": s["email"], "password": s["password"]})
    ok("sign-in with email + password", st == 200 and "idToken" in t, t.get("error"))
    s["sub"] = t.get("sub")
    st, me = call("GET", "/auth/me", token=t["idToken"])
    ok("session works (/auth/me), member scope only", st == 200 and me.get("isAdmin") is False, str(me.get("scope")))
    st, ov = call("GET", "/dashboard/overview", token=t["idToken"])
    ok("dashboard overview loads", st == 200, f"domains watched {ov.get('domainsWatched')}")
    st, d = call("GET", "/dashboard/domains/acme-labs.test", token=t["idToken"])
    ok("member cannot read another company's domain (WAR H1 fix)", st == 403)
    st, k = call("POST", "/dashboard/keys", {"name": "QA"}, token=t["idToken"])
    ok("API key created (shown once)", st == 200 and k.get("key", "").startswith("dg_live_"))
    st, b = call("POST", "/v1/check", {"domain": "wikipedia.org"}, key=k["key"])
    ok("POST /v1/check with the new key", st == 200, b.get("verdict"))
    sdk_tests(k["key"])
    st, ks = call("GET", "/dashboard/keys", token=t["idToken"])
    ok("key list shows last-used time", st == 200 and ks["keys"] and ks["keys"][0]["lastUsedAt"])
    st, r = call("DELETE", f"/dashboard/keys/{ks['keys'][0]['id']}", token=t["idToken"])
    st2, _ = call("POST", "/v1/check", {"domain": "wikipedia.org"}, key=k["key"])
    ok("revoked key stops working", st == 200 and st2 == 403)
    st, b = call("POST", "/auth/reset-request", {"email": s["email"]})
    ok("forgot password: guard allows a healthy domain, reset email sent", st == 200 and b.get("sent") and not b.get("stepUp"),
       b.get("verdict"))
    save(s)


def reset(code):
    s = load()
    new = pw()
    st, b = call("POST", "/auth/reset-confirm", {"email": s["email"], "code": code, "password": new})
    ok("reset code from email + new password accepted", st == 200, b.get("error"))
    st, _ = call("POST", "/auth/login", {"email": s["email"], "password": s["password"]})
    ok("old password no longer works", st == 401)
    s["password"] = new
    st, t = call("POST", "/auth/login", s | {})
    ok("sign-in with the new password", st == 200 and "idToken" in t)
    save(s)


def totp_flow():
    s = load()
    st, t = call("POST", "/auth/login", {"email": s["email"], "password": s["password"]})
    st, su = call("POST", "/auth/mfa/setup", {}, token=t["accessToken"])
    ok("TOTP enrolment started (QR secret issued)", st == 200 and su.get("otpauth", "").startswith("otpauth://"))
    st, v = call("POST", "/auth/mfa/verify", {"code": totp(su["secret"])}, token=t["accessToken"])
    ok("TOTP verified and turned on", st == 200, v.get("error"))
    time.sleep(31)  # next 30-second window so the code is fresh
    st, ch = call("POST", "/auth/login", {"email": s["email"], "password": s["password"]})
    ok("sign-in now asks for the authenticator code", st == 200 and ch.get("challenge") == "totp")
    st, bad = call("POST", "/auth/mfa", {"email": s["email"], "session": ch["session"], "username": ch.get("username"), "code": "123456"})
    ok("wrong TOTP code rejected", st in (400, 401))
    st, ch = call("POST", "/auth/login", {"email": s["email"], "password": s["password"]})
    st, t2 = call("POST", "/auth/mfa", {"email": s["email"], "session": ch["session"], "username": ch.get("username"),
                                        "code": totp(su["secret"])})
    ok("sign-in with password + TOTP", st == 200 and "idToken" in t2, t2.get("error"))
    st, r = call("POST", "/auth/refresh", {"refreshToken": t2.get("refreshToken"), "sub": t2.get("sub"), "email": s["email"]})
    ok("refresh token renews the session", st == 200 and "idToken" in r, r.get("error"))


def admin_session():
    import boto3
    idp = boto3.Session(profile_name=os.environ.get("AWS_PROFILE", "symoiz"), region_name="us-east-1").client("cognito-idp")
    email = "admin@demo.domainguard.test"
    password = pw()
    try:
        idp.admin_create_user(UserPoolId=POOL, Username=email, MessageAction="SUPPRESS",
                              UserAttributes=[{"Name": "email", "Value": email}, {"Name": "email_verified", "Value": "true"}])
    except idp.exceptions.UsernameExistsException:
        pass
    idp.admin_set_user_password(UserPoolId=POOL, Username=email, Password=password, Permanent=True)
    st, t = call("POST", "/auth/login", {"email": email, "password": password})
    ok("admin test user signs in", st == 200, t.get("error"))
    st, me = call("GET", "/auth/me", token=t["idToken"])
    ok("admin sees all domains", me.get("isAdmin") is True)
    dev_session(t)
    print("wrote web/public/dev-session.json (local dev only, git-ignored)")


def cleanup():
    import boto3
    s = load()
    idp = boto3.Session(profile_name=os.environ.get("AWS_PROFILE", "symoiz"), region_name="us-east-1").client("cognito-idp")
    try:
        idp.admin_delete_user(UserPoolId=POOL, Username=s["email"])
        ok("QA user on the public inbox deleted", True)
    except idp.exceptions.UserNotFoundException:
        ok("QA user already gone", True)
    STATE.unlink(missing_ok=True)


if __name__ == "__main__":
    cmd = sys.argv[1]
    {"signup": signup, "confirm": lambda: confirm(sys.argv[2]), "reset": lambda: reset(sys.argv[2]),
     "totp": totp_flow, "admin-session": admin_session, "cleanup": cleanup}[cmd]()
