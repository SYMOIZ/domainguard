"""DomainGuard API server (Flask). Runs in one Docker container on the existing EC2 host.

Public:      POST /public/check            free checker, rate-limited per IP
API key:     POST /v1/check                {email|domain, knownSince?} -> verdict
Auth:        POST /auth/signup | /auth/confirm | /auth/resend | /auth/login | /auth/mfa
             POST /auth/refresh | /auth/reset-request | /auth/reset-confirm
             POST /auth/mfa/setup | /auth/mfa/verify          (access token)
Dashboard:   GET  /dashboard/overview | /dashboard/domains | /dashboard/domains/<d> | /dashboard/alerts
             GET/POST/DELETE /dashboard/keys                  (ID token; admins see every domain,
                                                               everyone else only their own domain)
Ops:         POST /ops/fixtures | /ops/sweep | /ops/google-login | /ops/cleanup
             (localhost only, X-Ops-Key; used by the attack replay running on the host)

Every Cognito call goes through this server with the app client's secret, so the password
reset and sign-in flows cannot be driven around the guard from a browser.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Flask, g, jsonify, request

import guard
import store
from domain_check import extract_domain, is_fixture, is_skipped, now_iso
from verdict import AT_RISK

logging.basicConfig(level=logging.INFO, format='{"t":"%(asctime)s","lvl":"%(levelname)s","msg":"%(message)s"}')
log = logging.getLogger("domainguard")

REGION = os.environ.get("AWS_REGION", "us-east-1")
POOL_ID = os.environ.get("USER_POOL_ID", "")
CLIENT_ID = os.environ.get("USER_POOL_CLIENT_ID", "")
OPS_KEY = os.environ.get("OPS_KEY", "")
ADMIN_EMAILS = {e.strip().lower() for e in os.environ.get("ADMIN_EMAILS", "").split(",") if e.strip()}
ALLOWED_ORIGINS = {o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()}
GENERIC_SENT = "If an account exists for that email, we've sent a reset code."

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
_client_secret = None
_jwks = None


# --------------------------------------------------------------------------- helpers

def client_secret() -> str:
    """Read the app client secret from Cognito with the instance role (never stored on disk)."""
    global _client_secret
    if _client_secret is None:
        resp = guard.cognito().describe_user_pool_client(UserPoolId=POOL_ID, ClientId=CLIENT_ID)
        _client_secret = resp["UserPoolClient"]["ClientSecret"]
    return _client_secret


def secret_hash(username: str) -> str:
    dig = hmac.new(client_secret().encode(), (username + CLIENT_ID).encode(), hashlib.sha256).digest()
    return base64.b64encode(dig).decode()


def body() -> dict:
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def err(status: int, message: str, **extra):
    return jsonify({"error": message, **extra}), status


def clean_email(value) -> str:
    email = (value or "").strip().lower() if isinstance(value, str) else ""
    if "@" not in email or len(email) > 254 or any(c in email for c in ' "\'<>,;'):
        raise ValueError("A valid email is required.")
    return email


def client_ip() -> str:
    # nginx overwrites X-Real-IP with the connecting address; X-Forwarded-For can be spoofed by clients.
    return (request.headers.get("X-Real-IP") or request.remote_addr or "?").strip()


def is_internal() -> bool:
    """Ops routes: only direct calls on the host (nginx always adds X-Forwarded-For)."""
    return "X-Forwarded-For" not in request.headers and request.remote_addr in ("127.0.0.1", "::1")


def ops_ok() -> bool:
    key = request.headers.get("X-Ops-Key", "")
    return bool(OPS_KEY) and hmac.compare_digest(key, OPS_KEY) and is_internal()


def guard_override():
    """The attack replay can run a request as the 'before' app (guard off). Ops-only."""
    if request.headers.get("X-DG-Guard") == "off" and ops_ok():
        return False
    return None


# --------------------------------------------------------------------------- rate limiting (WAR: SEC05-BP04)

_hits: dict[str, deque] = defaultdict(deque)
_hits_lock = threading.Lock()


def rate_limited(bucket: str, per_ip: int, window: float, global_limit: int | None = None) -> bool:
    now = time.time()
    keys = [(f"{bucket}:{client_ip()}", per_ip)]
    if global_limit:
        keys.append((f"{bucket}:*", global_limit))
    with _hits_lock:
        for key, limit in keys:
            q = _hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return True
        for key, _ in keys:
            _hits[key].append(now)
    return False


def limit(bucket: str, per_ip: int, window: float, global_limit: int | None = None):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not ops_ok() and rate_limited(bucket, per_ip, window, global_limit):
                return err(429, "Too many requests. Wait a few seconds and try again.")
            return fn(*a, **kw)
        return wrapper
    return deco


# --------------------------------------------------------------------------- auth (JWT)

def verify_token(token: str, use: str) -> dict:
    global _jwks
    if _jwks is None:
        _jwks = jwt.PyJWKClient(f"https://cognito-idp.{REGION}.amazonaws.com/{POOL_ID}/.well-known/jwks.json")
    key = _jwks.get_signing_key_from_jwt(token).key
    claims = jwt.decode(token, key, algorithms=["RS256"], issuer=f"https://cognito-idp.{REGION}.amazonaws.com/{POOL_ID}",
                        options={"verify_aud": use == "id"}, audience=CLIENT_ID if use == "id" else None)
    if claims.get("token_use") != use:
        raise jwt.InvalidTokenError("wrong token type")
    if use == "access" and claims.get("client_id") != CLIENT_ID:
        raise jwt.InvalidTokenError("wrong client")
    return claims


def signed_in(use: str = "id"):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if not token:
                return err(401, "Sign in first.")
            try:
                g.claims = verify_token(token, use)
            except Exception:  # noqa: BLE001
                return err(401, "Your session has expired. Sign in again.")
            g.token = token
            if use == "id":
                g.email = (g.claims.get("email") or "").lower()
                g.is_admin = g.email in ADMIN_EMAILS or "admins" in (g.claims.get("cognito:groups") or [])
                g.scope = None if g.is_admin else [extract_domain(g.email)]
            return fn(*a, **kw)
        return wrapper
    return deco


# --------------------------------------------------------------------------- responses

@app.after_request
def headers(resp):
    origin = request.headers.get("Origin")
    if origin and origin in ALLOWED_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization,X-Api-Key"
        resp.headers["Access-Control-Allow-Methods"] = "GET,POST,DELETE,OPTIONS"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@app.route("/<path:_any>", methods=["OPTIONS"])
def preflight(_any):
    return "", 204


@app.get("/health")
def health():
    try:
        store._q("SELECT 1")
        db = "ok"
    except Exception as e:  # noqa: BLE001
        db = f"error: {type(e).__name__}"
    return jsonify({"ok": db == "ok", "db": db, "guard": guard.guard_enabled(), "time": now_iso()})


# --------------------------------------------------------------------------- checks

def check_response(value: dict, enabled=None):
    raw = value.get("email") or value.get("domain") or ""
    domain = extract_domain(raw)
    known_since = value.get("knownSince") or None
    if not guard.guard_enabled(enabled):
        return {"domain": domain, "verdict": "Safe", "reasons": ["DomainGuard is switched off, so nothing was checked."],
                "registeredAt": None, "expiresAt": None, "source": "disabled", "checkedAt": now_iso()}
    verdict, reasons, record = guard.assess(domain, budget=guard.FULL, save=False, known_since=known_since)
    cur = (record or {}).get("current") or {}
    return {"domain": domain, "verdict": verdict, "reasons": reasons,
            "registeredAt": cur.get("registeredAt"), "expiresAt": cur.get("expiresAt"),
            "lastChangedAt": cur.get("lastChangedAt"), "transferredAt": cur.get("transferredAt"),
            "registrar": cur.get("registrar"), "status": cur.get("status"),
            "source": cur.get("source") or ("skip-list" if verdict == "Skipped" else "unavailable"),
            "nameservers": cur.get("nameservers"), "mx": cur.get("mx"),
            "fingerprintHash": cur.get("hash"), "checkedAt": now_iso()}


@app.post("/public/check")
@limit("public", per_ip=6, window=10, global_limit=50)
def public_check():
    try:
        return jsonify(check_response(body()))
    except ValueError as e:
        return err(400, str(e) or "Send {\"email\": \"...\"} or {\"domain\": \"...\"}.")


@app.post("/v1/check")
@limit("v1", per_ip=20, window=1)
def v1_check():
    key = request.headers.get("X-Api-Key", "")
    if not (store.check_api_key(key) or ops_ok()):
        return err(403, "A valid x-api-key header is required.")
    try:
        return jsonify(check_response(body(), guard_override()))
    except ValueError as e:
        return err(400, str(e))


# --------------------------------------------------------------------------- auth flows

def cognito_error(e) -> tuple:
    code = getattr(e, "response", {}).get("Error", {}).get("Code", "Error")
    msg = getattr(e, "response", {}).get("Error", {}).get("Message", str(e))
    friendly = {
        "UsernameExistsException": (409, "An account with this email already exists. Sign in instead."),
        "InvalidPasswordException": (400, "Password must be at least 10 characters with upper case, lower case and a number."),
        "CodeMismatchException": (400, "That code isn't right. Check the latest email and try again."),
        "ExpiredCodeException": (400, "That code has expired. Ask for a new one."),
        "NotAuthorizedException": (401, "Wrong email or password."),
        "UserNotConfirmedException": (403, "Confirm your email first. We sent you a code."),
        "UserNotFoundException": (401, "Wrong email or password."),
        "LimitExceededException": (429, "Too many attempts. Wait a few minutes and try again."),
        "TooManyRequestsException": (429, "Too many attempts. Wait a few minutes and try again."),
        "InvalidParameterException": (400, msg),
        "EnableSoftwareTokenMFAException": (400, "That authenticator code isn't right."),
    }
    status, text = friendly.get(code, (400, msg))
    return err(status, text, code=code)


def remember_user(email: str, sub: str, created=None):
    """Former PostAuthentication trigger: store the user and baseline their domain in the background."""
    domain = extract_domain(email)
    existing = store.get_user(sub)
    if existing:
        store.update_user(sub, lastLogin=now_iso())
    else:
        store.put_user({"userId": sub, "cognitoUsername": sub, "email": email, "domain": domain,
                        "createdAt": created or now_iso(), "lastLogin": now_iso()})
    if guard.guard_enabled() and not is_skipped(domain) and not is_fixture(domain) and not store.get_fingerprint(domain):
        threading.Thread(target=lambda: guard.assess(domain), daemon=True).start()


def cognito_user(email: str):
    try:
        return guard.cognito().admin_get_user(UserPoolId=POOL_ID, Username=email)
    except guard.cognito().exceptions.UserNotFoundException:
        return None


@app.post("/auth/signup")
@limit("signup", per_ip=5, window=60)
def signup():
    b = body()
    try:
        email = clean_email(b.get("email"))
    except ValueError as e:
        return err(400, str(e))
    try:
        guard.cognito().sign_up(ClientId=CLIENT_ID, SecretHash=secret_hash(email), Username=email,
                                Password=str(b.get("password") or ""),
                                UserAttributes=[{"Name": "email", "Value": email}])
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    return jsonify({"ok": True, "message": f"We sent a 6-digit code to {email}."})


@app.post("/auth/confirm")
@limit("confirm", per_ip=10, window=60)
def confirm():
    b = body()
    try:
        email = clean_email(b.get("email"))
        guard.cognito().confirm_sign_up(ClientId=CLIENT_ID, SecretHash=secret_hash(email), Username=email,
                                        ConfirmationCode=str(b.get("code") or "").strip())
    except ValueError as e:
        return err(400, str(e))
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    return jsonify({"ok": True})


@app.post("/auth/resend")
@limit("resend", per_ip=3, window=60)
def resend():
    try:
        email = clean_email(body().get("email"))
        guard.cognito().resend_confirmation_code(ClientId=CLIENT_ID, SecretHash=secret_hash(email), Username=email)
    except ValueError as e:
        return err(400, str(e))
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    return jsonify({"ok": True})


def tokens(result: dict, email: str, sub: str | None = None) -> dict:
    out = {"idToken": result["IdToken"], "accessToken": result["AccessToken"],
           "expiresIn": result.get("ExpiresIn", 3600), "email": email}
    if result.get("RefreshToken"):
        out["refreshToken"] = result["RefreshToken"]
    if sub:
        out["sub"] = sub
    return out


@app.post("/auth/login")
@limit("login", per_ip=10, window=60)
def login():
    b = body()
    try:
        email = clean_email(b.get("email"))
    except ValueError as e:
        return err(400, str(e))
    cu = cognito_user(email)
    sub = next((a["Value"] for a in (cu or {}).get("UserAttributes", []) if a["Name"] == "sub"), None)
    if cu:
        has_totp = "SOFTWARE_TOKEN_MFA" in (cu.get("UserMFASettingList") or [])
        decision = guard.guard_login(email, sub, None, has_totp)
        if not decision["allow"]:
            return err(403, guard.STEP_UP_MESSAGE + " Set up an authenticator app or contact support.",
                       stepUp=True, verdict=decision["verdict"], reasons=decision["reasons"])
    try:
        r = guard.cognito().initiate_auth(ClientId=CLIENT_ID, AuthFlow="USER_PASSWORD_AUTH",
                                          AuthParameters={"USERNAME": email, "PASSWORD": str(b.get("password") or ""),
                                                          "SECRET_HASH": secret_hash(email)})
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    if r.get("ChallengeName") == "SOFTWARE_TOKEN_MFA":
        return jsonify({"challenge": "totp", "session": r["Session"], "username": r["ChallengeParameters"].get("USER_ID_FOR_SRP", email)})
    if r.get("ChallengeName"):
        return err(400, f"Unsupported sign-in step: {r['ChallengeName']}")
    remember_user(email, sub or email, (cu or {}).get("UserCreateDate") and cu["UserCreateDate"].isoformat())
    return jsonify(tokens(r["AuthenticationResult"], email, sub))


@app.post("/auth/mfa")
@limit("mfa", per_ip=10, window=60)
def mfa():
    b = body()
    try:
        email = clean_email(b.get("email"))
        username = str(b.get("username") or email)
        r = guard.cognito().respond_to_auth_challenge(
            ClientId=CLIENT_ID, ChallengeName="SOFTWARE_TOKEN_MFA", Session=str(b.get("session") or ""),
            ChallengeResponses={"USERNAME": username, "SOFTWARE_TOKEN_MFA_CODE": str(b.get("code") or "").strip(),
                                "SECRET_HASH": secret_hash(username)})
    except ValueError as e:
        return err(400, str(e))
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    cu = cognito_user(email)
    sub = next((a["Value"] for a in (cu or {}).get("UserAttributes", []) if a["Name"] == "sub"), None)
    remember_user(email, sub or email)
    return jsonify(tokens(r["AuthenticationResult"], email, sub))


@app.post("/auth/refresh")
@limit("refresh", per_ip=30, window=60)
def refresh():
    b = body()
    username = str(b.get("sub") or "")
    try:
        r = guard.cognito().initiate_auth(ClientId=CLIENT_ID, AuthFlow="REFRESH_TOKEN_AUTH",
                                          AuthParameters={"REFRESH_TOKEN": str(b.get("refreshToken") or ""),
                                                          "SECRET_HASH": secret_hash(username)})
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    return jsonify(tokens(r["AuthenticationResult"], str(b.get("email") or ""), username))


@app.post("/auth/reset-request")
@limit("reset", per_ip=5, window=60, global_limit=60)
def reset_request():
    try:
        email = clean_email(body().get("email"))
    except ValueError as e:
        return err(400, str(e))
    cu = cognito_user(email)
    username = (cu or {}).get("Username")
    decision = guard.guard_reset(email, POOL_ID, username, budget=guard.FULL, enabled=guard_override())
    if not decision["allowed"]:
        return jsonify({"stepUp": True, "sent": False, "verdict": decision["verdict"],
                        "reasons": decision["reasons"], "message": guard.STEP_UP_MESSAGE})
    sent = simulated = False
    if cu:
        user = store.find_user_by_email(email)
        if user and user.get("fixture"):
            sent = simulated = True  # attack-replay fixtures (*.test) never receive real email
        else:
            try:
                guard.cognito().forgot_password(ClientId=CLIENT_ID, SecretHash=secret_hash(email), Username=email)
                sent = True
            except guard.cognito().exceptions.ClientError as e:
                log.warning("forgot_password failed for %s: %s", guard.mask(email), type(e).__name__)
    return jsonify({"stepUp": False, "sent": sent, "simulated": simulated, "verdict": decision["verdict"],
                    "reasons": decision["reasons"], "message": GENERIC_SENT})


@app.post("/auth/reset-confirm")
@limit("reset-confirm", per_ip=10, window=60)
def reset_confirm():
    b = body()
    try:
        email = clean_email(b.get("email"))
        guard.cognito().confirm_forgot_password(ClientId=CLIENT_ID, SecretHash=secret_hash(email), Username=email,
                                                ConfirmationCode=str(b.get("code") or "").strip(),
                                                Password=str(b.get("password") or ""))
    except ValueError as e:
        return err(400, str(e))
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    return jsonify({"ok": True})


@app.post("/auth/mfa/setup")
@signed_in("access")
def mfa_setup():
    try:
        r = guard.cognito().associate_software_token(AccessToken=g.token)
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    user = g.claims.get("username", "")
    secret = r["SecretCode"]
    return jsonify({"secret": secret, "otpauth": f"otpauth://totp/DomainGuard:{user}?secret={secret}&issuer=DomainGuard"})


@app.post("/auth/mfa/verify")
@signed_in("access")
def mfa_verify():
    code = str(body().get("code") or "").strip()
    try:
        r = guard.cognito().verify_software_token(AccessToken=g.token, UserCode=code, FriendlyDeviceName="authenticator")
        if r.get("Status") != "SUCCESS":
            return err(400, "That authenticator code isn't right.")
        guard.cognito().set_user_mfa_preference(AccessToken=g.token,
                                                SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True})
    except guard.cognito().exceptions.ClientError as e:
        return cognito_error(e)
    return jsonify({"ok": True})


@app.get("/auth/me")
@signed_in("id")
def me():
    return jsonify({"email": g.email, "isAdmin": g.is_admin, "scope": g.scope or "all"})


# --------------------------------------------------------------------------- dashboard

FP_FIELDS = ("registeredAt", "expiresAt", "lastChangedAt", "transferredAt", "registrar", "status",
             "nameservers", "mx", "resolves", "source", "hash")


def _days_left(expires):
    if not expires:
        return None
    try:
        return (datetime.fromisoformat(expires.replace("Z", "+00:00")) - datetime.now(timezone.utc)).days
    except ValueError:
        return None


def _summary(item: dict, users=None) -> dict:
    cur = item.get("current") or item.get("baseline") or {}
    return {"domain": item["domain"], "verdict": item.get("verdict"), "reasons": item.get("reasons", []),
            "registeredAt": cur.get("registeredAt"), "expiresAt": cur.get("expiresAt"),
            "daysLeft": _days_left(cur.get("expiresAt")), "status": cur.get("status", []),
            "source": cur.get("source"), "lastChecked": item.get("lastChecked"),
            "verdictChangedAt": item.get("verdictChangedAt"), "users": users}


def _alert(a: dict) -> dict:
    return {k: a.get(k) for k in ("domain", "at", "action", "verdict", "reason", "reasons", "email", "userId",
                                  "channel", "previousVerdict")}


def _items():
    return store.all_fingerprints() if g.scope is None else store.fingerprints_for_domains(g.scope)


@app.get("/dashboard/overview")
@signed_in("id")
def overview():
    items = _items()
    alerts = store.recent_alerts(days=30, domains=g.scope)
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=i)).isoformat() for i in range(29, -1, -1)]
    attempts, blocked = Counter(), Counter()
    for a in alerts:
        day = (a.get("at") or "")[:10]
        if a.get("action") in store.ATTEMPT_ACTIONS:
            attempts[day] += 1
        if a.get("action") in store.BLOCKING_ACTIONS:
            blocked[day] += 1
    verdicts = Counter(i.get("verdict") for i in items)
    summaries = [_summary(i) for i in items]
    return jsonify({
        "domainsWatched": len(items), "atRisk": sum(verdicts[v] for v in AT_RISK), "verdicts": dict(verdicts),
        "takeoversBlocked30d": sum(blocked.values()), "attempts30d": sum(attempts.values()),
        "lastScan": max((i.get("lastChecked") or "" for i in items), default=None) or None,
        "series": [{"date": d, "attempts": attempts[d], "blocked": blocked[d]} for d in days],
        "expiringSoon": sorted((s for s in summaries if s["daysLeft"] is not None and s["daysLeft"] <= 30),
                               key=lambda s: s["daysLeft"])[:10],
        "recentEvents": [_alert(a) for a in alerts[:20]],
        "isAdmin": g.is_admin, "scope": g.scope or "all"})


@app.get("/dashboard/domains")
@signed_in("id")
def domains():
    rows = [_summary(i, store.user_count_for_domain(i["domain"])) for i in _items()]
    order = {"Block": 0, "Freeze": 1, "Unknown": 2, "Watch": 3, "Safe": 4}
    rows.sort(key=lambda r: (order.get(r["verdict"], 9), r["daysLeft"] if r["daysLeft"] is not None else 10**6))
    return jsonify({"domains": rows, "isAdmin": g.is_admin})


@app.post("/dashboard/domains")
@signed_in("id")
@limit("watch", per_ip=10, window=60)
def watch_domain():
    """Admins can add a domain to the watch list (baseline taken now)."""
    if not g.is_admin:
        return err(403, "Only admins can add domains.")
    try:
        domain = extract_domain(str(body().get("domain") or ""))
    except ValueError as e:
        return err(400, str(e))
    if is_skipped(domain):
        return err(400, f"{domain} is a personal email provider; it isn't watched.")
    verdict, reasons, item = guard.assess(domain, budget=guard.FULL)
    return jsonify(_summary(item or {"domain": domain, "verdict": verdict, "reasons": reasons}))


@app.get("/dashboard/domains/<domain>")
@signed_in("id")
def domain_detail(domain):
    domain = domain.lower()
    if g.scope is not None and domain not in g.scope:
        return err(403, "You can only see your own company's domain.")
    item = store.get_fingerprint(domain)
    if not item:
        return err(404, "Domain not watched.")
    base, cur = item.get("baseline") or {}, item.get("current") or {}
    users = [{"userId": u.get("userId"), "email": u.get("email"), "createdAt": u.get("createdAt"),
              "lastLogin": u.get("lastLogin"), "stepUpRequired": bool(u.get("stepUpRequired"))}
             for u in store.users_for_domain(domain)]
    alerts = store.alerts_for_domain(domain)
    return jsonify({**_summary(item, len(users)), "baseline": base, "current": cur,
                    "diff": [{"field": f, "old": base.get(f), "new": cur.get(f), "changed": base.get(f) != cur.get(f)} for f in FP_FIELDS],
                    "firstSeen": item.get("firstSeen"), "history": item.get("history", []), "affectedUsers": users,
                    "alerts": [_alert(a) for a in alerts],
                    "blockedAttempts": [_alert(a) for a in alerts if a.get("action") in store.BLOCKING_ACTIONS]})


@app.get("/dashboard/alerts")
@signed_in("id")
def alert_list():
    alerts = store.recent_alerts(days=90, limit=200, domains=g.scope)
    if request.args.get("all") not in ("1", "true"):
        alerts = [a for a in alerts if a.get("action") != "reset_allowed"]
    return jsonify({"alerts": [_alert(a) for a in alerts]})


@app.get("/dashboard/keys")
@signed_in("id")
def keys_list():
    return jsonify({"keys": store.list_api_keys(g.email)})


@app.post("/dashboard/keys")
@signed_in("id")
@limit("keys", per_ip=5, window=60)
def keys_create():
    if len(store.list_api_keys(g.email)) >= 5:
        return err(400, "You can have at most 5 active keys. Revoke one first.")
    name = str(body().get("name") or "Production")[:60]
    return jsonify(store.create_api_key(g.email, name))


@app.delete("/dashboard/keys/<int:key_id>")
@signed_in("id")
def keys_revoke(key_id):
    return jsonify({"ok": store.revoke_api_key(g.email, key_id)})


# --------------------------------------------------------------------------- daily sweep (former EventBridge + SQS)

def run_sweep(domains: list[str] | None = None) -> dict:
    domains = domains if domains is not None else [i["domain"] for i in store.all_fingerprints()]
    changed = []

    def one(d):
        verdict, reasons, item = guard.assess(d, budget=guard.FULL)
        prev = (item or {}).get("previousVerdict")
        if prev and prev != verdict:
            store.write_alert(d, "verdict_change", verdict, reasons, previousVerdict=prev)
            changed.append(d)

    with ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(one, domains))
    store.purge_old_alerts()
    log.info("sweep checked %d domains, %d changed", len(domains), len(changed))
    return {"checked": len(domains), "changed": changed}


def scheduler():
    while True:
        now = datetime.now(timezone.utc)
        nxt = now.replace(hour=2, minute=0, second=0, microsecond=0)
        if nxt <= now:
            nxt += timedelta(days=1)
        time.sleep((nxt - now).total_seconds())
        try:
            run_sweep()
        except Exception as e:  # noqa: BLE001
            log.exception("sweep failed: %s", e)


# --------------------------------------------------------------------------- ops (attack replay on the host)

def ops_only(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not ops_ok():
            return err(404, "Not found")
        return fn(*a, **kw)
    return wrapper


@app.post("/ops/fixtures")
@ops_only
def ops_fixtures():
    b = body()
    for u in b.get("users", []):
        if not is_fixture(u["domain"]):
            return err(400, "Fixtures must use the reserved .test TLD.")
        store.put_user({**u, "fixture": True})
    for f in b.get("fingerprints", []):
        if not is_fixture(f["domain"]):
            return err(400, "Fixtures must use the reserved .test TLD.")
        store.put_fingerprint({**f, "fixture": True})
    for d, live in (b.get("simulatedLive") or {}).items():
        item = store.get_fingerprint(d)
        if item and is_fixture(d):
            item["simulatedLive"] = live
            store.put_fingerprint(item)
    return jsonify({"ok": True})


@app.post("/ops/sweep")
@ops_only
def ops_sweep():
    return jsonify(run_sweep(body().get("domains")))


@app.post("/ops/google-login")
@ops_only
def ops_google_login():
    b = body()
    email = clean_email(b.get("email"))
    cu = cognito_user(email)
    has_totp = "SOFTWARE_TOKEN_MFA" in ((cu or {}).get("UserMFASettingList") or [])
    return jsonify(guard.guard_login(email, b.get("userId"), str(b.get("googleSub") or ""), has_totp,
                                     enabled=guard_override()))


@app.post("/ops/cleanup")
@ops_only
def ops_cleanup():
    domains = [d for d in body().get("domains", []) if is_fixture(d)]
    store._q("DELETE FROM alerts WHERE domain = ANY(%s)", (domains,))
    store._q("DELETE FROM users WHERE domain = ANY(%s)", (domains,))
    store._q("DELETE FROM fingerprints WHERE domain = ANY(%s)", (domains,))
    return jsonify({"deleted": len(domains)})


# --------------------------------------------------------------------------- startup

def start():
    store.migrate()
    if os.environ.get("RUN_SCHEDULER", "true") == "true":
        threading.Thread(target=scheduler, daemon=True, name="sweep-scheduler").start()
    log.info("DomainGuard API ready (guard=%s)", guard.guard_enabled())


if os.environ.get("DG_AUTOSTART", "true") == "true":
    start()
