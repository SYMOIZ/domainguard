"""Postgres storage for users, domain fingerprints, alerts and API keys.

Runs against the existing Postgres container on the EC2 host (database `domainguard`).
Fingerprint records are stored as JSONB so the verdict engine keeps working on plain dicts.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
from datetime import datetime, timedelta, timezone

from domain_check import now_iso

HISTORY_LIMIT = 30
ALERT_RETENTION_DAYS = 90

_pool = None
_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  user_id        TEXT PRIMARY KEY,
  email          TEXT NOT NULL UNIQUE,
  domain         TEXT NOT NULL,
  item           JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS users_domain_idx ON users (domain);
CREATE TABLE IF NOT EXISTS fingerprints (
  domain         TEXT PRIMARY KEY,
  item           JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
  id             BIGSERIAL PRIMARY KEY,
  domain         TEXT NOT NULL,
  at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  item           JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS alerts_at_idx ON alerts (at DESC);
CREATE INDEX IF NOT EXISTS alerts_domain_idx ON alerts (domain, at DESC);
CREATE TABLE IF NOT EXISTS api_keys (
  id             BIGSERIAL PRIMARY KEY,
  key_hash       TEXT NOT NULL UNIQUE,
  prefix         TEXT NOT NULL,
  name           TEXT NOT NULL,
  owner_email    TEXT NOT NULL,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at   TIMESTAMPTZ,
  revoked        BOOLEAN NOT NULL DEFAULT false
);
"""


def pool():
    global _pool
    if _pool is None:
        with _lock:
            if _pool is None:
                from psycopg_pool import ConnectionPool
                _pool = ConnectionPool(os.environ["DATABASE_URL"], min_size=1, max_size=4, open=True,
                                       kwargs={"autocommit": True})
    return _pool


def migrate():
    with pool().connection() as c:
        c.execute(SCHEMA)


def _q(sql, params=(), one=False, many=True):
    with pool().connection() as c:
        cur = c.execute(sql, params)
        if cur.description is None:
            return None
        rows = cur.fetchall()
    if one:
        return rows[0] if rows else None
    return rows


def _j(v):
    return json.dumps(v, default=str)


# --------------------------------------------------------------------------- fingerprints

def get_fingerprint(domain: str):
    r = _q("SELECT item FROM fingerprints WHERE domain=%s", (domain,), one=True)
    return r[0] if r else None


def put_fingerprint(item: dict):
    _q("INSERT INTO fingerprints(domain,item) VALUES(%s,%s::jsonb) "
       "ON CONFLICT(domain) DO UPDATE SET item=EXCLUDED.item", (item["domain"], _j(item)))


def fixture_loader(domain: str):
    """Live data for *.test fixture domains, written by the attack replay."""
    item = get_fingerprint(domain)
    return (item or {}).get("simulatedLive")


def save_check(domain: str, stored, live, verdict: str, reasons: list[str]) -> dict:
    """Record a check. The first successful check of a domain becomes its baseline."""
    now = now_iso()
    item = dict(stored or {})
    item["domain"] = domain
    if live:
        if not item.get("baseline"):
            item["baseline"] = live
            item["firstSeen"] = now
        item["current"] = live
        item["lastGoodCheck"] = now
    previous_verdict = item.get("verdict")
    item["verdict"] = verdict
    item["reasons"] = reasons
    item["lastChecked"] = now
    if previous_verdict != verdict:
        item["verdictChangedAt"] = now
    history = list(item.get("history") or [])
    history.append({"at": now, "verdict": verdict, "hash": (live or {}).get("hash"),
                    "registeredAt": (live or {}).get("registeredAt"), "expiresAt": (live or {}).get("expiresAt")})
    item["history"] = history[-HISTORY_LIMIT:]
    item.pop("previousVerdict", None)
    put_fingerprint(item)
    return {**item, "previousVerdict": previous_verdict}


def all_fingerprints() -> list[dict]:
    return [r[0] for r in _q("SELECT item FROM fingerprints ORDER BY domain")]


def fingerprints_for_domains(domains: list[str]) -> list[dict]:
    if not domains:
        return []
    return [r[0] for r in _q("SELECT item FROM fingerprints WHERE domain = ANY(%s) ORDER BY domain", (domains,))]


# --------------------------------------------------------------------------- users

def get_user(user_id: str):
    r = _q("SELECT item FROM users WHERE user_id=%s", (user_id,), one=True)
    return r[0] if r else None


def put_user(item: dict):
    item = {k: v for k, v in item.items() if v is not None}
    _q("INSERT INTO users(user_id,email,domain,item) VALUES(%s,%s,%s,%s::jsonb) "
       "ON CONFLICT(user_id) DO UPDATE SET email=EXCLUDED.email, domain=EXCLUDED.domain, item=EXCLUDED.item",
       (item["userId"], item["email"].lower(), item["domain"], _j(item)))


def update_user(user_id: str, **fields):
    _q("UPDATE users SET item = item || %s::jsonb WHERE user_id=%s", (_j(fields), user_id))


def delete_user(user_id: str):
    _q("DELETE FROM users WHERE user_id=%s", (user_id,))


def users_for_domain(domain: str) -> list[dict]:
    return [r[0] for r in _q("SELECT item FROM users WHERE domain=%s ORDER BY email", (domain,))]


def user_count_for_domain(domain: str) -> int:
    return _q("SELECT count(*) FROM users WHERE domain=%s", (domain,), one=True)[0]


def find_user_by_email(email: str):
    r = _q("SELECT item FROM users WHERE email=%s", (email.lower(),), one=True)
    return r[0] if r else None


# --------------------------------------------------------------------------- alerts
# action values:
#   reset_allowed / reset_blocked   password reset allowed (counts as an attempt) / stopped
#   login_stepup / login_blocked    sign-in needed an authenticator code / was refused
#   sub_changed                     Google account id for this email changed
#   verdict_change                  the daily sweep saw the verdict change
BLOCKING_ACTIONS = frozenset({"reset_blocked", "login_blocked", "login_stepup"})
ATTEMPT_ACTIONS = frozenset({"reset_allowed", "reset_blocked", "login_blocked", "login_stepup"})


def write_alert(domain: str, action: str, verdict: str, reasons: list[str], user_id=None, email=None, **extra):
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    item = {"domain": domain, "at": at, "action": action, "verdict": verdict, "reason": " ".join(reasons),
            "reasons": reasons, "userId": user_id, "email": email, **extra}
    item = {k: v for k, v in item.items() if v is not None}
    _q("INSERT INTO alerts(domain,at,item) VALUES(%s,%s,%s::jsonb)", (domain, at, _j(item)))
    return item


def recent_alerts(days: int = 30, limit: int = 500, domains: list[str] | None = None) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    if domains is None:
        rows = _q("SELECT item FROM alerts WHERE at >= %s ORDER BY at DESC LIMIT %s", (since, limit))
    else:
        rows = _q("SELECT item FROM alerts WHERE at >= %s AND domain = ANY(%s) ORDER BY at DESC LIMIT %s",
                  (since, domains, limit))
    return [r[0] for r in rows]


def alerts_for_domain(domain: str, limit: int = 50) -> list[dict]:
    return [r[0] for r in _q("SELECT item FROM alerts WHERE domain=%s ORDER BY at DESC LIMIT %s", (domain, limit))]


def purge_old_alerts():
    _q("DELETE FROM alerts WHERE at < now() - interval '%s days'" % int(ALERT_RETENTION_DAYS))


# --------------------------------------------------------------------------- API keys

def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_api_key(owner_email: str, name: str) -> dict:
    key = "dg_live_" + secrets.token_urlsafe(24)
    _q("INSERT INTO api_keys(key_hash,prefix,name,owner_email) VALUES(%s,%s,%s,%s)",
       (_hash_key(key), key[:12], name[:60], owner_email.lower()))
    return {"key": key, "prefix": key[:12], "name": name}


def list_api_keys(owner_email: str) -> list[dict]:
    rows = _q("SELECT id,prefix,name,created_at,last_used_at FROM api_keys WHERE owner_email=%s AND NOT revoked "
              "ORDER BY id", (owner_email.lower(),))
    return [{"id": r[0], "prefix": r[1], "name": r[2], "createdAt": r[3].isoformat() if r[3] else None,
             "lastUsedAt": r[4].isoformat() if r[4] else None} for r in rows]


def revoke_api_key(owner_email: str, key_id: int) -> bool:
    r = _q("UPDATE api_keys SET revoked=true WHERE id=%s AND owner_email=%s RETURNING id",
           (key_id, owner_email.lower()), one=True)
    return bool(r)


def check_api_key(key: str) -> bool:
    if not key or not key.startswith("dg_"):
        return False
    r = _q("UPDATE api_keys SET last_used_at=now() WHERE key_hash=%s AND NOT revoked RETURNING id",
           (_hash_key(key),), one=True)
    return bool(r)
