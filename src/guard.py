"""Shared guard logic: run a check, decide, and lock a user down when needed."""
from __future__ import annotations

import logging
import os
from datetime import datetime, timedelta, timezone

import store
from domain_check import LookupError_, check_domain, extract_domain, is_skipped
from verdict import BLOCK, FAIL_CLOSED, FREEZE, SAFE, UNKNOWN, evaluate, skipped_result

log = logging.getLogger("domainguard")

STEP_UP_MESSAGE = "Your company's email domain changed owner, so we need one more proof it's you."
CACHE_MINUTES = 10
STALE_SAFE_HOURS = 24

# Time budgets for live lookups.
FULL = {"rdap_timeout": 5.0, "rdap_retries": 2, "dns_lifetime": 2.0}
FAST = {"rdap_timeout": 2.0, "rdap_retries": 0, "dns_lifetime": 1.0}

_cognito = None


def cognito():
    global _cognito
    if _cognito is None:
        import boto3
        _cognito = boto3.client("cognito-idp", region_name=os.environ.get("AWS_REGION", "us-east-1"))
    return _cognito


def guard_enabled(override: bool | None = None) -> bool:
    if override is not None:
        return override
    return os.environ.get("GUARD_ENABLED", "true").lower() == "true"


def mask(email: str | None) -> str:
    """ali@acme-labs.io -> a***@acme-labs.io (no raw addresses in logs)."""
    if not email or "@" not in email:
        return "-"
    local, dom = email.split("@", 1)
    return f"{local[:1]}***@{dom}"


def _age(ts) -> timedelta | None:
    if not ts:
        return None
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def assess(domain: str, budget=FULL, save: bool = True, cache_minutes: int = 0, known_since: str | None = None):
    """Live check + verdict for a registrable domain. Returns (verdict, reasons, record)."""
    if is_skipped(domain):
        verdict, reasons = skipped_result(domain)
        return verdict, reasons, None
    stored = store.get_fingerprint(domain)
    fresh = _age((stored or {}).get("lastChecked"))
    if cache_minutes and stored and stored.get("verdict") and fresh is not None and fresh < timedelta(minutes=cache_minutes):
        return stored["verdict"], stored.get("reasons", []), stored
    try:
        live = check_domain(domain, fixture_loader=store.fixture_loader, **budget)
    except (LookupError_, Exception) as e:  # any lookup failure is Unknown (fail-closed)
        log.warning("lookup failed for %s: %s", domain, e)
        live = None
    verdict, reasons = evaluate(stored, live, known_since=known_since)

    # WAR fix (REL05-BP01): a transient lookup error must not lock out users of a domain that was
    # healthy a moment ago. If the last successful check (< 24 h) was Safe and the registration
    # date has never changed, keep Safe and say so. Block/Freeze stay sticky: this never relaxes them.
    if verdict == UNKNOWN and stored and stored.get("verdict") == SAFE:
        good = _age(stored.get("lastGoodCheck") or stored.get("lastChecked"))
        if good is not None and good < timedelta(hours=STALE_SAFE_HOURS):
            verdict = SAFE
            reasons = ["We couldn't reach the registry just now, so we're using the result from "
                       f"{int(good.total_seconds() // 3600)} h ago, when nothing had changed."]
    if save:
        record = store.save_check(domain, stored, live, verdict, reasons)
    else:
        record = dict(stored or {}, current=live or (stored or {}).get("current"))
    return verdict, reasons, record


def lock_down(user_pool_id: str, username: str | None):
    """Stop email recovery for this user: unverify the email and revoke all sessions."""
    if not username or not user_pool_id:
        return
    c = cognito()
    try:
        c.admin_update_user_attributes(UserPoolId=user_pool_id, Username=username,
                                       UserAttributes=[{"Name": "email_verified", "Value": "false"}])
        c.admin_user_global_sign_out(UserPoolId=user_pool_id, Username=username)
    except c.exceptions.UserNotFoundException:
        pass


def guard_reset(email: str, user_pool_id: str, username: str | None, budget=FULL, cache_minutes: int = 0,
                channel: str = "api", record_allowed: bool = True, enabled: bool | None = None):
    """Decide whether a password-reset email may be sent. Returns {allowed, verdict, reasons, domain}."""
    domain = extract_domain(email)
    if not guard_enabled(enabled):
        return {"allowed": True, "verdict": SAFE, "reasons": ["DomainGuard is switched off for this request."],
                "domain": domain}
    user = store.find_user_by_email(email)
    known = bool(user or username)
    # Only domains of real accounts join the watch list; unknown addresses get the same answer.
    verdict, reasons, _ = assess(domain, budget=budget, cache_minutes=cache_minutes, save=known,
                                 known_since=(user or {}).get("createdAt"))
    user_id = (user or {}).get("userId") or username
    if verdict in FAIL_CLOSED:
        lock_down(user_pool_id, username or (user or {}).get("cognitoUsername"))
        if known:
            store.write_alert(domain, "reset_blocked", verdict, reasons, user_id=user_id, email=email, channel=channel)
        log.info("reset blocked for %s (%s)", mask(email), verdict)
        return {"allowed": False, "verdict": verdict, "reasons": reasons, "domain": domain}
    if known and record_allowed and verdict != "Skipped":
        store.write_alert(domain, "reset_allowed", verdict, reasons, user_id=user_id, email=email, channel=channel)
    return {"allowed": True, "verdict": verdict, "reasons": reasons, "domain": domain}


def guard_login(email: str, user_id: str | None, google_sub: str | None, has_totp: bool,
                enabled: bool | None = None) -> dict:
    """Sign-in guard (the former Cognito PreAuthentication trigger).

    - Google sign-in: pin the Google account id ("sub") on first use; a different sub later needs step-up.
    - Domain verdict Block/Freeze: step-up with the authenticator. Without one, sign-in is refused.
    - A changed sub alone never hard-blocks: it is flagged and alerted.
    Returns {"allow": bool, "stepUp": bool, "verdict": str, "reasons": [...]}.
    """
    domain = extract_domain(email)
    if not guard_enabled(enabled) or is_skipped(domain):
        return {"allow": True, "stepUp": False, "verdict": SAFE, "reasons": []}
    user = store.find_user_by_email(email) or {}
    uid = user.get("userId") or user_id
    reasons, stepup = [], False
    if google_sub:
        pinned = user.get("googleSub")
        if not pinned and uid:
            store.update_user(uid, googleSub=google_sub)
        elif pinned and pinned != google_sub:
            stepup = True
            reasons.append("The Google account behind this email address is not the one we saw before. "
                           "Someone may have recreated the mailbox on a re-registered domain.")
            store.write_alert(domain, "sub_changed", "Watch", reasons, user_id=uid, email=email,
                              oldSub=pinned, newSub=google_sub)
    record = store.get_fingerprint(domain) or {}
    verdict = record.get("verdict") or SAFE
    if verdict in (BLOCK, FREEZE):
        stepup = True
        reasons.extend(record.get("reasons") or [f"The domain {domain} is marked {verdict}."])
    if not stepup:
        return {"allow": True, "stepUp": False, "verdict": verdict, "reasons": []}
    if uid:
        store.update_user(uid, stepUpRequired=True, stepUpReason=" ".join(reasons))
    if has_totp:
        store.write_alert(domain, "login_stepup", verdict, reasons, user_id=uid, email=email)
        return {"allow": True, "stepUp": True, "verdict": verdict, "reasons": reasons}
    if verdict in (BLOCK, FREEZE):
        store.write_alert(domain, "login_blocked", verdict, reasons, user_id=uid, email=email)
        log.info("login blocked for %s (%s)", mask(email), verdict)
        return {"allow": False, "stepUp": True, "verdict": verdict, "reasons": reasons}
    return {"allow": True, "stepUp": False, "verdict": verdict, "reasons": reasons}
