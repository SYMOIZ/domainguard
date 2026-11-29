"""Verdict engine. Pure functions, no AWS calls, so every branch is unit-tested.

Verdicts, most severe first:
  Block   - the domain was registered again (new owner).
  Freeze  - the domain is dying (redemption / pending delete) or doesn't resolve.
  Unknown - we couldn't look it up; treated as fail-closed like Freeze.
  Watch   - expiring within 30 days, in grace, or NS/MX changed on their own.
  Safe    - nothing changed.
  Skipped - consumer mailbox provider (gmail.com etc.), can't be taken over.
"""
from __future__ import annotations

from datetime import datetime, timezone

SAFE, WATCH, FREEZE, BLOCK, UNKNOWN, SKIPPED = "Safe", "Watch", "Freeze", "Block", "Unknown", "Skipped"

# Verdicts that stop email-based recovery.
FAIL_CLOSED = frozenset({FREEZE, BLOCK, UNKNOWN})
AT_RISK = frozenset({WATCH, FREEZE, BLOCK})

_RANK = {SKIPPED: 0, SAFE: 1, WATCH: 2, UNKNOWN: 3, FREEZE: 4, BLOCK: 5}

EXPIRY_WINDOW_DAYS = 30
DYING_STATUSES = ("redemption period", "pending delete")
GRACE_STATUSES = ("auto renew period", "renew period", "pending renew")

UNKNOWN_REASON = ("We couldn't look up this domain's registration data right now, "
                  "so we're treating it as unsafe until we can.")


def _parse(ts):
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _day(ts):
    dt = _parse(ts)
    return dt.date().isoformat() if dt else None


def _fmt(ts):
    dt = _parse(ts)
    return dt.strftime("%d %b %Y") if dt else str(ts)


def worst(*verdicts: str) -> str:
    return max(verdicts, key=lambda v: _RANK[v])


def skipped_result(domain: str):
    return SKIPPED, [f"{domain} is a personal email provider. Its domain can't expire or change owner, so we don't check it."]


RECENT_REGISTRATION_DAYS = 90
RECENT_TRANSFER_DAYS = 45


def evaluate(stored: dict | None, live: dict | None, now: datetime | None = None, known_since: str | None = None):
    """Compare the stored record with a live fingerprint and return (verdict, reasons).

    stored: the DomainFingerprints item, or None for a domain seen for the first time.
            stored["baseline"] is the fingerprint taken when we first trusted the domain;
            stored["current"] is the most recent fingerprint.
    live:   fingerprint from domain_check.check_domain, or None when the lookup failed.
    known_since: optional ISO date the caller first trusted addresses at this domain (e.g. the
            user's sign-up date). Lets a first-time check detect a re-registration with no baseline.
    """
    now = now or datetime.now(timezone.utc)
    if not live:
        return UNKNOWN, [UNKNOWN_REASON]

    verdict, reasons = SAFE, []
    stored = stored or {}
    baseline = stored.get("baseline") or {}
    previous = stored.get("current") or baseline

    # --- Block: registration date changed => the domain was dropped and registered again.
    base_reg, live_reg = _day(baseline.get("registeredAt")), _day(live.get("registeredAt"))
    if base_reg and live_reg and base_reg != live_reg:
        verdict = worst(verdict, BLOCK)
        reasons.append(
            f"The domain was registered again on {_fmt(live['registeredAt'])}. When we first saw it, "
            f"it had been registered since {_fmt(baseline['registeredAt'])}, so it now has a new owner.")

    trusted_since = _parse(known_since)
    live_reg_dt = _parse(live.get("registeredAt"))
    if trusted_since and live_reg_dt and live_reg_dt.date() > trusted_since.date() and not (base_reg and base_reg != live_reg):
        verdict = worst(verdict, BLOCK)
        reasons.append(
            f"The domain was registered on {_fmt(live['registeredAt'])}, after your users started using it "
            f"({_fmt(known_since)}). Whoever owns it now is not who your users signed up with.")

    # --- Watch: ownership signals on a domain we have no history for.
    if live_reg_dt and not base_reg and not trusted_since:
        age = (now - live_reg_dt).days
        if 0 <= age <= RECENT_REGISTRATION_DAYS:
            verdict = worst(verdict, WATCH)
            reasons.append(f"The domain was registered only {age} day{'s' if age != 1 else ''} ago "
                           f"({_fmt(live['registeredAt'])}). If anyone used email at this domain before then, "
                           "it belongs to a new owner now.")
    transferred = _parse(live.get("transferredAt"))
    if transferred and 0 <= (now - transferred).days <= RECENT_TRANSFER_DAYS and             _day(previous.get("transferredAt")) != _day(live.get("transferredAt")):
        verdict = worst(verdict, WATCH)
        reasons.append(f"The domain moved to a new registrar on {_fmt(live['transferredAt'])}. Transfers often "
                       "come with a change of owner; confirm it's still yours.")
    if previous.get("registrar") and live.get("registrar") and previous["registrar"] != live["registrar"]:
        verdict = worst(verdict, WATCH)
        reasons.append(f"The registrar changed from {previous['registrar']} to {live['registrar']}: possible change of owner.")

    # --- Freeze: dying or gone.
    statuses = [s.lower() for s in live.get("status") or []]
    for dying in DYING_STATUSES:
        if any(dying in s for s in statuses):
            verdict = worst(verdict, FREEZE)
            reasons.append(f"The registry lists the domain as \"{dying}\": it expired and is about to be released "
                           "for anyone to register.")
    if not live.get("resolves", True):
        verdict = worst(verdict, FREEZE)
        if not live.get("registeredAt") and live.get("source") == "dns-only":
            reasons.append("The domain isn't registered any more: the registry has no record of it and it doesn't "
                           "exist in DNS. Anyone can buy it today and receive its email.")
        else:
            reasons.append("The domain no longer resolves in DNS. It may have expired or been deleted.")

    # --- Watch: expiring, in grace, or NS/MX changed alone.
    expires = _parse(live.get("expiresAt"))
    if expires:
        days = (expires - now).days
        if days < 0:
            verdict = worst(verdict, WATCH)
            reasons.append(f"The domain expired {-days} day{'s' if -days != 1 else ''} ago ({_fmt(live['expiresAt'])}) "
                           "and hasn't been renewed.")
        elif days <= EXPIRY_WINDOW_DAYS:
            verdict = worst(verdict, WATCH)
            reasons.append(f"The domain expires in {days} day{'s' if days != 1 else ''} ({_fmt(live['expiresAt'])}).")
    for grace in GRACE_STATUSES:
        if any(s == grace or s.endswith(grace) for s in statuses):
            verdict = worst(verdict, WATCH)
            reasons.append(f"The registry lists the domain in its \"{grace}\" grace window after expiry.")
            break

    changed = []
    for field, label in (("nameservers", "nameservers"), ("mx", "mail servers (MX)")):
        old, new = previous.get(field), live.get(field)
        if old and new is not None and sorted(old) != sorted(new):
            changed.append(f"{label} changed from {', '.join(sorted(old)) or 'none'} to {', '.join(sorted(new)) or 'none'}")
    if changed:
        if verdict == SAFE:
            verdict = WATCH
        reasons.append("Possible ownership change: " + "; ".join(changed) + ".")

    if verdict == SAFE:
        if stored:
            reasons.append("Registration date, nameservers and mail servers match what we saw before.")
        else:
            reasons.append("The domain is registered, resolves, and isn't close to expiring.")
        if live.get("source") == "dns-only":
            reasons.append("This TLD has no RDAP service, so only DNS (nameservers and MX) was checked.")
    return verdict, reasons
