"""Domain fingerprinting: registrable domain, RDAP registration data, DNS NS/MX.

The fingerprint is what DomainGuard remembers about an email domain. If the
domain is later dropped and re-registered by someone else, the registration
date changes, and usually the nameservers and mail servers too.
"""
from __future__ import annotations

import hashlib
import os
import socket
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import tldextract

# Offline extractor: uses the public suffix list snapshot bundled with tldextract,
# never fetches it at runtime, never writes a cache (Lambda's filesystem is read-only).
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

RDAP_URL = "https://rdap.org/domain/{}"
USER_AGENT = "DomainGuard/1.0 (+read-only RDAP lookup)"

# Consumer mailbox providers: the domain can't be taken over, so we skip them.
SKIP_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
    "aol.com", "zoho.com",
})

# Reserved TLD used only by the attack-replay fixtures. It can never be a real domain.
FIXTURE_TLD = ".test"


class LookupError_(Exception):
    """RDAP and DNS both failed; the caller must treat the verdict as Unknown."""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def extract_domain(value: str) -> str:
    """Email or hostname -> lowercase registrable domain (acme.co.uk, not mail.acme.co.uk)."""
    if not value or not isinstance(value, str):
        raise ValueError("email or domain is required")
    value = value.strip().lower()
    if "@" in value:
        value = value.rsplit("@", 1)[1]
    value = value.strip(". ")
    if not value or " " in value or "." not in value:
        raise ValueError(f"not a valid email or domain: {value!r}")
    if value.endswith(FIXTURE_TLD):
        # e.g. hr.acme-labs.test -> acme-labs.test
        parts = value.split(".")
        return ".".join(parts[-2:])
    ext = _EXTRACT(value)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    # TLD missing from the bundled public-suffix snapshot (brand-new or reserved): use the last two labels.
    parts = [p for p in value.split(".") if p]
    if len(parts) >= 2 and all(p.replace("-", "").isalnum() for p in parts):
        return ".".join(parts[-2:])
    raise ValueError(f"not a valid email or domain: {value!r}")


def is_skipped(domain: str) -> bool:
    return domain in SKIP_DOMAINS


def is_fixture(domain: str) -> bool:
    return domain.endswith(FIXTURE_TLD)


# --------------------------------------------------------------------------- RDAP

def parse_rdap(data: dict) -> dict:
    """Pull registration/expiry/last-changed dates, statuses and nameservers out of an RDAP response."""
    events = {}
    for ev in data.get("events", []) or []:
        action = (ev.get("eventAction") or "").lower()
        if action and ev.get("eventDate"):
            events[action] = ev["eventDate"]
    nameservers = sorted({
        (ns.get("ldhName") or "").lower().rstrip(".")
        for ns in data.get("nameservers", []) or [] if ns.get("ldhName")
    })
    return {
        "registeredAt": _norm_date(events.get("registration")),
        "expiresAt": _norm_date(events.get("expiration")),
        "lastChangedAt": _norm_date(events.get("last changed")),
        # A transfer to a new registrar, or a re-registration event, often means a new owner.
        "transferredAt": _norm_date(events.get("transfer") or events.get("reregistration")),
        "registrar": _registrar(data),
        "status": sorted({s.lower() for s in data.get("status", []) or []}),
        "rdapNameservers": nameservers,
    }


def _registrar(data: dict):
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item and item[0] == "fn" and len(item) > 3:
                    return str(item[3])[:120]
            return (ent.get("handle") or "")[:120] or None
    return None


def _norm_date(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def fetch_rdap(domain: str, timeout: float = 5.0, retries: int = 2):
    """Returns parsed RDAP dict, or None when RDAP has no data for this domain/TLD (404).

    Raises LookupError_ after all retries fail for other reasons.
    """
    # Ask the TLD registry's own RDAP server (IANA bootstrap) first: rdap.org is a shared
    # redirector with a tight per-IP rate limit (HTTP 429). rdap.org stays as the last try.
    registry = registry_rdap_url(domain)
    fallback = RDAP_URL.format(domain)
    if not registry:
        # The TLD has no official RDAP service in the IANA bootstrap: try the rdap.org
        # aggregator once, and if it can't answer, fall back to a DNS-only fingerprint.
        try:
            return _fetch_once(fallback, timeout)
        except Exception:  # noqa: BLE001
            return None
    urls = [registry] * retries + [fallback] if retries else [registry]
    last_err = None
    for attempt, url in enumerate(urls):
        req = urllib.request.Request(url, headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": USER_AGENT,
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:  # follows redirects
                return parse_rdap(json.loads(resp.read().decode("utf-8")))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last_err = e
            if e.code not in (429, 500, 502, 503, 504):
                break
            if e.code == 429 and attempt < len(urls) - 1:
                try:
                    wait = float(e.headers.get("Retry-After") or 1)
                except (TypeError, ValueError):
                    wait = 1.0
                time.sleep(min(wait, 2.0))
                continue
        except urllib.error.URLError as e:
            if isinstance(e.reason, socket.gaierror) and all(
                    urllib.parse.urlsplit(u).hostname == urllib.parse.urlsplit(url).hostname for u in urls[attempt:]):
                # The registry's RDAP host doesn't exist in DNS and nothing else is left to try:
                # treat the TLD as having no RDAP service (DNS-only), not as a lookup failure.
                return None
            last_err = e
        except (TimeoutError, ValueError, OSError) as e:
            last_err = e
        if attempt < len(urls) - 1:
            time.sleep(0.3 * (attempt + 1))
    raise LookupError_(f"RDAP lookup failed for {domain}: {last_err}")


def _fetch_once(url: str, timeout: float):
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return parse_rdap(json.loads(resp.read().decode("utf-8")))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


_BOOTSTRAP = None


def registry_rdap_url(domain: str):
    """Registry RDAP URL for the domain's TLD from the bundled IANA bootstrap file, or None."""
    global _BOOTSTRAP
    if _BOOTSTRAP is None:
        _BOOTSTRAP = {}
        path = os.path.join(os.path.dirname(__file__), "rdap_bootstrap.json")
        try:
            with open(path, encoding="utf-8") as f:
                for tlds, urls in json.load(f).get("services", []):
                    https = [u for u in urls if u.startswith("https://")] or urls
                    for tld in tlds:
                        _BOOTSTRAP[tld.lower()] = https[0]
        except (OSError, ValueError):
            pass
    base = _BOOTSTRAP.get(domain.rsplit(".", 1)[-1])
    if not base:
        return None
    return base.rstrip("/") + "/domain/" + domain


# --------------------------------------------------------------------------- DNS

DOH_URLS = ("https://dns.google/resolve?name={}&type={}", "https://cloudflare-dns.com/dns-query?name={}&type={}")


def _doh(domain: str, rtype: str, timeout: float):
    """DNS-over-HTTPS fallback. Returns (records, exists) or raises LookupError_."""
    last = None
    for tmpl in DOH_URLS:
        req = urllib.request.Request(tmpl.format(domain, rtype),
                                     headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                j = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
            last = e
            continue
        if j.get("Status") == 3:          # NXDOMAIN
            return [], False
        if j.get("Status") != 0:          # SERVFAIL etc.
            last = f"rcode {j.get('Status')}"
            continue
        want = {"NS": 2, "MX": 15}[rtype]
        out = []
        for a in j.get("Answer", []) or []:
            if a.get("type") == want:
                val = a.get("data", "").split()[-1].lower().rstrip(".")
                if val:
                    out.append(val)
        return out, True
    raise LookupError_(f"DNS lookup failed for {domain}: {last}")


def resolve_dns(domain: str, lifetime: float = 2.0) -> dict:
    """NS and MX records. resolves=False only on a definite NXDOMAIN (or no nameservers at all).

    A SERVFAIL or timeout from the local resolver is NOT treated as "does not resolve": we retry
    over DNS-over-HTTPS, and if that fails too it is a lookup failure (Unknown, fail-closed).
    """
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = lifetime
    resolver.timeout = lifetime

    def query(rtype):
        try:
            ans = resolver.resolve(domain, rtype)
            attr = "target" if rtype == "NS" else "exchange"
            return sorted({h for r in ans if (h := getattr(r, attr).to_text().lower().rstrip("."))}), True
        except dns.resolver.NXDOMAIN:
            return [], False
        except dns.resolver.NoAnswer:
            return [], True
        except (dns.resolver.NoNameservers, dns.exception.Timeout):
            return _doh(domain, rtype, timeout=max(lifetime, 2.0))

    nameservers, exists = query("NS")
    if not exists:
        return {"resolves": False, "nameservers": [], "mx": []}
    mx, _ = query("MX")
    return {"resolves": bool(nameservers), "nameservers": sorted(nameservers), "mx": sorted(mx)}


# --------------------------------------------------------------------------- fingerprint

HASH_FIELDS = ("domain", "registeredAt", "expiresAt", "status", "nameservers", "mx", "resolves")


def fingerprint_hash(fp: dict) -> str:
    stable = {k: fp.get(k) for k in HASH_FIELDS}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()


def build_fingerprint(domain: str, rdap: dict | None, dns_data: dict) -> dict:
    rdap = rdap or {}
    nameservers = dns_data.get("nameservers") or rdap.get("rdapNameservers") or []
    fp = {
        "domain": domain,
        "registeredAt": rdap.get("registeredAt"),
        "expiresAt": rdap.get("expiresAt"),
        "lastChangedAt": rdap.get("lastChangedAt"),
        "transferredAt": rdap.get("transferredAt"),
        "registrar": rdap.get("registrar"),
        "status": rdap.get("status", []),
        "nameservers": sorted(nameservers),
        "mx": sorted(dns_data.get("mx") or []),
        "resolves": bool(dns_data.get("resolves")),
        "source": "rdap+dns" if rdap else "dns-only",
        "checkedAt": now_iso(),
    }
    fp["hash"] = fingerprint_hash(fp)
    return fp


def check_domain(domain: str, rdap_timeout: float = 5.0, rdap_retries: int = 2,
                 dns_lifetime: float = 2.0, fixture_loader=None) -> dict:
    """Live fingerprint of a domain.

    Fixture domains (*.test) never touch the network: their "live" data comes from
    fixture_loader(domain), which the attack replay controls.
    Raises LookupError_ when no usable data could be fetched.
    """
    if is_fixture(domain):
        live = fixture_loader(domain) if fixture_loader else None
        if not live:
            raise LookupError_(f"no fixture data for {domain}")
        fp = {
            "domain": domain,
            "registeredAt": live.get("registeredAt"),
            "expiresAt": live.get("expiresAt"),
            "lastChangedAt": live.get("lastChangedAt"),
            "transferredAt": live.get("transferredAt"),
            "registrar": live.get("registrar"),
            "status": sorted(s.lower() for s in live.get("status", [])),
            "nameservers": sorted(live.get("nameservers", [])),
            "mx": sorted(live.get("mx", [])),
            "resolves": bool(live.get("resolves", True)),
            "source": "fixture",
            "checkedAt": now_iso(),
        }
        fp["hash"] = fingerprint_hash(fp)
        return fp

    rdap_err = None
    try:
        rdap = fetch_rdap(domain, timeout=rdap_timeout, retries=rdap_retries)
    except LookupError_ as e:
        rdap, rdap_err = None, e
    dns_data = resolve_dns(domain, lifetime=dns_lifetime)
    if rdap is None and rdap_err is not None and dns_data["resolves"]:
        # RDAP is down/flaky but DNS answers: we can't see registration data, so this
        # is a lookup failure, not a dns-only TLD. Fail closed.
        raise rdap_err
    return build_fingerprint(domain, rdap, dns_data)
