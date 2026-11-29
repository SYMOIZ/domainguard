"""DomainGuard SDK for Python 3.9+ (standard library only)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import List, Optional

__all__ = ["DomainGuard", "CheckResult", "DomainGuardError"]
__version__ = "1.0.0"

DEFAULT_BASE_URL = "https://d1g7b71o0m6jbk.cloudfront.net/api"
RISKY = {"Block", "Freeze", "Unknown"}


class DomainGuardError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


@dataclass
class CheckResult:
    domain: str
    verdict: str
    reasons: List[str] = field(default_factory=list)
    registered_at: Optional[str] = None
    expires_at: Optional[str] = None
    source: str = ""
    registrar: Optional[str] = None
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def should_block_email_recovery(self) -> bool:
        """True for Block, Freeze and Unknown: don't send the email, ask for another proof."""
        return self.verdict in RISKY


class DomainGuard:
    def __init__(self, api_key: str, base_url: str = DEFAULT_BASE_URL, timeout: float = 15.0, fail_open: bool = False):
        if not api_key:
            raise DomainGuardError("api_key is required")
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.fail_open = fail_open

    def check(self, email_or_domain: str, known_since: Optional[str] = None) -> CheckResult:
        body = {"email": email_or_domain} if "@" in email_or_domain else {"domain": email_or_domain}
        if known_since:
            body["knownSince"] = str(known_since)
        req = urllib.request.Request(
            f"{self.base_url}/v1/check", data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", "x-api-key": self.api_key, "User-Agent": "domainguard-python/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            data = json.loads(e.read() or b"{}")
            if e.code in (400, 403):
                raise DomainGuardError(data.get("error", f"HTTP {e.code}"), e.code) from None
            return self._unreachable(email_or_domain, f"HTTP {e.code}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return self._unreachable(email_or_domain, str(e))
        return CheckResult(domain=data.get("domain", ""), verdict=data.get("verdict", "Unknown"),
                           reasons=data.get("reasons", []), registered_at=data.get("registeredAt"),
                           expires_at=data.get("expiresAt"), source=data.get("source", ""),
                           registrar=data.get("registrar"), raw=data)

    def _unreachable(self, value: str, why: str) -> CheckResult:
        return CheckResult(domain=value.rsplit("@", 1)[-1], verdict="Safe" if self.fail_open else "Unknown",
                           reasons=[f"DomainGuard could not be reached: {why}"], source="unavailable")
