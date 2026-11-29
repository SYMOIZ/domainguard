// DomainGuard SDK for Node.js 18+ (no dependencies).
const DEFAULT_BASE_URL = "https://d1g7b71o0m6jbk.cloudfront.net/api";
const RISKY = new Set(["Block", "Freeze", "Unknown"]);

export class DomainGuardError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "DomainGuardError";
    this.status = status;
  }
}

export class DomainGuard {
  /**
   * @param {{ apiKey: string, baseUrl?: string, timeoutMs?: number, failOpen?: boolean }} options
   * failOpen=false (default): if DomainGuard can't be reached, check() returns verdict "Unknown",
   * which shouldBlockEmailRecovery treats as risky. Set failOpen=true to prefer availability.
   */
  constructor({ apiKey, baseUrl = DEFAULT_BASE_URL, timeoutMs = 15000, failOpen = false } = {}) {
    if (!apiKey) throw new DomainGuardError("apiKey is required", 0);
    this.apiKey = apiKey;
    this.baseUrl = baseUrl.replace(/\/$/, "");
    this.timeoutMs = timeoutMs;
    this.failOpen = failOpen;
  }

  /**
   * Check an email address (or a bare domain) before sending any reset email.
   * @param {string} emailOrDomain
   * @param {{ knownSince?: string }} [opts] ISO date the user first signed up - catches re-registrations.
   */
  async check(emailOrDomain, { knownSince } = {}) {
    const body = emailOrDomain.includes("@") ? { email: emailOrDomain } : { domain: emailOrDomain };
    if (knownSince) body.knownSince = knownSince;
    let resp;
    try {
      resp = await fetch(`${this.baseUrl}/v1/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-api-key": this.apiKey },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      return this.#unreachable(emailOrDomain, err);
    }
    const data = await resp.json().catch(() => ({}));
    if (resp.status === 400 || resp.status === 403) throw new DomainGuardError(data.error || `HTTP ${resp.status}`, resp.status);
    if (!resp.ok) return this.#unreachable(emailOrDomain, new Error(`HTTP ${resp.status}`));
    return { ...data, shouldBlockEmailRecovery: RISKY.has(data.verdict) };
  }

  #unreachable(value, err) {
    const verdict = this.failOpen ? "Safe" : "Unknown";
    return {
      domain: value.split("@").pop(), verdict, reasons: [`DomainGuard could not be reached: ${err.message}`],
      registeredAt: null, expiresAt: null, source: "unavailable", shouldBlockEmailRecovery: RISKY.has(verdict),
    };
  }
}

export default DomainGuard;
