export type Verdict = "Safe" | "Watch" | "Freeze" | "Block" | "Unknown" | "Skipped";

export interface CheckResult {
  domain: string;
  verdict: Verdict;
  reasons: string[];
  registeredAt: string | null;
  expiresAt: string | null;
  source: string;
  registrar?: string | null;
  nameservers?: string[];
  mx?: string[];
  /** true for Block, Freeze and Unknown: don't send the email, ask for another proof. */
  shouldBlockEmailRecovery: boolean;
}

export class DomainGuardError extends Error {
  status: number;
}

export class DomainGuard {
  constructor(options: { apiKey: string; baseUrl?: string; timeoutMs?: number; failOpen?: boolean });
  check(emailOrDomain: string, opts?: { knownSince?: string }): Promise<CheckResult>;
}

export default DomainGuard;
