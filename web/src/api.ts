import { idToken } from "./auth";
import { config } from "./config";

export type Verdict = "Safe" | "Watch" | "Freeze" | "Block" | "Unknown" | "Skipped";

export interface ApiKey { id: number; prefix: string; name: string; createdAt: string | null; lastUsedAt: string | null }

export interface CheckResult {
  domain: string;
  verdict: Verdict;
  reasons: string[];
  registeredAt: string | null;
  expiresAt: string | null;
  source: string;
  nameservers?: string[];
  mx?: string[];
  registrar?: string | null;
  transferredAt?: string | null;
  lastChangedAt?: string | null;
  status?: string[] | null;
  checkedAt?: string;
}

export interface Fingerprint {
  registeredAt?: string | null;
  expiresAt?: string | null;
  lastChangedAt?: string | null;
  status?: string[];
  nameservers?: string[];
  mx?: string[];
  resolves?: boolean;
  source?: string;
  hash?: string;
  checkedAt?: string;
}

export interface DomainRow {
  domain: string;
  verdict: Verdict;
  reasons: string[];
  registeredAt: string | null;
  expiresAt: string | null;
  daysLeft: number | null;
  status: string[];
  source: string | null;
  lastChecked: string | null;
  verdictChangedAt: string | null;
  users: number | null;
}

export interface Alert {
  domain: string;
  at: string;
  action: string;
  verdict: Verdict;
  reason: string;
  reasons: string[];
  email?: string;
  userId?: string;
  channel?: string;
  previousVerdict?: string;
}

export interface Overview {
  domainsWatched: number;
  atRisk: number;
  verdicts: Record<string, number>;
  takeoversBlocked30d: number;
  attempts30d: number;
  lastScan: string | null;
  isAdmin?: boolean;
  series: { date: string; attempts: number; blocked: number }[];
  expiringSoon: DomainRow[];
  recentEvents: Alert[];
}

export interface DomainDetail extends DomainRow {
  baseline: Fingerprint;
  current: Fingerprint;
  diff: { field: string; old: unknown; new: unknown; changed: boolean }[];
  firstSeen: string | null;
  history: { at: string; verdict: Verdict }[];
  affectedUsers: { userId: string; email: string; createdAt: string; lastLogin?: string; stepUpRequired: boolean }[];
  alerts: Alert[];
  blockedAttempts: Alert[];
}

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function request<T>(method: string, path: string, body?: unknown, auth = false): Promise<T> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (auth) {
    const token = await idToken();
    if (!token) throw new ApiError(401, "Please sign in again.");
    headers.Authorization = token;
  }
  const resp = await fetch(`${config.apiUrl}${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new ApiError(resp.status, data.error || data.message || `Request failed (${resp.status})`);
  return data as T;
}

export const api = {
  publicCheck: (value: string, knownSince?: string) =>
    request<CheckResult>("POST", "/public/check", {
      ...(value.includes("@") ? { email: value } : { domain: value }), ...(knownSince ? { knownSince } : {}),
    }),
  me: () => request<{ email: string; isAdmin: boolean; scope: string[] | "all" }>("GET", "/auth/me", undefined, true),
  keys: () => request<{ keys: ApiKey[] }>("GET", "/dashboard/keys", undefined, true),
  createKey: (name: string) => request<{ key: string; prefix: string; name: string }>("POST", "/dashboard/keys", { name }, true),
  revokeKey: (id: number) => request<{ ok: boolean }>("DELETE", `/dashboard/keys/${id}`, undefined, true),
  overview: () => request<Overview>("GET", "/dashboard/overview", undefined, true),
  domains: () => request<{ domains: DomainRow[]; isAdmin?: boolean }>("GET", "/dashboard/domains", undefined, true),
  watch: (domain: string) => request<DomainRow>("POST", "/dashboard/domains", { domain }, true),
  domain: (d: string) => request<DomainDetail>("GET", `/dashboard/domains/${encodeURIComponent(d)}`, undefined, true),
  alerts: (all = false) => request<{ alerts: Alert[] }>("GET", `/dashboard/alerts${all ? "?all=1" : ""}`, undefined, true),
};
