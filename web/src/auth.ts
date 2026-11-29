// Sign-up, email OTP, sign-in, authenticator (TOTP) step-up and password reset.
// Every call goes to the DomainGuard API, which talks to Cognito with the app's client secret,
// so the guard runs before any reset email or sign-in - it cannot be skipped from the browser.
import { config } from "./config";

export interface Session {
  idToken: string;
  accessToken: string;
  refreshToken?: string;
  sub?: string;
  email: string;
  expiresAt: number;
}

const KEY = "dg_session";

async function post<T>(path: string, body: unknown, token?: string): Promise<T> {
  const resp = await fetch(`${config.apiUrl}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const e = new Error(data.error || `Request failed (${resp.status})`) as Error & { status: number; data: unknown };
    e.status = resp.status;
    e.data = data;
    throw e;
  }
  return data as T;
}

function save(t: { idToken: string; accessToken: string; refreshToken?: string; sub?: string; email: string; expiresIn: number }) {
  const prev = load();
  const s: Session = {
    idToken: t.idToken, accessToken: t.accessToken, refreshToken: t.refreshToken || prev?.refreshToken,
    sub: t.sub || prev?.sub, email: t.email || prev?.email || "", expiresAt: Date.now() + (t.expiresIn - 60) * 1000,
  };
  try { localStorage.setItem(KEY, JSON.stringify(s)); } catch { /* private mode */ }
  return s;
}

function load(): Session | null {
  try {
    const raw = localStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as Session) : null;
  } catch {
    return null;
  }
}

export type SignInResult =
  | { kind: "ok" }
  | { kind: "totp"; submit: (code: string) => Promise<SignInResult> }
  | { kind: "error"; message: string; stepUp?: boolean; needsConfirm?: boolean };

const fail = (e: unknown): SignInResult => {
  const err = e as { message: string; status?: number; data?: { stepUp?: boolean; code?: string } };
  return { kind: "error", message: err.message, stepUp: err.data?.stepUp, needsConfirm: err.data?.code === "UserNotConfirmedException" };
};

export async function signIn(email: string, password: string): Promise<SignInResult> {
  try {
    const r = await post<Record<string, string> & { challenge?: string; expiresIn: number }>("/auth/login", { email, password });
    if (r.challenge === "totp") {
      const submit = async (code: string): Promise<SignInResult> => {
        try {
          save(await post("/auth/mfa", { email, session: r.session, username: r.username, code }));
          return { kind: "ok" };
        } catch (e) {
          return fail(e);
        }
      };
      return { kind: "totp", submit };
    }
    save(r as never);
    return { kind: "ok" };
  } catch (e) {
    return fail(e);
  }
}

export async function signUp(email: string, password: string): Promise<string | null> {
  try { await post("/auth/signup", { email, password }); return null; } catch (e) { return (e as Error).message; }
}

export async function confirmSignUp(email: string, code: string): Promise<string | null> {
  try { await post("/auth/confirm", { email, code }); return null; } catch (e) { return (e as Error).message; }
}

export async function resendCode(email: string): Promise<string | null> {
  try { await post("/auth/resend", { email }); return null; } catch (e) { return (e as Error).message; }
}

export const requestReset = (email: string) =>
  post<{ stepUp: boolean; sent: boolean; verdict: string; message: string; reasons?: string[] }>("/auth/reset-request", { email });

export async function confirmReset(email: string, code: string, password: string): Promise<string | null> {
  try { await post("/auth/reset-confirm", { email, code, password }); return null; } catch (e) { return (e as Error).message; }
}

export async function currentSession(): Promise<Session | null> {
  const s = load();
  if (!s) return null;
  if (s.expiresAt > Date.now()) return s;
  if (!s.refreshToken || !s.sub) return null;
  try {
    return save(await post("/auth/refresh", { refreshToken: s.refreshToken, sub: s.sub, email: s.email }));
  } catch {
    signOut();
    return null;
  }
}

export async function idToken(): Promise<string | null> {
  return (await currentSession())?.idToken ?? null;
}

export async function currentEmail(): Promise<string | null> {
  return (await currentSession())?.email ?? null;
}

export function signOut() {
  try { localStorage.removeItem(KEY); } catch { /* ignore */ }
}

export async function setupTotp(): Promise<{ secret: string; otpauth: string }> {
  const s = await currentSession();
  if (!s) throw new Error("Sign in again.");
  return post("/auth/mfa/setup", {}, s.accessToken);
}

export async function verifyTotp(code: string): Promise<void> {
  const s = await currentSession();
  if (!s) throw new Error("Sign in again.");
  await post("/auth/mfa/verify", { code }, s.accessToken);
}

// Local development only: lets `npm run dev -- --mode test` start signed in from a session file
// written by scripts/live_test.py (git-ignored), so screenshots need no password typing.
export async function loadDevSession() {
  if (!import.meta.env.DEV) return;
  try {
    const r = await fetch("/dev-session.json");
    if (r.ok) save(await r.json());
  } catch { /* none */ }
}
