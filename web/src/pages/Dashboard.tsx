import { ReactNode, useEffect, useState } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import QRCode from "qrcode";
import CheckPanel from "./CheckPanel";
import { Logo } from "../components/ui";
import { Alert, api, ApiError, ApiKey, DomainRow, Overview } from "../api";
import { currentEmail, setupTotp, signOut, verifyTotp } from "../auth";
import {
  Empty, ErrorNote, fmtAgo, fmtDate, fmtWhen, Icons, LifecycleTrack, LineChart, Pill, Skeleton, Sparkline, trackPosition, useTheme,
} from "../components/ui";

// ---------------------------------------------------------------- shell + auth guard

export function DashboardShell() {
  const navigate = useNavigate();
  const [email, setEmail] = useState<string | null | undefined>(undefined);
  const [role, setRole] = useState("");
  useEffect(() => {
    currentEmail().then((e) => {
      if (!e) navigate("/signin", { replace: true });
      setEmail(e);
      if (e) api.me().then((m) => setRole(m.isAdmin ? "Admin · all domains" : `Member · ${(m.scope as string[]).join(", ")}`)).catch(() => {});
    });
  }, [navigate]);
  if (!email) return <div style={{ padding: 48 }} aria-busy="true"><Skeleton w={200} h={20} /></div>;
  const items: [string, keyof typeof Icons, string][] = [
    ["/app", "overview", "Overview"], ["/app/check", "domains", "Check a domain"], ["/app/domains", "domains", "Domains"], ["/app/alerts", "alerts", "Alerts"],
    ["/app/keys", "keys", "API keys"], ["/app/sdk", "sdk", "SDK"], ["/app/settings", "settings", "Settings"],
  ];
  return (
    <div style={{ display: "flex", flexWrap: "wrap", minHeight: "100vh" }}>
      <aside style={{ flex: "0 0 240px", borderRight: "1px solid var(--line)", background: "var(--bg2)", padding: "16px 16px 24px", display: "flex", flexDirection: "column", gap: 32 }}>
        <Link className="wordmark" style={{ paddingLeft: 8 }} to="/"><Logo />DomainGuard</Link>
        <nav aria-label="Dashboard" style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          {items.map(([to, icon, label]) => (
            <NavLink key={to} to={to} end={to === "/app"} className={({ isActive }) => `side-item${isActive ? " active" : ""}`}>
              {Icons[icon]}{label}
            </NavLink>
          ))}
        </nav>
        <div style={{ marginTop: "auto", padding: "0 8px" }}>
          <p className="t-small" style={{ fontWeight: 500, overflowWrap: "anywhere" }}>{email}</p>
          <p className="t-small fg2">{role}</p>
          <button type="button" className="t-small fg2" style={{ display: "inline-block", padding: "16px 0 0", background: "none", border: 0, cursor: "pointer" }}
            onClick={() => { signOut(); navigate("/signin"); }}>Sign out</button>
        </div>
      </aside>
      <main style={{ flex: "999 1 560px", minWidth: 0, padding: "clamp(24px,4vw,48px)" }}>
        <div style={{ maxWidth: 1040 }}><Outlet /></div>
      </main>
    </div>
  );
}

function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const navigate = useNavigate();
  useEffect(() => {
    let live = true;
    setError("");
    fn().then((d) => live && setData(d)).catch((e) => {
      if (e instanceof ApiError && e.status === 401) navigate("/signin");
      else if (live) setError(e.message);
    });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error };
}

// ---------------------------------------------------------------- shared bits

const ACTION_TITLE: Record<string, (a: Alert) => string> = {
  reset_blocked: (a) => `Password reset blocked for ${a.email}`,
  reset_allowed: (a) => `Password reset sent to ${a.email}`,
  login_blocked: (a) => `Sign-in blocked for ${a.email}`,
  login_stepup: (a) => `Sign-in needed an authenticator code for ${a.email}`,
  sub_changed: (a) => `Google account changed for ${a.email}`,
  verdict_change: (a) => `Verdict changed from ${a.previousVerdict} to ${a.verdict}`,
};
export const alertTitle = (a: Alert) => (ACTION_TITLE[a.action] || ((x: Alert) => x.action))(a);

function AlertTable({ alerts }: { alerts: Alert[] }) {
  if (!alerts.length) return <Empty title="No alerts yet">Blocked resets, step-ups and verdict changes show up here as they happen.</Empty>;
  const cols = "88px minmax(0,1fr) 168px 120px";
  return (
    <div style={{ overflowX: "auto" }}>
      <div style={{ minWidth: 640 }}>
        <div className="th" style={{ display: "grid", gridTemplateColumns: cols, gap: 16, padding: "0 8px 8px" }}><span>Verdict</span><span>Event</span><span>Domain</span><span>When</span></div>
        {alerts.map((a, i) => (
          <Link key={i} className="row-link" to={`/app/domains/${a.domain}`} style={{ gridTemplateColumns: cols }} title={a.reason}>
            <span><Pill verdict={a.verdict} /></span><span className="t-small">{alertTitle(a)}</span>
            <span className="mono">{a.domain}</span><span className="mono fg2">{fmtWhen(a.at)}</span>
          </Link>
        ))}
        <div style={{ borderTop: "1px solid var(--line)" }} />
      </div>
    </div>
  );
}

const Stat = ({ n, label, spark, stroke, first }: { n: ReactNode; label: string; spark?: number[]; stroke?: string; first?: boolean }) => (
  <div style={{ flex: "1 1 200px", minWidth: 0, padding: first ? "8px 24px 8px 0" : "8px 24px", borderLeft: first ? undefined : "1px solid var(--line)" }}>
    <p style={{ fontSize: 40, lineHeight: "48px", fontWeight: 600, letterSpacing: "-0.03em" }}>{n}</p>
    <p className="t-small fg2" style={{ marginTop: 8 }}>{label}</p>
    {spark && <div style={{ marginTop: 8 }}><Sparkline values={spark} stroke={stroke} /></div>}
  </div>
);

// ---------------------------------------------------------------- Overview

export function OverviewPage() {
  const { data, error } = useLoad<Overview>(api.overview);
  if (error) return <><h1 className="t-h3">Overview</h1><ErrorNote message={error} /></>;
  const s = data?.series || [];
  let cum = 0;
  const cumulative = s.map((d) => (cum += d.blocked));
  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 16, flexWrap: "wrap" }}>
        <h1 className="t-h3">Overview</h1>
        {data && !data.isAdmin && <span className="pill skipped">Showing your company's domain only</span>}
      </div>
      <div style={{ marginTop: 24, padding: 24, borderRadius: 12, background: "var(--bg2)", border: "1px solid var(--line)" }}>
        <p style={{ fontWeight: 600 }}>What DomainGuard does</p>
        <p className="t-small fg2" style={{ marginTop: 6, maxWidth: 820 }}>When a company's domain expires, anyone can buy it, recreate its email addresses and click "Forgot password" on every app its people used. DomainGuard fingerprints each user's email domain (registration date, expiry, registrar, nameservers, mail servers), re-checks it daily and before every reset or sign-in, and stops email recovery the moment the domain changes owner or starts to die.</p>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 16, marginTop: 16 }}>
          {[["Safe", "nothing changed"], ["Watch", "expiring or DNS moved"], ["Freeze", "dying or not registered: hold resets"], ["Block", "new owner: no reset email, sessions revoked"]].map(([v, d]) => (
            <span key={v} style={{ display: "flex", alignItems: "center", gap: 8 }}><Pill verdict={v} small /><span className="t-small fg2">{d}</span></span>
          ))}
        </div>
        <p className="t-small fg2" style={{ marginTop: 14 }}>The numbers below come from your watched domains and every reset or sign-in your apps checked through the API.</p>
      </div>
      <div style={{ marginTop: 24 }}><CheckPanel compact /></div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: "24px 0", marginTop: 32 }}>
        {data ? (
          <>
            <Stat first n={data.domainsWatched.toLocaleString()} label="Domains watched" />
            <Stat n={data.atRisk} label="At risk" spark={s.map((d) => d.attempts)} />
            <Stat n={data.takeoversBlocked30d} label="Takeovers blocked, last 30 days" spark={cumulative} stroke="var(--blk)" />
            <Stat n={fmtAgo(data.lastScan)} label="Last scan" />
          </>
        ) : [0, 1, 2, 3].map((i) => <div key={i} style={{ flex: "1 1 200px", padding: "8px 24px 8px 0" }}><Skeleton w="60%" h={40} /><div style={{ height: 12 }} /><Skeleton w="80%" /></div>)}
      </div>

      <div style={{ marginTop: 64, borderTop: "1px solid var(--line)", paddingTop: 24 }}>
        <p className="t-small" style={{ fontWeight: 500 }}>Reset and sign-in attempts vs blocked, per day</p>
        <p className="t-small fg2">Last 30 days · <span style={{ color: "var(--blk-fg)" }}>— blocked</span> · <span>- - attempts</span></p>
        <div style={{ marginTop: 24 }}>{data ? <LineChart series={s} /> : <Skeleton h={200} />}</div>
      </div>

      <div style={{ display: "flex", flexWrap: "wrap", gap: 24, marginTop: 64 }}>
        <div style={{ flex: "2 1 420px", minWidth: 0 }}>
          <p className="t-small" style={{ fontWeight: 500, marginBottom: 16 }}>Expiring soon</p>
          {data && !data.expiringSoon.length && <Empty title="Nothing expires in the next 30 days." />}
          {data?.expiringSoon.map((d) => {
            const t = trackPosition(d);
            return (
              <Link key={d.domain} className="row-link" to={`/app/domains/${d.domain}`} style={{ gridTemplateColumns: "minmax(120px,1.2fr) minmax(96px,1.4fr) 112px 80px", minHeight: 44 }}>
                <span className="mono">{d.domain}</span><span><LifecycleTrack pos={t.pos} /></span>
                <span className="mono fg2">{t.label}</span><span><Pill verdict={d.verdict} small /></span>
              </Link>
            );
          })}
        </div>
        <div style={{ flex: "1 1 280px", minWidth: 0, border: "1px solid var(--line)", borderRadius: 8, background: "var(--bg2)", overflow: "hidden", alignSelf: "flex-start" }}>
          <p className="mono fg2" style={{ padding: "8px 16px" }}>live events</p>
          {data && !data.recentEvents.length && <p className="ev fg2">No events yet.</p>}
          {data?.recentEvents.slice(0, 8).map((a, i) => (
            <div key={i} className="ev">
              <span className="fg2">{fmtWhen(a.at).split(", ").pop()}</span><span>{a.domain}</span>
              <span className="fg2">{a.action.replace("_", " ")}</span>
              <span className={`evv ${a.verdict.toLowerCase()}`}>→ {a.verdict.toUpperCase()}</span>
            </div>
          ))}
        </div>
      </div>

      <div style={{ marginTop: 64, borderTop: "1px solid var(--line)", paddingTop: 24 }}>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 8, paddingBottom: 16 }}>
          <p className="t-small" style={{ fontWeight: 500 }}>Recent alerts</p>
          <Link className="link t-small" to="/app/alerts">View all</Link>
        </div>
        {data ? <AlertTable alerts={data.recentEvents.filter((a) => a.action !== "reset_allowed").slice(0, 6)} /> : <Skeleton h={120} />}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Domains

export function DomainsPage() {
  const [tick, setTick] = useState(0);
  const { data, error } = useLoad<{ domains: DomainRow[]; isAdmin?: boolean }>(api.domains, [tick]);
  const [filter, setFilter] = useState<"all" | "attention">("all");
  const [add, setAdd] = useState("");
  const [adding, setAdding] = useState(false);
  const [addErr, setAddErr] = useState("");
  const watch = async () => {
    setAdding(true); setAddErr("");
    try { await api.watch(add.trim()); setAdd(""); setTick((t) => t + 1); } catch (e) { setAddErr((e as Error).message); } finally { setAdding(false); }
  };
  const all = data?.domains || [];
  const rows = filter === "all" ? all : all.filter((r) => ["Block", "Freeze", "Watch", "Unknown"].includes(r.verdict));
  const cols = "minmax(176px,2fr) minmax(120px,1.4fr) 64px 96px 104px 104px 120px";
  return (
    <div>
      <h1 className="t-h3">Domains</h1>
      <p className="t-small fg2" style={{ marginTop: 8, maxWidth: 760 }}>Every company domain your users signed up with. Each one has a baseline fingerprint and is re-checked every day at 02:00 UTC. Click a domain to see what changed since your users signed up.</p>
      <p className="t-small fg2" style={{ marginTop: 8 }}>{data ? `Showing ${rows.length} of ${all.length} watched domains.` : "Loading…"}</p>
      {data?.isAdmin && (
        <form onSubmit={(e) => { e.preventDefault(); if (add.trim()) watch(); }} style={{ display: "flex", gap: 8, marginTop: 16, maxWidth: 480 }}>
          <label className="sr" htmlFor="watch">Domain to watch</label>
          <input id="watch" className="input" placeholder="yourcompany.com" value={add} onChange={(e) => setAdd(e.target.value)} style={{ height: 36 }} />
          <button className="btn btn-primary btn-sm" style={{ height: 36 }} disabled={adding || !add.trim()} type="submit">{adding ? "Checking…" : "Watch domain"}</button>
        </form>
      )}
      {addErr && <ErrorNote message={addErr} />}
      <div role="tablist" style={{ display: "flex", flexWrap: "wrap", marginTop: 24, borderBottom: "1px solid var(--line)" }}>
        {([["all", "All domains"], ["attention", "Needs attention"]] as const).map(([k, l]) => (
          <button key={k} type="button" role="tab" aria-selected={filter === k} className={`tab${filter === k ? " active" : ""}`} onClick={() => setFilter(k)}>{l}</button>
        ))}
      </div>
      {error && <ErrorNote message={error} />}
      <div style={{ marginTop: 16, overflowX: "auto" }}>
        <div style={{ minWidth: 960 }}>
          <div className="th" style={{ display: "grid", gridTemplateColumns: cols, gap: 16, padding: "0 8px 8px" }}>
            <span>Domain</span><span>Lifecycle</span><span>Users</span><span>Verdict</span><span>Registered</span><span>Expires</span><span>Last checked</span>
          </div>
          {!data && !error && [0, 1, 2, 3, 4].map((i) => <div key={i} style={{ padding: "16px 8px", borderTop: "1px solid var(--line)" }}><Skeleton /></div>)}
          {data && !rows.length && <Empty title={filter === "all" ? "No domains watched yet" : "Nothing needs attention"}>Domains appear here when users from that domain sign in.</Empty>}
          {rows.map((r) => {
            const t = trackPosition(r);
            return (
              <Link key={r.domain} className="row-link" to={`/app/domains/${r.domain}`} style={{ gridTemplateColumns: cols }}>
                <span className="mono" style={{ fontWeight: 500 }}>{r.domain}</span>
                <span title={t.label}><LifecycleTrack pos={t.pos} /></span>
                <span className="t-small">{r.users ?? "—"}</span><span><Pill verdict={r.verdict} /></span>
                <span className="mono">{fmtDate(r.registeredAt)}</span><span className="mono">{fmtDate(r.expiresAt)}</span>
                <span className="mono fg2">{fmtWhen(r.lastChecked)}</span>
              </Link>
            );
          })}
          <div style={{ borderTop: "1px solid var(--line)" }} />
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- Alerts

export function AlertsPage() {
  const [all, setAll] = useState(false);
  const { data, error } = useLoad<{ alerts: Alert[] }>(() => api.alerts(all), [all]);
  return (
    <div>
      <h1 className="t-h3">Alerts</h1>
      <p className="t-small fg2" style={{ marginTop: 8 }}>Every time someone tried to reset a password or sign in with an email on a risky domain, DomainGuard stopped it and logged it here. Kept for 90 days.</p>
      <label className="t-small" style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 24 }}>
        <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} style={{ width: 16, height: 16, accentColor: "var(--fg)" }} />
        Include resets that were allowed
      </label>
      {error && <ErrorNote message={error} />}
      <div style={{ marginTop: 24 }}>{data ? <AlertTable alerts={data.alerts} /> : !error && <Skeleton h={160} />}</div>
    </div>
  );
}

// ---------------------------------------------------------------- API keys / SDK / Settings

export function KeysPage() {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [error, setError] = useState("");
  const [fresh, setFresh] = useState<{ key: string; name: string } | null>(null);
  const [name, setName] = useState("Production");
  const [busy, setBusy] = useState(false);
  const reload = () => api.keys().then((r) => setKeys(r.keys)).catch((e) => setError(e.message));
  useEffect(() => { reload(); }, []);
  const create = async () => {
    setBusy(true); setError("");
    try { setFresh(await api.createKey(name)); await reload(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };
  const cols = "1.2fr 1.6fr 1fr 1fr 80px";
  return (
    <div>
      <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "flex-end", gap: 16 }}>
        <div><h1 className="t-h3">API keys</h1><p className="t-small fg2" style={{ marginTop: 8 }}>Keep keys secret. Use them only from your server.</p></div>
        <div style={{ display: "flex", gap: 8 }}>
          <label className="sr" htmlFor="key-name">Key name</label>
          <input id="key-name" className="input" style={{ width: 160, height: 36 }} value={name} onChange={(e) => setName(e.target.value)} />
          <button type="button" className="btn btn-primary btn-sm" style={{ height: 36 }} disabled={busy || !name.trim()} onClick={create}>Create key</button>
        </div>
      </div>
      {error && <ErrorNote message={error} />}
      {fresh && (
        <div style={{ marginTop: 24, padding: 16, border: "1px solid var(--line)", borderRadius: 8, background: "var(--bg2)" }}>
          <p className="t-small" style={{ fontWeight: 500 }}>Copy your new key now. It won't be shown again.</p>
          <pre className="code" style={{ marginTop: 12, padding: 12, whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{fresh.key}</pre>
          <button type="button" className="btn btn-secondary btn-sm" style={{ marginTop: 12, height: 36 }}
            onClick={() => navigator.clipboard?.writeText(fresh.key)}>Copy</button>
        </div>
      )}
      <div style={{ marginTop: 32, overflowX: "auto" }}>
        <div style={{ minWidth: 680 }}>
          <div className="th" style={{ display: "grid", gridTemplateColumns: cols, gap: 16, padding: "0 8px 8px" }}>
            <span>Name</span><span>Key</span><span>Created</span><span>Last used</span><span />
          </div>
          {!keys && !error && <Skeleton h={40} />}
          {keys && !keys.length && <Empty title="No keys yet">Create a key to call POST /v1/check from your server.</Empty>}
          {keys?.map((k) => (
            <div key={k.id} className="row-link" style={{ gridTemplateColumns: cols }}>
              <span className="t-small" style={{ fontWeight: 500 }}>{k.name}</span><span className="mono">{k.prefix}••••••••</span>
              <span className="mono">{fmtDate(k.createdAt)}</span><span className="mono fg2">{k.lastUsedAt ? fmtWhen(k.lastUsedAt) : "never"}</span>
              <button type="button" className="link t-small" style={{ background: "none", borderTop: 0, borderLeft: 0, borderRight: 0, cursor: "pointer" }}
                onClick={async () => { await api.revokeKey(k.id); reload(); }}>Revoke</button>
            </div>
          ))}
          <div style={{ borderTop: "1px solid var(--line)" }} />
        </div>
      </div>
      <p className="t-small fg2" style={{ marginTop: 24 }}>Each key: 20 requests per second. Up to 5 active keys per account.</p>
    </div>
  );
}

export function SdkPage() {
  return (
    <div style={{ maxWidth: 640 }}>
      <h1 className="t-h3">SDK</h1>
      <p className="t-small fg2" style={{ marginTop: 8 }}>Install the SDK and call guard.check(email) before you send any reset email.</p>
      <p className="t-meta" style={{ marginTop: 32, marginBottom: 8 }}>Node</p>
      <pre className="code" style={{ whiteSpace: "pre-wrap" }}>{NODE_INSTALL}</pre>
      <p className="t-meta" style={{ marginTop: 24, marginBottom: 8 }}>Python</p>
      <pre className="code" style={{ whiteSpace: "pre-wrap" }}>{PY_INSTALL}</pre>
      <p className="t-meta" style={{ marginTop: 24, marginBottom: 8 }}>Use it</p>
      <pre className="code">{`const guard = new DomainGuard({ apiKey: process.env.DOMAINGUARD_KEY });
const result = await guard.check("ali@acme-labs.io");
if (result.shouldBlockEmailRecovery) askForAnotherProof();`}</pre>
      <Link className="link t-small" style={{ display: "inline-block", marginTop: 32 }} to="/developers">Developer docs →</Link>
    </div>
  );
}

function usePref(key: string, initial: string | boolean) {
  const [v, setV] = useState(() => {
    try {
      const s = localStorage.getItem(key);
      return s === null ? initial : typeof initial === "boolean" ? s === "true" : s;
    } catch { return initial; }
  });
  const set = (x: string | boolean) => { setV(x); try { localStorage.setItem(key, String(x)); } catch { /* ignore */ } };
  return [v, set] as const;
}

function TotpSetup() {
  const [setup, setSetup] = useState<{ secret: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const start = async () => {
    setError(""); setMsg("");
    try {
      const r = await setupTotp();
      setSetup({ secret: r.secret, qr: await QRCode.toDataURL(r.otpauth, { margin: 1, width: 168 }) });
    } catch (e) { setError((e as Error).message); }
  };
  const verify = async () => {
    setError("");
    try { await verifyTotp(code); setSetup(null); setMsg("Authenticator turned on. You'll be asked for a code when your domain looks risky."); }
    catch (e) { setError((e as Error).message); }
  };
  return (
    <div style={{ marginTop: 40, borderTop: "1px solid var(--line)", paddingTop: 24 }}>
      <p className="t-small" style={{ fontWeight: 500 }}>Authenticator app (TOTP)</p>
      <p className="t-small fg2" style={{ marginTop: 8 }}>If your company domain ever changes owner, this is how you still get in: email alone won't be trusted.</p>
      {!setup && <button type="button" className="btn btn-secondary btn-sm" style={{ marginTop: 16, height: 36 }} onClick={start}>Set up authenticator</button>}
      {setup && (
        <div style={{ marginTop: 16, display: "flex", gap: 24, flexWrap: "wrap", alignItems: "flex-start" }}>
          <img src={setup.qr} width={168} height={168} alt="QR code for your authenticator app" style={{ borderRadius: 8, background: "#fff" }} />
          <div style={{ flex: "1 1 200px" }}>
            <p className="t-small">Scan it, or enter this key:</p>
            <p className="mono" style={{ marginTop: 8, wordBreak: "break-all" }}>{setup.secret}</p>
            <label className="label" htmlFor="totp" style={{ marginTop: 16 }}>6-digit code</label>
            <div style={{ display: "flex", gap: 8 }}>
              <input id="totp" className="input mono" inputMode="numeric" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} style={{ height: 36 }} />
              <button type="button" className="btn btn-primary btn-sm" style={{ height: 36 }} onClick={verify} disabled={code.length < 6}>Turn on</button>
            </div>
          </div>
        </div>
      )}
      {msg && <p className="t-small" role="status" style={{ marginTop: 12 }}>{msg}</p>}
      {error && <ErrorNote message={error} />}
    </div>
  );
}

export function SettingsPage() {
  const { theme, setTheme } = useTheme();
  const [org, setOrg] = usePref("dg_org", "My company");
  const [n1, setN1] = usePref("dg_n1", true);
  const [n2, setN2] = usePref("dg_n2", true);
  const [n3, setN3] = usePref("dg_n3", false);
  const box = { width: 16, height: 16, accentColor: "var(--fg)" };
  const row = { display: "flex", alignItems: "center", gap: 16, minHeight: 48, fontSize: 15, borderTop: "1px solid var(--line)" };
  return (
    <div style={{ maxWidth: 520 }}>
      <h1 className="t-h3">Settings</h1>
      <div style={{ marginTop: 32 }}><label className="label" htmlFor="st-org">Organization</label><input id="st-org" className="input" value={org as string} onChange={(e) => setOrg(e.target.value)} /></div>
      <div style={{ marginTop: 32, display: "flex", flexDirection: "column" }}>
        <label style={row}><input type="checkbox" checked={n1 as boolean} onChange={(e) => setN1(e.target.checked)} style={box} />Email me when a takeover is blocked</label>
        <label style={row}><input type="checkbox" checked={n2 as boolean} onChange={(e) => setN2(e.target.checked)} style={box} />Email me when a domain moves to Watch</label>
        <label style={row}><input type="checkbox" checked={n3 as boolean} onChange={(e) => setN3(e.target.checked)} style={box} />Weekly summary</label>
        <label style={{ ...row, borderBottom: "1px solid var(--line)" }}><input type="checkbox" checked={theme === "dark"} onChange={(e) => setTheme(e.target.checked ? "dark" : "light")} style={box} />Dark theme</label>
      </div>
      <TotpSetup />
    </div>
  );
}

export const NODE_INSTALL = "npm install https://github.com/SYMOIZ/domainguard/releases/download/sdk-v1.0.0/domainguard-sdk-1.0.0.tgz";
export const PY_INSTALL = 'pip install "git+https://github.com/SYMOIZ/domainguard.git#subdirectory=sdk/python"';

export function CheckPage() {
  return (
    <div>
      <h1 className="t-h3">Check a domain</h1>
      <p className="t-small fg2" style={{ marginTop: 8, maxWidth: 760 }}>Look up any domain or email live and see exactly why it is Safe, Watch, Freeze or Block. Add the date your users signed up to catch domains that were re-registered by someone else.</p>
      <div style={{ marginTop: 24 }}><CheckPanel /></div>
    </div>
  );
}
