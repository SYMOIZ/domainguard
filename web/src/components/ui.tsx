import { ReactNode, createContext, useContext, useEffect, useState } from "react";
import { Link, NavLink } from "react-router-dom";
import type { Verdict } from "../api";

// ---------------------------------------------------------------- theme

type Theme = "light" | "dark";
const ThemeCtx = createContext<{ theme: Theme; setTheme: (t: Theme) => void }>({ theme: "light", setTheme: () => {} });

function readTheme(): Theme {
  try {
    return localStorage.getItem("dg_theme") === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<Theme>(readTheme);
  const setTheme = (t: Theme) => {
    setThemeState(t);
    try {
      localStorage.setItem("dg_theme", t);
    } catch {
      /* private mode */
    }
  };
  useEffect(() => {
    document.body.style.background = theme === "dark" ? "#0E0F11" : "#FFFFFF";
  }, [theme]);
  return (
    <ThemeCtx.Provider value={{ theme, setTheme }}>
      <div className="dg" data-theme={theme}>{children}</div>
    </ThemeCtx.Provider>
  );
}
export const useTheme = () => useContext(ThemeCtx);

// ---------------------------------------------------------------- verdict pill

export function Pill({ verdict, live, small }: { verdict: Verdict | string; live?: boolean; small?: boolean }) {
  const cls = (verdict || "unknown").toLowerCase();
  const map: Record<string, string> = { unknown: "freeze" };
  return (
    <span className={`pill ${map[cls] || cls}${live ? " live" : ""}`} style={small ? { height: 20 } : undefined}>
      {verdict}
    </span>
  );
}

// ---------------------------------------------------------------- Domain Lifecycle Track
//
// Registered -> Active -> Expiry -> Grace (30d) -> Redemption (30d) -> Pending delete (5d) -> Re-registered
// Segment widths follow the design: Active 36%, Grace 18%, Redemption 18%, Pending 10%, New owner 18%.

export const TRACK = [
  { key: "active", label: "Active", w: 36 },
  { key: "grace", label: "Grace", w: 18 },
  { key: "redemption", label: "Redemption", w: 18 },
  { key: "pending", label: "Pending", w: 10 },
  { key: "new", label: "New owner", w: 18 },
];

export interface TrackInput {
  verdict?: string | null;
  expiresAt?: string | null;
  status?: string[] | null;
  verdictChangedAt?: string | null;
}

const DAY = 86_400_000;

/** Marker position (percent) and a short plain label like "14d left" or "Redemption 20d". */
export function trackPosition(d: TrackInput, now = Date.now()): { pos: number; label: string } {
  const status = (d.status || []).map((s) => s.toLowerCase());
  const exp = d.expiresAt ? Date.parse(d.expiresAt) : NaN;
  const since = Number.isFinite(exp) ? Math.floor((now - exp) / DAY) : NaN;
  if (d.verdict === "Block") {
    const at = d.verdictChangedAt ? Math.max(0, Math.floor((now - Date.parse(d.verdictChangedAt)) / DAY)) : null;
    return { pos: 88, label: at === null ? "New owner" : at === 0 ? "Taken today" : `Taken ${at}d ago` };
  }
  if (status.some((s) => s.includes("pending delete"))) return { pos: 77, label: "Pending delete" };
  if (d.verdict === "Freeze" && !d.expiresAt && !status.length) return { pos: 81, label: "Not registered: anyone can buy it" };
  if (status.some((s) => s.includes("redemption"))) {
    const into = Number.isFinite(since) ? Math.min(30, Math.max(0, since - 30)) : 10;
    return { pos: 54 + (18 * into) / 30, label: `Redemption ${30 - into}d` };
  }
  if (Number.isFinite(since) && since >= 0) {
    const into = Math.min(30, since);
    return { pos: 36 + (18 * into) / 30, label: `Grace ${30 - into}d` };
  }
  if (Number.isFinite(exp)) {
    const left = Math.max(0, Math.floor((exp - now) / DAY));
    return { pos: Math.max(8, 36 - left / 10), label: left <= 60 ? `${left}d left` : `${Math.round(left / 30)} mo left` };
  }
  return { pos: 20, label: "No expiry data" };
}

export function LifecycleTrack({ pos, big, labels }: { pos: number; big?: boolean; labels?: boolean }) {
  return (
    <div>
      <span className={`trk${big ? " big" : ""}`} role="img" aria-label={`Domain lifecycle track, marker at ${Math.round(pos)}%`}>
        {TRACK.map((s, i) => <i key={s.key} className={`s${i}`} style={{ width: `${s.w}%` }} />)}
        <span className="trk-m" style={{ left: `${pos}%` }} />
      </span>
      {labels && (
        <div style={{ display: "flex", gap: 2, marginTop: 12, fontSize: 12, lineHeight: "16px" }} className="fg2">
          {TRACK.map((s) => (
            <span key={s.key} style={{ width: `${s.w}%`, overflow: "hidden", whiteSpace: "nowrap" }}>{s.label}</span>
          ))}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- charts

export function Sparkline({ values, stroke = "var(--fg2)" }: { values: number[]; stroke?: string }) {
  const max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${((i / Math.max(1, values.length - 1)) * 160).toFixed(1)},${(25 - (v / max) * 22).toFixed(1)}`);
  return (
    <svg viewBox="0 0 160 28" width="100%" height="28" preserveAspectRatio="none" aria-hidden="true" style={{ display: "block" }}>
      <polyline points={pts.join(" ")} style={{ fill: "none", stroke, strokeWidth: 1.25, strokeLinejoin: "round", vectorEffect: "non-scaling-stroke" }} />
    </svg>
  );
}

export function LineChart({ series }: { series: { date: string; attempts: number; blocked: number }[] }) {
  const W = 960, H = 240, x0 = 32, x1 = 952, y0 = 208, y1 = 16;
  const max = Math.max(4, ...series.map((s) => s.attempts));
  const top = Math.ceil(max / 4) * 4;
  const x = (i: number) => x0 + ((x1 - x0) * i) / Math.max(1, series.length - 1);
  const y = (v: number) => y0 - ((y0 - y1) * v) / top;
  const line = (k: "attempts" | "blocked") => series.map((s, i) => `${x(i).toFixed(1)},${y(s[k]).toFixed(1)}`).join(" ");
  const fmt = (d: string) => new Date(d + "T00:00:00Z").toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
  const total = series.reduce((a, s) => a + s.blocked, 0);
  const totalAttempts = series.reduce((a, s) => a + s.attempts, 0);
  const last = series.length - 1;
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" style={{ display: "block", height: "auto", fontFamily: "inherit" }}
      aria-label={`Reset and sign-in attempts per day over 30 days: ${totalAttempts} attempts, ${total} blocked.`}>
      {[0, top / 2, top].map((v) => (
        <g key={v}>
          <line x1={x0} x2={x1} y1={y(v)} y2={y(v)} style={{ stroke: "var(--line)", strokeWidth: 1 }} />
          <text x={0} y={y(v) + 4} style={{ fill: "var(--fg2)", fontSize: 12 }}>{v}</text>
        </g>
      ))}
      <polyline points={line("attempts")} style={{ fill: "none", stroke: "var(--fg2)", strokeWidth: 1.5, strokeDasharray: "4 4", strokeLinejoin: "round" }} />
      <polyline points={line("blocked")} style={{ fill: "none", stroke: "var(--blk)", strokeWidth: 1.5, strokeLinejoin: "round", strokeLinecap: "round" }} />
      {series.length > 0 && <circle cx={x(last)} cy={y(series[last].blocked)} r={3} style={{ fill: "var(--blk)" }} />}
      {series.length > 0 && (
        <>
          <text x={x0} y={232} textAnchor="start" style={{ fill: "var(--fg2)", fontSize: 12 }}>{fmt(series[0].date)}</text>
          <text x={x(Math.floor(last / 2))} y={232} textAnchor="middle" style={{ fill: "var(--fg2)", fontSize: 12 }}>{fmt(series[Math.floor(last / 2)].date)}</text>
          <text x={x1} y={232} textAnchor="end" style={{ fill: "var(--fg2)", fontSize: 12 }}>{fmt(series[last].date)}</text>
        </>
      )}
    </svg>
  );
}

// ---------------------------------------------------------------- icons (1.5px line, 20x20)

const iconProps = { width: 16, height: 16, viewBox: "0 0 20 20", fill: "none", stroke: "currentColor", strokeWidth: 1.5,
  strokeLinecap: "round" as const, strokeLinejoin: "round" as const, "aria-hidden": true, style: { flex: "none" } };

export const Icons = {
  overview: <svg {...iconProps}><rect x="3" y="3" width="6" height="6" rx="1" /><rect x="11" y="3" width="6" height="6" rx="1" /><rect x="3" y="11" width="6" height="6" rx="1" /><rect x="11" y="11" width="6" height="6" rx="1" /></svg>,
  domains: <svg {...iconProps}><circle cx="10" cy="10" r="7" /><ellipse cx="10" cy="10" rx="3" ry="7" /><path d="M3 10h14" /></svg>,
  alerts: <svg {...iconProps}><path d="M5 8a5 5 0 0 1 10 0c0 4 1.5 5 1.5 5h-13S5 12 5 8Z" /><path d="M8.5 16.5a1.8 1.8 0 0 0 3 0" /></svg>,
  keys: <svg {...iconProps}><circle cx="7" cy="12" r="3.5" /><path d="M9.5 9.5 16 3M13.5 5.5l2 2" /></svg>,
  sdk: <svg {...iconProps}><path d="m7 6-4 4 4 4M13 6l4 4-4 4" /></svg>,
  settings: <svg {...iconProps}><path d="M3 6h9M15 6h2M3 14h2M8 14h9" /><circle cx="13.5" cy="6" r="1.5" /><circle cx="6.5" cy="14" r="1.5" /></svg>,
};

// ---------------------------------------------------------------- site chrome

export const Container = ({ children, style }: { children: ReactNode; style?: React.CSSProperties }) => (
  <div style={{ width: "100%", maxWidth: 1120, margin: "0 auto", padding: "0 clamp(16px,4vw,32px)", ...style }}>{children}</div>
);

export function Header() {
  const cls = ({ isActive }: { isActive: boolean }) => `nav-link${isActive ? " active" : ""}`;
  return (
    <header style={{ borderBottom: "1px solid var(--line)" }}>
      <Container>
        <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: "8px 24px", minHeight: 72, padding: "8px 0" }}>
          <Link className="wordmark" to="/"><Logo />DomainGuard</Link>
          <nav aria-label="Main" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
            <a className="nav-link" href="/#products">Product</a>
            <a className="nav-link" href="/#how">How it works</a>
            <NavLink className={cls} to="/developers">Developers</NavLink>
            <NavLink className={cls} to="/checker">Checker</NavLink>
            <NavLink className={cls} to="/signin">Sign in</NavLink>
            <Link className="btn btn-primary btn-sm" style={{ marginLeft: 8 }} to="/signin?mode=signup">Get started</Link>
          </nav>
        </div>
      </Container>
    </header>
  );
}

export function Footer() {
  return (
    <footer style={{ borderTop: "1px solid var(--line)" }}>
      <Container>
        <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: 40, padding: "64px 0 48px" }}>
          <div style={{ maxWidth: 320 }}>
            <Link className="wordmark" to="/"><Logo />DomainGuard</Link>
            <p className="t-small fg2" style={{ marginTop: 8 }}>Email is rented. Identity shouldn't be.</p>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 80 }}>
            <div style={{ display: "flex", flexDirection: "column", minWidth: 160 }}>
              <p className="t-meta" style={{ marginBottom: 8 }}>Product</p>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/app">Dashboard</Link>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/developers#sdk">SDK</Link>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/developers#api">REST API</Link>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/checker">Public checker</Link>
            </div>
            <div style={{ display: "flex", flexDirection: "column", minWidth: 160 }}>
              <p className="t-meta" style={{ marginBottom: 8 }}>Learn</p>
              <a className="t-small" style={{ padding: "8px 0" }} href="/#how">How it works</a>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/demo">Demo</Link>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/developers">Developers</Link>
              <Link className="t-small" style={{ padding: "8px 0" }} to="/signin">Sign in</Link>
            </div>
          </div>
        </div>
        <p className="t-small fg2" style={{ padding: "24px 0 48px", borderTop: "1px solid var(--line)" }}>© 2026 DomainGuard</p>
      </Container>
    </footer>
  );
}

export const SiteLayout = ({ children }: { children: ReactNode }) => (
  <>
    <Header />
    {children}
    <Footer />
  </>
);

// ---------------------------------------------------------------- formatting

export const fmtDate = (iso?: string | null) => (iso ? iso.slice(0, 10) : "—");

export function fmtWhen(iso?: string | null) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-US", { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}

export function fmtAgo(iso?: string | null) {
  if (!iso) return "never";
  const mins = Math.round((Date.now() - Date.parse(iso)) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const h = Math.round(mins / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}

export const Skeleton = ({ w = "100%", h = 12 }: { w?: number | string; h?: number }) => (
  <div className="sk" style={{ width: w, height: h }} />
);

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div style={{ borderTop: "1px solid var(--line)", borderBottom: "1px solid var(--line)", padding: "40px 8px" }}>
      <p className="t-small" style={{ fontWeight: 500 }}>{title}</p>
      {children && <p className="t-small fg2" style={{ marginTop: 8, maxWidth: 520 }}>{children}</p>}
    </div>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <p role="alert" className="t-small" style={{ marginTop: 16, padding: "12px 16px", borderRadius: 6, background: "var(--blk-bg)", color: "var(--blk-fg)" }}>
      {message}
    </p>
  );
}

// ---------------------------------------------------------------- logo: a shield with the lifecycle track's red "new owner" notch
export function Logo({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true" style={{ flex: "none" }}>
      <path d="M16 2.5 4.5 6.8v8.4c0 7.3 4.9 12.4 11.5 14.3 6.6-1.9 11.5-7 11.5-14.3V6.8L16 2.5Z" fill="var(--fg)" />
      <rect x="9" y="14.2" width="5.2" height="3.4" rx="1.2" fill="#30A46C" />
      <rect x="15.2" y="14.2" width="3.4" height="3.4" rx="1" fill="#FFB020" />
      <rect x="19.6" y="14.2" width="3.4" height="3.4" rx="1.2" fill="#E5484D" />
      <rect x="20.7" y="11.4" width="1.3" height="9" rx="0.65" fill="var(--bg)" />
    </svg>
  );
}
