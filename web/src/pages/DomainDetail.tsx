import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, ApiError, DomainDetail as Detail } from "../api";
import { ErrorNote, fmtDate, fmtWhen, LifecycleTrack, Pill, Skeleton, trackPosition } from "../components/ui";
import { alertTitle } from "./Dashboard";

const FIELDS: { key: string; label: string; fmt: (v: unknown) => string }[] = [
  { key: "registeredAt", label: "Registered", fmt: (v) => fmtDate(v as string) },
  { key: "expiresAt", label: "Expires", fmt: (v) => fmtDate(v as string) },
  { key: "status", label: "Status", fmt: (v) => ((v as string[]) || []).join(", ") || "—" },
  { key: "nameservers", label: "Nameservers", fmt: (v) => ((v as string[]) || []).join(", ") || "—" },
  { key: "mx", label: "Mail servers", fmt: (v) => ((v as string[]) || []).join(", ") || "—" },
  { key: "resolves", label: "Resolves", fmt: (v) => (v === false ? "no" : "yes") },
  { key: "hash", label: "Fingerprint", fmt: (v) => (v ? `${String(v).slice(0, 12)}…` : "—") },
];

const ATTEMPT: Record<string, string> = {
  reset_blocked: "Password reset", reset_allowed: "Password reset", login_blocked: "Sign-in",
  login_stepup: "Sign-in", sub_changed: "Google sign-in", verdict_change: "Daily check",
};
const OUTCOME: Record<string, string> = {
  reset_blocked: "Blocked. No email sent, email unverified, sessions revoked.",
  reset_allowed: "Allowed. Reset email sent.",
  login_blocked: "Blocked. No authenticator to step up with.",
  login_stepup: "Asked for an authenticator code.",
  sub_changed: "Flagged. Google account differs from the one first seen.",
  verdict_change: "Verdict updated.",
};

export default function DomainDetail() {
  const { domain = "" } = useParams();
  const navigate = useNavigate();
  const [d, setD] = useState<Detail | null>(null);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  useEffect(() => {
    api.domain(domain).then(setD).catch((e) => {
      if (e instanceof ApiError && e.status === 401) navigate("/signin");
      else setError(e instanceof ApiError && e.status === 404 ? `${domain} isn't on the watch list.` : e.message);
    });
  }, [domain, navigate]);

  if (error) return <><Link className="t-small fg2" to="/app/domains">← Domains</Link><ErrorNote message={error} /></>;
  if (!d) return <div aria-busy="true" style={{ display: "grid", gap: 16 }}><Skeleton w={240} h={32} /><Skeleton /><Skeleton h={160} /></div>;

  const t = trackPosition({ ...d, status: d.current?.status });
  const changed = (k: string) => JSON.stringify((d.baseline as Record<string, unknown>)[k] ?? null) !== JSON.stringify((d.current as Record<string, unknown>)[k] ?? null);
  const cols = "128px minmax(0,1fr) minmax(0,1fr)";
  const ucols = "minmax(0,1.4fr) minmax(0,1fr) minmax(0,1fr) minmax(0,2fr)";
  const why = { Block: "Why it is blocked", Freeze: "Why it is frozen", Watch: "Why we're watching it", Unknown: "Why it's held", Safe: "Status", Skipped: "Status" }[d.verdict];

  return (
    <div style={{ maxWidth: 960 }}>
      <Link className="t-small fg2" style={{ display: "inline-block", padding: "8px 0" }} to="/app/domains">← Domains</Link>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 16, marginTop: 16 }}>
        <h1 className="mono" style={{ fontSize: 32, lineHeight: "40px", fontWeight: 500, letterSpacing: "-0.02em" }}>{d.domain}</h1>
        <Pill verdict={d.verdict} live={d.verdict === "Block"} />
      </div>
      <p className="t-small fg2" style={{ marginTop: 8 }}>
        {d.affectedUsers.length} user{d.affectedUsers.length === 1 ? "" : "s"} signed up with this domain. Last checked {fmtWhen(d.lastChecked)}.
      </p>

      <div style={{ marginTop: 40 }}>
        <LifecycleTrack pos={t.pos} big labels />
        <p className="mono" style={{ marginTop: 16 }}>{t.label}</p>
      </div>

      <div style={{ marginTop: 40, borderTop: "1px solid var(--line)", paddingTop: 24, maxWidth: 680 }}>
        <p className="t-small" style={{ fontWeight: 500 }}>{why}</p>
        {d.reasons.map((r, i) => <p key={i} className="t-body" style={{ marginTop: 8 }}>{r}</p>)}
      </div>

      <h2 className="t-h3" style={{ marginTop: 64 }}>Before and now</h2>
      <div style={{ marginTop: 24, overflowX: "auto" }}>
        <div style={{ minWidth: 680 }}>
          <div className="th" style={{ display: "grid", gridTemplateColumns: cols, gap: 16, padding: "0 8px 8px" }}>
            <span /><span>Before, first seen ({fmtDate(d.firstSeen)})</span><span>Now, checked {fmtWhen(d.current?.checkedAt || d.lastChecked)}</span>
          </div>
          {FIELDS.map((f) => {
            const c = changed(f.key);
            return (
              <div key={f.key} style={{ display: "grid", gridTemplateColumns: cols, gap: 16, padding: 0, borderTop: "1px solid var(--line)", alignItems: "stretch" }}>
                <span className="t-small fg2" style={{ padding: "12px 8px" }}>{f.label}</span>
                <span className={`mono${c ? " dline del" : ""}`} style={c ? { padding: "12px 8px", display: "block" } : { padding: "12px 8px" }}>
                  {c ? <s>{f.fmt((d.baseline as Record<string, unknown>)[f.key])}</s> : f.fmt((d.baseline as Record<string, unknown>)[f.key])}
                </span>
                <span className={`mono${c ? " dline add" : ""}`} style={{ padding: "12px 8px", display: "block", fontWeight: 500 }}>
                  {f.fmt((d.current as Record<string, unknown>)[f.key])}{c && <span className="t-meta" style={{ marginLeft: 16, color: "inherit" }}>Changed</span>}
                </span>
              </div>
            );
          })}
          <div style={{ borderTop: "1px solid var(--line)" }} />
        </div>
      </div>

      <h2 className="t-h3" style={{ marginTop: 64 }}>Affected users</h2>
      <p className="t-small fg2" style={{ marginTop: 8 }}>
        {d.blockedAttempts.length} attempt{d.blockedAttempts.length === 1 ? "" : "s"} blocked.{d.blockedAttempts.length ? " No one was signed in by email." : ""}
      </p>
      <div style={{ marginTop: 24, overflowX: "auto" }}>
        <div style={{ minWidth: 720 }}>
          <div className="th" style={{ display: "grid", gridTemplateColumns: ucols, gap: 16, padding: "0 8px 8px" }}><span>User</span><span>Attempt</span><span>When</span><span>Outcome</span></div>
          {d.alerts.filter((a) => a.email).map((a, i) => (
            <div key={i} style={{ display: "grid", gridTemplateColumns: ucols, gap: 16, padding: "12px 8px", borderTop: "1px solid var(--line)", alignItems: "baseline" }} title={alertTitle(a)}>
              <span className="mono" style={{ fontWeight: 500, overflowWrap: "anywhere" }}>{a.email}</span>
              <span className="t-small">{ATTEMPT[a.action] || a.action}{a.channel === "cognito" ? " (Cognito)" : ""}</span>
              <span className="mono fg2">{fmtWhen(a.at)}</span><span className="t-small">{OUTCOME[a.action] || a.reason}</span>
            </div>
          ))}
          {d.affectedUsers.filter((u) => !d.alerts.some((a) => a.email === u.email)).map((u) => (
            <div key={u.userId} style={{ display: "grid", gridTemplateColumns: ucols, gap: 16, padding: "12px 8px", borderTop: "1px solid var(--line)", alignItems: "baseline" }}>
              <span className="mono" style={{ fontWeight: 500, overflowWrap: "anywhere" }}>{u.email}</span><span className="t-small fg2">—</span>
              <span className="mono fg2">since {fmtDate(u.createdAt)}</span><span className="t-small fg2">{u.stepUpRequired ? "Must step up at next sign-in." : "No attempts."}</span>
            </div>
          ))}
          <div style={{ borderTop: "1px solid var(--line)" }} />
        </div>
      </div>

      {d.history.length > 1 && (
        <>
          <h2 className="t-h3" style={{ marginTop: 64 }}>Check history</h2>
          <div style={{ marginTop: 16, display: "flex", flexWrap: "wrap", gap: 8 }}>
            {d.history.slice(-12).map((h, i) => <span key={i} title={fmtWhen(h.at)}><Pill verdict={h.verdict} small /></span>)}
          </div>
        </>
      )}

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 48 }}>
        {d.affectedUsers.length > 0 && d.verdict !== "Safe" && (
          <button type="button" className="btn btn-primary" onClick={() => setNote("Re-verification emails aren't sent in this demo. The affected users are already marked to step up at their next sign-in.")}>
            Ask all {d.affectedUsers.length} users to re-verify
          </button>
        )}
        <Link className="btn btn-secondary" to="/app/domains">Back to domains</Link>
      </div>
      {note && <p className="t-small fg2" role="status" style={{ marginTop: 16 }}>{note}</p>}
    </div>
  );
}
