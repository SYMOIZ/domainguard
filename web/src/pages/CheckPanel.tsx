import { FormEvent, useState } from "react";
import { api, CheckResult } from "../api";
import { ErrorNote, fmtDate, LifecycleTrack, Pill, Skeleton, trackPosition } from "../components/ui";

const SAMPLES = ["sapcotechnology.com", "acme-labs.test", "amazon.com", "gmail.com", "saffron-foods.test"];

const MEANING: Record<string, { title: string; action: string }> = {
  Safe: { title: "Nothing changed. This domain is safe to trust.", action: "Password-reset emails go out as normal." },
  Watch: { title: "Something is moving. Keep an eye on it.", action: "Resets still go out, but the domain owner should be warned." },
  Freeze: { title: "The domain is dying or not registered.", action: "Hold every password reset. Ask for a second proof (authenticator code)." },
  Block: { title: "Someone new owns this domain now.", action: "Never send a reset email. Revoke sessions. Require a second proof." },
  Unknown: { title: "We couldn't reach the registry right now.", action: "Treat as unsafe until a check succeeds (fail-closed)." },
  Skipped: { title: "A personal email provider (Gmail, Outlook…).", action: "Nobody can buy these domains, so they aren't checked." },
};

const Row = ({ k, v, help }: { k: string; v: React.ReactNode; help: string }) => (
  <div style={{ display: "grid", gridTemplateColumns: "180px minmax(0,1fr) minmax(0,1.2fr)", gap: 16, padding: "12px 0", borderTop: "1px solid var(--line)", alignItems: "baseline" }}>
    <span className="t-small fg2">{k}</span><span className="mono" style={{ overflowWrap: "anywhere" }}>{v}</span><span className="t-small fg2">{help}</span>
  </div>
);

export default function CheckPanel({ compact }: { compact?: boolean }) {
  const [q, setQ] = useState("");
  const [since, setSince] = useState("");
  const [r, setR] = useState<CheckResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [took, setTook] = useState(0);

  const run = async (value: string) => {
    const v = value.trim().toLowerCase();
    if (!v) return;
    setQ(v); setBusy(true); setErr(""); setR(null);
    const t = performance.now();
    try { setR(await api.publicCheck(v, since || undefined)); setTook((performance.now() - t) / 1000); }
    catch (e) { setErr((e as Error).message); }
    finally { setBusy(false); }
  };
  const submit = (e: FormEvent) => { e.preventDefault(); run(q); };
  const t = r ? trackPosition({ verdict: r.verdict, expiresAt: r.expiresAt, status: r.status || [] }) : null;
  const m = r ? MEANING[r.verdict] : null;

  return (
    <div style={{ border: "1px solid var(--line)", borderRadius: 12, padding: compact ? 24 : 32, background: "var(--bg)" }}>
      <p className="t-small" style={{ fontWeight: 600 }}>Check any domain, live</p>
      <p className="t-small fg2" style={{ marginTop: 4 }}>Type a domain or an email address. DomainGuard reads the public registry (RDAP) and DNS right now and tells you if email at that domain can still be trusted.</p>
      <form onSubmit={submit} style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 16 }}>
        <input className="input" placeholder="yourcompany.com or ali@yourcompany.com" value={q} onChange={(e) => setQ(e.target.value)} style={{ flex: "1 1 280px", width: "auto" }} />
        <button className="btn btn-primary" type="submit" disabled={busy}>{busy ? "Checking…" : "Check domain"}</button>
      </form>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center", marginTop: 12 }}>
        <label className="t-small fg2" htmlFor="cp-since">Users signed up before (optional):</label>
        <input id="cp-since" className="input" type="date" value={since} onChange={(e) => setSince(e.target.value)} style={{ width: 170, height: 36, fontSize: 14 }} />
        <span className="t-small fg2">Try:</span>
        {SAMPLES.map((s) => <button key={s} type="button" className="tab mono" style={{ height: 32, marginRight: 0 }} onClick={() => run(s)}>{s}</button>)}
      </div>
      {busy && <div style={{ marginTop: 24, display: "grid", gap: 12 }}><Skeleton w="40%" h={24} /><Skeleton /><Skeleton w="70%" /></div>}
      {err && <ErrorNote message={err} />}
      {r && t && m && (
        <div style={{ marginTop: 28 }}>
          <div style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", alignItems: "center", gap: 16 }}>
            <span className="mono" style={{ fontSize: 26, fontWeight: 500 }}>{r.domain}</span><Pill verdict={r.verdict} />
          </div>
          <div style={{ marginTop: 16, padding: 16, borderRadius: 8, background: "var(--bg2)" }}>
            <p style={{ fontWeight: 600 }}>{m.title}</p>
            <p className="t-small fg2" style={{ marginTop: 4 }}>What your app should do: {m.action}</p>
          </div>
          {r.verdict !== "Skipped" && (
            <div style={{ marginTop: 20 }}><LifecycleTrack pos={t.pos} labels /><p className="mono fg2" style={{ marginTop: 8 }}>Where it is in its life: {t.label}</p></div>
          )}
          <div style={{ marginTop: 20 }}>
            {r.reasons.map((x, i) => <p key={i} className="t-body" style={{ marginTop: i ? 6 : 0 }}>• {x}</p>)}
          </div>
          <div style={{ marginTop: 20 }}>
            <Row k="Registered" v={fmtDate(r.registeredAt)} help="If this date changes, the domain was dropped and bought by someone else." />
            <Row k="Expires" v={fmtDate(r.expiresAt)} help="Under 30 days = Watch. After expiry it goes to grace, redemption, then anyone can buy it." />
            <Row k="Registrar" v={r.registrar || "—"} help="A change of registrar often means a change of owner." />
            <Row k="Status" v={(r.status || []).join(", ") || "—"} help={'"redemption period" or "pending delete" = dying (Freeze).'} />
            <Row k="Nameservers" v={(r.nameservers || []).join(", ") || "—"} help="Who controls the domain's DNS. New nameservers = possible new owner." />
            <Row k="Mail servers" v={(r.mx || []).join(", ") || "—"} help="Where its email is delivered. If these change, someone else may receive the resets." />
            <Row k="Source" v={`${r.source} · ${took.toFixed(2)} s`} help="rdap+dns = full registry data; dns-only = this TLD has no registry API." />
          </div>
        </div>
      )}
    </div>
  );
}
