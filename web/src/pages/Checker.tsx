import { FormEvent, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, CheckResult } from "../api";
import { Container, ErrorNote, fmtDate, fmtWhen, LifecycleTrack, Pill, SiteLayout, Skeleton, trackPosition } from "../components/ui";

const SAMPLES = ["sapcotechnology.com", "amazon.com", "acme-labs.test", "wikipedia.org", "gmail.com"];

export default function Checker() {
  const [params, setParams] = useSearchParams();
  const [query, setQuery] = useState(params.get("q") || "");
  const [since, setSince] = useState(params.get("since") || "");
  const [result, setResult] = useState<CheckResult | null>(null);
  const [checkedAt, setCheckedAt] = useState<string>("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const run = async (value: string) => {
    const v = value.trim().toLowerCase();
    if (!v) return;
    setLoading(true); setError(""); setResult(null);
    setParams(since ? { q: v, since } : { q: v }, { replace: true });
    try {
      setResult(await api.publicCheck(v, since || undefined));
      setCheckedAt(new Date().toISOString());
    } catch (e) {
      setError((e as { status?: number }).status === 429 ? "Too many checks right now. Wait a few seconds and try again." : (e as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const q = params.get("q");
    if (q) run(q);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = (e: FormEvent) => { e.preventDefault(); run(query); };
  const track = result ? trackPosition({ verdict: result.verdict, expiresAt: result.expiresAt, status: [] }) : null;

  return (
    <SiteLayout>
      <main style={{ padding: "clamp(80px,11vw,144px) 0 clamp(80px,10vw,128px)" }}>
        <Container>
          <div style={{ maxWidth: 640 }}>
            <p className="t-meta">Free checker</p>
            <h1 className="t-h1" style={{ marginTop: 16, textWrap: "balance" } as React.CSSProperties}>Is your email domain at risk?</h1>
            <p className="t-lead" style={{ marginTop: 24 }}>Enter a domain or an email address. No login needed.</p>
            <form onSubmit={submit} style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 40 }}>
              <label className="sr" htmlFor="chk">Domain or email address</label>
              <input id="chk" className="input" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="acme-labs.io" style={{ flex: "1 1 240px", width: "auto" }} />
              <button className="btn btn-primary" type="submit" disabled={loading}>{loading ? "Checking…" : "Check"}</button>
            </form>
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 12, marginTop: 12 }}>
              <label className="t-small fg2" htmlFor="since">Your users signed up with it before (optional)</label>
              <input id="since" className="input" type="date" value={since} onChange={(e) => setSince(e.target.value)} style={{ width: 180, height: 36, fontSize: 14 }} />
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: "0 16px", marginTop: 8 }}>
              <span className="t-small fg2">Try</span>
              {SAMPLES.map((n) => (
                <button key={n} type="button" className="tab mono" style={{ marginRight: 0, height: 44 }} onClick={() => { setQuery(n); run(n); }}>{n}</button>
              ))}
            </div>

            {loading && (
              <div style={{ marginTop: 48, borderTop: "1px solid var(--line)", paddingTop: 24, display: "grid", gap: 16 }} aria-busy="true">
                <Skeleton w="40%" h={24} /><Skeleton /><Skeleton /><Skeleton w="70%" />
              </div>
            )}
            {error && <ErrorNote message={error} />}
            {result && track && (
              <div style={{ marginTop: 48, borderTop: "1px solid var(--line)" }}>
                <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 16, padding: "24px 0" }}>
                  <h2 className="mono" style={{ fontSize: 24, lineHeight: "32px", fontWeight: 500, letterSpacing: "-0.02em" }}>{result.domain}</h2>
                  <Pill verdict={result.verdict} />
                </div>
                {result.verdict !== "Skipped" && <div style={{ padding: "8px 0 24px" }}><LifecycleTrack pos={track.pos} /><p className="mono fg2" style={{ marginTop: 8 }}>{track.label}</p></div>}
                <div className="dl"><span className="t-small fg2">Registered</span><span className="mono">{fmtDate(result.registeredAt)}</span></div>
                <div className="dl"><span className="t-small fg2">Expires</span><span className="mono">{fmtDate(result.expiresAt)}</span></div>
                {result.registrar && <div className="dl"><span className="t-small fg2">Registrar</span><span className="mono">{result.registrar}</span></div>}
                {result.transferredAt && <div className="dl"><span className="t-small fg2">Last transfer</span><span className="mono">{fmtDate(result.transferredAt)}</span></div>}
                <div className="dl"><span className="t-small fg2">Nameservers</span><span className="mono" style={{ textAlign: "right" }}>{(result.nameservers || []).slice(0, 2).join(", ") || "—"}</span></div>
                <div className="dl"><span className="t-small fg2">Source</span><span className="mono">{result.source}</span></div>
                <div className="dl" style={{ borderBottom: "1px solid var(--line)" }}><span className="t-small fg2">Checked</span><span className="mono">{fmtWhen(checkedAt)}</span></div>
                {result.reasons.map((r, i) => <p key={i} className="t-body" style={{ marginTop: i ? 8 : 24 }}>{r}</p>)}
                <p className="t-small fg2" style={{ marginTop: 16 }}>
                  Live check of public RDAP and DNS data.{!since && " Add the date your users signed up to catch a domain that was re-registered by someone else."}
                  {result.domain.endsWith(".test") && " .test domains are attack-replay fixtures, not real domains."}
                </p>
              </div>
            )}
            <p className="t-small" style={{ marginTop: 64 }}><Link className="link" to="/signin?mode=signup">Watch every domain your users sign up with →</Link></p>
          </div>
        </Container>
      </main>
    </SiteLayout>
  );
}
