import { useEffect, useRef, useState } from "react";
import { Container, SiteLayout } from "../components/ui";

interface Replay {
  stack: string; ranAt: string; takeoversSucceeded: number; cases: number;
  falseAlarms: number; blockingFalseAlarms?: number; watchOnly?: number; stableChecked: number;
  liveCheckSecondsMedian: number | null; sweepDetectSecondsMax: number | null;
  caseResults: { id: number; domain: string; kind: string; takeover: boolean; reset_api_verdict: string | null }[];
}

export default function Demo() {
  const [data, setData] = useState<{ before?: Replay; after?: Replay } | null>(null);
  const [step, setStep] = useState(-1);
  const timer = useRef<number>();

  useEffect(() => {
    fetch(`${import.meta.env.BASE_URL}replay.json`).then((r) => (r.ok ? r.json() : null)).then(setData).catch(() => setData(null));
    return () => window.clearInterval(timer.current);
  }, []);

  const total = data?.before?.cases || 20;
  const run = () => {
    window.clearInterval(timer.current);
    setStep(0);
    timer.current = window.setInterval(() => setStep((s) => {
      if (s + 1 >= total) window.clearInterval(timer.current);
      return Math.min(total, s + 1);
    }), 140);
  };
  const shown = Math.max(0, step);
  const done = step >= total;
  const left = data?.before ? data.before.caseResults.slice(0, shown).filter((c) => c.takeover).length : shown;
  const right = data?.after ? data.after.caseResults.slice(0, shown).filter((c) => c.takeover).length : 0;

  const Side = ({ title, steps, bar, children, outcome, border }: { title: string; steps: string[]; bar: string; children: React.ReactNode; outcome: string; border?: boolean }) => (
    <div style={{ flex: "1 1 440px", minWidth: 0, padding: border ? "0 clamp(0px,3vw,48px)" : "0 clamp(0px,3vw,48px) 0 0", borderLeft: border ? "1px solid var(--line)" : undefined }}>
      <h2 className="t-h3">{title}</h2>
      <div style={{ marginTop: 24, borderBottom: "1px solid var(--line)" }}>
        {steps.map((s, i) => (
          <div key={i} style={{ display: "flex", gap: 16, padding: "16px 0", borderTop: "1px solid var(--line)" }}>
            <span className="t-meta" style={{ flex: "0 0 56px" }}>Step {i + 1}</span><span className="t-body">{s}</span>
          </div>
        ))}
      </div>
      <div style={{ marginTop: 32 }}>
        <div className="win"><div className="win-bar mono">{bar}</div><div style={{ padding: 24 }}>{children}</div></div>
        <p className="t-body" style={{ marginTop: 24, fontWeight: 500 }}>{outcome}</p>
      </div>
    </div>
  );

  return (
    <SiteLayout>
      <section style={{ padding: "clamp(80px,11vw,144px) 0 clamp(48px,6vw,80px)" }}>
        <Container>
          <p className="t-meta">Demo</p>
          <h1 className="t-h1" style={{ marginTop: 16, maxWidth: 720, textWrap: "balance" } as React.CSSProperties}>Same attack. Two outcomes.</h1>
          <p className="t-lead" style={{ maxWidth: 600, marginTop: 24 }}>Twenty accounts at expired domains. The attacker tries each one: password reset in the app, reset straight through Cognito, and Sign in with Google.</p>
          <div style={{ marginTop: 40 }}>
            <button type="button" className="btn btn-primary" onClick={run}>{step < 0 ? "Run the attack" : done ? "Run it again" : "Running…"}</button>
          </div>
        </Container>
      </section>
      <section style={{ paddingBottom: "clamp(64px,9vw,128px)" }}>
        <Container>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "64px 0", borderTop: "1px solid var(--line)", paddingTop: 48 }}>
            <Side title="Without DomainGuard" bar="app.helio.example/home"
              steps={["The attacker registers acme.com for about $12.", "They open the app and choose Forgot password for ali@acme.com.", "The reset email lands in the attacker's inbox. They click the link."]}
              outcome="The attacker is inside. Ali was never asked anything.">
              <p style={{ fontSize: 16, fontWeight: 600, letterSpacing: "-0.01em" }}>Signed in as Ali</p>
              <div style={{ marginTop: 16 }}>
                <div className="dl"><span>Payslip — October.pdf</span><span className="fg2">Open</span></div>
                <div className="dl"><span>Tax form 2025.pdf</span><span className="fg2">Open</span></div>
                <div className="dl"><span>Private messages</span><span className="fg2 mono">212 unread</span></div>
              </div>
            </Side>
            <Side title="With DomainGuard" bar="app.helio.example/verify" border
              steps={["The attacker registers acme.com for about $12.", "They open the app and choose Forgot password for ali@acme.com.", "DomainGuard checks acme.com before anything is sent."]}
              outcome="No reset email is sent. The attacker has nothing to type. Ali still gets in with his authenticator.">
              <div style={{ display: "flex", alignItems: "center", gap: 16 }}><span className="pill block">Block</span><span className="mono">acme.com</span></div>
              <p style={{ marginTop: 16 }}>acme.com was registered again on 2026-11-19 by a new owner.</p>
              <p className="t-meta" style={{ marginTop: 24 }}>Enter your authenticator code</p>
              <div className="fake-in mono" style={{ letterSpacing: "0.3em" }}>• • • • • •</div>
            </Side>
          </div>

          <div style={{ marginTop: 96, borderTop: "1px solid var(--line)", paddingTop: 48 }}>
            <p className="t-meta">Takeovers</p>
            <p aria-live="polite" style={{ marginTop: 16, fontSize: "clamp(40px,7vw,88px)", lineHeight: 1.05, fontWeight: 600, letterSpacing: "-0.04em" }}>
              {left} of {total} <span className="fg2">→</span> {right} of {total}
            </p>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "8px 64px", marginTop: 16 }}>
              <span className="t-small fg2">Without DomainGuard</span><span className="t-small fg2">With DomainGuard</span>
            </div>
            <div style={{ maxWidth: 480, height: 2, background: "var(--line)", marginTop: 32 }}>
              <div style={{ height: 2, background: "var(--fg)", width: `${(shown / total) * 100}%`, transition: "width 140ms linear" }} />
            </div>
            {data?.before && data?.after ? (
              <div style={{ marginTop: 48, overflowX: "auto" }}>
                <div style={{ minWidth: 640 }}>
                  <div className="th" style={{ display: "grid", gridTemplateColumns: "minmax(0,1.3fr) minmax(0,1fr) minmax(0,1fr)", gap: 16, padding: "0 8px 8px" }}>
                    <span>Measured by the attack replay</span><span>Before (guard off)</span><span>After (guard on)</span>
                  </div>
                  {[
                    ["Takeovers succeeded", `${data.before.takeoversSucceeded} of ${data.before.cases}`, `${data.after.takeoversSucceeded} of ${data.after.cases}`],
                    ["Time to detect", "never", `${data.after.liveCheckSecondsMedian ?? "—"} s at the first attempt · sweep ≤ ${data.after.sweepDetectSecondsMax ?? "—"} s`],
                    ["False alarms (200 stable domains)", String(data.before.falseAlarms),
                      `${data.after.falseAlarms} (${data.after.blockingFalseAlarms ?? "?"} blocking, ${data.after.watchOnly ?? "?"} Watch only)`],
                  ].map(([k, a, b]) => (
                    <div key={k} className="row-link" style={{ gridTemplateColumns: "minmax(0,1.3fr) minmax(0,1fr) minmax(0,1fr)" }}>
                      <span className="t-small">{k}</span><span className="mono">{a}</span><span className="mono">{b}</span>
                    </div>
                  ))}
                  <div style={{ borderTop: "1px solid var(--line)" }} />
                  <p className="t-small fg2" style={{ marginTop: 16 }}>Real runs against the live API ({data.after.ranAt.slice(0, 10)}): guard off vs guard on. Victims live on reserved .test domains; their registry data comes from saved RDAP fixtures.</p>
                </div>
              </div>
            ) : (
              <p className="t-small fg2" style={{ marginTop: 32 }}>Replay results aren't bundled with this build yet.</p>
            )}
          </div>
        </Container>
      </section>
    </SiteLayout>
  );
}
