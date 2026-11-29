import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Container, Icons, LifecycleTrack, SiteLayout, Sparkline } from "../components/ui";

// ---------------------------------------------------------------- tiny syntax highlighter (from the design)

type Tok = { t: string; c: string };
const KW: Record<string, string[]> = {
  node: ["import", "from", "const", "await", "async", "return", "if", "new"],
  python: ["import", "from", "def", "return", "if", "in"],
};
function tokenize(line: string, lang: string): Tok[] {
  const out: Tok[] = [];
  const re = /(\/\/.*|#.*)|("[^"]*"|'[^']*')|([A-Za-z_][A-Za-z0-9_]*)|(\s+)|(.)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    if (m[1]) out.push({ t: m[1], c: "c" });
    else if (m[2]) out.push({ t: m[2], c: "s" });
    else if (m[3]) out.push({ t: m[3], c: (KW[lang] || []).includes(m[3]) ? "k" : line[re.lastIndex] === "(" ? "f" : "p" });
    else out.push({ t: m[0], c: "p" });
  }
  return out;
}
function jsonLine(line: string): Tok[] {
  const m = /^(\s*)("[^"]+")(:\s*)(.*)$/.exec(line);
  if (!m) return [{ t: line, c: "p" }];
  return [{ t: m[1], c: "p" }, { t: m[2], c: "k" }, { t: m[3], c: "p" }, { t: m[4], c: m[4].startsWith('"') ? "s" : "p" }];
}
const Lines = ({ lines }: { lines: Tok[][] }) => (
  <>
    {lines.map((toks, i) => (
      <div className="ln" key={i}>
        <span className="no">{i + 1}</span>
        {toks.map((k, j) => <span key={j} className={k.c}>{k.t}</span>)}
      </div>
    ))}
  </>
);

export const CODE: Record<string, string> = {
  node: `import { DomainGuard } from "domainguard-sdk";

const guard = new DomainGuard({ apiKey: process.env.DOMAINGUARD_KEY });

app.post("/forgot-password", async (req, res) => {
  const result = await guard.check(req.body.email);

  if (result.shouldBlockEmailRecovery) {
    return res.redirect("/verify-another-way");
  }

  await sendResetEmail(req.body.email);
  res.sendStatus(204);
});`,
  python: `import os
from domainguard import DomainGuard

guard = DomainGuard(api_key=os.environ["DOMAINGUARD_KEY"])

def forgot_password(email):
    result = guard.check(email)

    if result.should_block_email_recovery:
        return ask_for_another_proof(email)

    send_reset_email(email)`,
};

const RESPONSE = `{
  "domain": "acme-labs.io",
  "verdict": "Block",
  "reasons": [
    "The domain was registered again on 25 Nov 2026 ..."
  ],
  "registeredAt": "2026-11-25T08:12:00Z",
  "expiresAt": "2027-11-25T00:00:00Z",
  "source": "rdap+dns"
}`.split("\n");

// ---------------------------------------------------------------- interactive fingerprint diff

const FIELDS = [
  { k: "reg", label: "registered", old: "2018-06-12", neu: "2026-11-25", fx: "block" },
  { k: "exp", label: "expires", old: "2027-12-14", neu: "2026-12-14", fx: "watch" },
  { k: "status", label: "status", old: "active", neu: "redemption (20d left)", fx: "freeze" },
  { k: "ns", label: "nameservers", old: "ns1.dnsowl.net ns2.dnsowl.net", neu: "ns1.parkhost.net ns2.parkhost.net", fx: "watch" },
  { k: "mx", label: "mail servers", old: "mx1.hostedmail.net", neu: "mx.tmpbox.net", fx: "watch" },
] as const;
const SEV: Record<string, number> = { safe: 0, watch: 1, freeze: 2, block: 3 };
const LABELS: Record<string, string> = { safe: "Safe", watch: "Watch", freeze: "Freeze", block: "Block" };
const TEXTS: Record<string, string> = {
  safe: "Nothing changed. Reset emails go out as normal.",
  watch: "Something moved: expiry is close or the nameservers or mail servers changed. Resets still go out, and the owner is warned.",
  freeze: "The domain is dying. Resets are held until another proof is given.",
  block: "Registered again by a new owner. Reset email not sent. Step-up required.",
};
const PRESETS: Record<string, string[]> = { safe: [], watch: ["exp"], freeze: ["status"], block: ["reg", "ns", "mx"] };
const POS: Record<string, number> = { safe: 20, watch: 35, freeze: 62, block: 88 };

function useTick(ms: number) {
  const [tick, setTick] = useState(20);
  useEffect(() => {
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return;
    const t = setInterval(() => setTick((x) => x + 1), ms);
    return () => clearInterval(t);
  }, [ms]);
  return tick;
}

export default function Home() {
  const tick = useTick(500);
  const navigate = useNavigate();
  const [heroDomain, setHeroDomain] = useState("");
  const [bandDomain, setBandDomain] = useState("");
  const [set, setSet] = useState<string[]>(["reg", "ns", "mx"]);
  const [lang, setLang] = useState("node");

  const phase = Math.floor(tick / 2) % 6;
  const h = {
    mpos: [28, 46, 87, 87, 87, 87][phase],
    pillCls: ["safe", "watch", "block", "block", "block", "block"][phase],
    pillLabel: ["Safe", "Watch", "Block", "Block", "Block", "Block"][phase],
    status: ["status: active", "status: expired 2026-06-12", ...Array(4).fill("status: re-registered by new owner")][phase],
    oDiff: phase >= 2 ? 1 : 0,
    oForm: phase >= 3 ? 1 : 0.35,
    btn: phase === 3 ? "Sending…" : "Send reset link",
    note: phase >= 4 ? "We need one more step to verify it's you." : "",
    oC: phase >= 4 ? 1 : 0,
  };

  let v = "safe";
  FIELDS.forEach((f) => { if (set.includes(f.k) && SEV[f.fx] > SEV[v]) v = f.fx; });
  const toggle = (k: string) => setSet((cur) => (cur.includes(k) ? cur.filter((x) => x !== k) : [...cur, k]));
  const respVisible = Math.min(RESPONSE.length, Math.max(0, (tick % 30) - 2));
  const go = (d: string) => navigate(`/checker${d.trim() ? `?q=${encodeURIComponent(d.trim())}` : ""}`);

  return (
    <SiteLayout>
      {/* ------------------------------------------------ hero */}
      <section id="products" style={{ padding: "clamp(64px,8vw,112px) 0" }}>
        <Container>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 48, alignItems: "flex-start" }}>
            <div style={{ flex: "1 1 400px", maxWidth: 520, paddingTop: 16 }}>
              <h1 className="t-hero" style={{ textWrap: "balance" } as React.CSSProperties}>Email is rented. Identity shouldn't be.</h1>
              <p className="t-lead" style={{ marginTop: 24 }}>When a company's domain expires, anyone can buy it and take over every account tied to it. DomainGuard stops that.</p>
              <form onSubmit={(e) => { e.preventDefault(); go(heroDomain); }}>
                <label className="sr" htmlFor="hero-domain">Domain to check</label>
                <input id="hero-domain" className="input" placeholder="yourcompany.com" style={{ marginTop: 40 }} value={heroDomain} onChange={(e) => setHeroDomain(e.target.value)} />
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 8 }}>
                  <button className="btn btn-primary" type="submit">Check domain</button>
                  <Link className="btn btn-secondary" to="/demo">Watch the demo</Link>
                </div>
              </form>
              <p className="t-small fg2" style={{ marginTop: 16 }}>Free. No account needed.</p>
            </div>
            <div className="dk" style={{ flex: "1.2 1 520px", minWidth: 0, position: "relative", overflow: "hidden", border: "1px solid var(--line)", borderRadius: 12, padding: "32px 32px 40px" }}>
              <svg width="100%" height="100%" aria-hidden="true" style={{ position: "absolute", inset: 0, opacity: 0.7 }}>
                <defs><pattern id="hg" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M32 0H0V32" fill="none" stroke="#26292F" strokeWidth="1" /></pattern></defs>
                <rect width="100%" height="100%" fill="url(#hg)" />
              </svg>
              <div style={{ position: "relative" }}>
                <div className="win">
                  <div className="win-bar mono">lifecycle · acme-labs.io</div>
                  <div style={{ padding: 24 }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 16 }}>
                      <span className="mono" style={{ fontSize: 14, fontWeight: 500 }}>acme-labs.io</span>
                      <span className={`pill ${h.pillCls}`}>{h.pillLabel}</span>
                    </div>
                    <div style={{ marginTop: 32 }}><LifecycleTrack pos={h.mpos} big labels /></div>
                    <p className="mono" style={{ marginTop: 24 }}>{h.status}</p>
                    <div style={{ margin: "16px -24px -24px", opacity: h.oDiff, transition: "opacity 250ms ease-out" }}>
                      <div className="dline del"><span className="gut">-</span><span className="fld">registered</span><s>2018-06-12</s></div>
                      <div className="dline add"><span className="gut">+</span><span className="fld">registered</span><span>2026-11-25</span></div>
                    </div>
                  </div>
                </div>
                <div style={{ margin: "16px 48px 0 0", position: "relative", opacity: h.oForm, transition: "opacity 300ms ease-out" }}>
                  <div className="win">
                    <div className="win-bar mono">app.helio.example/forgot-password</div>
                    <div style={{ padding: 24 }}>
                      <p style={{ fontSize: 16, fontWeight: 600, letterSpacing: "-0.01em" }}>Reset your password</p>
                      <p className="t-meta" style={{ marginTop: 16 }}>Email</p>
                      <div className="fake-in mono">ali@acme-labs.io</div>
                      <div className="fake-btn">{h.btn}</div>
                      <p className="t-small fg2" style={{ marginTop: 16, minHeight: 24, opacity: h.note ? 1 : 0, transition: "opacity 250ms ease-out" }}>{h.note}</p>
                    </div>
                  </div>
                </div>
                <div style={{ margin: "-96px 0 0 72px", position: "relative", opacity: h.oC, transform: h.oC ? "translateY(0)" : "translateY(12px)", transition: "opacity 220ms ease-out,transform 220ms ease-out" }}>
                  <div className="win" style={{ borderColor: "var(--blk)" }}>
                    <div className="win-bar mono">domainguard · decision</div>
                    <div style={{ padding: 16 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 8 }}><span className="pill block live">Block</span><span className="mono fg2">08:52:03</span></div>
                      <p style={{ marginTop: 16, fontWeight: 600 }}>Domain re-registered 4 days ago.</p>
                      <p className="t-small fg2" style={{ marginTop: 4 }}>Reset email not sent. Step-up required.</p>
                      <div style={{ marginTop: 16 }}>
                        <div className="dl"><span className="mono fg2">registration</span><span className="mono">changed</span></div>
                        <div className="dl"><span className="mono fg2">nameservers</span><span className="mono">changed</span></div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </Container>
      </section>

      {/* ------------------------------------------------ the attack */}
      <section style={{ borderTop: "1px solid var(--line)", padding: "clamp(64px,9vw,128px) 0" }}>
        <Container>
          <div className="rv">
            <p className="t-meta">The attack</p>
            <h2 className="t-h2" style={{ marginTop: 16, maxWidth: 720 }}>The attack nobody watches</h2>
            <p className="t-lead" style={{ marginTop: 16, maxWidth: 560 }}>No password stolen. No phishing. A domain purchase.</p>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "32px 0", marginTop: 64 }}>
              {[
                { n: "01", bar: "registrar.example/receipt", cap: "Someone buys acme-labs.io the day it lapses.", body: (
                  <><p style={{ fontWeight: 600 }}>Order complete</p><p className="mono fg2" style={{ marginTop: 4 }}>#6048-2211</p>
                    <div style={{ marginTop: 16 }}><div className="dl"><span className="mono">acme-labs.io</span><span className="mono">$11.98</span></div><div className="dl"><span className="fg2">Status</span><span className="mono">Purchased</span></div></div></>) },
                { n: "02", bar: "mail.example/inbox", cap: "They click Forgot password. The reset lands in their inbox.", body: (
                  <div style={{ margin: "-8px 0" }}>
                    <div style={{ padding: "8px 0" }}><p style={{ fontWeight: 600 }}>Reset your password</p><p className="fg2">Helio Notes · 09:12</p></div>
                    <div style={{ padding: "8px 0", borderTop: "1px solid var(--line)" }}><p style={{ fontWeight: 600 }}>Password reset requested</p><p className="fg2">HR portal · 09:13</p></div>
                    <div style={{ padding: "8px 0", borderTop: "1px solid var(--line)" }}><p>Welcome to Helio Notes</p><p className="fg2">Helio Notes · Nov 24</p></div>
                  </div>) },
                { n: "03", bar: "app.helio.example/welcome", cap: "One click, and they are signed in as Ali.", body: (
                  <><p style={{ fontWeight: 600 }}>Signed in with Google</p><p className="mono fg2" style={{ marginTop: 4 }}>ali@acme-labs.io</p><div className="fake-btn">Continue to Helio Notes</div></>) },
                { n: "04", bar: "hr.helio.example/payslips", cap: "Payslips, tax forms and bank details are theirs.", body: (
                  <><p style={{ fontWeight: 600 }}>Payslips</p><p className="fg2" style={{ marginTop: 4 }}>Signed in as Ali · new device</p><p className="mono fg2">203.0.113.7</p>
                    <div style={{ marginTop: 8 }}><div className="dl"><span>Payslip October</span><span className="mono">PDF</span></div><div className="dl"><span>Tax form 2025</span><span className="mono">PDF</span></div><div className="dl"><span>Bank details</span><span className="mono">Edit</span></div></div></>) },
              ].map((s, i) => (
                <div key={s.n} style={{ flex: "1 1 220px", minWidth: 0, paddingRight: i < 3 ? 24 : 0 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, height: 16, marginBottom: 16 }}>
                    <span className="mono fg2">{s.n}</span><span className="conn" style={{ flex: 1, height: 1, background: "var(--line)" }} />
                  </div>
                  <div className="win"><div className="win-bar mono">{s.bar}</div><div style={{ padding: 16 }}>{s.body}</div></div>
                  <p className="t-small" style={{ marginTop: 16, maxWidth: 240 }}>{s.cap}</p>
                </div>
              ))}
            </div>
            <p className="t-small" style={{ marginTop: 48, maxWidth: 640 }}>
              <span className="fg2">In January 2025, Dylan Ayrey of Truffle Security showed this working on real services and found 100,000+ failed-startup domains for sale. PyPI has since unverified 1,800+ emails on expired domains.</span>{" "}
              <Link className="link" to="/demo">Watch the demo →</Link>
            </p>
          </div>
        </Container>
      </section>

      {/* ------------------------------------------------ how it works */}
      <section id="how" className="dk" style={{ padding: "clamp(64px,9vw,128px) 0" }}>
        <Container>
          <div className="rv">
            <p className="t-meta">How it works</p>
            <h2 className="t-h2" style={{ marginTop: 16, maxWidth: 720 }}>How DomainGuard decides</h2>
            <p className="t-lead" style={{ marginTop: 16, maxWidth: 560 }}>A fingerprint at sign-up, a fresh one at every reset. The difference is the verdict.</p>
            <div role="tablist" style={{ display: "flex", flexWrap: "wrap", borderBottom: "1px solid var(--line)", margin: "40px 0 24px" }}>
              {["safe", "watch", "freeze", "block"].map((k) => (
                <button key={k} type="button" role="tab" aria-selected={v === k} className={`tab${v === k ? " active" : ""}`} onClick={() => setSet(PRESETS[k])}>{LABELS[k]}</button>
              ))}
            </div>
            <div style={{ maxWidth: 880 }}>
              <div className="win" style={{ background: "var(--bg2)" }}>
                <div className="win-bar mono" style={{ display: "flex", flexWrap: "wrap", justifyContent: "space-between", gap: "8px 16px", background: "var(--bg)" }}>
                  <span>fingerprint.diff · acme-labs.io</span><span>signed up 2022-03-03 → checked 2026-11-29 08:52</span>
                </div>
                <div style={{ padding: "24px 24px 16px", display: "flex", flexWrap: "wrap", alignItems: "center", gap: "16px 24px" }}>
                  <span className={`pill ${v}`} style={{ flex: "none" }}>{LABELS[v]}</span>
                  <div style={{ flex: "1 1 240px", minWidth: 0, paddingTop: 8 }}><LifecycleTrack pos={POS[v]} /></div>
                </div>
                <div style={{ paddingBottom: 8 }}>
                  {FIELDS.map((f) => {
                    const ch = set.includes(f.k);
                    return (
                      <button key={f.k} type="button" className="diffg" aria-pressed={ch} onClick={() => toggle(f.k)}>
                        {ch ? (
                          <>
                            <span className="dline del"><span className="gut">-</span><span className="fld">{f.label}</span><s>{f.old}</s></span>
                            <span className="dline add"><span className="gut">+</span><span className="fld">{f.label}</span><span>{f.neu}</span></span>
                          </>
                        ) : (
                          <span className="dline"><span className="gut"> </span><span className="fld">{f.label}</span><span>{f.old}</span></span>
                        )}
                      </button>
                    );
                  })}
                </div>
                <div style={{ padding: "16px 24px", borderTop: "1px solid var(--line)" }}>
                  <p className="t-body">{TEXTS[v]}</p>
                  <p className="t-small fg2" style={{ marginTop: 8 }}>Click any field to change it. The verdict follows.</p>
                </div>
              </div>
            </div>
          </div>
        </Container>
      </section>

      {/* ------------------------------------------------ developers */}
      <section style={{ padding: "clamp(64px,9vw,128px) 0" }}>
        <Container>
          <div className="rv">
            <p className="t-meta">Developers</p>
            <h2 className="t-h2" style={{ marginTop: 16, maxWidth: 720 }}>Built for developers</h2>
            <p className="t-lead" style={{ marginTop: 16, maxWidth: 560 }}>One call before the reset email goes out.</p>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 24, marginTop: 48 }}>
              <div className="dk" style={{ flex: "1 1 440px", minWidth: 0, border: "1px solid var(--line)", borderRadius: 8, overflow: "hidden" }}>
                <div style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-end", justifyContent: "space-between", padding: "0 16px", borderBottom: "1px solid var(--line)", background: "var(--bg2)" }}>
                  <div style={{ display: "flex" }}>
                    {[["node", "Node"], ["python", "Python"]].map(([k, l]) => (
                      <button key={k} type="button" className={`tab${lang === k ? " active" : ""}`} onClick={() => setLang(k)}>{l}</button>
                    ))}
                  </div>
                  <span className="mono fg2" style={{ paddingBottom: 12 }}>{lang === "node" ? "server.js" : "app.py"}</span>
                </div>
                <div style={{ padding: "24px 16px", overflowX: "auto" }}><Lines lines={CODE[lang].split("\n").map((l) => tokenize(l, lang))} /></div>
              </div>
              <div className="dk" style={{ flex: "1 1 360px", minWidth: 0, border: "1px solid var(--line)", borderRadius: 8, overflow: "hidden" }}>
                <div className="win-bar mono" style={{ display: "flex", justifyContent: "space-between", gap: 16 }}><span>POST /v1/check</span><span style={{ color: "var(--ok-fg)" }}>200 OK</span></div>
                <div style={{ padding: "24px 16px", minHeight: 312, overflowX: "auto" }}><Lines lines={RESPONSE.slice(0, respVisible).map(jsonLine)} /></div>
              </div>
            </div>
            <p className="t-small" style={{ marginTop: 24 }}><Link className="link" to="/developers">Read the docs →</Link></p>
          </div>
        </Container>
      </section>

      {/* ------------------------------------------------ dashboard preview */}
      <section className="dk" style={{ padding: "clamp(64px,9vw,128px) 0", overflow: "hidden" }}>
        <Container>
          <div className="rv">
            <p className="t-meta">Dashboard</p>
            <h2 className="t-h2" style={{ marginTop: 16, maxWidth: 720 }}>Every lease, ticking down.</h2>
            <p className="t-lead" style={{ marginTop: 16, maxWidth: 560 }}>Sorted by days left. Every block, as it happens.</p>
          </div>
          <div style={{ marginTop: 64, paddingBottom: 32 }}>
            <div className="rv-tilt" style={{ border: "1px solid var(--line)", borderRadius: 8, overflow: "hidden" }}>
              <div className="win" style={{ background: "var(--bg)" }}>
                <div className="win-bar mono">domainguard · overview (sample data)</div>
                <div style={{ display: "flex", flexWrap: "wrap" }}>
                  <div style={{ flex: "0 0 176px", background: "var(--bg2)", borderRight: "1px solid var(--line)", padding: "16px 8px" }}>
                    {(["overview", "domains", "alerts", "keys", "sdk", "settings"] as const).map((k, i) => (
                      <div key={k} className={`side-item${i === 0 ? " active" : ""}`} style={{ height: 32, fontSize: 12 }}>
                        {Icons[k]}{{ overview: "Overview", domains: "Domains", alerts: "Alerts", keys: "API keys", sdk: "SDK", settings: "Settings" }[k]}
                      </div>
                    ))}
                  </div>
                  <div style={{ padding: 24, minWidth: 0, flex: "1 1 560px" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
                      <p style={{ fontSize: 16, fontWeight: 600 }}>Overview</p><p className="mono fg2">Last scan 08:52</p>
                    </div>
                    <div style={{ display: "flex", marginTop: 24 }}>
                      {[["1,284", "Domains watched", [1, 2, 3, 4, 4, 5, 6, 6, 7, 7, 8, 9, 9, 10, 10, 11, 12, 12, 13, 14, 14, 15, 16, 17, 18, 18, 19, 20, 21, 22], "var(--fg2)"],
                        ["37", "Expiring in 30 days", [1, 2, 3, 2, 4, 5, 5, 6, 7, 6, 5, 6, 7, 8, 9, 8, 7, 6, 7, 8, 9, 10, 9, 8, 7, 8, 9, 10, 9, 9], "var(--fg2)"],
                        ["212", "Resets blocked", [1, 2, 3, 2, 4, 3, 5, 4, 6, 5, 4, 7, 6, 5, 7, 6, 4, 5, 6, 7, 5, 4, 6, 8, 12, 7, 5, 6, 4, 3], "var(--blk)"],
                        ["38,463", "Checks run", [1, 4, 6, 5, 7, 9, 4, 2, 5, 8, 10, 7, 6, 4, 3, 6, 8, 10, 7, 6, 5, 5, 7, 9, 12, 8, 6, 5, 4, 6], "var(--fg2)"]].map(([n, l, s, c], i) => (
                        <div key={l as string} style={{ flex: "1 1 120px", minWidth: 0, padding: i ? "0 16px" : "0 16px 0 0", borderLeft: i ? "1px solid var(--line)" : undefined }}>
                          <p style={{ fontSize: 28, lineHeight: "32px", fontWeight: 600, letterSpacing: "-0.03em" }}>{n as string}</p>
                          <p className="fg2" style={{ fontSize: 12 }}>{l as string}</p>
                          <div style={{ marginTop: 8 }}><Sparkline values={s as number[]} stroke={c as string} /></div>
                        </div>
                      ))}
                    </div>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 16, marginTop: 32 }}>
                      <div style={{ flex: "2 1 320px", minWidth: 0 }}>
                        <p style={{ fontSize: 13, fontWeight: 500, marginBottom: 8 }}>Expiring soon</p>
                        {[["acme-labs.io", 86.8, "Taken 4d ago", "block", "Block"], ["brightpath.app", 41.4, "Grace 21d", "watch", "Watch"], ["helio-labs.io", 60, "Redemption 20d", "freeze", "Freeze"],
                          ["kestrel.co", 35.7, "2d 15h", "watch", "Watch"], ["northwind.co", 34.6, "14d 15h", "watch", "Watch"], ["fernwood.studio", 33.8, "22d 15h", "watch", "Watch"]].map(([d, p, l, c, vv]) => (
                          <div key={d as string} className="row-link" style={{ gridTemplateColumns: "minmax(96px,1.2fr) minmax(96px,1.4fr) 88px 72px", minHeight: 40, fontSize: 12 }}>
                            <span className="mono">{d}</span><span><LifecycleTrack pos={p as number} /></span><span className="mono fg2">{l}</span>
                            <span><span className={`pill ${c}`} style={{ height: 20 }}>{vv}</span></span>
                          </div>
                        ))}
                      </div>
                      <div style={{ flex: "1 1 220px", minWidth: 0, border: "1px solid var(--line)", borderRadius: 8, background: "var(--bg2)", overflow: "hidden" }}>
                        <p className="mono fg2" style={{ padding: "8px 16px" }}>live events</p>
                        {[["08:52", "acme-labs.io", "password reset requested", "block", "step-up sent"], ["08:41", "acme-labs.io", "registration date changed", "block", "3 resets stopped"],
                          ["08:30", "northwind.co", "expires in 14d", "watch", "owner warned"], ["08:12", "helix.dev", "daily check", "safe", "unchanged"], ["07:58", "helio-labs.io", "in redemption", "freeze", "2 resets held"]].map(([t, d, e, c, o]) => (
                          <div key={t} className="ev" style={{ fontSize: 11 }}><span className="fg2">{t}</span><span>{d}</span><span className="fg2">{e}</span><span className={`evv ${c}`}>→ {c.toUpperCase()}</span><span className="fg2">{o}</span></div>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
          <p className="t-small"><Link className="link" to="/app">Open the dashboard →</Link></p>
        </Container>
      </section>

      {/* ------------------------------------------------ free checker band */}
      <section style={{ borderTop: "1px solid var(--line)", padding: "clamp(64px,9vw,128px) 0" }}>
        <Container>
          <div className="rv">
            <p className="t-meta">Free checker</p>
            <h2 className="t-h2" style={{ marginTop: 16, maxWidth: 720 }}>Is your email domain at risk?</h2>
            <form onSubmit={(e) => { e.preventDefault(); go(bandDomain); }} style={{ display: "flex", flexWrap: "wrap", gap: 8, maxWidth: 520, marginTop: 32 }}>
              <label className="sr" htmlFor="band-domain">Domain to check</label>
              <input id="band-domain" className="input" placeholder="northwind.co" style={{ flex: "1 1 240px", width: "auto" }} value={bandDomain} onChange={(e) => setBandDomain(e.target.value)} />
              <button className="btn btn-primary" type="submit">Check domain</button>
            </form>
            <div style={{ marginTop: 40, borderTop: "1px solid var(--line)", maxWidth: 640 }}>
              <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 16, padding: "24px 0" }}>
                <span className="mono" style={{ fontSize: 20, fontWeight: 500 }}>northwind.co</span><span className="pill watch">Watch</span>
              </div>
              <div style={{ padding: "8px 0 24px" }}><LifecycleTrack pos={34.6} /></div>
              <div className="dl"><span className="t-small fg2">Expires</span><span className="mono">2026-12-14 · in 14d 15h</span></div>
              <div className="dl" style={{ borderBottom: "1px solid var(--line)" }}><span className="t-small fg2">Registered</span><span className="mono">2016-01-08</span></div>
              <p className="t-small fg2" style={{ marginTop: 16 }}>Sample result. Real checks read public RDAP and DNS data.</p>
            </div>
          </div>
        </Container>
      </section>
    </SiteLayout>
  );
}
