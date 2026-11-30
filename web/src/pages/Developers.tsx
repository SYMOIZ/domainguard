import { useState } from "react";
import { Link } from "react-router-dom";
import { NODE_INSTALL, PY_INSTALL } from "./Dashboard";
import { Container, SiteLayout } from "../components/ui";
import { CODE } from "./Home";

const API = typeof window !== "undefined" ? `${window.location.origin}/api` : "https://<your-domainguard-host>/api";
const TABS: Record<string, string> = {
  ...CODE,
  curl: `curl -X POST ${API}/v1/check \\
  -H "x-api-key: $DOMAINGUARD_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"email": "ali@acme-labs.io"}'`,
};
const RESPONSE = `{
  "domain": "acme-labs.io",
  "verdict": "Block",
  "reasons": [
    "The domain was registered again on 25 Nov 2026. When we first saw it, it had been registered since 12 Jun 2018, so it now has a new owner.",
    "Possible ownership change: nameservers changed from ns1.dnsowl.net to ns1.parkhost.net."
  ],
  "registeredAt": "2026-11-25T08:12:00Z",
  "expiresAt": "2027-11-25T00:00:00Z",
  "source": "rdap+dns",
  "nameservers": ["ns1.parkhost.net"],
  "mx": ["mx.tmpbox.net"],
  "fingerprintHash": "9f2c…"
}`;

const FIELDS = [
  ["verdict", "One of Safe, Watch, Freeze, Block, Unknown or Skipped. Treat Block, Freeze and Unknown as \"don't send the email\"."],
  ["reasons", "Plain-English sentences explaining the verdict. Show them to your support team, not to the requester."],
  ["registeredAt", "When the domain was registered, as it is now (ISO 8601, UTC)."],
  ["expiresAt", "When the registration ends."],
  ["source", "rdap+dns, dns-only (the TLD has no RDAP service) or skip-list."],
];

export default function Developers() {
  const [tab, setTab] = useState("node");
  return (
    <SiteLayout>
      <Container>
        <div style={{ display: "flex", flexWrap: "wrap", gap: "0 64px" }}>
          <aside style={{ flex: "0 0 192px", padding: "48px 0 32px" }}>
            <nav aria-label="Docs" style={{ display: "flex", flexDirection: "column", position: "sticky", top: 24 }}>
              <p className="t-meta" style={{ marginBottom: 8 }}>On this page</p>
              <a className="doc-link" href="#sdk">SDK install</a>
              <a className="doc-link" href="#check">Check an email</a>
              <a className="doc-link" href="#api">API reference</a>
              <a className="doc-link" href="#keys">API keys</a>
            </nav>
          </aside>
          <div style={{ flex: "999 1 560px", minWidth: 0, maxWidth: 720, paddingTop: 48, paddingBottom: 96 }}>
            <div style={{ padding: "16px 20px", borderRadius: 10, background: "var(--bg2)", border: "1px solid var(--line)", marginBottom: 32, display: "flex", flexWrap: "wrap", gap: 12, alignItems: "center", justifyContent: "space-between" }}>
              <span className="t-small"><b>The API is private.</b> Every call to <span className="mono">/v1/check</span> needs an API key, and keys are only issued to signed-in accounts (hashed, revocable, rate-limited).</span>
              <Link className="btn btn-primary btn-sm" to="/signin?mode=signup">Sign in to get your API key</Link>
            </div>
            <p className="t-meta">Developers</p>
            <h1 className="t-h1" style={{ marginTop: 16 }}>Quickstart</h1>
            <p className="t-body fg2" style={{ marginTop: 16, maxWidth: 640 }}>Check an email address before you send any reset email, magic link or Google sign-in. It takes three steps.</p>
            <div style={{ marginTop: 40, maxWidth: 640 }}>
              {["Create an API key in the dashboard (API keys).", "Install the SDK for Node or Python.", "Call guard.check(email) and act on the verdict before the email goes out."].map((s, i) => (
                <div key={i} style={{ display: "flex", gap: 24, padding: "16px 0", borderTop: "1px solid var(--line)", borderBottom: i === 2 ? "1px solid var(--line)" : undefined }}>
                  <span className="t-meta" style={{ flex: "0 0 56px" }}>Step {i + 1}</span><span className="t-body">{s}</span>
                </div>
              ))}
            </div>

            <section id="sdk" style={{ paddingTop: 64 }}>
              <h2 className="t-h2">SDK install</h2>
              <p className="t-body fg2" style={{ marginTop: 16, maxWidth: 640 }}>The SDK has one function and no setup beyond your key. No dependencies.</p>
              <p className="t-meta" style={{ margin: "32px 0 8px" }}>Node 18+</p>
              <pre className="code" style={{ whiteSpace: "pre-wrap" }}>{NODE_INSTALL}</pre>
              <p className="t-meta" style={{ margin: "24px 0 8px" }}>Python 3.9+</p>
              <pre className="code" style={{ whiteSpace: "pre-wrap" }}>{PY_INSTALL}</pre>
            </section>

            <section id="check" style={{ paddingTop: 64 }}>
              <h2 className="t-h2">Check an email</h2>
              <p className="t-body fg2" style={{ marginTop: 16, maxWidth: 640 }}>Call this before you send the email. If the verdict is Block, Freeze or Unknown, ask for another proof instead.</p>
              <div role="tablist" style={{ display: "flex", flexWrap: "wrap", margin: "32px 0 16px", borderBottom: "1px solid var(--line)" }}>
                {[["node", "Node"], ["python", "Python"], ["curl", "cURL"]].map(([k, l]) => (
                  <button key={k} type="button" role="tab" aria-selected={tab === k} className={`tab${tab === k ? " active" : ""}`} onClick={() => setTab(k)}>{l}</button>
                ))}
              </div>
              <pre className="code">{TABS[tab]}</pre>
            </section>

            <section id="api" style={{ paddingTop: 64 }}>
              <h2 className="t-h2">API reference</h2>
              <p className="mono" style={{ marginTop: 24, fontSize: 15, fontWeight: 500 }}>POST /v1/check</p>
              <p className="t-body fg2" style={{ marginTop: 16, maxWidth: 640 }}>Send one email address (<span className="mono">{"{\"email\": \"...\"}"}</span>) or domain (<span className="mono">{"{\"domain\": \"...\"}"}</span>). Needs the <span className="mono">x-api-key</span> header. The keyless <span className="mono">POST /public/check</span> behind the free checker takes the same body and is limited to 5 requests per second.</p>
              <p className="t-meta" style={{ margin: "32px 0 8px" }}>Response</p>
              <pre className="code" style={{ whiteSpace: "pre-wrap" }}>{RESPONSE}</pre>
              <p className="t-meta" style={{ margin: "40px 0 8px" }}>Fields</p>
              <div style={{ borderBottom: "1px solid var(--line)" }}>
                {FIELDS.map(([f, d]) => (
                  <div key={f} style={{ display: "flex", flexWrap: "wrap", gap: "8px 24px", padding: "16px 0", borderTop: "1px solid var(--line)" }}>
                    <span className="mono" style={{ flex: "0 0 160px" }}>{f}</span><span className="t-small" style={{ flex: "1 1 260px" }}>{d}</span>
                  </div>
                ))}
              </div>
              <p className="t-meta" style={{ margin: "40px 0 16px" }}>Verdicts</p>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                <span className="pill safe">Safe</span><span className="pill watch">Watch</span><span className="pill freeze">Freeze</span>
                <span className="pill block">Block</span><span className="pill skipped">Skipped</span>
              </div>
            </section>

            <section id="keys" style={{ paddingTop: 64 }}>
              <h2 className="t-h2">API keys</h2>
              <p className="t-body fg2" style={{ marginTop: 16, maxWidth: 640 }}>Create and revoke keys in the dashboard. Keys start with dg_live_ and are stored only as a hash. Each key allows 20 requests per second. Send the key in the <span className="mono">x-api-key</span> header, and never put it in client-side code.</p>
              <Link className="btn btn-secondary" style={{ marginTop: 32 }} to="/app/keys">Open API keys</Link>
            </section>
          </div>
        </div>
      </Container>
    </SiteLayout>
  );
}
