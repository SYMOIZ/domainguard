import { FormEvent, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { confirmReset, confirmSignUp, requestReset, resendCode, signIn, SignInResult, signUp } from "../auth";
import { ErrorNote, Logo } from "../components/ui";

type Mode = "signin" | "signup" | "confirm" | "totp" | "forgot" | "reset";

const TITLES: Record<Mode, string> = {
  signin: "Sign in to DomainGuard", signup: "Create your account", confirm: "Check your email",
  totp: "Enter your authenticator code", forgot: "Reset your password", reset: "Choose a new password",
};
const BUTTONS: Record<Mode, string> = {
  signin: "Sign in", signup: "Get started", confirm: "Confirm email", totp: "Verify", forgot: "Send reset code", reset: "Save new password",
};
const linkBtn = { background: "none", borderTop: 0, borderLeft: 0, borderRight: 0, cursor: "pointer", fontSize: "inherit" } as const;

export default function SignIn() {
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [mode, setMode] = useState<Mode>(params.get("mode") === "signup" ? "signup" : "signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [password2, setPassword2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");
  const [stepUp, setStepUp] = useState<string[] | null>(null);
  const [totp, setTotp] = useState<((c: string) => Promise<SignInResult>) | null>(null);

  const go = (m: Mode) => { setMode(m); setError(""); setNote(""); setStepUp(null); setCode(""); };

  const handle = async (r: SignInResult) => {
    if (r.kind === "ok") navigate("/app");
    else if (r.kind === "totp") { setTotp(() => r.submit); go("totp"); }
    else if (r.needsConfirm) { go("confirm"); setNote(`Confirm your email first. Enter the code we sent to ${email}.`); }
    else setError(r.message);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(""); setNote(""); setStepUp(null);
    try {
      if (mode === "signin") await handle(await signIn(email, password));
      else if (mode === "totp" && totp) await handle(await totp(code));
      else if (mode === "signup") {
        if (password !== password2) { setError("Passwords don't match."); return; }
        const err = await signUp(email, password);
        if (err) setError(err);
        else { go("confirm"); setNote(`We sent a 6-digit code to ${email}. It can take a minute; check spam too.`); }
      } else if (mode === "confirm") {
        const err = await confirmSignUp(email, code);
        if (err) setError(err);
        else if (password) await handle(await signIn(email, password));
        else { go("signin"); setNote("Email confirmed. Sign in to continue."); }
      } else if (mode === "forgot") {
        const r = await requestReset(email);
        if (r.stepUp) { setError(r.message); setStepUp(r.reasons || []); }
        else { go("reset"); setNote(`${r.message} Enter the code and a new password.`); }
      } else if (mode === "reset") {
        const err = await confirmReset(email, code, password);
        if (err) setError(err);
        else { go("signin"); setNote("Password changed. Sign in with your new password."); }
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const showEmail = mode !== "totp";
  const showPassword = mode === "signin" || mode === "signup" || mode === "reset";
  const showCode = mode === "confirm" || mode === "totp" || mode === "reset";

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 48, padding: "48px 24px" }}>
      <Link className="wordmark" style={{ fontSize: 20 }} to="/"><Logo />DomainGuard</Link>
      <main style={{ width: "100%", maxWidth: 360, display: "flex", flexDirection: "column", gap: 24 }}>
        <h1 className="t-h3" style={{ textAlign: "center" }}>{TITLES[mode]}</h1>
        {mode === "signup" && <p className="t-small fg2" style={{ textAlign: "center", marginTop: -12 }}>Free. We'll email you a 6-digit code to confirm it's you.</p>}
        {mode === "signin" && <p className="t-small fg2" style={{ textAlign: "center", marginTop: -12 }}>Welcome back. Sign in to your dashboard.</p>}
        {(mode === "signin" || mode === "signup") && (
          <>
            <button type="button" className="btn btn-secondary" style={{ width: "100%" }} disabled
              title="Google sign-in opens once a Google OAuth client is configured.">Continue with Google</button>
            <div style={{ display: "flex", alignItems: "center", gap: 16 }} className="t-small fg2">
              <span style={{ flex: 1, height: 1, background: "var(--line)" }} />or<span style={{ flex: 1, height: 1, background: "var(--line)" }} />
            </div>
          </>
        )}
        <form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 24 }}>
          {showEmail && (
            <div><label className="label" htmlFor="si-email">Email</label>
              <input id="si-email" className="input" type="email" required autoComplete="email" placeholder="you@company.com"
                value={email} onChange={(e) => setEmail(e.target.value.trim())} readOnly={mode === "confirm" || mode === "reset"} /></div>
          )}
          {showCode && (
            <div><label className="label" htmlFor="si-code">{mode === "totp" ? "6-digit code from your authenticator app" : "6-digit code from the email"}</label>
              <input id="si-code" className="input mono" inputMode="numeric" autoComplete="one-time-code" required maxLength={8}
                value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} style={{ letterSpacing: "0.3em", fontSize: 16 }} /></div>
          )}
          {showPassword && (
            <div><label className="label" htmlFor="si-pass">{mode === "reset" ? "New password" : "Password"}</label>
              <input id="si-pass" className="input" type="password" required minLength={mode === "signin" ? 1 : 10}
                autoComplete={mode === "signin" ? "current-password" : "new-password"}
                placeholder={mode === "signin" ? "Password" : "10+ characters, upper, lower, number"} value={password} onChange={(e) => setPassword(e.target.value)} /></div>
          )}
          {mode === "signup" && (
            <div><label className="label" htmlFor="si-pass2">Confirm password</label>
              <input id="si-pass2" className="input" type="password" required minLength={10} autoComplete="new-password" value={password2} onChange={(e) => setPassword2(e.target.value)} /></div>
          )}
          <button className="btn btn-primary" style={{ width: "100%" }} type="submit" disabled={busy}>{busy ? "Working…" : BUTTONS[mode]}</button>
        </form>
        {error && <ErrorNote message={error} />}
        {stepUp && stepUp.length > 0 && (
          <div className="t-small fg2" style={{ marginTop: -8 }}>{stepUp.map((r, i) => <p key={i} style={{ marginTop: 8 }}>{r}</p>)}</div>
        )}
        {note && <p className="t-small" role="status" style={{ textAlign: "center" }}>{note}</p>}
        <div className="t-small fg2" style={{ textAlign: "center", display: "flex", flexDirection: "column", gap: 16, alignItems: "center" }}>
          {mode === "signin" && (
            <>
              <span>New to DomainGuard? <button type="button" className="link" style={linkBtn} onClick={() => go("signup")}>Get started</button></span>
              <button type="button" className="link" style={linkBtn} onClick={() => go("forgot")}>Forgot password?</button>
            </>
          )}
          {mode === "confirm" && (
            <button type="button" className="link" style={linkBtn} onClick={async () => {
              const err = await resendCode(email);
              if (err) setError(err); else setNote(`We sent a new code to ${email}.`);
            }}>Send a new code</button>
          )}
          {mode !== "signin" && <button type="button" className="link" style={linkBtn} onClick={() => go("signin")}>Back to sign in</button>}
        </div>
      </main>
    </div>
  );
}
