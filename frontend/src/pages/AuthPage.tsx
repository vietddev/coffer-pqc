import { useState, type FormEvent } from "react";
import { Link, Navigate } from "react-router-dom";

import { login, signup } from "../account";
import { Seal } from "../components/Seal";
import { PASSWORD_HINT } from "../crypto/kdf";
import { useSession } from "../session";

export function AuthPage({ mode }: { mode: "login" | "signup" }) {
  const { session, ready, setSession } = useSession();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [accepted, setAccepted] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  if (ready && session) return <Navigate to="/vault" replace />;

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    if (mode === "signup" && !accepted) {
      setError("Confirm that a lost password cannot be recovered.");
      return;
    }
    setBusy(mode === "signup" ? "Deriving a key from your password…" : "Checking your password…");
    try {
      const next = mode === "signup" ? await signup(email, password) : await login(email, password);
      setSession(next);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Something went wrong.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-hero">
        <div className="wordmark">
          <Seal />
          <span>Coffer</span>
        </div>
        <p className="kicker">Post-quantum sealed files</p>
        <h1>Keep the ciphertext. Keep the key to yourself.</h1>
        <p className="lead">
          Every file is encrypted in this browser before it is uploaded. A hybrid of ML-KEM-768 and
          X25519 wraps the file key, so a copy stolen today stays sealed if quantum computers get much
          better later.
        </p>
        <ol className="steps">
          <li>Your password seals a private-key bundle. The server only stores the ciphertext of that bundle.</li>
          <li>Each file gets its own AES-256-GCM key, wrapped to you and to anyone you share with.</li>
          <li>Recipients check an ML-DSA-65 signature before they trust the download.</li>
        </ol>
      </section>
      <section className="auth-card">
        <h2>{mode === "signup" ? "Create an account" : "Open your coffer"}</h2>
        <p className="muted">
          {mode === "signup"
            ? "Keys are generated on this device. Pick a password you can remember."
            : "The same password unwraps your keys on a new device."}
        </p>
        <form onSubmit={onSubmit}>
          <label className="field">
            Email
            <input
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <label className="field">
            Password
            <input
              type="password"
              autoComplete={mode === "signup" ? "new-password" : "current-password"}
              required
              minLength={mode === "signup" ? 12 : 1}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          {mode === "signup" ? <p className="hint">{PASSWORD_HINT}</p> : null}
          {mode === "signup" ? (
            <label className="check">
              <input
                type="checkbox"
                checked={accepted}
                onChange={(event) => setAccepted(event.target.checked)}
              />
              <span>I understand that if I lose this password, my files cannot be recovered.</span>
            </label>
          ) : null}
          {error ? (
            <p className="banner banner-bad" role="alert">
              {error}
            </p>
          ) : null}
          <button className="btn btn-primary" type="submit" disabled={busy !== null}>
            {busy ?? (mode === "signup" ? "Generate keys and sign up" : "Unlock")}
          </button>
        </form>
        <p className="switch">
          {mode === "signup" ? (
            <>
              Already have an account? <Link to="/">Log in</Link>
            </>
          ) : (
            <>
              New here? <Link to="/signup">Create an account</Link>
            </>
          )}
        </p>
      </section>
    </main>
  );
}
