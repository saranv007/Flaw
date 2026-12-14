import React, { useEffect, useState } from "react";
import { Shield, KeyRound } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";

export function AuthPage() {
  const { setAuthenticated } = useApp();
  const [mode, setMode] = useState("login");
  const [identifier, setIdentifier] = useState("");
  const [email, setEmail] = useState("");
  const [username, setUsername] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [oauthProviders, setOauthProviders] = useState([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    api.oauthProviders().then((r) => setOauthProviders(r.providers || [])).catch(() => {});
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const resp =
        mode === "login"
          ? await api.login({ identifier, password })
          : await api.register({ email, username, full_name: fullName, password });
      setAuthenticated(resp);
    } catch (err) {
      setError(err.message || "Authentication failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "var(--bg-main)",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 20,
      }}
    >
      <div className="card" style={{ width: 410, maxWidth: "100%", padding: 22 }}>
        <div className="row" style={{ marginBottom: 14, justifyContent: "space-between" }}>
          <div className="brand-mark">
            <span className="brand-badge">F</span>
            <div>
              <div style={{ fontSize: 15 }}>FLAW</div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", fontWeight: 400, letterSpacing: 0 }}>
                Find What Others Miss.
              </div>
            </div>
          </div>
          <span className="badge badge-accent">
            <Shield size={11} /> Authorized Research
          </span>
        </div>

        <div className="row" style={{ marginBottom: 14, borderBottom: "1px solid var(--border-subtle)", paddingBottom: 10 }}>
          <button
            type="button"
            className={`btn btn-sm ${mode === "login" ? "btn-primary" : ""}`}
            style={{ flex: 1 }}
            onClick={() => {
              setMode("login");
              setError("");
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`btn btn-sm ${mode === "register" ? "btn-primary" : ""}`}
            style={{ flex: 1 }}
            onClick={() => {
              setMode("register");
              setError("");
            }}
          >
            Create Researcher Account
          </button>
        </div>

        {error && <div className="banner banner-error">{error}</div>}

        <form onSubmit={handleSubmit}>
          {mode === "login" ? (
            <div className="field">
              <label className="field-label">Email or Username</label>
              <input
                className="input"
                required
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="researcher@org.dev"
              />
            </div>
          ) : (
            <>
              <div className="field">
                <label className="field-label">Email</label>
                <input
                  className="input"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="researcher@org.dev"
                />
              </div>
              <div className="field">
                <label className="field-label">Username</label>
                <input
                  className="input"
                  required
                  minLength={3}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="sec_researcher"
                />
              </div>
              <div className="field">
                <label className="field-label">Full Name</label>
                <input
                  className="input"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Mercer"
                />
              </div>
            </>
          )}

          <div className="field">
            <label className="field-label">Password {mode === "register" && "(min 8 characters)"}</label>
            <input
              className="input"
              type="password"
              required
              minLength={mode === "register" ? 8 : 1}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>

          <button className="btn btn-primary" style={{ width: "100%", marginTop: 6 }} disabled={busy}>
            <KeyRound size={13} />
            {busy ? "Authenticating..." : mode === "login" ? "Sign In to Workspace" : "Register & Provision Workspace"}
          </button>
        </form>

        <div style={{ marginTop: 16, paddingTop: 12, borderTop: "1px solid var(--border-subtle)" }}>
          <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 8 }}>OAuth Providers</div>
          <div className="grid grid-2">
            {oauthProviders.map((p) => (
              <button
                key={p.id}
                type="button"
                className="btn btn-sm"
                disabled={!p.configured}
                title={p.configured ? `Sign in with ${p.name}` : `Configure ${p.required_env.join(" & ")}`}
                onClick={() => {
                  window.location.href = `/api/v1/auth/oauth/${p.id}/authorize`;
                }}
              >
                {p.name}: {p.configured ? "Ready" : "Not configured"}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
