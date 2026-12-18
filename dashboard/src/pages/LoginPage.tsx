import { KeyRound, ShieldCheck } from "lucide-react";
import { useState, type FormEvent } from "react";

import { useAuth } from "../context/AuthContext";

export function LoginPage() {
  const { login, isAuthenticating, authError, clearAuthError } = useAuth();
  const [apiKeyInput, setApiKeyInput] = useState("");

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    await login(apiKeyInput);
  }

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="auth-brand">
          <ShieldCheck size={28} className="brand-icon" />
          <div>
            <h1>DELTA Analyst Console</h1>
            <p className="muted">
              Authenticate against the DELTA FastAPI backend (`DELTA_API_KEYS`)
            </p>
          </div>
        </div>

        {authError && (
          <div className="alert alert-error" role="alert">
            {authError}
          </div>
        )}

        <form onSubmit={handleSubmit} className="stack-md">
          <label className="form-field">
            <span>API Key</span>
            <div className="input-icon-wrap">
              <KeyRound size={16} />
              <input
                type="password"
                autoComplete="off"
                spellCheck={false}
                placeholder="Enter your DELTA API key"
                value={apiKeyInput}
                onChange={(e) => {
                  setApiKeyInput(e.target.value);
                  if (authError) clearAuthError();
                }}
                disabled={isAuthenticating}
                required
              />
            </div>
          </label>

          <button
            type="submit"
            className="btn btn-primary full-width"
            disabled={isAuthenticating}
          >
            {isAuthenticating ? "Verifying API Key..." : "Authenticate Session"}
          </button>
        </form>

        <div className="auth-security-note">
          Security notice: Your API key is kept strictly in browser memory for
          this active session and is never saved to localStorage or cookies.
        </div>
      </div>
    </div>
  );
}
