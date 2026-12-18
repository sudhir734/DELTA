import { Radar } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { RiskBadge } from "../components/RiskBadge";
import { useAuth } from "../context/AuthContext";
import type { ScanResponse } from "../types/api";

type TargetSelector = "auto" | "url" | "domain" | "ip";

function validateClientTarget(
  raw: string,
  selector: TargetSelector
): string | null {
  const value = raw.trim();
  if (!value) {
    return "Enter a target URL, domain, or IP address.";
  }
  if (value.length > 2048 || /\s/.test(value)) {
    return "Target must not contain whitespace or exceed 2048 characters.";
  }
  if (selector === "url" && !/^https?:\/\//i.test(value)) {
    return "URL targets must start with http:// or https://.";
  }
  if (selector === "domain" && (value.includes("://") || value.includes("/"))) {
    return "Domain targets must be a hostname such as example.com.";
  }
  if (selector === "ip" && !/^[0-9a-fA-F:.]+$/.test(value)) {
    return "Enter a valid IPv4 or IPv6 address.";
  }
  return null;
}

export function ScanConsolePage() {
  const { client } = useAuth();
  const [target, setTarget] = useState("");
  const [targetSelector, setTargetSelector] = useState<TargetSelector>("auto");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResponse | null>(null);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const validationError = validateClientTarget(target, targetSelector);
    if (validationError) {
      setError(validationError);
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const scanResult = await client.submitScan(target.trim());
      setResult(scanResult);
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.status === 429 && err.retryAfterSeconds) {
          setError(
            `${err.message} Retry after ${err.retryAfterSeconds} second(s).`
          );
        } else {
          setError(err.message);
        }
      } else {
        setError("Scan failed unexpectedly.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="stack-lg">
      <section className="panel">
        <h2>Target Analysis Console</h2>
        <p className="muted">
          Submits validated public URLs, domains, or IP addresses to DELTA
          (`POST /scan`) with M4 rate limits, caching, and quotas enforced.
        </p>

        <form onSubmit={handleSubmit} className="scan-form">
          <select
            aria-label="Target type"
            value={targetSelector}
            onChange={(e) =>
              setTargetSelector(e.target.value as TargetSelector)
            }
            disabled={submitting}
          >
            <option value="auto">Auto-detect</option>
            <option value="url">URL</option>
            <option value="domain">Domain</option>
            <option value="ip">IP Address</option>
          </select>

          <input
            type="text"
            aria-label="Target to scan"
            placeholder="https://example.com/login, example.com, or 8.8.8.8"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            disabled={submitting}
          />

          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting}
          >
            <Radar size={16} />
            <span>{submitting ? "Scanning..." : "Run Scan"}</span>
          </button>
        </form>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}
      </section>

      {result && (
        <section className="panel stack-md">
          <div className="result-header">
            <div>
              <h3>Scan Result</h3>
              <p className="mono muted">{result.scan_id}</p>
            </div>
            <RiskBadge category={result.risk_category} />
          </div>

          <div className="detail-grid">
            <div>
              <span className="field-label">Target</span>
              <div className="mono break-word">{result.target}</div>
            </div>
            <div>
              <span className="field-label">Type / Status</span>
              <div>
                {result.target_type.toUpperCase()} · {result.scan_status} ·{" "}
                {result.persisted ? "Saved" : "Not persisted"}
              </div>
            </div>
            <div>
              <span className="field-label">Risk Score</span>
              <div>
                {result.risk_score !== null
                  ? `${result.risk_score}/100`
                  : "Unavailable"}
              </div>
            </div>
            <div>
              <span className="field-label">Confidence</span>
              <div>{result.confidence}</div>
            </div>
            <div>
              <span className="field-label">Scan Time (UTC)</span>
              <div className="mono">{result.scan_time}</div>
            </div>
          </div>

          <div>
            <h4>Assessment Evidence</h4>
            <p>{result.evidence_summary}</p>
            <ul className="reason-list">
              {result.reasons.map((reason, idx) => (
                <li key={idx}>{reason}</li>
              ))}
            </ul>
          </div>

          <div>
            <h4>Provider Findings</h4>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Provider</th>
                    <th>Status</th>
                    <th>Malicious</th>
                    <th>Suspicious</th>
                    <th>Harmless</th>
                    <th>Undetected</th>
                    <th>Notes</th>
                  </tr>
                </thead>
                <tbody>
                  {result.provider_results.map((pr, idx) => (
                    <tr key={`${pr.provider_name}-${idx}`}>
                      <td>{pr.provider_name}</td>
                      <td className="mono">{pr.provider_status}</td>
                      <td>{pr.malicious ?? "Unavailable"}</td>
                      <td>{pr.suspicious ?? "Unavailable"}</td>
                      <td>{pr.harmless ?? "Unavailable"}</td>
                      <td>{pr.undetected ?? "Unavailable"}</td>
                      <td className="muted">{pr.error_message ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
