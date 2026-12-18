import { Globe, ShieldAlert } from "lucide-react";
import { useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { RiskBadge } from "../components/RiskBadge";
import { useAuth } from "../context/AuthContext";
import type { DomainIntelReport } from "../types/api";

export function DomainIntelPage() {
  const { client } = useAuth();
  const [target, setTarget] = useState("");
  const [authorizeTls, setAuthorizeTls] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DomainIntelReport | null>(null);
  const [historical, setHistorical] = useState<DomainIntelReport[]>([]);

  async function handleAnalyze(event: FormEvent) {
    event.preventDefault();
    const cleaned = target.trim();
    if (!cleaned) {
      setError("Enter a public URL, domain, or IP address.");
      return;
    }

    setLoading(true);
    setError(null);
    setHistorical([]);
    try {
      const res = await client.analyzeDomainIntel(cleaned, authorizeTls);
      setReport(res);
      try {
        const stored = await client.getIntelReport(res.scan_id);
        setHistorical(stored.historical_scans);
      } catch {
        // Historical comparison is optional if persistence is disabled.
      }
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Domain & IP intelligence lookup failed."
      );
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <h2>Domain &amp; IP Intelligence Investigation</h2>
        <p className="muted">
          Correlates DNS records, ASN/network ownership, RDAP registration,
          authorized TLS certificates, and threat reputation.
        </p>

        <form onSubmit={handleAnalyze} className="stack-sm">
          <div className="scan-form">
            <input
              type="text"
              aria-label="Intelligence target"
              placeholder="https://example.com, example.com, or 8.8.8.8"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={loading}
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={loading}
            >
              <Globe size={16} />
              <span>{loading ? "Analyzing..." : "Investigate"}</span>
            </button>
          </div>

          <label className="inline-label">
            <input
              type="checkbox"
              checked={authorizeTls}
              onChange={(e) => setAuthorizeTls(e.target.checked)}
              disabled={loading}
            />
            <span>
              Authorize active TLS certificate handshake on port 443 (verified
              TLS only)
            </span>
          </label>
        </form>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}
      </section>

      {report && (
        <div className="stack-lg">
          <section className="panel stack-md">
            <div className="result-header">
              <div>
                <h3 className="mono">{report.normalized_target}</h3>
                <p className="muted mono">
                  Scan ID: {report.scan_id} · {report.scan_timestamp}
                </p>
              </div>
              <RiskBadge category={report.risk_category} />
            </div>

            <div className="detail-grid">
              <div>
                <span className="field-label">Submitted Target</span>
                <div className="mono break-word">{report.submitted_target}</div>
              </div>
              <div>
                <span className="field-label">Risk Score / Confidence</span>
                <div>
                  {report.risk_score !== null
                    ? `${report.risk_score}/100`
                    : "Unavailable"}{" "}
                  · {report.confidence}
                </div>
              </div>
              <div>
                <span className="field-label">Resolved IPs</span>
                <div className="mono">
                  {report.resolved_ips.length > 0
                    ? report.resolved_ips.join(", ")
                    : "None"}
                </div>
              </div>
              <div>
                <span className="field-label">Evidence Sources</span>
                <div>{report.evidence_and_sources.join(", ") || "None"}</div>
              </div>
            </div>

            <p>{report.risk_explanation}</p>
            <p className="muted">{report.limitations}</p>
          </section>

          <div className="panel-grid-2">
            <section className="panel stack-sm">
              <h3>DNS Intelligence ({report.dns.status})</h3>
              {report.dns.records.length === 0 ? (
                <div className="empty-state">
                  {report.dns.error_message ?? "No DNS records available."}
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Type</th>
                        <th>Value</th>
                        <th>TTL</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.dns.records.map((rec, idx) => (
                        <tr key={`${rec.record_type}-${idx}`}>
                          <td className="mono">{rec.record_type}</td>
                          <td className="mono break-word">
                            {rec.priority !== null
                              ? `[${rec.priority}] ${rec.value}`
                              : rec.value}
                          </td>
                          <td className="mono">{rec.ttl ?? "N/A"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="panel stack-sm">
              <h3>RDAP Registration ({report.rdap.status})</h3>
              <div className="status-rows">
                <div className="status-row">
                  <span>Registrar</span>
                  <span>{report.rdap.registrar ?? "Unavailable"}</span>
                </div>
                <div className="status-row">
                  <span>Registered</span>
                  <span className="mono">
                    {report.rdap.registration_date ?? "Unavailable"}
                  </span>
                </div>
                <div className="status-row">
                  <span>Expires</span>
                  <span className="mono">
                    {report.rdap.expiration_date ?? "Unavailable"}
                  </span>
                </div>
                <div className="status-row">
                  <span>Privacy Protected</span>
                  <span>{report.rdap.privacy_protected ? "Yes" : "No"}</span>
                </div>
                <div className="status-row">
                  <span>Nameservers</span>
                  <span className="mono">
                    {report.rdap.nameservers.join(", ") || "Unavailable"}
                  </span>
                </div>
              </div>
              {report.rdap.error_message && (
                <p className="muted">{report.rdap.error_message}</p>
              )}
            </section>
          </div>

          <div className="panel-grid-2">
            <section className="panel stack-sm">
              <h3>IP &amp; ASN Enrichment</h3>
              {report.ip_intelligence.length === 0 ? (
                <div className="empty-state">No IP addresses enriched.</div>
              ) : (
                <div className="stack-sm">
                  {report.ip_intelligence.map((ip) => (
                    <div key={ip.ip_address} className="status-rows">
                      <div className="status-row">
                        <span className="mono">{ip.ip_address}</span>
                        <span className="mono">
                          {ip.ip_type} · {ip.status}
                        </span>
                      </div>
                      <div className="status-row">
                        <span>ASN / Org</span>
                        <span>
                          {[ip.asn, ip.as_org ?? ip.isp_org]
                            .filter(Boolean)
                            .join(" ") || "Unavailable"}
                        </span>
                      </div>
                      <div className="status-row">
                        <span>Prefix / Location</span>
                        <span className="mono">
                          {ip.network_prefix ?? "Unavailable"} ·{" "}
                          {[ip.region, ip.country].filter(Boolean).join(", ") ||
                            "Unknown"}
                        </span>
                      </div>
                    </div>
                  ))}
                  <p className="muted">
                    {report.ip_intelligence[0].location_disclaimer}
                  </p>
                </div>
              )}
            </section>

            <section className="panel stack-sm">
              <h3>SSL/TLS Certificate ({report.tls.status})</h3>
              <div className="status-rows">
                <div className="status-row">
                  <span>Authorized Probe</span>
                  <span>{report.tls.authorized ? "Yes" : "No (Passive only)"}</span>
                </div>
                <div className="status-row">
                  <span>Verified / TLS</span>
                  <span className="mono">
                    {report.tls.verified === null
                      ? "Unavailable"
                      : String(report.tls.verified)}{" "}
                    · {report.tls.tls_version ?? "N/A"}
                  </span>
                </div>
                <div className="status-row">
                  <span>Issuer</span>
                  <span>{report.tls.issuer ?? "Unavailable"}</span>
                </div>
                <div className="status-row">
                  <span>Valid Until</span>
                  <span className="mono">
                    {report.tls.valid_until ?? "Unavailable"}
                  </span>
                </div>
                <div className="status-row">
                  <span>Flags</span>
                  <span className="mono">
                    expired={String(report.tls.expired)} · mismatch=
                    {String(report.tls.hostname_mismatch)}
                  </span>
                </div>
                <div className="status-row">
                  <span>SHA-256 Fingerprint</span>
                  <span className="mono truncate-cell">
                    {report.tls.fingerprint_sha256 ?? "Unavailable"}
                  </span>
                </div>
              </div>
              {report.tls.error_message && (
                <p className="muted">{report.tls.error_message}</p>
              )}
            </section>
          </div>

          <section className="panel stack-md">
            <h3>
              <ShieldAlert size={16} /> Categorized Findings &amp; Correlations
            </h3>
            <div className="detail-grid">
              <div>
                <span className="field-label">Confirmed Malicious</span>
                <ul className="reason-list">
                  {report.findings.confirmed_malicious.length === 0 ? (
                    <li>None</li>
                  ) : (
                    report.findings.confirmed_malicious.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))
                  )}
                </ul>
              </div>
              <div>
                <span className="field-label">Suspicious</span>
                <ul className="reason-list">
                  {report.findings.suspicious.length === 0 ? (
                    <li>None</li>
                  ) : (
                    report.findings.suspicious.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))
                  )}
                </ul>
              </div>
              <div>
                <span className="field-label">Potential Issues</span>
                <ul className="reason-list">
                  {report.findings.potential_issues.length === 0 ? (
                    <li>None</li>
                  ) : (
                    report.findings.potential_issues.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))
                  )}
                </ul>
              </div>
              <div>
                <span className="field-label">Unavailable / Missing</span>
                <ul className="reason-list">
                  {report.missing_or_unavailable.length === 0 ? (
                    <li>None</li>
                  ) : (
                    report.missing_or_unavailable.map((f, i) => (
                      <li key={i}>{f}</li>
                    ))
                  )}
                </ul>
              </div>
            </div>

            {report.correlations.length > 0 && (
              <div>
                <h4>Relationships</h4>
                <ul className="reason-list">
                  {report.correlations.map((c, i) => (
                    <li key={i}>{c.summary}</li>
                  ))}
                </ul>
                <p className="muted">{report.correlation_disclaimer}</p>
              </div>
            )}

            {historical.length > 0 && (
              <div>
                <h4>Historical Scans for {report.normalized_target}</h4>
                <ul className="reason-list">
                  {historical.map((prev) => (
                    <li key={prev.scan_id} className="mono">
                      {prev.scan_timestamp} · {prev.risk_category} (
                      {prev.risk_score ?? "Unavailable"}) · IPs:{" "}
                      {prev.resolved_ips.join(", ") || "None"}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
