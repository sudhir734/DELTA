import { Download, GitBranch } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { RepoScanReport, RepoScanSummaryItem } from "../types/api";

type RepoTab = "findings" | "secrets" | "hashes" | "dependencies" | "files";

export function RepositoryScannerPage() {
  const { client } = useAuth();
  const [target, setTarget] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<RepoScanReport | null>(null);
  const [recentScans, setRecentScans] = useState<RepoScanSummaryItem[]>([]);
  const [activeTab, setActiveTab] = useState<RepoTab>("findings");
  const [severityFilter, setSeverityFilter] = useState<string>("ALL");
  const [searchFilter, setSearchFilter] = useState("");

  useEffect(() => {
    let active = true;
    client
      .listRepoScans(8)
      .then((res) => {
        if (active) setRecentScans(res.items);
      })
      .catch(() => {
        // Recent scan list optional on initial render
      });
    return () => {
      active = false;
    };
  }, [client]);

  async function refreshRecent() {
    try {
      const res = await client.listRepoScans(8);
      setRecentScans(res.items);
    } catch {
      // Non-fatal history refresh
    }
  }

  async function handleScan(event: FormEvent) {
    event.preventDefault();
    const cleaned = target.trim();
    if (!cleaned) {
      setError("Enter a GitHub owner/repository or HTTPS repository URL.");
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const data = await client.scanGitHubRepo(cleaned);
      setReport(data);
      setActiveTab("findings");
      await refreshRecent();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "GitHub repository scan failed unexpectedly."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleLoadSaved(scanId: string) {
    setLoading(true);
    setError(null);
    try {
      const data = await client.getRepoScanReport(scanId);
      setReport(data);
      setActiveTab("findings");
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Unable to load saved repository scan."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleExport(format: "json" | "csv") {
    if (!report) return;
    try {
      const { blob, filename } = await client.downloadRepoReportExport(
        report.scan_id,
        format
      );
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Export download failed."
      );
    }
  }

  const filteredFindings = useMemo(() => {
    if (!report) return [];
    const needle = searchFilter.trim().toLowerCase();
    return report.findings.filter((item) => {
      if (severityFilter !== "ALL" && item.severity !== severityFilter) {
        return false;
      }
      if (!needle) return true;
      return (
        item.title.toLowerCase().includes(needle) ||
        item.file_path.toLowerCase().includes(needle) ||
        item.rule_id.toLowerCase().includes(needle)
      );
    });
  }, [report, severityFilter, searchFilter]);

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1>GitHub Repository Security Scanner</h1>
          <p className="muted">
            Safe static source, workflow, secret, SHA-256 reputation, and dependency manifest analysis without cloning or executing untrusted code.
          </p>
        </div>
      </div>

      <section className="panel stack-md">
        <div className="panel-title-row">
          <div className="panel-title">
            <GitBranch size={18} />
            <span>Submit Repository Target</span>
          </div>
          <span className="muted">Public GitHub API (or authorized server token)</span>
        </div>

        <form className="scan-form" onSubmit={(e) => void handleScan(e)}>
          <div className="input-row">
            <input
              type="text"
              aria-label="GitHub repository target"
              placeholder="owner/repository or https://github.com/owner/repository"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={loading}
            />
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Scanning..." : "Scan Repository"}
            </button>
          </div>
        </form>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {recentScans.length > 0 && (
          <div className="stack-sm">
            <span className="field-label">Recent Repository Scans</span>
            <div className="filter-row">
              {recentScans.map((item) => (
                <button
                  key={item.scan_id}
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleLoadSaved(item.scan_id)}
                  disabled={loading}
                >
                  {item.full_name} ({item.risk_category} · {item.finding_count} findings)
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      {report && (
        <div className="stack-lg">
          <div className="card-grid-4">
            <div className="stat-card">
              <div className="stat-label">Repository &amp; Status</div>
              <div className="stat-value mono">{report.full_name}</div>
              <div className="muted">{report.scan_status.toUpperCase()}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Repository Risk Score</div>
              <div className="stat-value">
                {report.risk_summary.risk_score !== null
                  ? `${report.risk_summary.risk_score}/100 (${report.risk_summary.risk_category})`
                  : report.risk_summary.risk_category}
              </div>
              <div className="muted">Confidence: {report.risk_summary.confidence}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Static &amp; Masked Secret Findings</div>
              <div className="stat-value">
                {report.findings.length} / {report.secret_summary.length}
              </div>
              <div className="muted">Code/Workflow Findings / Masked Secrets</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Files Inspected &amp; Dependencies</div>
              <div className="stat-value">
                {report.files_inspected.filter((f) => f.analyzed).length} /{" "}
                {report.dependencies.length}
              </div>
              <div className="muted">Analyzed Files / Parsed Deps</div>
            </div>
          </div>

          {report.metadata && (
            <section className="panel stack-md">
              <div className="panel-title-row">
                <div className="panel-title">
                  <span>Repository Metadata &amp; Exports</span>
                </div>
                <div className="filter-row">
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => void handleExport("json")}
                  >
                    <Download size={14} /> Export JSON
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => void handleExport("csv")}
                  >
                    <Download size={14} /> Export CSV
                  </button>
                </div>
              </div>
              <div className="card-grid-4">
                <div className="stat-card">
                  <div className="stat-label">Default Branch &amp; Visibility</div>
                  <div className="stat-value mono">
                    {report.metadata.default_branch} ({report.metadata.visibility})
                  </div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Primary Language &amp; License</div>
                  <div className="stat-value">
                    {report.metadata.primary_language ?? "Unknown"}
                  </div>
                  <div className="muted">
                    License: {report.metadata.license_name ?? "Unspecified"}
                  </div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Stars / Forks</div>
                  <div className="stat-value">
                    {report.metadata.stars_count ?? "N/A"} /{" "}
                    {report.metadata.forks_count ?? "N/A"}
                  </div>
                </div>
                <div className="stat-card">
                  <div className="stat-label">Repository Size &amp; Tree Blobs</div>
                  <div className="stat-value">
                    {report.metadata.size_kb ?? "N/A"} KB / {report.metadata.file_count} files
                  </div>
                </div>
              </div>
              {report.metadata.description && (
                <p className="muted">{report.metadata.description}</p>
              )}
              <p className="muted">{report.risk_summary.explanation}</p>
            </section>
          )}

          <section className="panel stack-md">
            <div className="panel-title-row">
              <div className="filter-row">
                <button
                  type="button"
                  className={`btn ${activeTab === "findings" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("findings")}
                >
                  Security Findings ({report.findings.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "secrets" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("secrets")}
                >
                  Masked Secrets ({report.secret_summary.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "hashes" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("hashes")}
                >
                  File Hashes ({report.file_hashes.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "dependencies" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("dependencies")}
                >
                  Dependencies ({report.dependencies.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "files" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("files")}
                >
                  Files &amp; Notes ({report.files_inspected.length})
                </button>
              </div>

              {activeTab === "findings" && (
                <div className="filter-row">
                  <input
                    type="text"
                    aria-label="Filter repository findings"
                    placeholder="Filter file, rule, title..."
                    value={searchFilter}
                    onChange={(e) => setSearchFilter(e.target.value)}
                  />
                  <select
                    aria-label="Severity filter"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
              )}
            </div>

            {activeTab === "findings" && (
              <div className="table-wrap">
                {filteredFindings.length === 0 ? (
                  <div className="empty-state">
                    No matching code, workflow, or config indicators found. Zero detections never prove safety.
                  </div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Severity / Confidence</th>
                        <th>Rule &amp; Indicator</th>
                        <th>Location</th>
                        <th>Evidence</th>
                        <th>Remediation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredFindings.map((f, idx) => (
                        <tr key={`${f.rule_id}-${f.file_path}-${idx}`}>
                          <td>
                            <div>{f.severity}</div>
                            <div className="muted">{f.confidence} conf</div>
                          </td>
                          <td>
                            <div>{f.title}</div>
                            <div className="muted mono">{f.rule_id}</div>
                          </td>
                          <td className="mono">
                            {f.file_path}
                            {f.line_number !== null ? `:${f.line_number}` : ""}
                          </td>
                          <td className="mono">{f.masked_evidence}</td>
                          <td className="muted">{f.recommendation}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "secrets" && (
              <div className="table-wrap">
                {report.secret_summary.length === 0 ? (
                  <div className="empty-state">No credential patterns matched in inspected files.</div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Severity</th>
                        <th>Location</th>
                        <th>Masked Value</th>
                        <th>Fingerprint</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.secret_summary.map((sec, idx) => (
                        <tr key={`${sec.rule_id}-${sec.file_path}-${idx}`}>
                          <td>{sec.title}</td>
                          <td>{sec.severity}</td>
                          <td className="mono">
                            {sec.file_path}
                            {sec.line_number !== null ? `:${sec.line_number}` : ""}
                          </td>
                          <td className="mono">{sec.masked_evidence}</td>
                          <td className="mono">{sec.secret_fingerprint ?? "N/A"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "hashes" && (
              <div className="table-wrap">
                {report.file_hashes.length === 0 ? (
                  <div className="empty-state">No file SHA-256 digests calculated.</div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>File</th>
                        <th>SHA-256</th>
                        <th>Reputation</th>
                        <th>Cached</th>
                        <th>Detail</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.file_hashes.map((h) => (
                        <tr key={`${h.file_path}-${h.sha256}`}>
                          <td className="mono">{h.file_path}</td>
                          <td className="mono">{h.sha256}</td>
                          <td>{h.reputation_status.toUpperCase()}</td>
                          <td>{h.cached ? "Yes" : "No"}</td>
                          <td className="muted">{h.detail ?? h.provider_name}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "dependencies" && (
              <div className="table-wrap">
                {report.dependencies.length === 0 ? (
                  <div className="empty-state">No supported dependency manifests detected in scanned files.</div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Manifest</th>
                        <th>Ecosystem</th>
                        <th>Package</th>
                        <th>Declared</th>
                        <th>Normalized / M10 Ready</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.dependencies.map((dep, idx) => (
                        <tr key={`${dep.manifest_path}-${dep.package_name}-${idx}`}>
                          <td className="mono">{dep.manifest_path}</td>
                          <td>{dep.ecosystem}</td>
                          <td className="mono">{dep.package_name}</td>
                          <td className="mono">{dep.declared_version ?? "Unspecified"}</td>
                          <td>
                            {dep.normalized_version ?? "Unpinned"}{" "}
                            {dep.vuln_observation_ready ? "(M10 ready)" : ""}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "files" && (
              <div className="stack-md">
                <div className="table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>File</th>
                        <th>Language</th>
                        <th>Size</th>
                        <th>Status</th>
                        <th>Reputation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.files_inspected.map((fa) => (
                        <tr key={fa.file_path}>
                          <td className="mono">{fa.file_path}</td>
                          <td>{fa.language ?? "N/A"}</td>
                          <td>{fa.file_size ?? "N/A"} B</td>
                          <td>{fa.analyzed ? "Analyzed" : fa.skip_reason ?? "Skipped"}</td>
                          <td>{fa.reputation_status}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <p className="muted">{report.limitations}</p>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
