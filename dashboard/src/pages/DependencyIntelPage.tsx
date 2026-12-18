import { Download, Layers, Network, ShieldAlert } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type {
  DependencyIntelReport,
  DependencyScanSummaryItem,
} from "../types/api";

type DepsTab = "graph" | "vulnerabilities" | "secrets" | "supply_chain" | "registry";
type GraphFilter = "ALL" | "direct" | "transitive" | "unresolved" | "conflict";

export function DependencyIntelPage() {
  const { client } = useAuth();
  const [target, setTarget] = useState("");
  const [includeRegistry, setIncludeRegistry] = useState(true);
  const [includeVulns, setIncludeVulns] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DependencyIntelReport | null>(null);
  const [recentScans, setRecentScans] = useState<DependencyScanSummaryItem[]>([]);
  const [activeTab, setActiveTab] = useState<DepsTab>("graph");
  const [graphFilter, setGraphFilter] = useState<GraphFilter>("ALL");
  const [searchFilter, setSearchFilter] = useState("");

  useEffect(() => {
    let active = true;
    client
      .listDependencyScans(8)
      .then((res) => {
        if (active) setRecentScans(res.items);
      })
      .catch(() => {
        // Recent scan list is optional on mount
      });
    return () => {
      active = false;
    };
  }, [client]);

  async function refreshRecent() {
    try {
      const res = await client.listDependencyScans(8);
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
      const data = await client.scanDependencies(
        cleaned,
        includeRegistry,
        includeVulns
      );
      setReport(data);
      setActiveTab("graph");
      await refreshRecent();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Dependency & secret intelligence scan failed."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleLoadSaved(scanId: string) {
    setLoading(true);
    setError(null);
    try {
      const data = await client.getDependencyReport(scanId);
      setReport(data);
      setActiveTab("graph");
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Unable to load saved dependency scan."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleExport(format: "json" | "csv") {
    if (!report) return;
    try {
      const { blob, filename } = await client.downloadDependencyReportExport(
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

  const filteredNodes = useMemo(() => {
    if (!report) return [];
    const needle = searchFilter.trim().toLowerCase();
    return report.nodes.filter((node) => {
      if (graphFilter === "direct" && node.classification !== "direct") return false;
      if (graphFilter === "transitive" && node.classification !== "transitive") return false;
      if (graphFilter === "unresolved" && node.resolution_status !== "unresolved") return false;
      if (graphFilter === "conflict" && !node.has_version_conflict) return false;
      if (!needle) return true;
      return (
        node.package_name.toLowerCase().includes(needle) ||
        node.ecosystem.toLowerCase().includes(needle) ||
        node.source_manifest.toLowerCase().includes(needle)
      );
    });
  }, [report, graphFilter, searchFilter]);

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1>Dependency &amp; Secret Intelligence</h1>
          <p className="muted">
            Multi-ecosystem direct/transitive graph analysis, M10 CVE/EPSS/KEV correlation, HMAC-fingerprinted secret intelligence, and static supply-chain anomaly detection.
          </p>
        </div>
      </div>

      <section className="panel stack-md">
        <div className="panel-title-row">
          <div className="panel-title">
            <Layers size={18} />
            <span>Analyze Repository Dependencies &amp; Supply Chain</span>
          </div>
          <span className="muted">Static manifest &amp; lockfile analysis — zero execution</span>
        </div>

        <form className="scan-form stack-sm" onSubmit={(e) => void handleScan(e)}>
          <div className="input-row">
            <input
              type="text"
              aria-label="Dependency scan repository target"
              placeholder="owner/repository or https://github.com/owner/repository"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={loading}
            />
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Analyzing..." : "Run M12 Scan"}
            </button>
          </div>
          <div className="filter-row">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={includeRegistry}
                onChange={(e) => setIncludeRegistry(e.target.checked)}
                disabled={loading}
              />
              <span>Enrich metadata via allowlisted package registries</span>
            </label>
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={includeVulns}
                onChange={(e) => setIncludeVulns(e.target.checked)}
                disabled={loading}
              />
              <span>Correlate M10 NVD / CISA KEV / FIRST EPSS CVEs</span>
            </label>
          </div>
        </form>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {recentScans.length > 0 && (
          <div className="stack-sm">
            <span className="field-label">Recent Dependency Intelligence Scans</span>
            <div className="filter-row">
              {recentScans.map((item) => (
                <button
                  key={item.scan_id}
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleLoadSaved(item.scan_id)}
                  disabled={loading}
                >
                  {item.full_name} ({item.overall_risk_category} · {item.direct_count}D/{item.transitive_count}T · {item.vulnerable_count} vuln)
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      {!report && !loading && (
        <section className="panel">
          <p className="muted">
            Submit a GitHub repository above or select a recent M12 scan to inspect dependency graphs, correlated CVEs, masked secrets, and supply-chain risk indicators.
          </p>
        </section>
      )}

      {report && (
        <div className="stack-lg">
          {report.scan_status !== "completed" || report.graph_stats.incomplete_coverage ? (
            <div className="alert alert-warning" role="status">
              <strong>Coverage / Status Notice ({report.scan_status.toUpperCase()}):</strong>{" "}
              {report.graph_stats.coverage_notes.join(" ") ||
                "Partial repository coverage or provider degradation occurred."}
            </div>
          ) : null}

          <div className="card-grid-4">
            <div className="stat-card">
              <div className="stat-label">Dependencies (Direct / Transitive)</div>
              <div className="stat-value">
                {report.graph_stats.direct_count} / {report.graph_stats.transitive_count}
              </div>
              <div className="muted">
                Unresolved: {report.graph_stats.unresolved_count} · Conflicts: {report.graph_stats.conflict_count}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Vulnerable Dependencies &amp; KEV</div>
              <div className="stat-value">
                {report.vulnerabilities.length} matches
              </div>
              <div className="muted">
                KEV Active: {report.vulnerabilities.filter((v) => v.kev_listed).length} · Verified Safe: {report.not_affected_checks.length}
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Masked Secret Exposures</div>
              <div className="stat-value">{report.secrets.length}</div>
              <div className="muted">
                Secret Risk: {report.risk_summary.secret_breakdown.score}/100 ({report.risk_summary.secret_breakdown.category})
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Overall &amp; Supply-Chain Risk</div>
              <div className="stat-value">
                {report.risk_summary.overall_risk_score !== null
                  ? `${report.risk_summary.overall_risk_score}/100 (${report.risk_summary.overall_risk_category})`
                  : report.risk_summary.overall_risk_category}
              </div>
              <div className="muted">
                Dep: {report.risk_summary.dependency_breakdown.score} · SupplyChain: {report.risk_summary.supply_chain_breakdown.score}
              </div>
            </div>
          </div>

          <section className="panel stack-md">
            <div className="panel-title-row">
              <div className="panel-title">
                <Network size={18} />
                <span>{report.full_name} — Unified Intelligence View</span>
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

            <div className="filter-row">
              <button
                type="button"
                className={`btn ${activeTab === "graph" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setActiveTab("graph")}
              >
                Dependency Graph ({report.nodes.length})
              </button>
              <button
                type="button"
                className={`btn ${activeTab === "vulnerabilities" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setActiveTab("vulnerabilities")}
              >
                CVEs &amp; Prioritization ({report.vulnerabilities.length})
              </button>
              <button
                type="button"
                className={`btn ${activeTab === "secrets" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setActiveTab("secrets")}
              >
                Secret Intel ({report.secrets.length})
              </button>
              <button
                type="button"
                className={`btn ${activeTab === "supply_chain" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setActiveTab("supply_chain")}
              >
                Supply Chain ({report.supply_chain_findings.length})
              </button>
              <button
                type="button"
                className={`btn ${activeTab === "registry" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => setActiveTab("registry")}
              >
                Registry Metadata ({report.package_metadata.length})
              </button>
            </div>

            {activeTab === "graph" && (
              <div className="stack-md">
                <div className="filter-row">
                  <input
                    type="text"
                    placeholder="Filter package, ecosystem, or manifest..."
                    value={searchFilter}
                    onChange={(e) => setSearchFilter(e.target.value)}
                  />
                  <select
                    aria-label="Filter graph nodes"
                    value={graphFilter}
                    onChange={(e) => setGraphFilter(e.target.value as GraphFilter)}
                  >
                    <option value="ALL">All Nodes</option>
                    <option value="direct">Direct Only</option>
                    <option value="transitive">Transitive Only</option>
                    <option value="unresolved">Unresolved Versions</option>
                    <option value="conflict">Version Conflicts</option>
                  </select>
                </div>

                {filteredNodes.length === 0 ? (
                  <p className="muted">No dependency nodes match the current filter.</p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Package</th>
                          <th>Ecosystem</th>
                          <th>Version (Resolved / Declared)</th>
                          <th>Class &amp; Depth</th>
                          <th>Path / Manifest</th>
                          <th>Status &amp; CVEs</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredNodes.slice(0, 150).map((node) => (
                          <tr key={node.node_id}>
                            <td className="mono">{node.package_name}</td>
                            <td>{node.ecosystem}</td>
                            <td className="mono">
                              {node.resolved_version ?? "unresolved"}{" "}
                              {node.declared_version && node.declared_version !== node.resolved_version
                                ? `(${node.declared_version})`
                                : ""}
                            </td>
                            <td>
                              {node.classification} · D{node.depth} · {node.scope}
                            </td>
                            <td className="mono">
                              {node.dependency_path.join(" -> ")} ({node.source_manifest})
                            </td>
                            <td>
                              {node.resolution_status}
                              {node.has_version_conflict ? " [CONFLICT]" : ""}
                              {node.associated_cves.length > 0
                                ? ` · ${node.associated_cves.join(", ")}`
                                : ""}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {activeTab === "vulnerabilities" && (
              <div className="stack-md">
                {report.vulnerabilities.length === 0 ? (
                  <p className="muted">
                    No CVE matches correlated for inspected dependency nodes.
                  </p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>CVE</th>
                          <th>Package &amp; Version</th>
                          <th>Official CVSS / EPSS / KEV</th>
                          <th>DELTA Priority</th>
                          <th>Confidence Verdict</th>
                          <th>Remediation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.vulnerabilities.map((v) => (
                          <tr key={`${v.node_id}-${v.cve_id}`}>
                            <td className="mono">{v.cve_id}</td>
                            <td>
                              <span className="mono">{v.package_name}</span> ({v.ecosystem} ·{" "}
                              {v.resolved_version ?? "unpinned"} · {v.classification})
                            </td>
                            <td>
                              CVSS {v.cvss_severity} ({v.cvss_score ?? "N/A"}) · EPSS{" "}
                              {v.epss_score !== null ? v.epss_score.toFixed(3) : "N/A"} · KEV:{" "}
                              {v.kev_listed ? "YES" : "No"}
                            </td>
                            <td>
                              {v.delta_priority_score}/100 ({v.delta_priority_level})
                            </td>
                            <td>{v.verdict}</td>
                            <td>{v.remediation}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {activeTab === "secrets" && (
              <div className="stack-md">
                {report.secrets.length === 0 ? (
                  <p className="muted">No credential exposures detected.</p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Severity &amp; Provider</th>
                          <th>Location &amp; Context</th>
                          <th>Masked Fingerprint</th>
                          <th>Local Check &amp; Duplicate Status</th>
                          <th>Remediation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.secrets.map((s) => (
                          <tr key={`${s.rule_id}-${s.file_path}-${s.line_number}-${s.hmac_fingerprint}`}>
                            <td>
                              [{s.severity}] {s.provider} ({s.secret_type})
                            </td>
                            <td className="mono">
                              {s.file_path}:{s.line_number} ({s.exposure_context})
                            </td>
                            <td className="mono">
                              {s.masked_evidence} (hmac:{s.hmac_fingerprint.slice(0, 12)})
                            </td>
                            <td>
                              {s.local_validation} · {s.duplicate_status} (x{s.duplicate_count})
                            </td>
                            <td>{s.remediation}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {activeTab === "supply_chain" && (
              <div className="stack-md">
                {report.supply_chain_findings.length === 0 ? (
                  <p className="muted">No supply-chain anomaly indicators triggered.</p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Severity &amp; Type</th>
                          <th>Title &amp; Package</th>
                          <th>Evidence</th>
                          <th>Recommendation</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.supply_chain_findings.map((sc) => (
                          <tr key={sc.finding_id}>
                            <td>
                              [{sc.severity}] {sc.indicator_type} ({sc.confidence})
                            </td>
                            <td>
                              <strong>{sc.title}</strong>
                              {sc.package_name ? ` (${sc.package_name})` : ""}
                            </td>
                            <td className="mono">{sc.evidence}</td>
                            <td>{sc.recommendation}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}

            {activeTab === "registry" && (
              <div className="stack-md">
                {report.package_metadata.length === 0 ? (
                  <p className="muted">No external registry metadata collected for this scan.</p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Package (Registry)</th>
                          <th>Status / Latest</th>
                          <th>Deprecated / Anomalies</th>
                          <th>Maintainers &amp; Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.package_metadata.map((m) => (
                          <tr key={`${m.ecosystem}-${m.normalized_name}`}>
                            <td className="mono">
                              {m.ecosystem}:{m.package_name} ({m.source_registry})
                            </td>
                            <td>
                              {m.status} · Latest: {m.latest_version ?? "N/A"} {m.cached ? "(cached)" : ""}
                            </td>
                            <td>
                              {m.deprecated ? "DEPRECATED " : ""}
                              {m.anomalies.join("; ") || "None"}
                            </td>
                            <td className="mono">
                              {m.maintainers.join(", ") || "N/A"} · {m.repository_url ?? "N/A"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            )}
          </section>

          <section className="panel stack-sm">
            <div className="panel-title">
              <ShieldAlert size={17} />
              <span>Transparent Score Breakdown &amp; Recommendations</span>
            </div>
            <p className="mono">{report.risk_summary.dependency_breakdown.explanation}</p>
            <p className="mono">{report.risk_summary.secret_breakdown.explanation}</p>
            <p className="mono">{report.risk_summary.supply_chain_breakdown.explanation}</p>
            <ul>
              {report.recommendations.map((rec, idx) => (
                <li key={idx}>{rec}</li>
              ))}
            </ul>
          </section>
        </div>
      )}
    </div>
  );
}
