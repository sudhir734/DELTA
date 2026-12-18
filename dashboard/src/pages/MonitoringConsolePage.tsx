import {
  Activity,
  CheckCircle2,
  PauseCircle,
  Play,
  PlusCircle,
  RefreshCw,
  ShieldAlert,
  Trash2,
  Workflow,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type {
  AssetBaseline,
  AssetChange,
  AssetImportance,
  HuntRunResult,
  MonitoredAsset,
  MonitoringAlert,
  MonitoringDashboardSummary,
  MonitoringExecution,
  MonitoringProfile,
  ThreatDetection,
  ThreatHuntingRule,
} from "../types/api";

type MonitorTab =
  | "overview"
  | "assets"
  | "history"
  | "hunting"
  | "alerts"
  | "profiles";

const BADGE_CLASS: Record<string, string> = {
  CRITICAL: "badge-critical",
  HIGH: "badge-high",
  MEDIUM: "badge-medium",
  LOW: "badge-low",
  INFORMATIONAL: "badge-unknown",
};

export function MonitoringConsolePage() {
  const { client } = useAuth();
  const [tab, setTab] = useState<MonitorTab>("overview");
  const [summary, setSummary] = useState<MonitoringDashboardSummary | null>(null);
  const [assets, setAssets] = useState<MonitoredAsset[]>([]);
  const [profiles, setProfiles] = useState<MonitoringProfile[]>([]);
  const [rules, setRules] = useState<ThreatHuntingRule[]>([]);
  const [detections, setDetections] = useState<ThreatDetection[]>([]);
  const [alerts, setAlerts] = useState<MonitoringAlert[]>([]);

  const [selectedAsset, setSelectedAsset] = useState<MonitoredAsset | null>(null);
  const [assetExecs, setAssetExecs] = useState<MonitoringExecution[]>([]);
  const [assetChanges, setAssetChanges] = useState<AssetChange[]>([]);
  const [assetBaseline, setAssetBaseline] = useState<AssetBaseline | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Asset registration form
  const [newTarget, setNewTarget] = useState("");
  const [newImportance, setNewImportance] = useState<AssetImportance>("medium");
  const [newProfileId, setNewProfileId] = useState("builtin:standard");
  const [newOwnership, setNewOwnership] = useState<
    "declared" | "verified" | "unverified"
  >("declared");
  const [searchFilter, setSearchFilter] = useState("");

  // Threat hunting form
  const [huntTarget, setHuntTarget] = useState("");
  const [huntResult, setHuntResult] = useState<HuntRunResult | null>(null);
  const [severityFilter, setSeverityFilter] = useState("");

  // Custom profile form
  const [profName, setProfName] = useState("");
  const [profInterval, setProfInterval] = useState(12);
  const [profRequests, setProfRequests] = useState(15);

  async function refreshAll() {
    setLoading(true);
    setError(null);
    try {
      const [sum, assetList, profList, ruleList, detList, alertList] =
        await Promise.all([
          client.getMonitoringSummary(),
          client.listMonitoredAssets(40, searchFilter),
          client.listMonitoringProfiles(),
          client.listHuntingRules(),
          client.listDetections(severityFilter, 30),
          client.listMonitoringAlerts(30),
        ]);
      setSummary(sum);
      setAssets(assetList.items);
      setProfiles(profList);
      setRules(ruleList);
      setDetections(detList.items);
      setAlerts(alertList.items);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Failed to load M14 monitoring data."
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refreshAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client, severityFilter]);

  async function inspectAsset(asset: MonitoredAsset) {
    setSelectedAsset(asset);
    setError(null);
    try {
      const [hist, chg] = await Promise.all([
        client.getAssetHistory(asset.asset_id),
        client.getAssetChanges(asset.asset_id),
      ]);
      setAssetExecs(hist.items);
      setAssetChanges(chg.items);
      try {
        setAssetBaseline(await client.getAssetBaseline(asset.asset_id));
      } catch {
        setAssetBaseline(null);
      }
      setTab("history");
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to inspect asset."
      );
    }
  }

  async function handleRegisterAsset(e: FormEvent) {
    e.preventDefault();
    const t = newTarget.trim();
    if (!t) {
      setError("Enter a valid public domain, IP, URL, repository, or package.");
      return;
    }
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const created = await client.registerMonitoredAsset({
        target: t,
        importance: newImportance,
        profile_id: newProfileId,
        ownership_status: newOwnership,
      });
      setNewTarget("");
      setNotice(`Registered asset ${created.normalized_identifier} (${created.asset_id}).`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Asset registration failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleRunAsset(asset: MonitoredAsset) {
    setLoading(true);
    setError(null);
    setNotice(null);
    try {
      const res = await client.scanMonitoredAsset(asset.asset_id);
      setNotice(
        `Execution ${res.execution.status}: ${res.changes.length} change(s), ${res.detections.length} rule detection(s), ${res.anomalies.length} anomaly(ies), ${res.alerts.length} alert(s).`
      );
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Monitoring scan failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleHunt(e: FormEvent) {
    e.preventDefault();
    const t = huntTarget.trim();
    if (!t) {
      setError("Enter a target for threat hunting.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await client.runThreatHunt(t);
      setHuntResult(res);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Threat hunt failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleCreateProfile(e: FormEvent) {
    e.preventDefault();
    const name = profName.trim();
    if (!name) {
      setError("Enter a profile name.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await client.createMonitoringProfile({
        name,
        modules: ["m8_domain_ip", "m10_vulnerabilities", "m12_dependencies", "m12_secrets"],
        interval_hours: profInterval,
        max_provider_requests: profRequests,
        sensitivity: "medium",
        alert_threshold: "LOW",
      });
      setProfName("");
      setNotice(`Created custom profile "${name}".`);
      await refreshAll();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Profile creation failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page-stack">
      <div className="page-header-row">
        <div>
          <h2 className="section-title">
            <Activity size={20} /> Continuous Monitoring & Threat Hunting (M14)
          </h2>
          <p className="muted">
            Persistent scheduling, versioned baselines, deterministic rule hunting, explainable anomalies, and M13 escalation.
          </p>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void refreshAll()}
          disabled={loading}
        >
          <RefreshCw size={15} /> Refresh
        </button>
      </div>

      {error && <div className="alert-banner alert-error">{error}</div>}
      {notice && <div className="alert-banner alert-success">{notice}</div>}

      <div className="tab-strip">
        {(
          [
            ["overview", "Overview & Analytics"],
            ["assets", `Assets (${assets.length})`],
            ["history", "History & Baselines"],
            ["hunting", `Threat Hunting (${detections.length})`],
            ["alerts", `Alerts (${alerts.length})`],
            ["profiles", `Profiles (${profiles.length})`],
          ] as Array<[MonitorTab, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`tab-btn ${tab === id ? "active" : ""}`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === "overview" && summary && (
        <div className="page-stack">
          <div className="stat-grid">
            <div className="stat-card">
              <div className="stat-label">Registered Assets</div>
              <div className="stat-value">{summary.total_assets}</div>
              <div className="stat-sub">
                {summary.active_assets} active / {summary.disabled_assets} disabled
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Monitoring Health</div>
              <div className="stat-value">{summary.monitoring_health.toUpperCase()}</div>
              <div className="stat-sub">
                {summary.running_jobs} running / {summary.failed_jobs} failed jobs
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Recent Changes</div>
              <div className="stat-value">{summary.total_changes_recent}</div>
              <div className="stat-sub">{summary.total_detections} total detections</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Open Alerts</div>
              <div className="stat-value">{summary.open_alerts}</div>
              <div className="stat-sub">
                {summary.critical_alerts} CRITICAL / {summary.high_alerts} HIGH
              </div>
            </div>
          </div>

          <div className="two-col-grid">
            <div className="card">
              <h3>Recent Asset Changes</h3>
              {summary.recent_changes.length === 0 ? (
                <p className="muted">No baseline changes detected yet.</p>
              ) : (
                <div className="table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Severity</th>
                        <th>Type</th>
                        <th>Summary</th>
                      </tr>
                    </thead>
                    <tbody>
                      {summary.recent_changes.slice(0, 6).map((c) => (
                        <tr key={c.change_id}>
                          <td>
                            <span className={`badge ${BADGE_CLASS[c.severity] ?? "badge-unknown"}`}>
                              {c.severity}
                            </span>
                          </td>
                          <td>{c.change_type}</td>
                          <td>{c.new_summary}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="card">
              <h3>Alert Severity & Change Trend</h3>
              <div className="muted" style={{ marginBottom: 8 }}>
                Active Hunting Rules: {summary.active_rules}
              </div>
              {Object.keys(summary.alert_severity_breakdown).length === 0 ? (
                <p className="muted">No monitoring alerts recorded yet.</p>
              ) : (
                <div className="pill-row">
                  {Object.entries(summary.alert_severity_breakdown).map(([sev, cnt]) => (
                    <span key={sev} className={`badge ${BADGE_CLASS[sev] ?? "badge-unknown"}`}>
                      {sev}: {cnt}
                    </span>
                  ))}
                </div>
              )}
              {summary.change_trend.length > 0 && (
                <div className="table-wrap" style={{ marginTop: 12 }}>
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Date</th>
                        <th>Changes Detected</th>
                      </tr>
                    </thead>
                    <tbody>
                      {summary.change_trend.map((pt) => (
                        <tr key={pt.date}>
                          <td>{pt.date}</td>
                          <td>{pt.changes}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {tab === "assets" && (
        <div className="page-stack">
          <form className="card form-grid" onSubmit={(e) => void handleRegisterAsset(e)}>
            <h3>Register Monitored Asset</h3>
            <div className="form-row">
              <input
                className="input"
                placeholder="example.com, 8.8.8.8, owner/repo, pypi:requests"
                value={newTarget}
                onChange={(e) => setNewTarget(e.target.value)}
              />
              <select
                className="input"
                value={newProfileId}
                onChange={(e) => setNewProfileId(e.target.value)}
              >
                {profiles.map((p) => (
                  <option key={p.profile_id} value={p.profile_id}>
                    {p.name} ({p.interval_hours}h)
                  </option>
                ))}
              </select>
              <select
                className="input"
                value={newImportance}
                onChange={(e) => setNewImportance(e.target.value as AssetImportance)}
              >
                <option value="critical">Critical Importance</option>
                <option value="high">High Importance</option>
                <option value="medium">Medium Importance</option>
                <option value="low">Low Importance</option>
              </select>
              <select
                className="input"
                value={newOwnership}
                onChange={(e) =>
                  setNewOwnership(
                    e.target.value as "declared" | "verified" | "unverified"
                  )
                }
              >
                <option value="declared">Ownership Declared</option>
                <option value="verified">Ownership Verified</option>
                <option value="unverified">Unverified Target</option>
              </select>
              <button className="btn btn-primary" type="submit" disabled={loading}>
                <PlusCircle size={15} /> Register
              </button>
            </div>
          </form>

          <div className="card">
            <div className="page-header-row" style={{ marginBottom: 12 }}>
              <h3>Registered Assets</h3>
              <div className="form-row">
                <input
                  className="input"
                  placeholder="Filter identifier..."
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void refreshAll()}
                >
                  Search
                </button>
              </div>
            </div>
            {assets.length === 0 ? (
              <p className="muted">No monitored assets match this filter.</p>
            ) : (
              <div className="table-wrap">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Target</th>
                      <th>Type</th>
                      <th>Status</th>
                      <th>Last Run</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assets.map((a) => (
                      <tr key={a.asset_id}>
                        <td>
                          <button
                            type="button"
                            className="link-btn"
                            onClick={() => void inspectAsset(a)}
                          >
                            {a.display_name}
                          </button>
                        </td>
                        <td>{a.asset_type}</td>
                        <td>{a.monitoring_status}</td>
                        <td>{a.last_status}</td>
                        <td className="action-cell">
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() => void handleRunAsset(a)}
                            disabled={loading}
                          >
                            <Play size={13} /> Scan
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() =>
                              void client
                                .toggleAssetMonitoring(
                                  a.asset_id,
                                  a.monitoring_status !== "active"
                                )
                                .then(refreshAll)
                            }
                          >
                            <PauseCircle size={13} />{" "}
                            {a.monitoring_status === "active" ? "Disable" : "Enable"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() =>
                              void client
                                .deleteMonitoredAsset(a.asset_id)
                                .then(refreshAll)
                            }
                          >
                            <Trash2 size={13} /> Remove
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {tab === "history" && (
        <div className="page-stack">
          {!selectedAsset ? (
            <div className="card">
              <p className="muted">
                Select an asset from the Assets tab to view its execution history, detected changes, and versioned baseline.
              </p>
            </div>
          ) : (
            <>
              <div className="card">
                <h3>
                  Execution History — {selectedAsset.display_name} (Baseline v
                  {assetBaseline?.version ?? 0})
                </h3>
                {assetExecs.length === 0 ? (
                  <p className="muted">No monitoring executions recorded yet.</p>
                ) : (
                  <div className="table-wrap">
                    <table className="soc-table">
                      <thead>
                        <tr>
                          <th>Completed</th>
                          <th>Status</th>
                          <th>Duration</th>
                          <th>Changes</th>
                          <th>Alerts</th>
                          <th>Subsystems</th>
                        </tr>
                      </thead>
                      <tbody>
                        {assetExecs.map((ex) => (
                          <tr key={ex.execution_id}>
                            <td>{ex.completed_at.slice(0, 19)}</td>
                            <td>{ex.status}</td>
                            <td>{ex.duration_ms}ms</td>
                            <td>{ex.changes_detected}</td>
                            <td>{ex.alerts_created}</td>
                            <td>{Object.keys(ex.provider_statuses).join(", ") || "none"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              <div className="card">
                <h3>Baseline Changes</h3>
                {assetChanges.length === 0 ? (
                  <p className="muted">No baseline drift recorded for this asset.</p>
                ) : (
                  <div className="table-wrap">
                    <table className="soc-table">
                      <thead>
                        <tr>
                          <th>Severity</th>
                          <th>Change</th>
                          <th>Previous</th>
                          <th>New</th>
                          <th>Source</th>
                        </tr>
                      </thead>
                      <tbody>
                        {assetChanges.map((c) => (
                          <tr key={c.change_id}>
                            <td>
                              <span className={`badge ${BADGE_CLASS[c.severity] ?? "badge-unknown"}`}>
                                {c.severity}
                              </span>
                            </td>
                            <td>{c.change_type}</td>
                            <td>{c.previous_summary}</td>
                            <td>{c.new_summary}</td>
                            <td>{c.source_subsystem}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {tab === "hunting" && (
        <div className="page-stack">
          <form className="card form-grid" onSubmit={(e) => void handleHunt(e)}>
            <h3>Run Deterministic Threat Hunt</h3>
            <div className="form-row">
              <input
                className="input"
                placeholder="Target to hunt (example.com, owner/repo, 8.8.8.8)"
                value={huntTarget}
                onChange={(e) => setHuntTarget(e.target.value)}
              />
              <button className="btn btn-primary" type="submit" disabled={loading}>
                <ShieldAlert size={15} /> Run Hunt
              </button>
            </div>
            {huntResult && (
              <div className="muted">
                Hunt {huntResult.hunt_id} ({huntResult.status}):{" "}
                {huntResult.detections.length} rule matches,{" "}
                {huntResult.anomalies.length} explainable anomalies.
              </div>
            )}
          </form>

          <div className="card">
            <div className="page-header-row" style={{ marginBottom: 12 }}>
              <h3>Detections & Anomalies</h3>
              <select
                className="input"
                style={{ maxWidth: 180 }}
                value={severityFilter}
                onChange={(e) => setSeverityFilter(e.target.value)}
              >
                <option value="">All Severities</option>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
            {detections.length === 0 ? (
              <p className="muted">No rule matches or anomalies recorded yet.</p>
            ) : (
              <div className="table-wrap">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Kind</th>
                      <th>Severity</th>
                      <th>Rule / ID</th>
                      <th>Explanation</th>
                      <th>Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {detections.map((d) => (
                      <tr key={d.detection_id}>
                        <td>{d.detection_kind}</td>
                        <td>
                          <span className={`badge ${BADGE_CLASS[d.severity] ?? "badge-unknown"}`}>
                            {d.severity}
                          </span>
                        </td>
                        <td>{d.rule_id}</td>
                        <td>{d.explanation}</td>
                        <td>{d.confidence}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <h3>Active Threat Hunting Rules ({rules.length})</h3>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Rule ID</th>
                    <th>Name</th>
                    <th>Severity</th>
                    <th>Sources</th>
                  </tr>
                </thead>
                <tbody>
                  {rules.map((r) => (
                    <tr key={r.rule_id}>
                      <td>{r.rule_id}</td>
                      <td>{r.name}</td>
                      <td>
                        <span className={`badge ${BADGE_CLASS[r.severity] ?? "badge-unknown"}`}>
                          {r.severity}
                        </span>
                      </td>
                      <td>{r.data_sources.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {tab === "alerts" && (
        <div className="card">
          <h3>Monitoring Alerts & M13 Investigation Escalation</h3>
          {alerts.length === 0 ? (
            <p className="muted">No monitoring alerts queued.</p>
          ) : (
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Title</th>
                    <th>Status</th>
                    <th>Dedup / Delivery</th>
                    <th>M13 Case</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((al) => (
                    <tr key={al.alert_id}>
                      <td>
                        <span className={`badge ${BADGE_CLASS[al.severity] ?? "badge-unknown"}`}>
                          {al.severity} (P{al.priority_score})
                        </span>
                      </td>
                      <td>{al.title}</td>
                      <td>{al.status}</td>
                      <td>
                        x{al.occurrence_count} ({al.delivery_status})
                      </td>
                      <td>{al.investigation_id ? al.investigation_id.slice(0, 8) : "None"}</td>
                      <td className="action-cell">
                        {al.status === "OPEN" && (
                          <button
                            type="button"
                            className="btn btn-secondary btn-sm"
                            onClick={() =>
                              void client
                                .acknowledgeAlert(al.alert_id)
                                .then(refreshAll)
                            }
                          >
                            <CheckCircle2 size={13} /> Ack
                          </button>
                        )}
                        {al.status !== "RESOLVED" && (
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() =>
                              void client.resolveAlert(al.alert_id).then(refreshAll)
                            }
                          >
                            Resolve
                          </button>
                        )}
                        {!al.investigation_id && (
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() =>
                              void client
                                .escalateAlertToInvestigation(al.alert_id)
                                .then(() => {
                                  setNotice("Escalated alert into M13 investigation.");
                                  return refreshAll();
                                })
                            }
                          >
                            <Workflow size={13} /> Escalate M13
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "profiles" && (
        <div className="page-stack">
          <form className="card form-grid" onSubmit={(e) => void handleCreateProfile(e)}>
            <h3>Create Custom Monitoring Profile</h3>
            <div className="form-row">
              <input
                className="input"
                placeholder="Profile Name (e.g. Hourly Critical)"
                value={profName}
                onChange={(e) => setProfName(e.target.value)}
              />
              <input
                className="input"
                type="number"
                min={1}
                max={720}
                value={profInterval}
                onChange={(e) => setProfInterval(Number(e.target.value) || 12)}
              />
              <input
                className="input"
                type="number"
                min={1}
                max={200}
                value={profRequests}
                onChange={(e) => setProfRequests(Number(e.target.value) || 15)}
              />
              <button className="btn btn-primary" type="submit" disabled={loading}>
                Create Profile
              </button>
            </div>
          </form>

          <div className="card">
            <h3>Monitoring Profiles</h3>
            <div className="table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Tier</th>
                    <th>Interval</th>
                    <th>Max Requests</th>
                    <th>Modules</th>
                  </tr>
                </thead>
                <tbody>
                  {profiles.map((p) => (
                    <tr key={p.profile_id}>
                      <td>{p.name}</td>
                      <td>{p.tier}</td>
                      <td>{p.interval_hours}h</td>
                      <td>{p.max_provider_requests}</td>
                      <td>{p.modules.join(", ")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
