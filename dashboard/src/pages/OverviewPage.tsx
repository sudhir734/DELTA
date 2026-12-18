import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { ApiError } from "../api/client";
import { RiskDistributionChart, ScanTrendsChart } from "../components/Charts";
import { OperationalPill, RiskBadge } from "../components/RiskBadge";
import { ScanDetailModal } from "../components/ScanDetailModal";
import { useAuth } from "../context/AuthContext";
import type { DashboardOverviewResponse, IndividualScanReport } from "../types/api";

export function OverviewPage({
  onStatusUpdate,
}: {
  onStatusUpdate: (status: "ok" | "degraded" | "unknown") => void;
}) {
  const { client } = useAuth();
  const [overview, setOverview] = useState<DashboardOverviewResponse | null>(
    null
  );
  const [days, setDays] = useState<number>(14);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selectedReport, setSelectedReport] =
    useState<IndividualScanReport | null>(null);
  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await client.getDashboardOverview(days);
      setOverview(data);
      onStatusUpdate(data.service_status.status);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Unable to load dashboard overview."
      );
      onStatusUpdate("unknown");
    } finally {
      setLoading(false);
    }
  }, [client, days, onStatusUpdate]);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  async function openScanDetail(scanId: string) {
    setDetailOpen(true);
    setDetailLoading(true);
    setDetailError(null);
    setSelectedReport(null);
    try {
      const report = await client.getIndividualReport(scanId);
      setSelectedReport(report);
    } catch (err) {
      setDetailError(
        err instanceof ApiError ? err.message : "Unable to load scan report."
      );
    } finally {
      setDetailLoading(false);
    }
  }

  return (
    <div className="stack-lg">
      <div className="toolbar">
        <div className="toolbar-group">
          <label className="inline-label">
            Trend Window
            <select
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            >
              <option value={7}>Last 7 days</option>
              <option value={14}>Last 14 days</option>
              <option value={30}>Last 30 days</option>
            </select>
          </label>
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadOverview()}
          disabled={loading}
        >
          <RefreshCw size={15} />
          <span>Refresh</span>
        </button>
      </div>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      {loading && !overview && (
        <div className="state-box">Loading SOC overview metrics...</div>
      )}

      {overview && (
        <>
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="kpi-label">Total Scans</div>
              <div className="kpi-value">{overview.total_scans}</div>
              <div className="kpi-sub">Owned by current API identity</div>
            </div>
            <div className="kpi-card kpi-safe">
              <div className="kpi-label">Low / Safe-Signal</div>
              <div className="kpi-value">{overview.safe_count}</div>
              <div className="kpi-sub">Zero detections (not proof of safety)</div>
            </div>
            <div className="kpi-card kpi-medium">
              <div className="kpi-label">Suspicious (Medium)</div>
              <div className="kpi-value">{overview.suspicious_count}</div>
              <div className="kpi-sub">Moderate warning indicators</div>
            </div>
            <div className="kpi-card kpi-danger">
              <div className="kpi-label">High &amp; Critical</div>
              <div className="kpi-value">{overview.critical_and_high_count}</div>
              <div className="kpi-sub">
                CRIT: {overview.risk_distribution.CRITICAL ?? 0} · HIGH:{" "}
                {overview.risk_distribution.HIGH ?? 0}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Unknown / Unavailable</div>
              <div className="kpi-value">{overview.unknown_count}</div>
              <div className="kpi-sub">Insufficient provider evidence</div>
            </div>
          </div>

          <div className="panel-grid-2">
            <section className="panel">
              <h2>Risk Distribution</h2>
              <RiskDistributionChart
                distribution={overview.risk_distribution}
                total={overview.total_scans}
              />
            </section>

            <section className="panel">
              <h2>Scan Trends ({days}d)</h2>
              <ScanTrendsChart trends={overview.daily_trends} />
            </section>
          </div>

          <div className="panel-grid-2">
            <section className="panel">
              <h2>Service &amp; Provider Availability</h2>
              <div className="status-rows">
                <div className="status-row">
                  <span>Overall API Status</span>
                  <span className={`pill pill-service-${overview.service_status.status}`}>
                    {overview.service_status.status.toUpperCase()}
                  </span>
                </div>
                <div className="status-row">
                  <span>SQLite Database</span>
                  <span className="mono">{overview.service_status.database}</span>
                </div>
                <div className="status-row">
                  <span>Provider Cache</span>
                  <span className="mono">
                    {overview.service_status.cache.status} (
                    {overview.service_status.cache.active_entries ?? "N/A"} active)
                  </span>
                </div>
                {overview.service_status.providers.map((provider) => (
                  <div key={provider.provider_name} className="status-row">
                    <span>{provider.provider_name}</span>
                    <OperationalPill state={provider.operational_state} />
                  </div>
                ))}
              </div>
            </section>

            <section className="panel">
              <h2>Recent Scan Activity</h2>
              {overview.recent_scans.length === 0 ? (
                <div className="empty-state">
                  No recent scans found for this API key.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Target</th>
                        <th>Type</th>
                        <th>Risk</th>
                        <th>Score</th>
                        <th>Time (UTC)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {overview.recent_scans.map((scan) => (
                        <tr
                          key={scan.scan_id}
                          className="clickable-row"
                          onClick={() => void openScanDetail(scan.scan_id)}
                        >
                          <td className="mono truncate-cell">{scan.target}</td>
                          <td>{scan.target_type}</td>
                          <td>
                            <RiskBadge category={scan.risk_category} />
                          </td>
                          <td>
                            {scan.risk_score !== null
                              ? `${scan.risk_score}/100`
                              : "Unavailable"}
                          </td>
                          <td className="mono">
                            {scan.created_at.slice(0, 19).replace("T", " ")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        </>
      )}

      {detailOpen && (
        <ScanDetailModal
          report={selectedReport}
          loading={detailLoading}
          error={detailError}
          onClose={() => setDetailOpen(false)}
        />
      )}
    </div>
  );
}
