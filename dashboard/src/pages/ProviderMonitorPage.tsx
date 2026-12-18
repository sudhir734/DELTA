import { RefreshCw } from "lucide-react";
import { useCallback, useEffect, useState } from "react";

import { ApiError } from "../api/client";
import { OperationalPill } from "../components/RiskBadge";
import { useAuth } from "../context/AuthContext";
import type { StatusResponse } from "../types/api";

export function ProviderMonitorPage({
  onStatusUpdate,
}: {
  onStatusUpdate: (status: "ok" | "degraded" | "unknown") => void;
}) {
  const { client } = useAuth();
  const [statusData, setStatusData] = useState<StatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.getStatus();
      setStatusData(res);
      onStatusUpdate(res.status);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Unable to load provider telemetry."
      );
      onStatusUpdate("unknown");
    } finally {
      setLoading(false);
    }
  }, [client, onStatusUpdate]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  return (
    <div className="stack-lg">
      <div className="toolbar">
        <span className="muted">
          Live provider configuration, quota usage, rate-limit events, and cache
          metrics.
        </span>
        <button
          type="button"
          className="btn btn-secondary"
          onClick={() => void loadStatus()}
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

      {loading && !statusData && (
        <div className="state-box">Loading provider diagnostics...</div>
      )}

      {statusData && (
        <>
          <div className="panel-grid-2">
            <section className="panel stack-sm">
              <h2>Subsystem Health</h2>
              <div className="status-rows">
                <div className="status-row">
                  <span>Overall Service</span>
                  <span className={`pill pill-service-${statusData.status}`}>
                    {statusData.status.toUpperCase()}
                  </span>
                </div>
                <div className="status-row">
                  <span>SQLite Persistence</span>
                  <span className="mono">{statusData.database}</span>
                </div>
                <div className="status-row">
                  <span>Checked At (UTC)</span>
                  <span className="mono">{statusData.timestamp}</span>
                </div>
              </div>
            </section>

            <section className="panel stack-sm">
              <h2>Response Cache Telemetry</h2>
              <div className="status-rows">
                <div className="status-row">
                  <span>Cache Status</span>
                  <span className="mono">{statusData.cache.status}</span>
                </div>
                <div className="status-row">
                  <span>Configured TTL</span>
                  <span className="mono">{statusData.cache.ttl_seconds}s</span>
                </div>
                <div className="status-row">
                  <span>Active Cached Entries</span>
                  <span className="mono">
                    {statusData.cache.active_entries ?? "Unavailable"}
                  </span>
                </div>
                <div className="status-row">
                  <span>Cache Hits / Misses</span>
                  <span className="mono">
                    {statusData.cache.hits} / {statusData.cache.misses}
                  </span>
                </div>
              </div>
            </section>
          </div>

          {statusData.providers.map((provider) => (
            <section key={provider.provider_name} className="panel stack-md">
              <div className="result-header">
                <div>
                  <h3>{provider.provider_name}</h3>
                  <p className="muted">
                    API key configured:{" "}
                    {provider.configured ? "Yes (key hidden)" : "No"}
                  </p>
                </div>
                <OperationalPill state={provider.operational_state} />
              </div>

              <div className="detail-grid">
                <div>
                  <span className="field-label">Quota Used / Limit</span>
                  <div className="mono">
                    {provider.used} / {provider.limit ?? "Unconfigured"}
                  </div>
                </div>
                <div>
                  <span className="field-label">Remaining Quota</span>
                  <div className="mono">
                    {provider.remaining ?? "Not exposed"}
                  </div>
                </div>
                <div>
                  <span className="field-label">Rate-Limit Events</span>
                  <div className="mono">{provider.rate_limit_count}</div>
                </div>
                <div>
                  <span className="field-label">Provider Errors</span>
                  <div className="mono">{provider.error_count}</div>
                </div>
                <div>
                  <span className="field-label">Cooldown Retry-After</span>
                  <div className="mono">
                    {provider.retry_after_seconds !== null
                      ? `${provider.retry_after_seconds}s`
                      : "None"}
                  </div>
                </div>
                <div>
                  <span className="field-label">Last Known Success (UTC)</span>
                  <div className="mono">
                    {provider.last_success_at ?? "Not yet verified"}
                  </div>
                </div>
              </div>

              {provider.last_error_message && (
                <div className="alert alert-error">
                  Last error ({provider.last_error_status ?? "ERROR"} at{" "}
                  {provider.last_error_at ?? "unknown time"}):{" "}
                  {provider.last_error_message}
                </div>
              )}
            </section>
          ))}
        </>
      )}
    </div>
  );
}
