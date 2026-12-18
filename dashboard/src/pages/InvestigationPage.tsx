import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { RiskBadge } from "../components/RiskBadge";
import { ScanDetailModal } from "../components/ScanDetailModal";
import { useAuth } from "../context/AuthContext";
import type {
  HistoryItem,
  IndividualScanReport,
  RiskCategory,
  ScanTargetType,
} from "../types/api";

export function InvestigationPage() {
  const { client } = useAuth();
  const [items, setItems] = useState<HistoryItem[]>([]);
  const [total, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [offset, setOffset] = useState(0);
  const limit = 15;

  const [search, setSearch] = useState("");
  const [riskCategory, setRiskCategory] = useState<RiskCategory | "">("");
  const [targetType, setTargetType] = useState<ScanTargetType | "">("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [selectedReport, setSelectedReport] =
    useState<IndividualScanReport | null>(null);

  const loadHistory = useCallback(
    async (pageOffset: number) => {
      setLoading(true);
      setError(null);
      try {
        const res = await client.getHistory({
          limit,
          offset: pageOffset,
          search,
          risk_category: riskCategory,
          target_type: targetType,
          start_date: startDate,
          end_date: endDate,
        });
        setItems(res.items);
        setTotal(res.total);
        setHasMore(res.has_more);
        setOffset(res.offset);
      } catch (err) {
        setError(
          err instanceof ApiError
            ? err.message
            : "Unable to load scan history."
        );
      } finally {
        setLoading(false);
      }
    },
    [client, search, riskCategory, targetType, startDate, endDate]
  );

  useEffect(() => {
    void loadHistory(0);
  }, [loadHistory]);

  function handleFilterSubmit(event: FormEvent) {
    event.preventDefault();
    void loadHistory(0);
  }

  async function inspectScan(scanId: string) {
    setDetailOpen(true);
    setDetailLoading(true);
    setDetailError(null);
    setSelectedReport(null);
    try {
      const report = await client.getIndividualReport(scanId);
      setSelectedReport(report);
    } catch (err) {
      setDetailError(
        err instanceof ApiError
          ? err.message
          : "Unable to load scan investigation details."
      );
    } finally {
      setDetailLoading(false);
    }
  }

  return (
    <div className="stack-lg">
      <section className="panel">
        <h2>Scan History &amp; Investigation</h2>
        <form onSubmit={handleFilterSubmit} className="filter-grid">
          <input
            type="text"
            aria-label="Search target or scan ID"
            placeholder="Search target or scan ID..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            aria-label="Filter by risk category"
            value={riskCategory}
            onChange={(e) =>
              setRiskCategory(e.target.value as RiskCategory | "")
            }
          >
            <option value="">All Risk Levels</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
            <option value="UNKNOWN">UNKNOWN</option>
          </select>
          <select
            aria-label="Filter by target type"
            value={targetType}
            onChange={(e) =>
              setTargetType(e.target.value as ScanTargetType | "")
            }
          >
            <option value="">All Target Types</option>
            <option value="URL">URL</option>
            <option value="DOMAIN">DOMAIN</option>
            <option value="IP">IP</option>
          </select>
          <input
            type="date"
            aria-label="Start date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
          />
          <input
            type="date"
            aria-label="End date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
          />
          <button type="submit" className="btn btn-primary">
            <Search size={15} />
            <span>Apply</span>
          </button>
        </form>
      </section>

      {error && (
        <div className="alert alert-error" role="alert">
          {error}
        </div>
      )}

      <section className="panel stack-md">
        <div className="toolbar">
          <span className="muted">
            Showing {items.length} of {total} scan(s)
          </span>
          <div className="toolbar-group">
            <button
              type="button"
              className="btn btn-secondary"
              disabled={offset === 0 || loading}
              onClick={() => void loadHistory(Math.max(0, offset - limit))}
            >
              <ChevronLeft size={15} />
              <span>Previous</span>
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              disabled={!hasMore || loading}
              onClick={() => void loadHistory(offset + limit)}
            >
              <span>Next</span>
              <ChevronRight size={15} />
            </button>
          </div>
        </div>

        {loading && <div className="state-box">Loading scan records...</div>}

        {!loading && items.length === 0 && (
          <div className="empty-state">
            No scans match the selected filters for this API identity.
          </div>
        )}

        {!loading && items.length > 0 && (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Target</th>
                  <th>Type</th>
                  <th>Status</th>
                  <th>Risk</th>
                  <th>Score</th>
                  <th>Created (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr
                    key={item.scan_id}
                    className="clickable-row"
                    onClick={() => void inspectScan(item.scan_id)}
                  >
                    <td className="mono">{item.scan_id.slice(0, 8)}...</td>
                    <td className="mono truncate-cell">{item.target}</td>
                    <td>{item.target_type}</td>
                    <td>{item.scan_status}</td>
                    <td>
                      <RiskBadge category={item.risk_category} />
                    </td>
                    <td>
                      {item.risk_score !== null
                        ? `${item.risk_score}/100`
                        : "Unavailable"}
                    </td>
                    <td className="mono">
                      {item.created_at.slice(0, 19).replace("T", " ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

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
