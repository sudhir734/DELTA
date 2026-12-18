import { Download, FileText } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { RiskBadge } from "../components/RiskBadge";
import { useAuth } from "../context/AuthContext";
import type { IndividualScanReport, ScanSummaryReport } from "../types/api";

export function ReportingPage() {
  const { client } = useAuth();
  const [period, setPeriod] = useState<"daily" | "weekly">("daily");
  const [summary, setSummary] = useState<ScanSummaryReport | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [summaryError, setSummaryError] = useState<string | null>(null);

  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const [scanIdInput, setScanIdInput] = useState("");
  const [individual, setIndividual] = useState<IndividualScanReport | null>(null);
  const [individualLoading, setIndividualLoading] = useState(false);
  const [individualError, setIndividualError] = useState<string | null>(null);

  const loadSummary = useCallback(async () => {
    setSummaryLoading(true);
    setSummaryError(null);
    try {
      const data = await client.getSummaryReport(period);
      setSummary(data);
    } catch (err) {
      setSummaryError(
        err instanceof ApiError
          ? err.message
          : "Unable to load security summary."
      );
    } finally {
      setSummaryLoading(false);
    }
  }, [client, period]);

  useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

  async function handleExport(format: "json" | "csv") {
    setExporting(true);
    setExportError(null);
    setExportMessage(null);
    try {
      const { blob, filename } = await client.downloadExport({
        format,
        start_date: startDate || undefined,
        end_date: endDate || undefined,
      });
      const objectUrl = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = objectUrl;
      anchor.download = filename;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(objectUrl);
      setExportMessage(`Downloaded ${filename}.`);
    } catch (err) {
      setExportError(
        err instanceof ApiError ? err.message : "Export failed."
      );
    } finally {
      setExporting(false);
    }
  }

  async function handleLookupIndividual(event: FormEvent) {
    event.preventDefault();
    const cleaned = scanIdInput.trim();
    if (!cleaned) {
      setIndividualError("Enter a scan ID.");
      return;
    }
    setIndividualLoading(true);
    setIndividualError(null);
    setIndividual(null);
    try {
      const report = await client.getIndividualReport(cleaned);
      setIndividual(report);
    } catch (err) {
      setIndividualError(
        err instanceof ApiError ? err.message : "Report lookup failed."
      );
    } finally {
      setIndividualLoading(false);
    }
  }

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <div className="toolbar">
          <h2>Scheduled Security Summaries</h2>
          <div className="toolbar-group">
            <button
              type="button"
              className={`btn ${period === "daily" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setPeriod("daily")}
            >
              Daily (24h)
            </button>
            <button
              type="button"
              className={`btn ${period === "weekly" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setPeriod("weekly")}
            >
              Weekly (7d)
            </button>
          </div>
        </div>

        {summaryLoading && (
          <div className="state-box">Generating {period} summary...</div>
        )}
        {summaryError && (
          <div className="alert alert-error">{summaryError}</div>
        )}

        {summary && !summaryLoading && (
          <div className="stack-md">
            <div className="detail-grid">
              <div>
                <span className="field-label">Window (UTC)</span>
                <div className="mono">
                  {summary.period_start.slice(0, 19)} →{" "}
                  {summary.period_end.slice(0, 19)}
                </div>
              </div>
              <div>
                <span className="field-label">Total Scans</span>
                <div>{summary.total_scans}</div>
              </div>
              <div>
                <span className="field-label">High &amp; Critical</span>
                <div>{summary.high_or_critical_count}</div>
              </div>
              <div>
                <span className="field-label">Unavailable / Failed</span>
                <div>{summary.unavailable_or_failed_count}</div>
              </div>
            </div>
            <p>{summary.explanation}</p>
            <p className="muted">{summary.limitations}</p>
          </div>
        )}
      </section>

      <section className="panel stack-md">
        <h2>Export Scan History</h2>
        <div className="filter-grid">
          <input
            type="date"
            aria-label="Export start date"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
          />
          <input
            type="date"
            aria-label="Export end date"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-primary"
            disabled={exporting}
            onClick={() => void handleExport("json")}
          >
            <Download size={15} />
            <span>Export JSON</span>
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={exporting}
            onClick={() => void handleExport("csv")}
          >
            <Download size={15} />
            <span>Export CSV</span>
          </button>
        </div>

        {exportMessage && <div className="alert alert-ok">{exportMessage}</div>}
        {exportError && <div className="alert alert-error">{exportError}</div>}
      </section>

      <section className="panel stack-md">
        <h2>Individual Scan Report</h2>
        <form onSubmit={handleLookupIndividual} className="scan-form">
          <input
            type="text"
            aria-label="Scan ID"
            placeholder="Enter scan UUID owned by this API key..."
            value={scanIdInput}
            onChange={(e) => setScanIdInput(e.target.value)}
          />
          <button
            type="submit"
            className="btn btn-primary"
            disabled={individualLoading}
          >
            <FileText size={15} />
            <span>{individualLoading ? "Loading..." : "Load Report"}</span>
          </button>
        </form>

        {individualError && (
          <div className="alert alert-error">{individualError}</div>
        )}

        {individual && (
          <div className="stack-md">
            <div className="result-header">
              <div>
                <h3 className="mono">{individual.target}</h3>
                <p className="mono muted">{individual.scan_id}</p>
              </div>
              <RiskBadge category={individual.risk_category} />
            </div>
            <p>{individual.explanation}</p>
            <p className="muted">{individual.limitations}</p>
          </div>
        )}
      </section>
    </div>
  );
}
