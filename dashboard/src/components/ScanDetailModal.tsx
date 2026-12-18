import { X } from "lucide-react";

import type { IndividualScanReport } from "../types/api";
import { RiskBadge } from "./RiskBadge";

export function ScanDetailModal({
  report,
  loading,
  error,
  onClose,
}: {
  report: IndividualScanReport | null;
  loading: boolean;
  error: string | null;
  onClose: () => void;
}) {
  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <h3>Scan Intelligence Report</h3>
            {report && (
              <p className="muted mono">{report.scan_id}</p>
            )}
          </div>
          <button
            type="button"
            className="btn-icon"
            onClick={onClose}
            aria-label="Close scan details"
          >
            <X size={18} />
          </button>
        </div>

        {loading && <div className="state-box">Loading scan report...</div>}
        {error && <div className="alert alert-error">{error}</div>}

        {report && !loading && (
          <div className="modal-body">
            <div className="detail-grid">
              <div>
                <span className="field-label">Target</span>
                <div className="mono break-word">{report.target}</div>
              </div>
              <div>
                <span className="field-label">Type / Status</span>
                <div>
                  {report.target_type} · {report.scan_status}
                </div>
              </div>
              <div>
                <span className="field-label">Risk Category</span>
                <div>
                  <RiskBadge category={report.risk_category} />
                </div>
              </div>
              <div>
                <span className="field-label">Risk Score / Confidence</span>
                <div>
                  {report.risk_score !== null
                    ? `${report.risk_score}/100`
                    : "Unavailable"}{" "}
                  · {report.confidence ?? "Unavailable"}
                </div>
              </div>
              <div>
                <span className="field-label">Scan Timestamp (UTC)</span>
                <div className="mono">{report.created_at}</div>
              </div>
            </div>

            <div className="section-block">
              <h4>Provider Findings</h4>
              {report.provider_results.length === 0 ? (
                <p className="muted">No provider results recorded.</p>
              ) : (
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
                        <th>Reputation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {report.provider_results.map((pr, idx) => (
                        <tr key={`${pr.provider_name}-${idx}`}>
                          <td>{pr.provider_name}</td>
                          <td className="mono">{pr.provider_status}</td>
                          <td>{pr.malicious ?? "Unavailable"}</td>
                          <td>{pr.suspicious ?? "Unavailable"}</td>
                          <td>{pr.harmless ?? "Unavailable"}</td>
                          <td>{pr.undetected ?? "Unavailable"}</td>
                          <td>{pr.reputation ?? "Unavailable"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="section-block">
              <h4>Explanation</h4>
              <p>{report.explanation}</p>
            </div>

            <div className="section-block">
              <h4>Limitations</h4>
              <p className="muted">{report.limitations}</p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
