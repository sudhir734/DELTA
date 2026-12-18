import type { DailyTrendPoint } from "../types/api";

const CATEGORIES = [
  { key: "CRITICAL", label: "Critical", color: "#ef4444" },
  { key: "HIGH", label: "High", color: "#f97316" },
  { key: "MEDIUM", label: "Medium", color: "#eab308" },
  { key: "LOW", label: "Low", color: "#22c55e" },
  { key: "UNKNOWN", label: "Unknown", color: "#64748b" },
] as const;

export function RiskDistributionChart({
  distribution,
  total,
}: {
  distribution: Record<string, number>;
  total: number;
}) {
  if (total === 0) {
    return (
      <div className="empty-state">
        No scans recorded yet. Submit a scan to populate risk distribution.
      </div>
    );
  }

  return (
    <div className="dist-list" aria-label="Risk distribution chart">
      {CATEGORIES.map(({ key, label, color }) => {
        const count = distribution[key] ?? 0;
        const pct = total > 0 ? Math.round((count / total) * 100) : 0;
        return (
          <div key={key} className="dist-row">
            <div className="dist-meta">
              <span className="dist-label">
                <span className="dot" style={{ backgroundColor: color }} />
                {label}
              </span>
              <span className="dist-count">
                {count} ({pct}%)
              </span>
            </div>
            <div className="dist-track">
              <div
                className="dist-fill"
                style={{ width: `${pct}%`, backgroundColor: color }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function ScanTrendsChart({ trends }: { trends: DailyTrendPoint[] }) {
  const hasAny = trends.some((d) => d.total > 0);
  if (!hasAny) {
    return (
      <div className="empty-state">
        No scan activity recorded in this window.
      </div>
    );
  }

  const maxTotal = Math.max(1, ...trends.map((d) => d.total));
  const chartHeight = 150;
  const barWidth = 22;
  const gap = 10;
  const svgWidth = Math.max(320, trends.length * (barWidth + gap) + gap);

  return (
    <div className="trend-wrap">
      <svg
        className="trend-svg"
        viewBox={`0 0 ${svgWidth} ${chartHeight + 28}`}
        role="img"
        aria-label="Daily scan trends chart"
      >
        {trends.map((point, index) => {
          const x = gap + index * (barWidth + gap);
          const segments = [
            { value: point.malicious, color: "#ef4444" },
            { value: point.suspicious, color: "#eab308" },
            { value: point.safe, color: "#22c55e" },
            { value: point.unknown, color: "#64748b" },
          ];
          let currentY = chartHeight;

          return (
            <g key={point.date}>
              {segments.map((seg, segIdx) => {
                if (seg.value <= 0) return null;
                const h = (seg.value / maxTotal) * (chartHeight - 12);
                currentY -= h;
                return (
                  <rect
                    key={segIdx}
                    x={x}
                    y={currentY}
                    width={barWidth}
                    height={Math.max(2, h)}
                    rx={2}
                    fill={seg.color}
                  >
                    <title>
                      {point.date}: total {point.total}
                    </title>
                  </rect>
                );
              })}
              {(index === 0 ||
                index === trends.length - 1 ||
                index % 3 === 0) && (
                <text
                  x={x + barWidth / 2}
                  y={chartHeight + 18}
                  textAnchor="middle"
                  className="trend-axis-text"
                >
                  {point.date.slice(5)}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="trend-legend">
        <span>
          <span className="dot" style={{ backgroundColor: "#ef4444" }} />
          High / Critical
        </span>
        <span>
          <span className="dot" style={{ backgroundColor: "#eab308" }} />
          Suspicious
        </span>
        <span>
          <span className="dot" style={{ backgroundColor: "#22c55e" }} />
          Low
        </span>
        <span>
          <span className="dot" style={{ backgroundColor: "#64748b" }} />
          Unknown
        </span>
      </div>
    </div>
  );
}
