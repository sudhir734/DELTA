import type { OperationalState, RiskCategory } from "../types/api";

export function RiskBadge({ category }: { category: RiskCategory }) {
  return (
    <span className={`badge badge-risk-${category.toLowerCase()}`}>
      {category}
    </span>
  );
}

const STATE_LABELS: Record<OperationalState, string> = {
  verified_operational: "Operational (Verified)",
  configured_unverified: "Configured (Unverified)",
  rate_limited: "Rate Limited",
  unavailable: "Unavailable",
  not_configured: "Not Configured",
};

export function OperationalPill({ state }: { state: OperationalState }) {
  return (
    <span className={`pill pill-${state}`}>
      {STATE_LABELS[state]}
    </span>
  );
}
