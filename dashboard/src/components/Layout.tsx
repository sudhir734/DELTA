import {
  Activity,
  BellRing,
  FileText,
  GitBranch,
  Globe,
  Layers,
  LayoutDashboard,
  Lock,
  Menu,
  Network,
  Radar,
  Search,
  Shield,
  ShieldAlert,
  Workflow,
  X,
} from "lucide-react";
import { useState, type ReactNode } from "react";

export type NavPage =
  | "overview"
  | "scan"
  | "intel"
  | "discovery"
  | "vulnerabilities"
  | "repos"
  | "depintel"
  | "unified"
  | "monitoring"
  | "investigation"
  | "reporting"
  | "providers";

const NAV_ITEMS: Array<{
  id: NavPage;
  label: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "scan", label: "Scan Console", icon: Radar },
  { id: "intel", label: "Domain & IP Intel", icon: Globe },
  { id: "discovery", label: "Discovery", icon: Network },
  { id: "vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert },
  { id: "repos", label: "Repo Scanner", icon: GitBranch },
  { id: "depintel", label: "Dependency Intel", icon: Layers },
  { id: "unified", label: "Unified Intel", icon: Workflow },
  { id: "monitoring", label: "Monitoring", icon: BellRing },
  { id: "investigation", label: "Investigation", icon: Search },
  { id: "reporting", label: "Reporting", icon: FileText },
  { id: "providers", label: "Provider Monitor", icon: Activity },
];

export function Layout({
  activePage,
  onNavigate,
  serviceState,
  onSignOut,
  children,
}: {
  activePage: NavPage;
  onNavigate: (page: NavPage) => void;
  serviceState: "ok" | "degraded" | "unknown";
  onSignOut: () => void;
  children: ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="soc-shell">
      <aside className={`soc-sidebar ${mobileOpen ? "open" : ""}`}>
        <div className="brand">
          <Shield size={22} className="brand-icon" />
          <div>
            <div className="brand-title">DELTA</div>
            <div className="brand-sub">Threat Intelligence SOC</div>
          </div>
          <button
            type="button"
            className="btn-icon mobile-only"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X size={18} />
          </button>
        </div>

        <nav className="nav-list" aria-label="Primary navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              className={`nav-item ${activePage === id ? "active" : ""}`}
              onClick={() => {
                onNavigate(id);
                setMobileOpen(false);
              }}
            >
              <Icon size={17} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="session-note">
            API key held in memory only for this session.
          </div>
          <button type="button" className="btn btn-ghost full-width" onClick={onSignOut}>
            <Lock size={15} />
            <span>Lock Session</span>
          </button>
        </div>
      </aside>

      <div className="soc-main">
        <header className="soc-topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn-icon mobile-only"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu size={19} />
            </button>
            <h1 className="page-heading">
              {NAV_ITEMS.find((item) => item.id === activePage)?.label ?? "DELTA"}
            </h1>
          </div>

          <div className="topbar-right">
            <span className={`pill pill-service-${serviceState}`}>
              API: {serviceState.toUpperCase()}
            </span>
          </div>
        </header>

        <main className="soc-content">{children}</main>
      </div>
    </div>
  );
}
