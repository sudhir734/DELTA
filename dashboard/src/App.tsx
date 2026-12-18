import { useEffect, useState } from "react";

import { Layout, type NavPage } from "./components/Layout";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { DependencyIntelPage } from "./pages/DependencyIntelPage";
import { DiscoveryPage } from "./pages/DiscoveryPage";
import { DomainIntelPage } from "./pages/DomainIntelPage";
import { InvestigationConsolePage } from "./pages/InvestigationConsolePage";
import { InvestigationPage } from "./pages/InvestigationPage";
import { LoginPage } from "./pages/LoginPage";
import { MonitoringConsolePage } from "./pages/MonitoringConsolePage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProviderMonitorPage } from "./pages/ProviderMonitorPage";
import { ReportingPage } from "./pages/ReportingPage";
import { RepositoryScannerPage } from "./pages/RepositoryScannerPage";
import { ScanConsolePage } from "./pages/ScanConsolePage";
import { VulnerabilityPage } from "./pages/VulnerabilityPage";

function DashboardShell() {
  const { isAuthenticated, initialStatus, logout } = useAuth();
  const [activePage, setActivePage] = useState<NavPage>("overview");
  const [serviceState, setServiceState] = useState<"ok" | "degraded" | "unknown">(
    "unknown"
  );

  useEffect(() => {
    if (initialStatus) {
      setServiceState(initialStatus.status);
    }
  }, [initialStatus]);

  if (!isAuthenticated) {
    return <LoginPage />;
  }

  return (
    <Layout
      activePage={activePage}
      onNavigate={setActivePage}
      serviceState={serviceState}
      onSignOut={() => logout()}
    >
      {activePage === "overview" && (
        <OverviewPage onStatusUpdate={setServiceState} />
      )}
      {activePage === "scan" && <ScanConsolePage />}
      {activePage === "intel" && <DomainIntelPage />}
      {activePage === "discovery" && <DiscoveryPage />}
      {activePage === "vulnerabilities" && <VulnerabilityPage />}
      {activePage === "repos" && <RepositoryScannerPage />}
      {activePage === "depintel" && <DependencyIntelPage />}
      {activePage === "unified" && <InvestigationConsolePage />}
      {activePage === "monitoring" && <MonitoringConsolePage />}
      {activePage === "investigation" && <InvestigationPage />}
      {activePage === "reporting" && <ReportingPage />}
      {activePage === "providers" && (
        <ProviderMonitorPage onStatusUpdate={setServiceState} />
      )}
    </Layout>
  );
}

export function App() {
  return (
    <AuthProvider>
      <DashboardShell />
    </AuthProvider>
  );
}

export default App;
