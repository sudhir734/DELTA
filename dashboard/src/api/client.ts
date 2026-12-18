import type {
  AssetBaseline,
  AssetChange,
  AssetImportance,
  CveLookupResponse,
  DashboardOverviewResponse,
  DependencyIntelReport,
  DependencyScanListResponse,
  DiscoveryReport,
  DiscoveryScanListResponse,
  DomainIntelReport,
  GraphSnapshot,
  HealthResponse,
  HistoryItem,
  HistoryResponse,
  HuntRunResult,
  IndividualScanReport,
  IntelLookupResponse,
  InvestigationListResponse,
  InvestigationPriority,
  InvestigationRecord,
  InvestigationReport,
  InvestigationStatus,
  MonitoredAsset,
  MonitoringAlert,
  MonitoringDashboardSummary,
  MonitoringExecution,
  MonitoringJob,
  MonitoringPaginatedList,
  MonitoringProfile,
  MonitoringRunOutcome,
  RepoScanListResponse,
  RepoScanReport,
  RiskCategory,
  ScanResponse,
  ScanSummaryReport,
  ScanTargetType,
  StatusResponse,
  ThreatDetection,
  ThreatHuntingRule,
  VulnerabilityAssessmentListResponse,
  VulnerabilityAssessmentReport,
} from "../types/api";

export class ApiError extends Error {
  readonly status: number;
  readonly retryAfterSeconds?: number;

  constructor(status: number, message: string, retryAfterSeconds?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function resolveApiBaseUrl(configured?: string): string {
  const raw = (configured ?? import.meta.env.VITE_API_BASE_URL ?? "/api").trim();
  if (!raw) {
    return "/api";
  }
  if (raw.startsWith("/")) {
    return raw.replace(/\/+$/, "") || "/api";
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return raw.replace(/\/+$/, "");
    }
  } catch {
    // Fall back to safe relative proxy path if misconfigured.
  }
  return "/api";
}

export interface HistoryQuery {
  limit?: number;
  offset?: number;
  search?: string;
  risk_category?: RiskCategory | "";
  target_type?: ScanTargetType | "";
  start_date?: string;
  end_date?: string;
}

export interface ExportQuery {
  format: "json" | "csv";
  start_date?: string;
  end_date?: string;
  limit?: number;
}

export class DeltaApiClient {
  private readonly baseUrl: string;
  private readonly getApiKey: () => string | null;
  private readonly onUnauthorized?: (reason: string) => void;

  constructor(options: {
    baseUrl?: string;
    getApiKey: () => string | null;
    onUnauthorized?: (reason: string) => void;
  }) {
    this.baseUrl = resolveApiBaseUrl(options.baseUrl);
    this.getApiKey = options.getApiKey;
    this.onUnauthorized = options.onUnauthorized;
  }

  private async request<T>(
    path: string,
    init: {
      method?: "GET" | "POST" | "PATCH" | "DELETE";
      body?: unknown;
      requireAuth?: boolean;
      timeoutMs?: number;
      parseAs?: "json" | "blob";
    } = {}
  ): Promise<{ data: T; headers: Headers }> {
    const requireAuth = init.requireAuth ?? true;
    const headers = new Headers();
    headers.set("Accept", "application/json");

    if (requireAuth) {
      const apiKey = this.getApiKey();
      if (!apiKey) {
        this.onUnauthorized?.("Session credentials are missing. Please sign in.");
        throw new ApiError(401, "API key is required.");
      }
      headers.set("X-API-Key", apiKey);
    }

    let encodedBody: string | undefined;
    if (init.body !== undefined) {
      headers.set("Content-Type", "application/json");
      encodedBody = JSON.stringify(init.body);
    }

    const controller = new AbortController();
    const timeoutMs = init.timeoutMs ?? 15000;
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);

    try {
      const response = await fetch(`${this.baseUrl}${path}`, {
        method: init.method ?? "GET",
        headers,
        body: encodedBody,
        signal: controller.signal,
      });

      if (!response.ok) {
        let safeMessage = `Request failed with HTTP ${response.status}.`;
        try {
          const errPayload = (await response.json()) as { detail?: unknown };
          if (typeof errPayload?.detail === "string" && errPayload.detail.trim()) {
            safeMessage = errPayload.detail.trim();
          }
        } catch {
          // Keep generic HTTP error message if body is non-JSON.
        }

        if (response.status === 401 || response.status === 403) {
          this.onUnauthorized?.(
            "API key rejected or expired. Authenticate again to continue."
          );
        }

        const retryHeader = response.headers.get("Retry-After");
        const retryAfter = retryHeader ? Number(retryHeader) : undefined;
        throw new ApiError(
          response.status,
          safeMessage,
          Number.isFinite(retryAfter) ? retryAfter : undefined
        );
      }

      if (init.parseAs === "blob") {
        const blob = await response.blob();
        return { data: blob as T, headers: response.headers };
      }

      const data = (await response.json()) as T;
      return { data, headers: response.headers };
    } catch (error) {
      if (error instanceof ApiError) {
        throw error;
      }
      if (error instanceof DOMException && error.name === "AbortError") {
        throw new ApiError(504, "Request timed out waiting for DELTA API.");
      }
      throw new ApiError(
        0,
        "Unable to reach DELTA API. Verify the backend server is running."
      );
    } finally {
      window.clearTimeout(timer);
    }
  }

  async getHealth(): Promise<HealthResponse> {
    const { data } = await this.request<HealthResponse>("/health", {
      requireAuth: false,
      timeoutMs: 8000,
    });
    return data;
  }

  async getStatus(): Promise<StatusResponse> {
    const { data } = await this.request<StatusResponse>("/status");
    return data;
  }

  async getDashboardOverview(days = 14): Promise<DashboardOverviewResponse> {
    const { data } = await this.request<DashboardOverviewResponse>(
      `/dashboard/overview?days=${encodeURIComponent(String(days))}`
    );
    return data;
  }

  async submitScan(target: string): Promise<ScanResponse> {
    const { data } = await this.request<ScanResponse>("/scan", {
      method: "POST",
      body: { target },
      timeoutMs: 35000,
    });
    return data;
  }

  async analyzeDomainIntel(
    target: string,
    authorizeActiveTls = false
  ): Promise<DomainIntelReport> {
    const { data } = await this.request<DomainIntelReport>("/intel/analyze", {
      method: "POST",
      body: {
        target,
        authorize_active_tls: authorizeActiveTls,
      },
      timeoutMs: 35000,
    });
    return data;
  }

  async getIntelReport(scanId: string): Promise<IntelLookupResponse> {
    const { data } = await this.request<IntelLookupResponse>(
      `/intel/${encodeURIComponent(scanId)}`
    );
    return data;
  }

  async startDiscoveryScan(options: {
    target: string;
    authorizeSubdomains?: string[];
    includeCrawl?: boolean;
  }): Promise<DiscoveryReport> {
    const { data } = await this.request<DiscoveryReport>("/discovery/scan", {
      method: "POST",
      body: {
        target: options.target,
        authorize_subdomains: options.authorizeSubdomains ?? [],
        include_crawl: options.includeCrawl ?? true,
      },
      timeoutMs: 35000,
    });
    return data;
  }

  async listDiscoveryScans(limit = 10): Promise<DiscoveryScanListResponse> {
    const { data } = await this.request<DiscoveryScanListResponse>(
      `/discovery/scans?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async getDiscoveryReport(discoveryId: string): Promise<DiscoveryReport> {
    const { data } = await this.request<DiscoveryReport>(
      `/discovery/${encodeURIComponent(discoveryId)}`
    );
    return data;
  }

  async getHistory(query: HistoryQuery = {}): Promise<HistoryResponse> {
    const params = new URLSearchParams();
    params.set("limit", String(query.limit ?? 15));
    params.set("offset", String(query.offset ?? 0));
    if (query.search?.trim()) params.set("search", query.search.trim());
    if (query.risk_category) params.set("risk_category", query.risk_category);
    if (query.target_type) params.set("target_type", query.target_type);
    if (query.start_date) params.set("start_date", query.start_date);
    if (query.end_date) params.set("end_date", query.end_date);

    const { data } = await this.request<HistoryResponse>(
      `/history?${params.toString()}`
    );
    return data;
  }

  async getHistoryItem(scanId: string): Promise<HistoryItem> {
    const { data } = await this.request<HistoryItem>(
      `/history/${encodeURIComponent(scanId)}`
    );
    return data;
  }

  async getIndividualReport(scanId: string): Promise<IndividualScanReport> {
    const { data } = await this.request<IndividualScanReport>(
      `/reports/${encodeURIComponent(scanId)}`
    );
    return data;
  }

  async getSummaryReport(
    period: "daily" | "weekly",
    startDate?: string,
    endDate?: string
  ): Promise<ScanSummaryReport> {
    const params = new URLSearchParams({ period });
    if (startDate) params.set("start_date", startDate);
    if (endDate) params.set("end_date", endDate);
    const { data } = await this.request<ScanSummaryReport>(
      `/reports/summary?${params.toString()}`
    );
    return data;
  }

  async downloadExport(
    query: ExportQuery
  ): Promise<{ blob: Blob; filename: string }> {
    const params = new URLSearchParams({ format: query.format });
    if (query.start_date) params.set("start_date", query.start_date);
    if (query.end_date) params.set("end_date", query.end_date);
    if (query.limit) params.set("limit", String(query.limit));

    const { data, headers } = await this.request<Blob>(
      `/reports/export?${params.toString()}`,
      { parseAs: "blob" }
    );
    const disposition = headers.get("Content-Disposition") ?? "";
    const match = /filename="([A-Za-z0-9._-]+)"/.exec(disposition);
    const filename = match?.[1] ?? `delta_export.${query.format}`;
    return { blob: data, filename };
  }

  async lookupCve(cveId: string): Promise<CveLookupResponse> {
    const { data } = await this.request<CveLookupResponse>(
      `/vulnerabilities/cve/${encodeURIComponent(cveId.trim().toUpperCase())}`,
      { timeoutMs: 30000 }
    );
    return data;
  }

  async assessVulnerabilities(options: {
    target: string;
    assetImportance?: AssetImportance;
    softwareHints?: Array<{ product: string; version?: string }>;
    httpHeaders?: Record<string, string>;
  }): Promise<VulnerabilityAssessmentReport> {
    const { data } = await this.request<VulnerabilityAssessmentReport>(
      "/vulnerabilities/assess",
      {
        method: "POST",
        body: {
          target: options.target,
          asset_importance: options.assetImportance ?? "medium",
          software_hints: options.softwareHints ?? [],
          http_headers: options.httpHeaders ?? {},
        },
        timeoutMs: 45000,
      }
    );
    return data;
  }

  async listVulnerabilityAssessments(
    limit = 10
  ): Promise<VulnerabilityAssessmentListResponse> {
    const { data } = await this.request<VulnerabilityAssessmentListResponse>(
      `/vulnerabilities/assessments?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async getVulnerabilityReport(
    assessmentId: string
  ): Promise<VulnerabilityAssessmentReport> {
    const { data } = await this.request<VulnerabilityAssessmentReport>(
      `/vulnerabilities/assessments/${encodeURIComponent(assessmentId)}`
    );
    return data;
  }

  async scanGitHubRepo(target: string): Promise<RepoScanReport> {
    const { data } = await this.request<RepoScanReport>("/repos/scan", {
      method: "POST",
      body: { target },
      timeoutMs: 60000,
    });
    return data;
  }

  async listRepoScans(limit = 10): Promise<RepoScanListResponse> {
    const { data } = await this.request<RepoScanListResponse>(
      `/repos/scans?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async getRepoScanReport(scanId: string): Promise<RepoScanReport> {
    const { data } = await this.request<RepoScanReport>(
      `/repos/scans/${encodeURIComponent(scanId)}`
    );
    return data;
  }

  async downloadRepoReportExport(
    scanId: string,
    format: "json" | "csv"
  ): Promise<{ blob: Blob; filename: string }> {
    const { data, headers } = await this.request<Blob>(
      `/repos/scans/${encodeURIComponent(scanId)}/export?format=${format}`,
      { parseAs: "blob" }
    );
    const disposition = headers.get("Content-Disposition") ?? "";
    const match = /filename="([A-Za-z0-9._-]+)"/.exec(disposition);
    const filename = match?.[1] ?? `delta_repo_report.${format}`;
    return { blob: data, filename };
  }

  async scanDependencies(
    target: string,
    includeRegistry = true,
    includeVulnerabilities = true
  ): Promise<DependencyIntelReport> {
    const { data } = await this.request<DependencyIntelReport>(
      "/dependencies/scan",
      {
        method: "POST",
        body: {
          target,
          include_registry: includeRegistry,
          include_vulnerabilities: includeVulnerabilities,
        },
        timeoutMs: 60000,
      }
    );
    return data;
  }

  async listDependencyScans(limit = 10): Promise<DependencyScanListResponse> {
    const { data } = await this.request<DependencyScanListResponse>(
      `/dependencies/scans?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async getDependencyReport(scanId: string): Promise<DependencyIntelReport> {
    const { data } = await this.request<DependencyIntelReport>(
      `/dependencies/scans/${encodeURIComponent(scanId)}/report`
    );
    return data;
  }

  async downloadDependencyReportExport(
    scanId: string,
    format: "json" | "csv"
  ): Promise<{ blob: Blob; filename: string }> {
    const { data, headers } = await this.request<Blob>(
      `/dependencies/scans/${encodeURIComponent(scanId)}/export?format=${format}`,
      { parseAs: "blob" }
    );
    const disposition = headers.get("Content-Disposition") ?? "";
    const match = /filename="([A-Za-z0-9._-]+)"/.exec(disposition);
    const filename = match?.[1] ?? `delta_dependency_report.${format}`;
    return { blob: data, filename };
  }

  async listInvestigations(limit = 30): Promise<InvestigationListResponse> {
    const { data } = await this.request<InvestigationListResponse>(
      `/investigations?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async createInvestigation(payload: {
    title: string;
    description?: string;
    priority?: InvestigationPriority;
    initial_targets?: string[];
    run_missing_scans?: boolean;
  }): Promise<InvestigationReport> {
    const { data } = await this.request<InvestigationReport>("/investigations", {
      method: "POST",
      body: payload,
      timeoutMs: 60000,
    });
    return data;
  }

  async getInvestigationReport(invId: string): Promise<InvestigationReport> {
    const { data } = await this.request<InvestigationReport>(
      `/investigations/${encodeURIComponent(invId)}/report`
    );
    return data;
  }

  async updateInvestigation(
    invId: string,
    patch: { status?: InvestigationStatus; priority?: InvestigationPriority }
  ): Promise<InvestigationRecord> {
    const { data } = await this.request<InvestigationRecord>(
      `/investigations/${encodeURIComponent(invId)}`,
      { method: "PATCH", body: patch }
    );
    return data;
  }

  async addInvestigationEntity(
    invId: string,
    target: string
  ): Promise<InvestigationReport> {
    const { data } = await this.request<InvestigationReport>(
      `/investigations/${encodeURIComponent(invId)}/entities`,
      { method: "POST", body: { target, correlate: true }, timeoutMs: 60000 }
    );
    return data;
  }

  async addInvestigationNote(invId: string, content: string): Promise<void> {
    await this.request(`/investigations/${encodeURIComponent(invId)}/notes`, {
      method: "POST",
      body: { content },
    });
  }

  async addInvestigationEvidence(
    invId: string,
    summary: string
  ): Promise<void> {
    await this.request(
      `/investigations/${encodeURIComponent(invId)}/evidence`,
      { method: "POST", body: { summary, evidence_type: "external_reference" } }
    );
  }

  async expandEntityGraph(
    entityType: string,
    entityId: string
  ): Promise<GraphSnapshot> {
    const { data } = await this.request<GraphSnapshot>(
      `/intelligence/graph/${encodeURIComponent(entityType)}/${encodeURIComponent(entityId)}`
    );
    return data;
  }

  async downloadInvestigationExport(
    invId: string,
    format: "json" | "csv"
  ): Promise<{ blob: Blob; filename: string }> {
    const { data, headers } = await this.request<Blob>(
      `/investigations/${encodeURIComponent(invId)}/report?format=${format}`,
      { parseAs: "blob" }
    );
    const disposition = headers.get("Content-Disposition") ?? "";
    const match = /filename="([A-Za-z0-9._-]+)"/.exec(disposition);
    const filename = match?.[1] ?? `delta_investigation.${format}`;
    return { blob: data, filename };
  }

  async getMonitoringSummary(): Promise<MonitoringDashboardSummary> {
    const { data } = await this.request<MonitoringDashboardSummary>(
      "/monitoring/dashboard/summary"
    );
    return data;
  }

  async listMonitoredAssets(
    limit = 30,
    search = ""
  ): Promise<MonitoringPaginatedList<MonitoredAsset>> {
    const q = new URLSearchParams({ limit: String(limit) });
    if (search.trim()) q.set("search", search.trim());
    const { data } = await this.request<MonitoringPaginatedList<MonitoredAsset>>(
      `/monitoring/assets?${q.toString()}`
    );
    return data;
  }

  async registerMonitoredAsset(payload: {
    target: string;
    importance: AssetImportance;
    profile_id: string;
    ownership_status: "verified" | "declared" | "unverified";
    description?: string;
  }): Promise<MonitoredAsset> {
    const { data } = await this.request<MonitoredAsset>("/monitoring/assets", {
      method: "POST",
      body: payload,
    });
    return data;
  }

  async toggleAssetMonitoring(
    assetId: string,
    enable: boolean
  ): Promise<MonitoredAsset> {
    const { data } = await this.request<MonitoredAsset>(
      `/monitoring/assets/${encodeURIComponent(assetId)}/${enable ? "enable" : "disable"}`,
      { method: "POST" }
    );
    return data;
  }

  async deleteMonitoredAsset(assetId: string): Promise<void> {
    await this.request(`/monitoring/assets/${encodeURIComponent(assetId)}`, {
      method: "DELETE",
    });
  }

  async scanMonitoredAsset(assetId: string): Promise<MonitoringRunOutcome> {
    const { data } = await this.request<MonitoringRunOutcome>(
      `/monitoring/assets/${encodeURIComponent(assetId)}/scan`,
      { method: "POST", timeoutMs: 60000 }
    );
    return data;
  }

  async getAssetHistory(
    assetId: string
  ): Promise<MonitoringPaginatedList<MonitoringExecution>> {
    const { data } = await this.request<
      MonitoringPaginatedList<MonitoringExecution>
    >(`/monitoring/assets/${encodeURIComponent(assetId)}/history`);
    return data;
  }

  async getAssetChanges(
    assetId: string
  ): Promise<MonitoringPaginatedList<AssetChange>> {
    const { data } = await this.request<MonitoringPaginatedList<AssetChange>>(
      `/monitoring/assets/${encodeURIComponent(assetId)}/changes`
    );
    return data;
  }

  async getAssetBaseline(assetId: string): Promise<AssetBaseline> {
    const { data } = await this.request<AssetBaseline>(
      `/monitoring/assets/${encodeURIComponent(assetId)}/baseline`
    );
    return data;
  }

  async listMonitoringJobs(
    limit = 20
  ): Promise<MonitoringPaginatedList<MonitoringJob>> {
    const { data } = await this.request<MonitoringPaginatedList<MonitoringJob>>(
      `/monitoring/jobs?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async cancelMonitoringJob(jobId: string): Promise<MonitoringJob> {
    const { data } = await this.request<MonitoringJob>(
      `/monitoring/jobs/${encodeURIComponent(jobId)}/cancel`,
      { method: "POST" }
    );
    return data;
  }

  async listMonitoringAlerts(
    limit = 30
  ): Promise<MonitoringPaginatedList<MonitoringAlert>> {
    const { data } = await this.request<MonitoringPaginatedList<MonitoringAlert>>(
      `/monitoring/alerts?limit=${encodeURIComponent(String(limit))}`
    );
    return data;
  }

  async acknowledgeAlert(alertId: string): Promise<MonitoringAlert> {
    const { data } = await this.request<MonitoringAlert>(
      `/monitoring/alerts/${encodeURIComponent(alertId)}/acknowledge`,
      { method: "POST" }
    );
    return data;
  }

  async resolveAlert(alertId: string): Promise<MonitoringAlert> {
    const { data } = await this.request<MonitoringAlert>(
      `/monitoring/alerts/${encodeURIComponent(alertId)}/resolve`,
      { method: "POST" }
    );
    return data;
  }

  async escalateAlertToInvestigation(
    alertId: string,
    investigationId?: string
  ): Promise<MonitoringAlert> {
    const { data } = await this.request<MonitoringAlert>(
      `/monitoring/alerts/${encodeURIComponent(alertId)}/investigate`,
      {
        method: "POST",
        body: investigationId ? { investigation_id: investigationId } : {},
      }
    );
    return data;
  }

  async listMonitoringProfiles(): Promise<MonitoringProfile[]> {
    const { data } = await this.request<MonitoringProfile[]>(
      "/monitoring/profiles"
    );
    return data;
  }

  async createMonitoringProfile(payload: {
    name: string;
    modules: string[];
    interval_hours: number;
    max_provider_requests: number;
    sensitivity: "low" | "medium" | "high";
    alert_threshold: string;
  }): Promise<MonitoringProfile> {
    const { data } = await this.request<MonitoringProfile>(
      "/monitoring/profiles",
      { method: "POST", body: payload }
    );
    return data;
  }

  async listHuntingRules(): Promise<ThreatHuntingRule[]> {
    const { data } = await this.request<ThreatHuntingRule[]>(
      "/monitoring/hunting/rules"
    );
    return data;
  }

  async listDetections(
    severity = "",
    limit = 30
  ): Promise<MonitoringPaginatedList<ThreatDetection>> {
    const q = new URLSearchParams({ limit: String(limit) });
    if (severity) q.set("severity", severity);
    const { data } = await this.request<MonitoringPaginatedList<ThreatDetection>>(
      `/monitoring/hunting/detections?${q.toString()}`
    );
    return data;
  }

  async runThreatHunt(target: string): Promise<HuntRunResult> {
    const { data } = await this.request<HuntRunResult>("/monitoring/hunt", {
      method: "POST",
      body: { target, create_investigation_on_match: true },
      timeoutMs: 60000,
    });
    return data;
  }
}
