export type RiskCategory = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type ConfidenceLevel = "HIGH" | "MEDIUM" | "LOW";
export type TargetType = "url" | "domain" | "ip";
export type ScanTargetType = "URL" | "DOMAIN" | "IP";
export type ScanStatus = "completed" | "partial" | "failed";
export type ProviderStatus =
  | "SUCCESS"
  | "NOT_FOUND"
  | "RATE_LIMITED"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "TIMEOUT"
  | "ERROR"
  | "NOT_CONFIGURED";

export type OperationalState =
  | "verified_operational"
  | "configured_unverified"
  | "rate_limited"
  | "unavailable"
  | "not_configured";

export interface ProviderResult {
  provider_name: string;
  target: string;
  target_type: TargetType;
  provider_status: ProviderStatus;
  malicious: number | null;
  suspicious: number | null;
  harmless: number | null;
  undetected: number | null;
  timeout: number | null;
  reputation: number | null;
  confidence: number | null;
  last_analysis_date: string | null;
  error_message: string | null;
}

export interface HealthResponse {
  status: "ok";
  app: string;
  version: string;
  timestamp: string;
}

export interface ProviderHealthSummary {
  provider_name: string;
  configured: boolean;
  available: boolean;
  operational_state: OperationalState;
  used: number;
  limit: number | null;
  remaining: number | null;
  retry_after_seconds: number | null;
  last_success_at: string | null;
  last_error_at: string | null;
  last_error_status: string | null;
  last_error_message: string | null;
  error_count: number;
  rate_limit_count: number;
}

export interface CacheStatusSummary {
  enabled: boolean;
  ttl_seconds: number;
  status: "available" | "disabled" | "unavailable";
  active_entries: number | null;
  hits: number;
  misses: number;
}

export interface StatusResponse {
  status: "ok" | "degraded";
  database: "available" | "unavailable";
  cache: CacheStatusSummary;
  providers: ProviderHealthSummary[];
  timestamp: string;
}

export interface ScanResponse {
  scan_id: string;
  target: string;
  target_type: TargetType;
  scan_time: string;
  scan_status: ScanStatus;
  risk_score: number | null;
  risk_category: RiskCategory;
  confidence: ConfidenceLevel;
  reasons: string[];
  evidence_summary: string;
  missing_sources: string[];
  provider_results: ProviderResult[];
  persisted: boolean;
}

export interface HistoryItem {
  scan_id: string;
  target: string;
  target_type: ScanTargetType;
  scan_status: ScanStatus;
  risk_score: number | null;
  risk_category: RiskCategory;
  confidence: ConfidenceLevel | null;
  provider_results: ProviderResult[];
  created_at: string;
}

export interface HistoryResponse {
  items: HistoryItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface DailyTrendPoint {
  date: string;
  total: number;
  safe: number;
  suspicious: number;
  malicious: number;
  unknown: number;
}

export interface DashboardOverviewResponse {
  total_scans: number;
  safe_count: number;
  suspicious_count: number;
  malicious_count: number;
  critical_and_high_count: number;
  unknown_count: number;
  risk_distribution: Record<string, number>;
  daily_trends: DailyTrendPoint[];
  recent_scans: HistoryItem[];
  service_status: StatusResponse;
  timestamp: string;
}

export interface IndividualScanReport {
  scan_id: string;
  target: string;
  target_type: ScanTargetType;
  risk_score: number | null;
  risk_category: RiskCategory;
  confidence: ConfidenceLevel | null;
  provider_results: ProviderResult[];
  scan_status: ScanStatus;
  created_at: string;
  generated_at: string;
  reasons: string[];
  evidence_summary: string;
  missing_sources: string[];
  explanation: string;
  limitations: string;
}

export interface FlaggedTargetSummary {
  scan_id: string;
  target: string;
  target_type: ScanTargetType;
  risk_category: RiskCategory;
  risk_score: number | null;
  created_at: string;
}

export interface ScanSummaryReport {
  period: "daily" | "weekly" | "custom";
  period_start: string;
  period_end: string;
  generated_at: string;
  total_scans: number;
  by_risk_category: Record<string, number>;
  by_scan_status: Record<string, number>;
  by_target_type: Record<string, number>;
  high_or_critical_count: number;
  unavailable_or_failed_count: number;
  top_flagged_targets: FlaggedTargetSummary[];
  explanation: string;
  limitations: string;
}

export interface DnsRecord {
  record_type: string;
  name: string;
  value: string;
  ttl: number | null;
  priority: number | null;
}

export interface DnsIntelligence {
  status: string;
  records: DnsRecord[];
  resolved_ipv4: string[];
  resolved_ipv6: string[];
  record_statuses: Record<string, string>;
  source: string;
  retrieved_at: string;
  error_message: string | null;
}

export interface IpIntelligence {
  ip_address: string;
  ip_version: number;
  ip_type: "public" | "private" | "reserved";
  asn: string | null;
  as_org: string | null;
  network_prefix: string | null;
  isp_org: string | null;
  country: string | null;
  region: string | null;
  latitude: number | null;
  longitude: number | null;
  reverse_dns: string[];
  status: string;
  source: string;
  retrieved_at: string;
  location_disclaimer: string;
  error_message: string | null;
}

export interface RdapIntelligence {
  status: string;
  domain: string | null;
  registrar: string | null;
  registration_date: string | null;
  updated_date: string | null;
  expiration_date: string | null;
  domain_status: string[];
  nameservers: string[];
  registrant: string | null;
  privacy_protected: boolean;
  rdap_source: string | null;
  retrieved_at: string;
  error_message: string | null;
}

export interface TlsIntelligence {
  status: string;
  authorized: boolean;
  verified: boolean | null;
  host: string | null;
  connected_ip: string | null;
  port: number;
  subject: string | null;
  issuer: string | null;
  san_names: string[];
  valid_from: string | null;
  valid_until: string | null;
  expired: boolean | null;
  nearing_expiration: boolean | null;
  hostname_mismatch: boolean | null;
  chain_valid: boolean | null;
  fingerprint_sha256: string | null;
  tls_version: string | null;
  source: string;
  retrieved_at: string;
  error_message: string | null;
}

export interface CorrelationFinding {
  relation_type: string;
  summary: string;
  sources: string[];
}

export interface CategorizedFindings {
  confirmed_malicious: string[];
  suspicious: string[];
  potential_issues: string[];
  informational: string[];
  unavailable: string[];
}

export interface DomainIntelReport {
  scan_id: string;
  submitted_target: string;
  normalized_target: string;
  target_type: TargetType;
  resolved_ips: string[];
  dns: DnsIntelligence;
  ip_intelligence: IpIntelligence[];
  rdap: RdapIntelligence;
  tls: TlsIntelligence;
  correlations: CorrelationFinding[];
  correlation_disclaimer: string;
  threat_intelligence: ProviderResult[];
  risk_score: number | null;
  risk_category: RiskCategory;
  confidence: ConfidenceLevel;
  findings: CategorizedFindings;
  risk_explanation: string;
  evidence_and_sources: string[];
  missing_or_unavailable: string[];
  recommended_actions: string[];
  scan_timestamp: string;
  from_cache: Record<string, boolean>;
  limitations: string;
}

export interface IntelLookupResponse {
  report: DomainIntelReport;
  historical_scans: DomainIntelReport[];
}

export type DiscoveryStatus = "completed" | "partial" | "failed";
export type DiscoveryConfidence = "HIGH" | "MEDIUM" | "LOW";
export type DiscoveryAssetType =
  | "subdomain"
  | "public_url"
  | "api_endpoint"
  | "javascript_endpoint"
  | "sitemap_entry"
  | "interesting_path";

export interface DiscoverySubdomain {
  hostname: string;
  root_domain: string;
  sources: string[];
  first_seen: string | null;
  last_seen: string | null;
  confidence: DiscoveryConfidence;
  source_reliability: number;
  resolved_ipv4: string[];
  resolved_ipv6: string[];
  tls_correlated: boolean | null;
  evidence: string | null;
}

export interface DiscoveredAsset {
  asset_type: DiscoveryAssetType;
  value: string;
  hostname: string | null;
  related_ip: string | null;
  discovery_source: string;
  discovered_at: string;
  confidence: DiscoveryConfidence;
  http_status: number | null;
  evidence: string | null;
  query_params: string[];
}

export interface DiscoveryProviderStatus {
  provider_name: string;
  status: string;
  item_count: number;
  cached: boolean;
  error_message: string | null;
}

export interface DiscoveryCorrelation {
  relation_type: string;
  summary: string;
  sources: string[];
}

export interface DiscoveryReport {
  discovery_id: string;
  submitted_target: string;
  root_domain: string;
  discovery_status: DiscoveryStatus;
  authorized_subdomains: string[];
  subdomains: DiscoverySubdomain[];
  public_urls: DiscoveredAsset[];
  api_endpoints: DiscoveredAsset[];
  javascript_endpoints: DiscoveredAsset[];
  sitemap_entries: DiscoveredAsset[];
  interesting_paths: DiscoveredAsset[];
  correlations: DiscoveryCorrelation[];
  provider_statuses: DiscoveryProviderStatus[];
  findings: string[];
  subdomain_count: number;
  url_count: number;
  endpoint_count: number;
  from_cache: Record<string, boolean>;
  started_at: string;
  completed_at: string;
  limitations: string;
}

export interface DiscoveryScanSummaryItem {
  discovery_id: string;
  submitted_target: string;
  root_domain: string;
  discovery_status: DiscoveryStatus;
  subdomain_count: number;
  url_count: number;
  endpoint_count: number;
  created_at: string;
}

export interface DiscoveryScanListResponse {
  items: DiscoveryScanSummaryItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export type MatchConfidence =
  | "confirmed_version_match"
  | "probable_product_match"
  | "possible_technology_match"
  | "insufficient_evidence";

export type CvssSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE" | "UNKNOWN";
export type PriorityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type AssetImportance = "critical" | "high" | "medium" | "low";
export type VulnerabilityAssessmentStatus = "completed" | "partial" | "failed";

export interface CvssMetrics {
  version: string | null;
  score: number | null;
  severity: CvssSeverity;
  vector_string: string | null;
  attack_vector: string | null;
  attack_complexity: string | null;
  privileges_required: string | null;
  user_interaction: string | null;
  source: string | null;
}

export interface EpssMetrics {
  epss_score: number | null;
  percentile: number | null;
  date: string | null;
  source: string | null;
}

export interface KevEntry {
  listed: boolean;
  vendor_project: string | null;
  product: string | null;
  date_added: string | null;
  due_date: string | null;
  required_action: string | null;
  known_ransomware: string | null;
  notes: string | null;
  source: string | null;
}

export interface AffectedRange {
  vendor: string | null;
  product: string | null;
  exact_version: string | null;
  version_start_including: string | null;
  version_start_excluding: string | null;
  version_end_including: string | null;
  version_end_excluding: string | null;
  raw_version_text: string | null;
}

export interface CveRecord {
  cve_id: string;
  description: string | null;
  affected_vendors: string[];
  affected_products: string[];
  affected_ranges: AffectedRange[];
  cvss: CvssMetrics;
  epss: EpssMetrics;
  kev: KevEntry;
  cwes: string[];
  references: string[];
  remediation: string | null;
  published_at: string | null;
  last_modified_at: string | null;
  sources: string[];
  retrieved_at: string;
}

export interface SoftwareObservation {
  asset_identifier: string;
  vendor: string | null;
  product: string;
  version: string | null;
  evidence_source: string;
  evidence_detail: string | null;
  asset_importance: AssetImportance;
}

export interface PriorityBreakdown {
  cvss_component: number;
  epss_component: number;
  kev_component: number;
  asset_importance_component: number;
  delta_context_component: number;
  confidence_multiplier: number;
  raw_total: number;
  delta_priority_score: number;
  delta_priority_level: PriorityLevel;
  explanation: string;
}

export interface VulnerabilityFinding {
  cve: CveRecord;
  asset_identifier: string;
  software: SoftwareObservation;
  match_confidence: MatchConfidence;
  match_reason: string;
  priority: PriorityBreakdown;
}

export interface VulnerabilityProviderStatus {
  provider_name: string;
  status: string;
  cached: boolean;
  retrieved_at: string | null;
  error_message: string | null;
}

export interface VulnerabilityAssessmentReport {
  assessment_id: string;
  target: string;
  assessment_status: VulnerabilityAssessmentStatus;
  software_observations: SoftwareObservation[];
  findings: VulnerabilityFinding[];
  severity_distribution: Record<string, number>;
  priority_distribution: Record<string, number>;
  kev_match_count: number;
  highest_priority_score: number | null;
  provider_statuses: VulnerabilityProviderStatus[];
  recommendations: string[];
  started_at: string;
  completed_at: string;
  limitations: string;
}

export interface CveLookupResponse {
  cve_id: string;
  found: boolean;
  cve: CveRecord | null;
  provider_statuses: VulnerabilityProviderStatus[];
}

export interface VulnerabilityAssessmentSummaryItem {
  assessment_id: string;
  target: string;
  assessment_status: VulnerabilityAssessmentStatus;
  finding_count: number;
  kev_count: number;
  highest_priority: number | null;
  created_at: string;
}

export interface VulnerabilityAssessmentListResponse {
  items: VulnerabilityAssessmentSummaryItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export type RepoScanStatus = "completed" | "partial" | "failed";
export type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type FindingCategory = "code" | "workflow" | "config" | "secret";
export type HashReputationStatus =
  | "clean"
  | "suspicious"
  | "malicious"
  | "unknown"
  | "unavailable"
  | "skipped";

export interface RepoMetadata {
  full_name: string;
  owner: string;
  name: string;
  description: string | null;
  visibility: string;
  default_branch: string;
  created_at: string | null;
  updated_at: string | null;
  pushed_at: string | null;
  primary_language: string | null;
  topics: string[];
  stars_count: number | null;
  forks_count: number | null;
  license_name: string | null;
  size_kb: number | null;
  file_count: number;
  archived: boolean;
  html_url: string | null;
  source: string;
  retrieved_at: string;
}

export interface RepoFileAnalysis {
  file_path: string;
  language: string | null;
  file_size: number | null;
  sha256: string | null;
  analyzed: boolean;
  skip_reason: string | null;
  reputation_status: HashReputationStatus;
}

export interface RepoFinding {
  rule_id: string;
  finding_category: FindingCategory;
  title: string;
  severity: FindingSeverity;
  confidence: ConfidenceLevel;
  file_path: string;
  line_number: number | null;
  masked_evidence: string;
  explanation: string;
  recommendation: string;
  secret_fingerprint: string | null;
  analyzed_at: string;
}

export interface RepoFileHashResult {
  file_path: string;
  sha256: string;
  provider_name: string;
  reputation_status: HashReputationStatus;
  malicious_count: number | null;
  suspicious_count: number | null;
  cached: boolean;
  checked_at: string;
  detail: string | null;
}

export interface RepoDependencyObservation {
  manifest_path: string;
  ecosystem: string;
  package_name: string;
  declared_version: string | null;
  normalized_version: string | null;
  parse_confidence: ConfidenceLevel;
  vuln_observation_ready: boolean;
}

export interface RepoProviderStatus {
  provider_name: string;
  status: string;
  cached: boolean;
  retrieved_at: string | null;
  error_message: string | null;
}

export interface RepoRiskSummary {
  risk_score: number | null;
  risk_category: RiskCategory;
  confidence: ConfidenceLevel;
  severity_distribution: Record<string, number>;
  finding_score_component: number;
  secret_score_component: number;
  reputation_score_component: number;
  contributing_factors: string[];
  explanation: string;
}

export interface RepoScanReport {
  scan_id: string;
  submitted_target: string;
  owner: string;
  repo_name: string;
  full_name: string;
  canonical_url: string;
  scan_status: RepoScanStatus;
  metadata: RepoMetadata | null;
  risk_summary: RepoRiskSummary;
  files_inspected: RepoFileAnalysis[];
  findings: RepoFinding[];
  secret_summary: RepoFinding[];
  file_hashes: RepoFileHashResult[];
  dependencies: RepoDependencyObservation[];
  provider_statuses: RepoProviderStatus[];
  recommendations: string[];
  started_at: string;
  completed_at: string;
  limitations: string;
}

export interface RepoScanSummaryItem {
  scan_id: string;
  submitted_target: string;
  full_name: string;
  scan_status: RepoScanStatus;
  risk_score: number | null;
  risk_category: RiskCategory;
  confidence: ConfidenceLevel;
  finding_count: number;
  secret_count: number;
  dependency_count: number;
  files_analyzed: number;
  created_at: string;
}

export interface RepoScanListResponse {
  items: RepoScanSummaryItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export type DependencyEcosystem =
  | "python"
  | "npm"
  | "java"
  | "go"
  | "rust"
  | "php"
  | "dotnet";

export interface DependencyNode {
  node_id: string;
  ecosystem: DependencyEcosystem;
  package_name: string;
  normalized_name: string;
  declared_version: string | null;
  resolved_version: string | null;
  version_constraint: string | null;
  classification: "direct" | "transitive" | "unknown";
  scope: "production" | "development" | "optional" | "unknown";
  optional: boolean;
  indirect: boolean;
  parents: string[];
  dependency_path: string[];
  depth: number;
  source_manifest: string;
  registry: string | null;
  registry_url_reference: string | null;
  integrity_hash: string | null;
  resolution_status: "resolved" | "unresolved" | "partial" | "conflict";
  confidence: ConfidenceLevel;
  evidence: string;
  associated_cves: string[];
  is_duplicate_declaration: boolean;
  has_version_conflict: boolean;
  missing_metadata: string[];
}

export interface DependencyEdge {
  parent_node_id: string;
  child_node_id: string;
  parent_package: string;
  child_package: string;
  constraint: string | null;
  source_manifest: string;
  depth: number;
}

export interface DependencyGraphStats {
  total_nodes: number;
  total_edges: number;
  direct_count: number;
  transitive_count: number;
  unknown_classification_count: number;
  dev_count: number;
  prod_count: number;
  unresolved_count: number;
  duplicate_declaration_count: number;
  conflict_count: number;
  max_depth_reached: number;
  cycles_detected: number;
  node_limit_reached: boolean;
  depth_limit_reached: boolean;
  incomplete_coverage: boolean;
  coverage_notes: string[];
  manifests_detected: string[];
  lockfiles_detected: string[];
}

export interface PackageMetadataResult {
  ecosystem: DependencyEcosystem;
  package_name: string;
  normalized_name: string;
  exists: boolean | null;
  latest_version: string | null;
  published_versions_count: number | null;
  latest_published_at: string | null;
  deprecated: boolean;
  deprecation_reason: string | null;
  repository_url: string | null;
  homepage_url: string | null;
  maintainers: string[];
  integrity_summary: string | null;
  anomalies: string[];
  source_registry: string;
  status: string;
  cached: boolean;
  error_message: string | null;
  retrieved_at: string;
}

export interface DependencyVulnerabilityMatch {
  node_id: string;
  ecosystem: DependencyEcosystem;
  package_name: string;
  resolved_version: string | null;
  classification: "direct" | "transitive" | "unknown";
  cve_id: string;
  verdict: string;
  match_confidence: string;
  cvss_version: string | null;
  cvss_score: number | null;
  cvss_severity: string;
  epss_score: number | null;
  epss_percentile: number | null;
  kev_listed: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  delta_priority_score: number;
  delta_priority_level: string;
  match_reason: string;
  remediation: string;
  references: string[];
}

export interface SecretIntelFinding {
  secret_type: string;
  provider: string;
  file_path: string;
  line_number: number;
  rule_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  confidence: ConfidenceLevel;
  masked_evidence: string;
  hmac_fingerprint: string;
  exposure_context: string;
  first_seen_at: string;
  duplicate_status: "unique" | "duplicate_in_scan" | "duplicate_across_scans";
  duplicate_count: number;
  local_validation: string;
  remediation: string;
}

export interface SupplyChainFinding {
  finding_id: string;
  indicator_type: string;
  package_name: string | null;
  ecosystem: DependencyEcosystem | null;
  manifest_path: string | null;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  confidence: ConfidenceLevel;
  title: string;
  evidence: string;
  explanation: string;
  recommendation: string;
}

export interface DependencyRiskSummary {
  overall_risk_score: number | null;
  overall_risk_category: RiskCategory;
  confidence: ConfidenceLevel;
  dependency_breakdown: {
    vulnerability_exposure: number;
    exploit_probability: number;
    kev_status: number;
    reachability_importance: number;
    evidence_confidence: number;
    score: number;
    category: RiskCategory;
    explanation: string;
  };
  secret_breakdown: {
    impact_component: number;
    location_context_component: number;
    confidence_component: number;
    duplication_component: number;
    score: number;
    category: RiskCategory;
    explanation: string;
  };
  supply_chain_breakdown: {
    identity_anomalies: number;
    registry_source_inconsistency: number;
    install_script_behavior: number;
    metadata_integrity_anomalies: number;
    evidence_confidence: number;
    score: number;
    category: RiskCategory;
    explanation: string;
  };
  coverage_notes: string[];
  explanation: string;
}

export interface DependencyIntelReport {
  scan_id: string;
  submitted_target: string;
  owner: string;
  repo_name: string;
  full_name: string;
  canonical_url: string;
  scan_status: "completed" | "partial" | "failed";
  graph_stats: DependencyGraphStats;
  nodes: DependencyNode[];
  edges: DependencyEdge[];
  package_metadata: PackageMetadataResult[];
  vulnerabilities: DependencyVulnerabilityMatch[];
  not_affected_checks: Array<Record<string, unknown>>;
  secrets: SecretIntelFinding[];
  supply_chain_findings: SupplyChainFinding[];
  risk_summary: DependencyRiskSummary;
  provider_statuses: Array<{
    provider_name: string;
    status: string;
    error_message?: string | null;
    retrieved_at?: string | null;
  }>;
  recommendations: string[];
  started_at: string;
  completed_at: string;
}

export interface DependencyScanSummaryItem {
  scan_id: string;
  submitted_target: string;
  full_name: string;
  scan_status: "completed" | "partial" | "failed";
  overall_risk_score: number | null;
  overall_risk_category: RiskCategory;
  dependency_risk_score: number;
  secret_exposure_score: number;
  supply_chain_score: number;
  direct_count: number;
  transitive_count: number;
  vulnerable_count: number;
  secret_count: number;
  supply_chain_count: number;
  created_at: string;
}

export interface DependencyScanListResponse {
  items: DependencyScanSummaryItem[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export type UnifiedEntityType =
  | "domain"
  | "subdomain"
  | "ipv4"
  | "ipv6"
  | "asn"
  | "organization"
  | "certificate"
  | "url"
  | "repository"
  | "software_package"
  | "dependency"
  | "cve"
  | "secret_finding"
  | "technology"
  | "investigation";

export type InvestigationStatus =
  | "OPEN"
  | "IN_PROGRESS"
  | "REVIEW"
  | "CLOSED"
  | "ARCHIVED";

export type InvestigationPriority = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export interface NormalizedEntity {
  entity_id: string;
  entity_type: UnifiedEntityType;
  display_value: string;
  normalized_value: string;
  first_seen_at: string;
  last_seen_at: string;
  source_references: string[];
  confidence: string;
  tenant_scope: string;
  metadata: Record<string, unknown>;
}

export interface EntityRelationship {
  relationship_id: string;
  source_entity_id: string;
  target_entity_id: string;
  relationship_type: string;
  observation_kind: "observed" | "inferred" | "analyst_asserted";
  evidence_ref: string;
  source_subsystem: string;
  confidence: string;
  first_observed_at: string;
  last_observed_at: string;
  validity_status: string;
  explanation: string;
}

export interface GraphSnapshot {
  seed_entity_ids: string[];
  nodes: NormalizedEntity[];
  edges: EntityRelationship[];
  max_depth: number;
  max_nodes: number;
  max_edges: number;
  depth_reached: number;
  cycles_detected: number;
  truncated: boolean;
  truncation_reasons: string[];
}

export interface EvidenceRecord {
  evidence_id: string;
  investigation_id: string;
  entity_id: string | null;
  evidence_type: string;
  source_subsystem: string;
  source_record_ref: string;
  observed_at: string;
  collected_at: string;
  confidence: string;
  integrity_hash: string;
  summary: string;
  payload: Record<string, unknown>;
}

export interface TimelineEvent {
  event_id: string;
  investigation_id: string;
  entity_id: string | null;
  event_type: string;
  source_subsystem: string;
  evidence_ref: string | null;
  event_time: string;
  ingested_at: string;
  summary: string;
  details: Record<string, unknown>;
}

export interface AnalystNote {
  note_id: string;
  investigation_id: string;
  author_label: string;
  content: string;
  entity_id: string | null;
  created_at: string;
}

export interface UnifiedRiskDimension {
  dimension: string;
  weight: number;
  score: number | null;
  available: boolean;
  source_subsystems: string[];
  evidence: string[];
  explanation: string;
}

export interface UnifiedRiskAssessment {
  assessment_id: string;
  investigation_id: string;
  overall_risk_score: number | null;
  overall_risk_category: RiskCategory;
  confidence: string;
  dimensions: UnifiedRiskDimension[];
  official_cvss_max: number | null;
  official_epss_max: number | null;
  kev_match_count: number;
  missing_intelligence: string[];
  recommended_actions: string[];
  explanation: string;
  assessed_at: string;
}

export interface InvestigationRecord {
  investigation_id: string;
  tenant_scope: string;
  owner_label: string;
  title: string;
  description: string;
  status: InvestigationStatus;
  priority: InvestigationPriority;
  overall_risk_score: number | null;
  overall_risk_category: RiskCategory;
  entity_count: number;
  evidence_count: number;
  created_at: string;
  updated_at: string;
}

export interface InvestigationReport {
  investigation: InvestigationRecord;
  entities: NormalizedEntity[];
  aliases: Array<Record<string, unknown>>;
  graph: GraphSnapshot;
  correlations: Array<Record<string, unknown>>;
  evidence: EvidenceRecord[];
  notes: AnalystNote[];
  timeline: TimelineEvent[];
  risk_assessment: UnifiedRiskAssessment | null;
  generated_at: string;
}

export interface InvestigationListResponse {
  items: InvestigationRecord[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}

export type MonitoredAssetType =
  | "domain"
  | "subdomain"
  | "ipv4"
  | "ipv6"
  | "asn"
  | "url"
  | "repository"
  | "software_package"
  | "organization";

export type AlertSeverity =
  | "INFORMATIONAL"
  | "LOW"
  | "MEDIUM"
  | "HIGH"
  | "CRITICAL";

export type MonitoringStatus =
  | "active"
  | "disabled"
  | "paused"
  | "pending_verification";

export interface MonitoringProfile {
  profile_id: string;
  tenant_scope: string;
  name: string;
  tier: "BASIC" | "STANDARD" | "ADVANCED" | "CUSTOM";
  modules: string[];
  interval_hours: number;
  max_duration_seconds: number;
  max_provider_requests: number;
  sensitivity: "low" | "medium" | "high";
  alert_threshold: AlertSeverity;
  max_retries: number;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface MonitoredAsset {
  asset_id: string;
  tenant_scope: string;
  owner_label: string;
  asset_type: MonitoredAssetType;
  normalized_identifier: string;
  display_name: string;
  description: string;
  importance: AssetImportance;
  monitoring_status: MonitoringStatus;
  ownership_status: "verified" | "declared" | "unverified";
  ownership_evidence: string;
  profile_id: string;
  interval_hours: number;
  next_run_at: string | null;
  last_attempted_at: string | null;
  last_succeeded_at: string | null;
  last_status: "never_run" | "completed" | "partial" | "failed" | "running";
  last_risk_category: string;
  created_at: string;
  updated_at: string;
}

export interface MonitoringJob {
  job_id: string;
  tenant_scope: string;
  asset_id: string;
  profile_id: string;
  trigger_type: "scheduled" | "manual" | "hunt" | "recovery";
  status: "PENDING" | "RUNNING" | "COMPLETED" | "PARTIAL" | "FAILED" | "CANCELLED";
  attempt_count: number;
  max_retries: number;
  scheduled_for: string;
  started_at: string | null;
  completed_at: string | null;
  error_message: string | null;
  created_at: string;
}

export interface MonitoringExecution {
  execution_id: string;
  job_id: string;
  tenant_scope: string;
  asset_id: string;
  status: "COMPLETED" | "PARTIAL" | "FAILED" | "CANCELLED";
  duration_ms: number;
  provider_requests_used: number;
  changes_detected: number;
  detections_triggered: number;
  alerts_created: number;
  provider_statuses: Record<string, string>;
  errors: string[];
  started_at: string;
  completed_at: string;
}

export interface AssetBaseline {
  baseline_id: string;
  tenant_scope: string;
  asset_id: string;
  version: number;
  snapshot_hash: string;
  snapshot: Record<string, unknown>;
  source_refs: Record<string, string>;
  is_current: boolean;
  created_at: string;
}

export interface AssetChange {
  change_id: string;
  tenant_scope: string;
  asset_id: string;
  execution_id: string | null;
  baseline_from_version: number | null;
  baseline_to_version: number | null;
  change_type: string;
  source_subsystem: string;
  evidence_ref: string;
  previous_summary: string;
  new_summary: string;
  confidence: string;
  severity: AlertSeverity;
  change_status: string;
  first_observed_at: string;
  detected_at: string;
}

export interface ThreatHuntingRule {
  rule_id: string;
  tenant_scope: string;
  name: string;
  description: string;
  category: string;
  severity: AlertSeverity;
  enabled: boolean;
  rule_version: number;
  min_confidence: string;
  conditions: Record<string, unknown>;
  data_sources: string[];
  recommended_action: string;
  is_builtin: boolean;
  created_at: string;
  updated_at: string;
}

export interface ThreatDetection {
  detection_id: string;
  tenant_scope: string;
  asset_id: string | null;
  execution_id: string | null;
  hunt_id: string | null;
  detection_kind: "rule_match" | "anomaly";
  rule_id: string;
  title: string;
  category: string;
  severity: AlertSeverity;
  confidence: string;
  explanation: string;
  evidence: Array<Record<string, unknown>>;
  recommended_action: string;
  dedup_key: string;
  detected_at: string;
}

export interface MonitoringAlert {
  alert_id: string;
  tenant_scope: string;
  asset_id: string | null;
  detection_id: string | null;
  dedup_key: string;
  severity: AlertSeverity;
  priority_score: number;
  status: "OPEN" | "ACKNOWLEDGED" | "RESOLVED" | "SUPPRESSED" | "ESCALATED";
  title: string;
  description: string;
  evidence_refs: string[];
  recommended_action: string;
  occurrence_count: number;
  cooldown_until: string | null;
  delivery_status: string;
  investigation_id: string | null;
  acknowledged_by: string | null;
  acknowledged_at: string | null;
  resolved_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface HuntRunResult {
  hunt_id: string;
  tenant_scope: string;
  target: string;
  asset_id: string | null;
  rules_evaluated: number;
  detections: ThreatDetection[];
  anomalies: ThreatDetection[];
  alerts_created: MonitoringAlert[];
  investigation_id: string | null;
  status: "completed" | "partial" | "failed";
  executed_at: string;
}

export interface MonitoringRunOutcome {
  job: MonitoringJob;
  execution: MonitoringExecution;
  baseline: AssetBaseline | null;
  changes: AssetChange[];
  detections: ThreatDetection[];
  anomalies: ThreatDetection[];
  alerts: MonitoringAlert[];
  investigation_id: string | null;
}

export interface MonitoringDashboardSummary {
  total_assets: number;
  active_assets: number;
  disabled_assets: number;
  running_jobs: number;
  failed_jobs: number;
  total_changes_recent: number;
  open_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  total_detections: number;
  active_rules: number;
  monitoring_health: "healthy" | "degraded" | "idle";
  recent_changes: AssetChange[];
  recent_alerts: MonitoringAlert[];
  recent_executions: MonitoringExecution[];
  change_trend: Array<{ date: string; changes: number }>;
  alert_severity_breakdown: Record<string, number>;
}

export interface MonitoringPaginatedList<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more: boolean;
}
