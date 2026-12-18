import math
import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _parse_positive_int(name: str, default: str) -> int:
    raw = os.getenv(name, default).strip() or default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer.") from exc
    if value < 1:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _parse_nonnegative_int(name: str, default: str) -> int:
    raw = os.getenv(name, default).strip() or default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a non-negative integer.") from exc
    if value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


def _parse_optional_positive_int(name: str) -> int | None:
    raw = os.getenv(name, "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer.") from exc
    if value < 1:
        raise ValueError(f"{name} must be a positive integer.")
    return value


def _parse_float(
    name: str,
    default: str,
    *,
    allow_zero: bool = False,
) -> float:
    raw = os.getenv(name, default).strip() or default
    qualifier = "non-negative" if allow_zero else "positive"
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a {qualifier} number.") from exc
    invalid = value < 0 if allow_zero else value <= 0
    if not math.isfinite(value) or invalid:
        raise ValueError(f"{name} must be a {qualifier} number.")
    return value


def _parse_ratio(name: str, default: str) -> float:
    raw = os.getenv(name, default).strip() or default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be between 0 and 1.") from exc
    if not math.isfinite(value) or not 0 < value <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1.")
    return value


def _parse_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean value.")


def _parse_csv(name: str) -> tuple[str, ...]:
    raw = os.getenv(name, "")
    if not raw.strip():
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    telegram_bot_token: str | None
    max_requests_per_minute: int
    virustotal_api_key: str | None
    virustotal_timeout_seconds: float
    database_path: Path
    n8n_webhook_url: str | None
    n8n_webhook_secret: str | None
    database_url: str | None = None
    db_pool_min_size: int = 1
    db_pool_max_size: int = 5
    n8n_provider_webhook_url: str | None = None
    n8n_security_webhook_url: str | None = None
    virustotal_quota_limit: int | None = None
    virustotal_quota_window_seconds: float = 60.0
    virustotal_quota_warning_ratio: float = 0.8
    virustotal_cache_ttl_seconds: float = 3600.0
    virustotal_max_concurrency: int = 3
    virustotal_max_retries: int = 2
    virustotal_retry_base_delay_seconds: float = 1.0
    virustotal_retry_max_delay_seconds: float = 10.0
    delta_api_keys: tuple[str, ...] = ()
    delta_gateway_api_keys: tuple[str, ...] = ()
    api_request_timeout_seconds: float = 30.0
    api_max_request_bytes: int = 16384
    api_cors_origins: tuple[str, ...] = ()
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    reports_dir: Path = Path("reports")
    report_retention_hours: float = 24.0
    report_max_export_records: int = 500
    domain_intel_enabled: bool = True
    domain_intel_allow_active_tls: bool = False
    dns_lookup_timeout: float = 5.0
    dns_resolver_url: str = "https://cloudflare-dns.com/dns-query"
    rdap_timeout: float = 8.0
    rdap_base_url: str = "https://rdap.org"
    ip_intel_timeout: float = 6.0
    ip_intel_api_url: str = "https://rdap.org/ip"
    ip_intel_api_key: str | None = None
    tls_analysis_timeout: float = 5.0
    domain_intel_cache_ttl: float = 1800.0
    max_dns_records: int = 20
    max_resolved_ips: int = 8
    domain_intel_max_concurrency: int = 4
    n8n_domain_intel_webhook_url: str | None = None
    discovery_enabled: bool = True
    discovery_cache_ttl: float = 1800.0
    discovery_ct_url: str = "https://crt.sh"
    discovery_passive_dns_url: str | None = None
    discovery_passive_dns_api_key: str | None = None
    discovery_http_timeout: float = 6.0
    discovery_max_subdomains: int = 50
    discovery_max_crawl_pages: int = 12
    discovery_max_crawl_depth: int = 2
    discovery_max_js_files: int = 10
    discovery_max_response_bytes: int = 524288
    discovery_max_concurrency: int = 3
    discovery_crawl_delay_seconds: float = 0.05
    n8n_discovery_webhook_url: str | None = None
    vuln_intel_enabled: bool = True
    nvd_api_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str | None = None
    nvd_cache_ttl: float = 3600.0
    cisa_kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/json/known_exploited_vulnerabilities.json"
    cisa_kev_cache_ttl: float = 43200.0
    vuln_kev_max_response_bytes: int = 4194304
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    epss_cache_ttl: float = 21600.0
    cve_org_api_url: str = "https://cveawg.mitre.org/api/cve"
    cve_org_cache_ttl: float = 3600.0
    vuln_http_timeout: float = 8.0
    vuln_max_concurrency: int = 3
    vuln_max_results: int = 20
    n8n_vuln_webhook_url: str | None = None
    repo_scanner_enabled: bool = True
    github_api_url: str = "https://api.github.com"
    github_token: str | None = None
    repo_http_timeout: float = 10.0
    repo_max_files: int = 40
    repo_max_file_bytes: int = 131072
    repo_max_total_bytes: int = 2097152
    repo_max_repo_size_kb: int = 102400
    repo_max_concurrency: int = 4
    repo_hash_cache_ttl: float = 86400.0
    repo_max_vt_hash_lookups: int = 8
    n8n_repo_webhook_url: str | None = None
    deps_intel_enabled: bool = True
    deps_max_graph_depth: int = 20
    deps_max_nodes: int = 10000
    deps_max_manifests: int = 40
    deps_max_registry_requests: int = 25
    deps_registry_timeout: float = 8.0
    deps_registry_max_bytes: int = 524288
    deps_registry_cache_ttl: float = 21600.0
    deps_registry_max_concurrency: int = 4
    deps_registry_quota_limit: int | None = None
    deps_max_cve_products: int = 20
    deps_secret_hmac_key: str | None = None
    n8n_deps_webhook_url: str | None = None
    investigation_enabled: bool = True
    investigation_max_graph_depth: int = 5
    investigation_max_graph_nodes: int = 500
    investigation_max_graph_edges: int = 1500
    n8n_investigation_webhook_url: str | None = None
    monitoring_enabled: bool = True
    monitoring_workers: int = 3
    monitoring_max_assets_per_tenant: int = 100
    monitoring_max_jobs_per_tenant: int = 5
    monitoring_max_execution_seconds: int = 300
    monitoring_default_interval_hours: int = 24
    monitoring_max_provider_requests: int = 25
    monitoring_alert_cooldown_minutes: int = 60
    monitoring_max_retries: int = 3
    monitoring_data_retention_days: int = 90
    n8n_monitoring_webhook_url: str | None = None
    n8n_monitoring_webhook_secret: str | None = None

    @classmethod
    def from_env(cls, *, require_telegram_token: bool = True) -> "Settings":
        load_dotenv()

        raw_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        if require_telegram_token and not raw_token:
            raise ValueError("TELEGRAM_BOT_TOKEN is not configured.")
        token = raw_token or None

        request_limit = _parse_positive_int("MAX_REQUESTS_PER_MINUTE", "5")
        timeout = _parse_float("VIRUSTOTAL_TIMEOUT_SECONDS", "20")

        api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip() or None
        project_root = Path(__file__).resolve().parents[1]
        raw_database_path = os.getenv("DATABASE_PATH", "").strip()
        database_path = (
            Path(raw_database_path).expanduser()
            if raw_database_path
            else Path("data") / "delta.sqlite3"
        )
        if not database_path.is_absolute():
            database_path = project_root / database_path

        database_url = os.getenv("DATABASE_URL", "").strip() or None
        if database_url and not database_url.lower().startswith(
            ("postgresql://", "postgres://")
        ):
            raise ValueError(
                "DATABASE_URL must use a postgresql:// or postgres:// scheme."
            )
        db_pool_min_size = _parse_positive_int("DB_POOL_MIN_SIZE", "1")
        db_pool_max_size = _parse_positive_int("DB_POOL_MAX_SIZE", "5")
        if db_pool_max_size < db_pool_min_size:
            raise ValueError("DB_POOL_MAX_SIZE must be >= DB_POOL_MIN_SIZE.")

        n8n_webhook_url = os.getenv("N8N_WEBHOOK_URL", "").strip() or None
        n8n_webhook_secret = os.getenv("N8N_WEBHOOK_SECRET", "").strip() or None
        n8n_provider_webhook_url = (
            os.getenv("N8N_PROVIDER_WEBHOOK_URL", "").strip() or None
        )
        n8n_security_webhook_url = (
            os.getenv("N8N_SECURITY_WEBHOOK_URL", "").strip() or None
        )

        quota_limit = _parse_optional_positive_int("VIRUSTOTAL_QUOTA_LIMIT")
        quota_window = _parse_float("VIRUSTOTAL_QUOTA_WINDOW_SECONDS", "60")
        quota_warning_ratio = _parse_ratio(
            "VIRUSTOTAL_QUOTA_WARNING_RATIO", "0.8"
        )
        cache_ttl = _parse_float(
            "VIRUSTOTAL_CACHE_TTL_SECONDS", "3600", allow_zero=True
        )
        max_concurrency = _parse_positive_int("VIRUSTOTAL_MAX_CONCURRENCY", "3")
        max_retries = _parse_nonnegative_int("VIRUSTOTAL_MAX_RETRIES", "2")
        retry_base_delay = _parse_float(
            "VIRUSTOTAL_RETRY_BASE_DELAY_SECONDS", "1"
        )
        retry_max_delay = _parse_float(
            "VIRUSTOTAL_RETRY_MAX_DELAY_SECONDS", "10"
        )
        if retry_max_delay < retry_base_delay:
            raise ValueError(
                "VIRUSTOTAL_RETRY_MAX_DELAY_SECONDS must be greater than or "
                "equal to VIRUSTOTAL_RETRY_BASE_DELAY_SECONDS."
            )

        delta_api_keys = _parse_csv("DELTA_API_KEYS")
        delta_gateway_api_keys = _parse_csv("DELTA_GATEWAY_API_KEYS")
        api_request_timeout = _parse_float(
            "API_REQUEST_TIMEOUT_SECONDS", "30"
        )
        api_max_request_bytes = _parse_positive_int(
            "API_MAX_REQUEST_BYTES", "16384"
        )
        api_cors_origins = _parse_csv("API_CORS_ORIGINS")
        api_host = os.getenv("API_HOST", "127.0.0.1").strip() or "127.0.0.1"
        cloud_port = os.getenv("PORT", "").strip() or "8000"
        api_port = _parse_positive_int("API_PORT", cloud_port)
        if api_port > 65535:
            raise ValueError("API_PORT must be between 1 and 65535.")

        raw_reports_dir = os.getenv("REPORTS_DIR", "").strip()
        reports_dir = (
            Path(raw_reports_dir).expanduser()
            if raw_reports_dir
            else Path("reports")
        )
        if not reports_dir.is_absolute():
            reports_dir = project_root / reports_dir
        report_retention_hours = _parse_float(
            "REPORT_RETENTION_HOURS", "24"
        )
        report_max_export_records = _parse_positive_int(
            "REPORT_MAX_EXPORT_RECORDS", "500"
        )

        domain_intel_enabled = _parse_bool("DOMAIN_INTEL_ENABLED", True)
        domain_intel_allow_active_tls = _parse_bool(
            "DOMAIN_INTEL_ALLOW_ACTIVE_TLS", False
        )
        dns_lookup_timeout = _parse_float("DNS_LOOKUP_TIMEOUT", "5")
        dns_resolver_url = (
            os.getenv(
                "DNS_RESOLVER_URL", "https://cloudflare-dns.com/dns-query"
            ).strip()
            or "https://cloudflare-dns.com/dns-query"
        )
        rdap_timeout = _parse_float("RDAP_TIMEOUT", "8")
        rdap_base_url = (
            os.getenv("RDAP_BASE_URL", "https://rdap.org").strip()
            or "https://rdap.org"
        )
        ip_intel_timeout = _parse_float("IP_INTEL_TIMEOUT", "6")
        ip_intel_api_url = (
            os.getenv("IP_INTEL_API_URL", "https://rdap.org/ip").strip()
            or "https://rdap.org/ip"
        )
        ip_intel_api_key = os.getenv("IP_INTEL_API_KEY", "").strip() or None
        tls_analysis_timeout = _parse_float("TLS_ANALYSIS_TIMEOUT", "5")
        domain_intel_cache_ttl = _parse_float(
            "DOMAIN_INTEL_CACHE_TTL", "1800", allow_zero=True
        )
        max_dns_records = _parse_positive_int("MAX_DNS_RECORDS", "20")
        max_resolved_ips = _parse_positive_int("MAX_RESOLVED_IPS", "8")
        domain_intel_max_concurrency = _parse_positive_int(
            "DOMAIN_INTEL_MAX_CONCURRENCY", "4"
        )
        n8n_domain_intel_webhook_url = (
            os.getenv("N8N_DOMAIN_INTEL_WEBHOOK_URL", "").strip() or None
        )
        discovery_enabled = _parse_bool("DISCOVERY_ENABLED", True)
        discovery_cache_ttl = _parse_float(
            "DISCOVERY_CACHE_TTL", "1800", allow_zero=True
        )
        discovery_ct_url = (
            os.getenv("DISCOVERY_CT_URL", "https://crt.sh").strip()
            or "https://crt.sh"
        )
        discovery_passive_dns_url = (
            os.getenv("DISCOVERY_PASSIVE_DNS_URL", "").strip() or None
        )
        discovery_passive_dns_api_key = (
            os.getenv("DISCOVERY_PASSIVE_DNS_API_KEY", "").strip() or None
        )
        discovery_http_timeout = _parse_float("DISCOVERY_HTTP_TIMEOUT", "6")
        discovery_max_subdomains = _parse_positive_int(
            "DISCOVERY_MAX_SUBDOMAINS", "50"
        )
        discovery_max_crawl_pages = _parse_nonnegative_int(
            "DISCOVERY_MAX_CRAWL_PAGES", "12"
        )
        discovery_max_crawl_depth = _parse_nonnegative_int(
            "DISCOVERY_MAX_CRAWL_DEPTH", "2"
        )
        discovery_max_js_files = _parse_nonnegative_int(
            "DISCOVERY_MAX_JS_FILES", "10"
        )
        discovery_max_response_bytes = _parse_positive_int(
            "DISCOVERY_MAX_RESPONSE_BYTES", "524288"
        )
        discovery_max_concurrency = _parse_positive_int(
            "DISCOVERY_MAX_CONCURRENCY", "3"
        )
        discovery_crawl_delay_seconds = _parse_float(
            "DISCOVERY_CRAWL_DELAY_SECONDS", "0.05", allow_zero=True
        )
        n8n_discovery_webhook_url = (
            os.getenv("N8N_DISCOVERY_WEBHOOK_URL", "").strip() or None
        )
        vuln_intel_enabled = _parse_bool("VULN_INTEL_ENABLED", True)
        nvd_api_url = (
            os.getenv(
                "NVD_API_URL",
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
            ).strip()
            or "https://services.nvd.nist.gov/rest/json/cves/2.0"
        )
        nvd_api_key = os.getenv("NVD_API_KEY", "").strip() or None
        nvd_cache_ttl = _parse_float("NVD_CACHE_TTL", "3600", allow_zero=True)
        cisa_kev_url = (
            os.getenv(
                "CISA_KEV_URL",
                "https://www.cisa.gov/sites/default/files/feeds/json/known_exploited_vulnerabilities.json",
            ).strip()
            or "https://www.cisa.gov/sites/default/files/feeds/json/known_exploited_vulnerabilities.json"
        )
        cisa_kev_cache_ttl = _parse_float(
            "CISA_KEV_CACHE_TTL", "43200", allow_zero=True
        )
        vuln_kev_max_response_bytes = _parse_positive_int(
            "VULN_KEV_MAX_RESPONSE_BYTES", "4194304"
        )
        epss_api_url = (
            os.getenv(
                "EPSS_API_URL", "https://api.first.org/data/v1/epss"
            ).strip()
            or "https://api.first.org/data/v1/epss"
        )
        epss_cache_ttl = _parse_float("EPSS_CACHE_TTL", "21600", allow_zero=True)
        cve_org_api_url = (
            os.getenv(
                "CVE_ORG_API_URL", "https://cveawg.mitre.org/api/cve"
            ).strip()
            or "https://cveawg.mitre.org/api/cve"
        )
        cve_org_cache_ttl = _parse_float(
            "CVE_ORG_CACHE_TTL", "3600", allow_zero=True
        )
        vuln_http_timeout = _parse_float("VULN_HTTP_TIMEOUT", "8")
        vuln_max_concurrency = _parse_positive_int("VULN_MAX_CONCURRENCY", "3")
        vuln_max_results = _parse_positive_int("VULN_MAX_RESULTS", "20")
        n8n_vuln_webhook_url = (
            os.getenv("N8N_VULN_WEBHOOK_URL", "").strip() or None
        )
        repo_scanner_enabled = _parse_bool("REPO_SCANNER_ENABLED", True)
        github_api_url = (
            os.getenv("GITHUB_API_URL", "https://api.github.com").strip()
            or "https://api.github.com"
        )
        github_token = os.getenv("GITHUB_TOKEN", "").strip() or None
        repo_http_timeout = _parse_float("REPO_HTTP_TIMEOUT", "10")
        repo_max_files = _parse_positive_int("REPO_MAX_FILES", "40")
        repo_max_file_bytes = _parse_positive_int("REPO_MAX_FILE_BYTES", "131072")
        repo_max_total_bytes = _parse_positive_int("REPO_MAX_TOTAL_BYTES", "2097152")
        repo_max_repo_size_kb = _parse_positive_int("REPO_MAX_REPO_SIZE_KB", "102400")
        repo_max_concurrency = _parse_positive_int("REPO_MAX_CONCURRENCY", "4")
        repo_hash_cache_ttl = _parse_float(
            "REPO_HASH_CACHE_TTL", "86400", allow_zero=True
        )
        repo_max_vt_hash_lookups = _parse_nonnegative_int(
            "REPO_MAX_VT_HASH_LOOKUPS", "8"
        )
        n8n_repo_webhook_url = (
            os.getenv("N8N_REPO_WEBHOOK_URL", "").strip() or None
        )
        deps_intel_enabled = _parse_bool("DEPS_INTEL_ENABLED", True)
        deps_max_graph_depth = _parse_positive_int("DEPS_MAX_GRAPH_DEPTH", "20")
        deps_max_nodes = _parse_positive_int("DEPS_MAX_NODES", "10000")
        deps_max_manifests = _parse_positive_int("DEPS_MAX_MANIFESTS", "40")
        deps_max_registry_requests = _parse_nonnegative_int(
            "DEPS_MAX_REGISTRY_REQUESTS", "25"
        )
        deps_registry_timeout = _parse_float("DEPS_REGISTRY_TIMEOUT", "8")
        deps_registry_max_bytes = _parse_positive_int(
            "DEPS_REGISTRY_MAX_BYTES", "524288"
        )
        deps_registry_cache_ttl = _parse_float(
            "DEPS_REGISTRY_CACHE_TTL", "21600", allow_zero=True
        )
        deps_registry_max_concurrency = _parse_positive_int(
            "DEPS_REGISTRY_MAX_CONCURRENCY", "4"
        )
        deps_registry_quota_limit = _parse_optional_positive_int(
            "DEPS_REGISTRY_QUOTA_LIMIT"
        )
        deps_max_cve_products = _parse_positive_int("DEPS_MAX_CVE_PRODUCTS", "20")
        deps_secret_hmac_key = (
            os.getenv("DEPS_SECRET_HMAC_KEY", "").strip() or None
        )
        n8n_deps_webhook_url = (
            os.getenv("N8N_DEPS_WEBHOOK_URL", "").strip() or None
        )
        investigation_enabled = _parse_bool("INVESTIGATION_ENABLED", True)
        investigation_max_graph_depth = _parse_positive_int(
            "INVESTIGATION_MAX_GRAPH_DEPTH", "5"
        )
        investigation_max_graph_nodes = _parse_positive_int(
            "INVESTIGATION_MAX_GRAPH_NODES", "500"
        )
        investigation_max_graph_edges = _parse_positive_int(
            "INVESTIGATION_MAX_GRAPH_EDGES", "1500"
        )
        n8n_investigation_webhook_url = (
            os.getenv("N8N_INVESTIGATION_WEBHOOK_URL", "").strip() or None
        )
        monitoring_enabled = _parse_bool("MONITORING_ENABLED", True)
        monitoring_workers = min(16, _parse_positive_int("MONITORING_WORKERS", "3"))
        monitoring_max_assets_per_tenant = _parse_positive_int(
            "MONITORING_MAX_ASSETS_PER_TENANT", "100"
        )
        monitoring_max_jobs_per_tenant = _parse_positive_int(
            "MONITORING_MAX_JOBS_PER_TENANT", "5"
        )
        monitoring_max_execution_seconds = min(
            3600, _parse_positive_int("MONITORING_MAX_EXECUTION_SECONDS", "300")
        )
        monitoring_default_interval_hours = min(
            720, _parse_positive_int("MONITORING_DEFAULT_INTERVAL_HOURS", "24")
        )
        monitoring_max_provider_requests = min(
            200, _parse_positive_int("MONITORING_MAX_PROVIDER_REQUESTS", "25")
        )
        monitoring_alert_cooldown_minutes = _parse_positive_int(
            "MONITORING_ALERT_COOLDOWN_MINUTES", "60"
        )
        monitoring_max_retries = min(
            10, _parse_nonnegative_int("MONITORING_MAX_RETRIES", "3")
        )
        monitoring_data_retention_days = _parse_positive_int(
            "MONITORING_DATA_RETENTION_DAYS", "90"
        )
        n8n_monitoring_webhook_url = (
            os.getenv("N8N_MONITORING_WEBHOOK_URL", "").strip() or None
        )
        n8n_monitoring_webhook_secret = (
            os.getenv("N8N_MONITORING_WEBHOOK_SECRET", "").strip() or None
        )

        return cls(
            telegram_bot_token=token,
            max_requests_per_minute=request_limit,
            virustotal_api_key=api_key,
            virustotal_timeout_seconds=timeout,
            database_path=database_path,
            database_url=database_url,
            db_pool_min_size=db_pool_min_size,
            db_pool_max_size=db_pool_max_size,
            n8n_webhook_url=n8n_webhook_url,
            n8n_webhook_secret=n8n_webhook_secret,
            n8n_provider_webhook_url=n8n_provider_webhook_url,
            n8n_security_webhook_url=n8n_security_webhook_url,
            virustotal_quota_limit=quota_limit,
            virustotal_quota_window_seconds=quota_window,
            virustotal_quota_warning_ratio=quota_warning_ratio,
            virustotal_cache_ttl_seconds=cache_ttl,
            virustotal_max_concurrency=max_concurrency,
            virustotal_max_retries=max_retries,
            virustotal_retry_base_delay_seconds=retry_base_delay,
            virustotal_retry_max_delay_seconds=retry_max_delay,
            delta_api_keys=delta_api_keys,
            delta_gateway_api_keys=delta_gateway_api_keys,
            api_request_timeout_seconds=api_request_timeout,
            api_max_request_bytes=api_max_request_bytes,
            api_cors_origins=api_cors_origins,
            api_host=api_host,
            api_port=api_port,
            reports_dir=reports_dir,
            report_retention_hours=report_retention_hours,
            report_max_export_records=report_max_export_records,
            domain_intel_enabled=domain_intel_enabled,
            domain_intel_allow_active_tls=domain_intel_allow_active_tls,
            dns_lookup_timeout=dns_lookup_timeout,
            dns_resolver_url=dns_resolver_url,
            rdap_timeout=rdap_timeout,
            rdap_base_url=rdap_base_url,
            ip_intel_timeout=ip_intel_timeout,
            ip_intel_api_url=ip_intel_api_url,
            ip_intel_api_key=ip_intel_api_key,
            tls_analysis_timeout=tls_analysis_timeout,
            domain_intel_cache_ttl=domain_intel_cache_ttl,
            max_dns_records=max_dns_records,
            max_resolved_ips=max_resolved_ips,
            domain_intel_max_concurrency=domain_intel_max_concurrency,
            n8n_domain_intel_webhook_url=n8n_domain_intel_webhook_url,
            discovery_enabled=discovery_enabled,
            discovery_cache_ttl=discovery_cache_ttl,
            discovery_ct_url=discovery_ct_url,
            discovery_passive_dns_url=discovery_passive_dns_url,
            discovery_passive_dns_api_key=discovery_passive_dns_api_key,
            discovery_http_timeout=discovery_http_timeout,
            discovery_max_subdomains=discovery_max_subdomains,
            discovery_max_crawl_pages=discovery_max_crawl_pages,
            discovery_max_crawl_depth=discovery_max_crawl_depth,
            discovery_max_js_files=discovery_max_js_files,
            discovery_max_response_bytes=discovery_max_response_bytes,
            discovery_max_concurrency=discovery_max_concurrency,
            discovery_crawl_delay_seconds=discovery_crawl_delay_seconds,
            n8n_discovery_webhook_url=n8n_discovery_webhook_url,
            vuln_intel_enabled=vuln_intel_enabled,
            nvd_api_url=nvd_api_url,
            nvd_api_key=nvd_api_key,
            nvd_cache_ttl=nvd_cache_ttl,
            cisa_kev_url=cisa_kev_url,
            cisa_kev_cache_ttl=cisa_kev_cache_ttl,
            vuln_kev_max_response_bytes=vuln_kev_max_response_bytes,
            epss_api_url=epss_api_url,
            epss_cache_ttl=epss_cache_ttl,
            cve_org_api_url=cve_org_api_url,
            cve_org_cache_ttl=cve_org_cache_ttl,
            vuln_http_timeout=vuln_http_timeout,
            vuln_max_concurrency=vuln_max_concurrency,
            vuln_max_results=vuln_max_results,
            n8n_vuln_webhook_url=n8n_vuln_webhook_url,
            repo_scanner_enabled=repo_scanner_enabled,
            github_api_url=github_api_url,
            github_token=github_token,
            repo_http_timeout=repo_http_timeout,
            repo_max_files=repo_max_files,
            repo_max_file_bytes=repo_max_file_bytes,
            repo_max_total_bytes=repo_max_total_bytes,
            repo_max_repo_size_kb=repo_max_repo_size_kb,
            repo_max_concurrency=repo_max_concurrency,
            repo_hash_cache_ttl=repo_hash_cache_ttl,
            repo_max_vt_hash_lookups=repo_max_vt_hash_lookups,
            n8n_repo_webhook_url=n8n_repo_webhook_url,
            deps_intel_enabled=deps_intel_enabled,
            deps_max_graph_depth=deps_max_graph_depth,
            deps_max_nodes=deps_max_nodes,
            deps_max_manifests=deps_max_manifests,
            deps_max_registry_requests=deps_max_registry_requests,
            deps_registry_timeout=deps_registry_timeout,
            deps_registry_max_bytes=deps_registry_max_bytes,
            deps_registry_cache_ttl=deps_registry_cache_ttl,
            deps_registry_max_concurrency=deps_registry_max_concurrency,
            deps_registry_quota_limit=deps_registry_quota_limit,
            deps_max_cve_products=deps_max_cve_products,
            deps_secret_hmac_key=deps_secret_hmac_key,
            n8n_deps_webhook_url=n8n_deps_webhook_url,
            investigation_enabled=investigation_enabled,
            investigation_max_graph_depth=investigation_max_graph_depth,
            investigation_max_graph_nodes=investigation_max_graph_nodes,
            investigation_max_graph_edges=investigation_max_graph_edges,
            n8n_investigation_webhook_url=n8n_investigation_webhook_url,
            monitoring_enabled=monitoring_enabled,
            monitoring_workers=monitoring_workers,
            monitoring_max_assets_per_tenant=monitoring_max_assets_per_tenant,
            monitoring_max_jobs_per_tenant=monitoring_max_jobs_per_tenant,
            monitoring_max_execution_seconds=monitoring_max_execution_seconds,
            monitoring_default_interval_hours=monitoring_default_interval_hours,
            monitoring_max_provider_requests=monitoring_max_provider_requests,
            monitoring_alert_cooldown_minutes=monitoring_alert_cooldown_minutes,
            monitoring_max_retries=monitoring_max_retries,
            monitoring_data_retention_days=monitoring_data_retention_days,
            n8n_monitoring_webhook_url=n8n_monitoring_webhook_url,
            n8n_monitoring_webhook_secret=n8n_monitoring_webhook_secret,
        )
