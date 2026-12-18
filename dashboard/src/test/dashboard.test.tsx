import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import App from "../App";

describe("DELTA SOC Dashboard", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it("rejects invalid API key and never persists secrets in storage", async () => {
    vi.spyOn(window, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Invalid or missing API key." }), {
        status: 401,
        headers: { "Content-Type": "application/json" },
      })
    );

    render(<App />);
    const input = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(input, { target: { value: "bad-key" } });
    fireEvent.submit(input.closest("form")!);

    expect(
      await screen.findByText("Invalid or missing API key.")
    ).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("authenticates in memory, loads overview, handles 401 session expiry, and surfaces scan errors", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: {
        enabled: true,
        ttl_seconds: 3600,
        status: "available",
        active_entries: 1,
        hits: 2,
        misses: 1,
      },
      providers: [
        {
          provider_name: "VirusTotal",
          configured: true,
          available: true,
          operational_state: "configured_unverified",
          used: 1,
          limit: 4,
          remaining: 3,
          retry_after_seconds: null,
          last_success_at: null,
          last_error_at: null,
          last_error_status: null,
          last_error_message: null,
          error_count: 0,
          rate_limit_count: 0,
        },
      ],
      timestamp: "2026-12-17T10:00:00+00:00",
    };

    const overviewPayload = {
      total_scans: 2,
      safe_count: 1,
      suspicious_count: 0,
      malicious_count: 1,
      critical_and_high_count: 1,
      unknown_count: 0,
      risk_distribution: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 1, UNKNOWN: 0 },
      daily_trends: [
        { date: "2026-12-17", total: 2, safe: 1, suspicious: 0, malicious: 1, unknown: 0 },
      ],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-17T10:00:00+00:00",
    };

    const fetchMock = vi
      .spyOn(window, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify(statusPayload), { status: 200 })
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(overviewPayload), { status: 200 })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ detail: "Rate limit exceeded. Retry later." }),
          { status: 429, headers: { "Retry-After": "12" } }
        )
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ detail: "Invalid or missing API key." }), {
          status: 401,
        })
      );

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    expect(await screen.findByText("Total Scans")).toBeInTheDocument();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);

    // Switch to Scan Console and verify 429 error handling
    fireEvent.click(screen.getByRole("button", { name: "Scan Console" }));
    const targetInput = screen.getByLabelText("Target to scan");
    fireEvent.change(targetInput, { target: { value: "example.com" } });
    fireEvent.submit(targetInput.closest("form")!);

    expect(
      await screen.findByText(/Rate limit exceeded.*12 second/i)
    ).toBeInTheDocument();

    // Next 401 clears in-memory session back to LoginPage
    fireEvent.submit(targetInput.closest("form")!);
    await waitFor(() => {
      expect(screen.getByText("DELTA Analyst Console")).toBeInTheDocument();
    });
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it("renders Domain & IP Intel view and displays intelligence report", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: {
        enabled: true,
        ttl_seconds: 3600,
        status: "available",
        active_entries: 0,
        hits: 0,
        misses: 0,
      },
      providers: [],
      timestamp: "2026-12-17T10:00:00+00:00",
    };
    const overviewPayload = {
      total_scans: 0,
      safe_count: 0,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: {},
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-17T10:00:00+00:00",
    };
    const intelReport = {
      scan_id: "33333333-3333-4333-8333-333333333333",
      submitted_target: "example.com",
      normalized_target: "example.com",
      target_type: "domain",
      resolved_ips: ["93.184.216.34"],
      dns: {
        status: "SUCCESS",
        records: [{ record_type: "A", name: "example.com", value: "93.184.216.34", ttl: 300, priority: null }],
        resolved_ipv4: ["93.184.216.34"],
        resolved_ipv6: [],
        record_statuses: { A: "SUCCESS" },
        source: "DNS-over-HTTPS",
        retrieved_at: "2026-12-17T10:00:00+00:00",
        error_message: null,
      },
      ip_intelligence: [
        {
          ip_address: "93.184.216.34",
          ip_version: 4,
          ip_type: "public",
          asn: "AS15133",
          as_org: "Edgecast Inc.",
          network_prefix: "93.184.216.0/24",
          isp_org: "Edgecast Inc.",
          country: "US",
          region: "California",
          latitude: null,
          longitude: null,
          reverse_dns: [],
          status: "SUCCESS",
          source: "https://rdap.org/ip/93.184.216.34",
          retrieved_at: "2026-12-17T10:00:00+00:00",
          location_disclaimer: "Approximate registry metadata.",
          error_message: null,
        },
      ],
      rdap: {
        status: "SUCCESS",
        domain: "example.com",
        registrar: "Example Registrar LLC",
        registration_date: "2010-01-01T00:00:00+00:00",
        updated_date: null,
        expiration_date: "2028-01-01T00:00:00+00:00",
        domain_status: [],
        nameservers: ["ns1.example.com"],
        registrant: null,
        privacy_protected: true,
        rdap_source: "https://rdap.org/domain/example.com",
        retrieved_at: "2026-12-17T10:00:00+00:00",
        error_message: null,
      },
      tls: {
        status: "NOT_AUTHORIZED",
        authorized: false,
        verified: null,
        host: "example.com",
        connected_ip: null,
        port: 443,
        subject: null,
        issuer: null,
        san_names: [],
        valid_from: null,
        valid_until: null,
        expired: null,
        nearing_expiration: null,
        hostname_mismatch: null,
        chain_valid: null,
        fingerprint_sha256: null,
        tls_version: null,
        source: "TLS-Inspector",
        retrieved_at: "2026-12-17T10:00:00+00:00",
        error_message: "Active TLS probing skipped.",
      },
      correlations: [],
      correlation_disclaimer: "Shared infrastructure does not prove common ownership.",
      threat_intelligence: [],
      risk_score: 10,
      risk_category: "LOW",
      confidence: "MEDIUM",
      findings: {
        confirmed_malicious: [],
        suspicious: [],
        potential_issues: [],
        informational: ["Resolved IP: 93.184.216.34"],
        unavailable: [],
      },
      risk_explanation: "Zero detections do not prove safety.",
      evidence_and_sources: ["DNS-over-HTTPS"],
      missing_or_unavailable: [],
      recommended_actions: [],
      scan_timestamp: "2026-12-17T10:00:00+00:00",
      from_cache: { dns: false },
      limitations: "Point-in-time intelligence.",
    };

    vi.spyOn(window, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(statusPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(overviewPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(intelReport), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ report: intelReport, historical_scans: [] }), { status: 200 }));

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Domain & IP Intel" }));
    const intelInput = screen.getByLabelText("Intelligence target");
    fireEvent.change(intelInput, { target: { value: "example.com" } });
    fireEvent.submit(intelInput.closest("form")!);

    expect(await screen.findByText("Example Registrar LLC")).toBeInTheDocument();
    expect(screen.getByText(/AS15133/)).toBeInTheDocument();
  });

  it("renders M9 Discovery view, submits scan, and filters discovered assets", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: {
        enabled: true,
        ttl_seconds: 3600,
        status: "available",
        active_entries: 0,
        hits: 0,
        misses: 0,
      },
      providers: [],
      timestamp: "2026-12-17T10:00:00+00:00",
    };
    const overviewPayload = {
      total_scans: 0,
      safe_count: 0,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: {},
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-17T10:00:00+00:00",
    };
    const discoveryList = {
      items: [],
      total: 0,
      limit: 8,
      offset: 0,
      has_more: false,
    };
    const discoveryReport = {
      discovery_id: "44444444-4444-4444-8444-444444444444",
      submitted_target: "example.com",
      root_domain: "example.com",
      discovery_status: "completed",
      authorized_subdomains: [],
      subdomains: [
        {
          hostname: "api.example.com",
          root_domain: "example.com",
          sources: ["crt.sh", "passive_dns"],
          first_seen: "2026-12-01T00:00:00+00:00",
          last_seen: "2026-12-17T00:00:00+00:00",
          confidence: "HIGH",
          source_reliability: 0.8,
          resolved_ipv4: ["93.184.216.34"],
          resolved_ipv6: [],
          tls_correlated: true,
          evidence: "Certificate Transparency log entry",
        },
      ],
      public_urls: [],
      api_endpoints: [
        {
          asset_type: "api_endpoint",
          value: "https://example.com/api/v1/scans",
          hostname: "example.com",
          related_ip: "93.184.216.34",
          discovery_source: "js_static_analysis",
          discovered_at: "2026-12-17T10:00:00+00:00",
          confidence: "MEDIUM",
          http_status: null,
          evidence: "API route literal in app.js",
          query_params: [],
        },
      ],
      javascript_endpoints: [],
      sitemap_entries: [],
      interesting_paths: [],
      correlations: [],
      provider_statuses: [
        {
          provider_name: "CertificateTransparency",
          status: "SUCCESS",
          item_count: 1,
          cached: false,
          error_message: null,
        },
      ],
      findings: ["Discovered 1 normalized in-scope hostname(s)."],
      subdomain_count: 1,
      url_count: 0,
      endpoint_count: 1,
      from_cache: { "crt.sh": false },
      started_at: "2026-12-17T10:00:00+00:00",
      completed_at: "2026-12-17T10:00:02+00:00",
      limitations: "Passive/bounded discovery only.",
    };

    vi.spyOn(window, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(statusPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(overviewPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(discoveryList), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(discoveryReport), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(discoveryList), { status: 200 }));

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Discovery" }));
    const domainInput = screen.getByLabelText("Discovery domain");
    fireEvent.change(domainInput, { target: { value: "example.com" } });
    fireEvent.submit(domainInput.closest("form")!);

    expect(await screen.findByText("api.example.com")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Endpoint Explorer/ }));
    expect(
      await screen.findByText("https://example.com/api/v1/scans")
    ).toBeInTheDocument();
  });

  it("renders M10 Vulnerability Intelligence lookup and asset assessment", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: {
        enabled: true,
        ttl_seconds: 3600,
        status: "available",
        active_entries: 0,
        hits: 0,
        misses: 0,
      },
      providers: [],
      timestamp: "2026-12-17T10:00:00+00:00",
    };

    const overviewPayload = {
      total_scans: 1,
      safe_count: 1,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: {},
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-17T10:00:00+00:00",
    };

    const assessList = {
      items: [],
      total: 0,
      limit: 8,
      offset: 0,
      has_more: false,
    };

    const cveResponse = {
      cve_id: "CVE-2024-7347",
      found: true,
      cve: {
        cve_id: "CVE-2024-7347",
        description: "Worker crash in NGINX before 1.25.4.",
        affected_vendors: ["f5"],
        affected_products: ["nginx"],
        affected_ranges: [],
        cvss: {
          version: "3.1",
          score: 7.5,
          severity: "HIGH",
          vector_string: null,
          attack_vector: "NETWORK",
          attack_complexity: "LOW",
          privileges_required: "NONE",
          user_interaction: "NONE",
          source: "NVD",
        },
        epss: {
          epss_score: 0.6123,
          percentile: 0.9712,
          date: "2026-12-16",
          source: "FIRST-EPSS",
        },
        kev: {
          listed: true,
          vendor_project: "F5",
          product: "NGINX",
          date_added: "2024-09-01",
          due_date: "2024-09-22",
          required_action: "Upgrade NGINX.",
          known_ransomware: "Unknown",
          notes: null,
          source: "CISA-KEV",
        },
        cwes: ["CWE-476"],
        references: ["https://nginx.org/en/security_advisories.html"],
        remediation: "Upgrade NGINX.",
        published_at: "2024-08-14T16:00:00+00:00",
        last_modified_at: "2024-08-20T12:00:00+00:00",
        sources: ["NVD", "CISA-KEV", "FIRST-EPSS"],
        retrieved_at: "2026-12-17T10:00:00+00:00",
      },
      provider_statuses: [
        {
          provider_name: "NVD",
          status: "found",
          cached: false,
          retrieved_at: "2026-12-17T10:00:00+00:00",
          error_message: null,
        },
      ],
    };

    const assessmentReport = {
      assessment_id: "55555555-5555-4555-8555-555555555555",
      target: "example.com",
      assessment_status: "completed",
      software_observations: [
        {
          asset_identifier: "example.com",
          vendor: "f5",
          product: "nginx",
          version: "1.25.2",
          evidence_source: "analyst_api",
          evidence_detail: "Submitted in request",
          asset_importance: "medium",
        },
      ],
      findings: [
        {
          cve: cveResponse.cve,
          asset_identifier: "example.com",
          software: {
            asset_identifier: "example.com",
            vendor: "f5",
            product: "nginx",
            version: "1.25.2",
            evidence_source: "analyst_api",
            evidence_detail: "Submitted in request",
            asset_importance: "medium",
          },
          match_confidence: "confirmed_version_match",
          match_reason: "Detected version 1.25.2 falls within affected range.",
          priority: {
            cvss_component: 30.0,
            epss_component: 15.31,
            kev_component: 20.0,
            asset_importance_component: 5.0,
            delta_context_component: 0.0,
            confidence_multiplier: 1.0,
            raw_total: 70.31,
            delta_priority_score: 70,
            delta_priority_level: "HIGH",
            explanation: "CVSS=30.0/40 | EPSS=15.3/25 | KEV=20.0/20",
          },
        },
      ],
      severity_distribution: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, NONE: 0, UNKNOWN: 0 },
      priority_distribution: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
      kev_match_count: 1,
      highest_priority_score: 70,
      provider_statuses: cveResponse.provider_statuses,
      recommendations: ["Prioritize KEV finding."],
      started_at: "2026-12-17T10:00:00+00:00",
      completed_at: "2026-12-17T10:00:02+00:00",
      limitations: "Passive intelligence only.",
    };

    vi.spyOn(window, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(statusPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(overviewPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(assessList), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(cveResponse), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(assessmentReport), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(assessList), { status: 200 }));

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Vulnerabilities" }));

    const cveInput = screen.getByLabelText("CVE identifier");
    fireEvent.change(cveInput, { target: { value: "CVE-2024-7347" } });
    fireEvent.submit(cveInput.closest("form")!);
    expect(await screen.findByText("LISTED")).toBeInTheDocument();

    const targetInput = screen.getByLabelText("Target asset for vulnerability assessment");
    fireEvent.change(targetInput, { target: { value: "example.com" } });
    fireEvent.submit(targetInput.closest("form")!);

    expect(await screen.findByText("confirmed_version_match")).toBeInTheDocument();
    expect(screen.getAllByText("70/100").length).toBeGreaterThanOrEqual(1);
  });

  it("renders M11 GitHub Repository Security Scanner and masked secrets", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: {
        enabled: true,
        ttl_seconds: 3600,
        status: "available",
        active_entries: 0,
        hits: 0,
        misses: 0,
      },
      providers: [],
      timestamp: "2026-12-17T10:00:00+00:00",
    };

    const overviewPayload = {
      total_scans: 1,
      safe_count: 1,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: {},
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-17T10:00:00+00:00",
    };

    const repoList = {
      items: [],
      total: 0,
      limit: 8,
      offset: 0,
      has_more: false,
    };

    const repoReport = {
      scan_id: "66666666-6666-4666-8666-666666666666",
      submitted_target: "acme/demo",
      owner: "acme",
      repo_name: "demo",
      full_name: "acme/demo",
      canonical_url: "https://github.com/acme/demo",
      scan_status: "completed",
      metadata: {
        full_name: "acme/demo",
        owner: "acme",
        name: "demo",
        description: "Demo repo",
        visibility: "public",
        default_branch: "main",
        created_at: "2024-01-01T00:00:00+00:00",
        updated_at: "2026-12-17T10:00:00+00:00",
        pushed_at: "2026-12-17T10:00:00+00:00",
        primary_language: "Python",
        topics: ["security"],
        stars_count: 12,
        forks_count: 2,
        license_name: "MIT",
        size_kb: 45,
        file_count: 3,
        archived: false,
        html_url: "https://github.com/acme/demo",
        source: "GitHub-API",
        retrieved_at: "2026-12-17T10:00:00+00:00",
      },
      risk_summary: {
        risk_score: 75,
        risk_category: "HIGH",
        confidence: "HIGH",
        severity_distribution: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
        finding_score_component: 55,
        secret_score_component: 20,
        reputation_score_component: 0,
        contributing_factors: ["Workflow & masked secret detected."],
        explanation: "Score=75/100 (HIGH)",
      },
      files_inspected: [
        {
          file_path: ".github/workflows/ci.yml",
          language: "github_workflow",
          file_size: 150,
          sha256: "a".repeat(64),
          analyzed: true,
          skip_reason: null,
          reputation_status: "unknown",
        },
      ],
      findings: [
        {
          rule_id: "GHA-PERMISSIONS-WRITE-ALL",
          finding_category: "workflow",
          title: "Overly permissive GitHub Actions write-all permissions",
          severity: "HIGH",
          confidence: "HIGH",
          file_path: ".github/workflows/ci.yml",
          line_number: 2,
          masked_evidence: "permissions: write-all",
          explanation: "Exposes write-all token.",
          recommendation: "Use minimal permissions.",
          secret_fingerprint: null,
          analyzed_at: "2026-12-17T10:00:00+00:00",
        },
      ],
      secret_summary: [
        {
          rule_id: "SEC-GITHUB-TOKEN",
          finding_category: "secret",
          title: "Potential GitHub PAT detected",
          severity: "CRITICAL",
          confidence: "HIGH",
          file_path: "app.py",
          line_number: 4,
          masked_evidence: "ghp_****Q7r8 (sha256:deadbeef1234)",
          explanation: "Masked digest stored only.",
          recommendation: "Revoke token.",
          secret_fingerprint: "deadbeef1234",
          analyzed_at: "2026-12-17T10:00:00+00:00",
        },
      ],
      file_hashes: [
        {
          file_path: ".github/workflows/ci.yml",
          sha256: "a".repeat(64),
          provider_name: "VirusTotal",
          reputation_status: "unknown",
          malicious_count: null,
          suspicious_count: null,
          cached: false,
          checked_at: "2026-12-17T10:00:00+00:00",
          detail: "Not seen in VT.",
        },
      ],
      dependencies: [
        {
          manifest_path: "requirements.txt",
          ecosystem: "pypi",
          package_name: "requests",
          declared_version: "==2.32.3",
          normalized_version: "2.32.3",
          parse_confidence: "HIGH",
          vuln_observation_ready: true,
        },
      ],
      provider_statuses: [
        {
          provider_name: "GitHub-API",
          status: "SUCCESS",
          cached: false,
          retrieved_at: "2026-12-17T10:00:00+00:00",
          error_message: null,
        },
      ],
      recommendations: ["Revoke masked token."],
      started_at: "2026-12-17T10:00:00+00:00",
      completed_at: "2026-12-17T10:00:02+00:00",
      limitations: "Static analysis only.",
    };

    vi.spyOn(window, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(statusPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(overviewPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(repoList), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(repoReport), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(repoList), { status: 200 }));

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Repo Scanner" }));

    const repoInput = screen.getByLabelText("GitHub repository target");
    fireEvent.change(repoInput, { target: { value: "acme/demo" } });
    fireEvent.submit(repoInput.closest("form")!);

    expect(
      await screen.findByText("Overly permissive GitHub Actions write-all permissions")
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Masked Secrets/ }));
    expect(
      await screen.findByText("ghp_****Q7r8 (sha256:deadbeef1234)")
    ).toBeInTheDocument();
  });

  it("renders M12 Dependency & Secret Intelligence page, submits scan, and keeps secrets masked", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: { enabled: true, ttl_seconds: 3600, status: "available", active_entries: 0, hits: 0, misses: 0 },
      providers: [],
      timestamp: "2026-12-17T10:00:00+00:00",
    };
    const overviewPayload = {
      total_scans: 0,
      safe_count: 0,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-17T10:00:00+00:00",
    };
    const depList = { items: [], total: 0, limit: 8, offset: 0, has_more: false };
    const depReport = {
      scan_id: "m12-scan-1",
      submitted_target: "acme/m12web",
      owner: "acme",
      repo_name: "m12web",
      full_name: "acme/m12web",
      canonical_url: "https://github.com/acme/m12web",
      scan_status: "completed",
      graph_stats: {
        total_nodes: 2,
        total_edges: 1,
        direct_count: 1,
        transitive_count: 1,
        unknown_classification_count: 0,
        dev_count: 0,
        prod_count: 2,
        unresolved_count: 0,
        duplicate_declaration_count: 0,
        conflict_count: 1,
        max_depth_reached: 2,
        cycles_detected: 0,
        node_limit_reached: false,
        depth_limit_reached: false,
        incomplete_coverage: false,
        coverage_notes: [],
        manifests_detected: ["package.json"],
        lockfiles_detected: ["package-lock.json"],
      },
      nodes: [
        {
          node_id: "npm:lodash:4.17.20:package-lock.json",
          ecosystem: "npm",
          package_name: "lodash",
          normalized_name: "lodash",
          declared_version: "4.17.20",
          resolved_version: "4.17.20",
          version_constraint: null,
          classification: "direct",
          scope: "production",
          optional: false,
          indirect: false,
          parents: [],
          dependency_path: ["lodash"],
          depth: 1,
          source_manifest: "package-lock.json",
          registry: "registry.npmjs.org",
          registry_url_reference: null,
          integrity_hash: "sha512-old",
          resolution_status: "conflict",
          confidence: "HIGH",
          evidence: "package-lock.json: lodash@4.17.20",
          associated_cves: ["CVE-2021-23337"],
          is_duplicate_declaration: false,
          has_version_conflict: true,
          missing_metadata: [],
        },
      ],
      edges: [],
      package_metadata: [],
      vulnerabilities: [
        {
          node_id: "npm:lodash:4.17.20:package-lock.json",
          ecosystem: "npm",
          package_name: "lodash",
          resolved_version: "4.17.20",
          classification: "direct",
          cve_id: "CVE-2021-23337",
          verdict: "confirmed_version_match",
          match_confidence: "confirmed_version_match",
          cvss_version: "3.1",
          cvss_score: 7.2,
          cvss_severity: "HIGH",
          epss_score: 0.75,
          epss_percentile: 0.95,
          kev_listed: true,
          kev_date_added: "2023-01-01",
          kev_due_date: "2023-02-01",
          delta_priority_score: 78,
          delta_priority_level: "HIGH",
          match_reason: "Exact bounds matched",
          remediation: "Upgrade lodash to 4.17.21.",
          references: [],
        },
      ],
      not_affected_checks: [],
      secrets: [
        {
          secret_type: "github_token",
          provider: "GitHub",
          file_path: ".env",
          line_number: 1,
          rule_id: "M12-SEC-GITHUB-PAT",
          severity: "CRITICAL",
          confidence: "HIGH",
          masked_evidence: "ghp_****L7K6",
          hmac_fingerprint: "deadbeef12345678abcd",
          exposure_context: "env_or_config_file",
          first_seen_at: "2026-12-17T10:00:00+00:00",
          duplicate_status: "unique",
          duplicate_count: 1,
          local_validation: "local_provider_prefix_valid",
          remediation: "Revoke exposed token.",
        },
      ],
      supply_chain_findings: [],
      risk_summary: {
        overall_risk_score: 80,
        overall_risk_category: "CRITICAL",
        confidence: "HIGH",
        dependency_breakdown: {
          vulnerability_exposure: 20.16,
          exploit_probability: 15,
          kev_status: 15,
          reachability_importance: 15,
          evidence_confidence: 10,
          score: 75,
          category: "HIGH",
          explanation: "Dep breakdown",
        },
        secret_breakdown: {
          impact_component: 28,
          location_context_component: 25,
          confidence_component: 15,
          duplication_component: 3,
          score: 71,
          category: "HIGH",
          explanation: "Secret breakdown",
        },
        supply_chain_breakdown: {
          identity_anomalies: 0,
          registry_source_inconsistency: 0,
          install_script_behavior: 0,
          metadata_integrity_anomalies: 0,
          evidence_confidence: 0,
          score: 0,
          category: "LOW",
          explanation: "Supply chain breakdown",
        },
        coverage_notes: [],
        explanation: "Overall breakdown",
      },
      provider_statuses: [],
      recommendations: ["Upgrade lodash to 4.17.21."],
      started_at: "2026-12-17T10:00:00+00:00",
      completed_at: "2026-12-17T10:00:02+00:00",
    };

    vi.spyOn(window, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(statusPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(overviewPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(depList), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(depReport), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(depList), { status: 200 }));

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Dependency Intel" }));

    const targetInput = screen.getByLabelText("Dependency scan repository target");
    fireEvent.change(targetInput, { target: { value: "acme/m12web" } });
    fireEvent.submit(targetInput.closest("form")!);

    expect(await screen.findByText("acme/m12web — Unified Intelligence View")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /CVEs & Prioritization/ }));
    expect(await screen.findByText("CVE-2021-23337")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Secret Intel/ }));
    expect(await screen.findByText(/ghp_\*\*\*\*L7K6/)).toBeInTheDocument();
  });

  it("renders M13 Unified Investigation Console, creates investigation, renders graph, risk, and notes", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: { enabled: true, ttl_seconds: 3600, status: "available", active_entries: 0, hits: 0, misses: 0 },
      providers: [],
      timestamp: "2026-12-18T02:00:00+00:00",
    };
    const overviewPayload = {
      total_scans: 0,
      safe_count: 0,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-18T02:00:00+00:00",
    };
    const invList = { items: [], total: 0, limit: 30, offset: 0, has_more: false };
    const invReport = {
      investigation: {
        investigation_id: "inv-ui-1",
        tenant_scope: "api:alpha",
        owner_label: "api:alpha",
        title: "Q4 Edge Review",
        description: "Unified check",
        status: "OPEN",
        priority: "HIGH",
        overall_risk_score: 72,
        overall_risk_category: "HIGH",
        entity_count: 2,
        evidence_count: 1,
        created_at: "2026-12-18T02:00:00+00:00",
        updated_at: "2026-12-18T02:00:00+00:00",
      },
      entities: [
        {
          entity_id: "domain:example.com",
          entity_type: "domain",
          display_value: "example.com",
          normalized_value: "example.com",
          first_seen_at: "2026-12-18T02:00:00+00:00",
          last_seen_at: "2026-12-18T02:00:00+00:00",
          source_references: ["m8:1"],
          confidence: "CONFIRMED",
          tenant_scope: "api:alpha",
          metadata: {},
        },
        {
          entity_id: "cve:CVE-2023-44487",
          entity_type: "cve",
          display_value: "CVE-2023-44487",
          normalized_value: "CVE-2023-44487",
          first_seen_at: "2026-12-18T02:00:00+00:00",
          last_seen_at: "2026-12-18T02:00:00+00:00",
          source_references: ["m10:1"],
          confidence: "HIGH",
          tenant_scope: "api:alpha",
          metadata: {},
        },
      ],
      aliases: [],
      graph: {
        seed_entity_ids: ["domain:example.com"],
        nodes: [
          {
            entity_id: "domain:example.com",
            entity_type: "domain",
            display_value: "example.com",
            normalized_value: "example.com",
            first_seen_at: "2026-12-18T02:00:00+00:00",
            last_seen_at: "2026-12-18T02:00:00+00:00",
            source_references: ["m8:1"],
            confidence: "CONFIRMED",
            tenant_scope: "api:alpha",
            metadata: {},
          },
          {
            entity_id: "cve:CVE-2023-44487",
            entity_type: "cve",
            display_value: "CVE-2023-44487",
            normalized_value: "CVE-2023-44487",
            first_seen_at: "2026-12-18T02:00:00+00:00",
            last_seen_at: "2026-12-18T02:00:00+00:00",
            source_references: ["m10:1"],
            confidence: "HIGH",
            tenant_scope: "api:alpha",
            metadata: {},
          },
        ],
        edges: [
          {
            relationship_id: "rel-ui-1",
            source_entity_id: "domain:example.com",
            target_entity_id: "cve:CVE-2023-44487",
            relationship_type: "AFFECTED_BY_CVE",
            observation_kind: "inferred",
            evidence_ref: "m10:1",
            source_subsystem: "M10",
            confidence: "MEDIUM",
            first_observed_at: "2026-12-18T02:00:00+00:00",
            last_observed_at: "2026-12-18T02:00:00+00:00",
            validity_status: "active",
            explanation: "Correlated CVE indicator",
          },
        ],
        max_depth: 5,
        max_nodes: 500,
        max_edges: 1500,
        depth_reached: 1,
        cycles_detected: 0,
        truncated: false,
        truncation_reasons: [],
      },
      correlations: [],
      evidence: [
        {
          evidence_id: "ev-ui-1",
          investigation_id: "inv-ui-1",
          entity_id: "domain:example.com",
          evidence_type: "cve_finding",
          source_subsystem: "M10",
          source_record_ref: "m10:1",
          observed_at: "2026-12-18T02:00:00+00:00",
          collected_at: "2026-12-18T02:00:00+00:00",
          confidence: "HIGH",
          integrity_hash: "a".repeat(64),
          summary: "CVE-2023-44487 matched on example.com",
          payload: {},
        },
      ],
      notes: [],
      timeline: [
        {
          event_id: "tl-ui-1",
          investigation_id: "inv-ui-1",
          entity_id: "domain:example.com",
          event_type: "cve_matched",
          source_subsystem: "M10",
          evidence_ref: "m10:1",
          event_time: "2026-12-18T02:00:00+00:00",
          ingested_at: "2026-12-18T02:00:00+00:00",
          summary: "Correlated CVE-2023-44487",
          details: {},
        },
      ],
      risk_assessment: {
        assessment_id: "ra-ui-1",
        investigation_id: "inv-ui-1",
        overall_risk_score: 72,
        overall_risk_category: "HIGH",
        confidence: "MEDIUM",
        dimensions: [
          {
            dimension: "vulnerabilities",
            weight: 0.25,
            score: 72,
            available: true,
            source_subsystems: ["M10"],
            evidence: ["CVE-2023-44487"],
            explanation: "KEV CVE match",
          },
        ],
        official_cvss_max: 7.5,
        official_epss_max: 0.91,
        kev_match_count: 1,
        missing_intelligence: ["Missing supply_chain intelligence"],
        recommended_actions: ["Patch HTTP/2 CVE-2023-44487"],
        explanation: "Unified Risk 72/100",
        assessed_at: "2026-12-18T02:00:00+00:00",
      },
      generated_at: "2026-12-18T02:00:00+00:00",
    };

    vi.spyOn(window, "fetch")
      .mockResolvedValueOnce(new Response(JSON.stringify(statusPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(overviewPayload), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(invList), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(invReport), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify(invList), { status: 200 }));

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Unified Intel" }));

    fireEvent.change(screen.getByLabelText("Investigation title"), { target: { value: "Q4 Edge Review" } });
    fireEvent.change(screen.getByLabelText("Initial targets"), { target: { value: "example.org" } });
    fireEvent.submit(screen.getByLabelText("Investigation title").closest("form")!);

    expect(await screen.findByText("Q4 Edge Review")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "Unified entity relationship graph" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Unified Risk/ }));
    expect(await screen.findByText(/Unified Score: 72\/100/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Evidence \(1\)/ }));
    expect(await screen.findByText("CVE-2023-44487 matched on example.com")).toBeInTheDocument();
  });

  it("renders M14 Monitoring Console, registers an asset, and displays hunting/alerts tabs", async () => {
    const statusPayload = {
      status: "ok",
      database: "available",
      cache: { enabled: true, ttl_seconds: 3600, status: "available", active_entries: 0, hits: 0, misses: 0 },
      providers: [],
      uptime_seconds: 5,
      timestamp: "2026-12-18T05:00:00+00:00",
    };
    const overviewPayload = {
      total_scans: 1,
      safe_count: 1,
      suspicious_count: 0,
      malicious_count: 0,
      critical_and_high_count: 0,
      unknown_count: 0,
      risk_distribution: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 1, UNKNOWN: 0 },
      daily_trends: [],
      recent_scans: [],
      service_status: statusPayload,
      timestamp: "2026-12-18T05:00:00+00:00",
    };
    const monSummary = {
      total_assets: 1,
      active_assets: 1,
      disabled_assets: 0,
      running_jobs: 0,
      failed_jobs: 0,
      total_changes_recent: 2,
      open_alerts: 1,
      critical_alerts: 1,
      high_alerts: 0,
      total_detections: 1,
      active_rules: 12,
      monitoring_health: "healthy",
      recent_changes: [
        {
          change_id: "chg-1",
          tenant_scope: "api:default",
          asset_id: "ast-1",
          execution_id: "exe-1",
          baseline_from_version: 1,
          baseline_to_version: 2,
          change_type: "asn_changed",
          source_subsystem: "M8",
          evidence_ref: "m8:1",
          previous_summary: "AS15133",
          new_summary: "AS64512",
          confidence: "HIGH",
          severity: "HIGH",
          change_status: "NEW",
          first_observed_at: "2026-12-18T05:00:00+00:00",
          detected_at: "2026-12-18T05:00:00+00:00",
        },
      ],
      recent_alerts: [],
      recent_executions: [],
      change_trend: [{ date: "2026-12-18", changes: 2 }],
      alert_severity_breakdown: { CRITICAL: 1 },
    };
    const assetItem = {
      asset_id: "ast-1",
      tenant_scope: "api:default",
      owner_label: "api:default",
      asset_type: "domain",
      normalized_identifier: "monitored.example",
      display_name: "monitored.example",
      description: "",
      importance: "high",
      monitoring_status: "active",
      ownership_status: "declared",
      ownership_evidence: "",
      profile_id: "builtin:standard",
      interval_hours: 12,
      next_run_at: "2026-12-18T17:00:00+00:00",
      last_attempted_at: "2026-12-18T05:00:00+00:00",
      last_succeeded_at: "2026-12-18T05:00:00+00:00",
      last_status: "completed",
      last_risk_category: "CRITICAL",
      created_at: "2026-12-18T05:00:00+00:00",
      updated_at: "2026-12-18T05:00:00+00:00",
    };
    const alertItem = {
      alert_id: "alrt-1",
      tenant_scope: "api:default",
      asset_id: "ast-1",
      detection_id: "det-1",
      dedup_key: "rule:HUNT-KEV-006:ast-1",
      severity: "CRITICAL",
      priority_score: 98,
      status: "OPEN",
      title: "CISA KEV Active Exploitation Match",
      description: "KEV match on monitored.example",
      evidence_refs: ["m10:1"],
      recommended_action: "Patch immediately",
      occurrence_count: 1,
      cooldown_until: null,
      delivery_status: "delivered",
      investigation_id: null,
      acknowledged_by: null,
      acknowledged_at: null,
      resolved_at: null,
      created_at: "2026-12-18T05:00:00+00:00",
      updated_at: "2026-12-18T05:00:00+00:00",
    };

    const okJson = (d: unknown) => new Response(JSON.stringify(d), { status: 200 });
    vi.spyOn(window, "fetch").mockImplementation((input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/status")) return Promise.resolve(okJson(statusPayload));
      if (url.includes("/dashboard/overview")) return Promise.resolve(okJson(overviewPayload));
      if (url.includes("/monitoring/dashboard/summary")) return Promise.resolve(okJson(monSummary));
      if (url.includes("/monitoring/assets")) return Promise.resolve(okJson({ items: [assetItem], total: 1, limit: 40, offset: 0, has_more: false }));
      if (url.includes("/monitoring/profiles")) return Promise.resolve(okJson([]));
      if (url.includes("/monitoring/hunting/rules")) return Promise.resolve(okJson([]));
      if (url.includes("/monitoring/hunting/detections")) return Promise.resolve(okJson({ items: [], total: 0, limit: 30, offset: 0, has_more: false }));
      if (url.includes("/monitoring/alerts")) return Promise.resolve(okJson({ items: [alertItem], total: 1, limit: 30, offset: 0, has_more: false }));
      return Promise.resolve(okJson({}));
    });

    render(<App />);
    const keyInput = screen.getByPlaceholderText("Enter your DELTA API key");
    fireEvent.change(keyInput, { target: { value: "valid-secret-key" } });
    fireEvent.submit(keyInput.closest("form")!);

    await screen.findByText("Total Scans");
    fireEvent.click(screen.getByRole("button", { name: "Monitoring" }));

    expect(await screen.findByText("Continuous Monitoring & Threat Hunting (M14)")).toBeInTheDocument();
    expect(await screen.findByText("asn_changed")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Alerts \(1\)/ }));
    expect(await screen.findByText("CISA KEV Active Exploitation Match")).toBeInTheDocument();
  });
});
