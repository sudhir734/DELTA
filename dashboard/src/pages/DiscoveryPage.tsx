import { Network, Search } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type {
  DiscoveredAsset,
  DiscoveryReport,
  DiscoveryScanSummaryItem,
} from "../types/api";

type DiscoveryTab = "subdomains" | "urls" | "endpoints" | "report";

export function DiscoveryPage() {
  const { client } = useAuth();
  const [target, setTarget] = useState("");
  const [authorizedSubdomains, setAuthorizedSubdomains] = useState("");
  const [includeCrawl, setIncludeCrawl] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DiscoveryReport | null>(null);
  const [recentScans, setRecentScans] = useState<DiscoveryScanSummaryItem[]>([]);
  const [activeTab, setActiveTab] = useState<DiscoveryTab>("subdomains");
  const [searchTerm, setSearchTerm] = useState("");
  const [confidenceFilter, setConfidenceFilter] = useState<string>("ALL");

  useEffect(() => {
    let active = true;
    client
      .listDiscoveryScans(8)
      .then((res) => {
        if (active) setRecentScans(res.items);
      })
      .catch(() => {
        // Recent discovery history is optional on first load.
      });
    return () => {
      active = false;
    };
  }, [client]);

  async function handleStartScan(event: FormEvent) {
    event.preventDefault();
    const cleaned = target.trim();
    if (!cleaned) {
      setError("Enter a public domain or URL to run discovery.");
      return;
    }

    const authSubs = authorizedSubdomains
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);

    setLoading(true);
    setError(null);
    try {
      const res = await client.startDiscoveryScan({
        target: cleaned,
        authorizeSubdomains: authSubs,
        includeCrawl,
      });
      setReport(res);
      setActiveTab("subdomains");
      try {
        const listRes = await client.listDiscoveryScans(8);
        setRecentScans(listRes.items);
      } catch {
        // Non-fatal history refresh error.
      }
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Subdomain and URL discovery scan failed."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleLoadSaved(discoveryId: string) {
    setLoading(true);
    setError(null);
    try {
      const loaded = await client.getDiscoveryReport(discoveryId);
      setReport(loaded);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Unable to load saved discovery report."
      );
    } finally {
      setLoading(false);
    }
  }

  const needle = searchTerm.trim().toLowerCase();

  const filteredSubdomains = useMemo(() => {
    if (!report) return [];
    return report.subdomains.filter((sub) => {
      if (confidenceFilter !== "ALL" && sub.confidence !== confidenceFilter) {
        return false;
      }
      if (!needle) return true;
      return (
        sub.hostname.toLowerCase().includes(needle) ||
        sub.sources.some((s) => s.toLowerCase().includes(needle)) ||
        sub.resolved_ipv4.some((ip) => ip.includes(needle))
      );
    });
  }, [report, confidenceFilter, needle]);

  const allUrls: DiscoveredAsset[] = useMemo(() => {
    if (!report) return [];
    return [
      ...report.public_urls,
      ...report.sitemap_entries,
      ...report.interesting_paths,
    ];
  }, [report]);

  const filteredUrls = useMemo(() => {
    return allUrls.filter((asset) => {
      if (confidenceFilter !== "ALL" && asset.confidence !== confidenceFilter) {
        return false;
      }
      if (!needle) return true;
      return (
        asset.value.toLowerCase().includes(needle) ||
        asset.discovery_source.toLowerCase().includes(needle) ||
        asset.asset_type.toLowerCase().includes(needle)
      );
    });
  }, [allUrls, confidenceFilter, needle]);

  const allEndpoints: DiscoveredAsset[] = useMemo(() => {
    if (!report) return [];
    return [...report.api_endpoints, ...report.javascript_endpoints];
  }, [report]);

  const filteredEndpoints = useMemo(() => {
    return allEndpoints.filter((asset) => {
      if (confidenceFilter !== "ALL" && asset.confidence !== confidenceFilter) {
        return false;
      }
      if (!needle) return true;
      return (
        asset.value.toLowerCase().includes(needle) ||
        (asset.evidence ?? "").toLowerCase().includes(needle) ||
        asset.discovery_source.toLowerCase().includes(needle)
      );
    });
  }, [allEndpoints, confidenceFilter, needle]);

  return (
    <div className="stack-lg">
      <section className="panel stack-md">
        <h2>Subdomain &amp; Hidden URL Discovery</h2>
        <p className="muted">
          Discovers passive subdomains (Certificate Transparency, DNS seeds,
          passive DNS), robots.txt/sitemap.xml entries, and static JavaScript
          route references within authorized domain scope.
        </p>

        <form onSubmit={handleStartScan} className="stack-sm">
          <div className="scan-form">
            <input
              type="text"
              aria-label="Discovery domain"
              placeholder="example.com or https://example.com"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              disabled={loading}
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={loading}
            >
              <Network size={16} />
              <span>{loading ? "Discovering..." : "Run Discovery"}</span>
            </button>
          </div>

          <div className="detail-grid">
            <input
              type="text"
              aria-label="Authorized subdomains"
              placeholder="Optional authorized subdomains (e.g. api.example.com, app.example.com)"
              value={authorizedSubdomains}
              onChange={(e) => setAuthorizedSubdomains(e.target.value)}
              disabled={loading}
            />
            <label className="inline-label">
              <input
                type="checkbox"
                checked={includeCrawl}
                onChange={(e) => setIncludeCrawl(e.target.checked)}
                disabled={loading}
              />
              <span>
                Inspect robots.txt, sitemap.xml, bounded HTML, and static JS text
              </span>
            </label>
          </div>
        </form>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {recentScans.length > 0 && (
          <div className="stack-sm">
            <span className="field-label">Recent Discovery Scans</span>
            <div className="filter-row">
              {recentScans.map((item) => (
                <button
                  key={item.discovery_id}
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleLoadSaved(item.discovery_id)}
                  disabled={loading}
                >
                  {item.root_domain} ({item.subdomain_count}s / {item.url_count}u)
                </button>
              ))}
            </div>
          </div>
        )}
      </section>

      {report && (
        <div className="stack-lg">
          <div className="card-grid-4">
            <div className="stat-card">
              <div className="stat-label">Discovery Status</div>
              <div className="stat-value">
                {report.discovery_status.toUpperCase()}
              </div>
              <div className="muted mono">{report.root_domain}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Subdomains</div>
              <div className="stat-value">{report.subdomain_count}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">Public / Sitemap URLs</div>
              <div className="stat-value">{report.url_count}</div>
            </div>
            <div className="stat-card">
              <div className="stat-label">API / JS Endpoints</div>
              <div className="stat-value">{report.endpoint_count}</div>
            </div>
          </div>

          <section className="panel stack-md">
            <div className="toolbar">
              <div className="filter-row">
                <button
                  type="button"
                  className={`btn ${activeTab === "subdomains" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("subdomains")}
                >
                  Subdomains ({report.subdomains.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "urls" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("urls")}
                >
                  Discovered URLs ({allUrls.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "endpoints" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("endpoints")}
                >
                  Endpoint Explorer ({allEndpoints.length})
                </button>
                <button
                  type="button"
                  className={`btn ${activeTab === "report" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => setActiveTab("report")}
                >
                  Report &amp; Providers
                </button>
              </div>

              <div className="filter-row">
                <div className="search-box">
                  <Search size={14} />
                  <input
                    type="text"
                    aria-label="Filter discovery results"
                    placeholder="Filter hosts, URLs, sources..."
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                  />
                </div>
                <select
                  aria-label="Confidence filter"
                  value={confidenceFilter}
                  onChange={(e) => setConfidenceFilter(e.target.value)}
                >
                  <option value="ALL">All Confidence</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                  <option value="LOW">LOW</option>
                </select>
              </div>
            </div>

            {activeTab === "subdomains" && (
              <div className="table-wrap">
                {filteredSubdomains.length === 0 ? (
                  <div className="empty-state">No matching subdomains found.</div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Hostname</th>
                        <th>Sources</th>
                        <th>Confidence</th>
                        <th>Resolved IPs</th>
                        <th>TLS SAN</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredSubdomains.map((sub) => (
                        <tr key={sub.hostname}>
                          <td className="mono">{sub.hostname}</td>
                          <td>{sub.sources.join(", ")}</td>
                          <td className="mono">
                            {sub.confidence} ({Math.round(sub.source_reliability * 100)}%)
                          </td>
                          <td className="mono">
                            {[...sub.resolved_ipv4, ...sub.resolved_ipv6].join(", ") ||
                              "Unresolved"}
                          </td>
                          <td className="mono">
                            {sub.tls_correlated === null
                              ? "N/A"
                              : sub.tls_correlated
                              ? "Matched"
                              : "No"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "urls" && (
              <div className="table-wrap">
                {filteredUrls.length === 0 ? (
                  <div className="empty-state">No matching URLs discovered.</div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>URL / Path</th>
                        <th>Type</th>
                        <th>Source</th>
                        <th>HTTP Status</th>
                        <th>Confidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredUrls.map((item) => (
                        <tr key={`${item.asset_type}-${item.value}`}>
                          <td className="mono break-word">
                            {item.value}
                            {item.query_params.length > 0 && (
                              <div className="muted">
                                Params: {item.query_params.join(", ")}
                              </div>
                            )}
                          </td>
                          <td className="mono">{item.asset_type}</td>
                          <td>{item.discovery_source}</td>
                          <td className="mono">{item.http_status ?? "N/A"}</td>
                          <td className="mono">{item.confidence}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "endpoints" && (
              <div className="table-wrap">
                {filteredEndpoints.length === 0 ? (
                  <div className="empty-state">
                    No matching API or JavaScript endpoints extracted.
                  </div>
                ) : (
                  <table className="soc-table">
                    <thead>
                      <tr>
                        <th>Endpoint / Reference</th>
                        <th>Type</th>
                        <th>Confidence</th>
                        <th>Evidence</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredEndpoints.map((ep) => (
                        <tr key={`${ep.asset_type}-${ep.value}`}>
                          <td className="mono break-word">{ep.value}</td>
                          <td className="mono">{ep.asset_type}</td>
                          <td className="mono">{ep.confidence}</td>
                          <td>{ep.evidence ?? ep.discovery_source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}

            {activeTab === "report" && (
              <div className="stack-md">
                <p className="muted mono">
                  Discovery ID: {report.discovery_id} · Completed:{" "}
                  {report.completed_at}
                </p>
                <div className="panel-grid-2">
                  <div>
                    <h3>Observations</h3>
                    <ul className="reason-list">
                      {report.findings.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h3>Correlations</h3>
                    <ul className="reason-list">
                      {report.correlations.length === 0 ? (
                        <li>No asset correlations recorded.</li>
                      ) : (
                        report.correlations.map((c, i) => (
                          <li key={i}>{c.summary}</li>
                        ))
                      )}
                    </ul>
                  </div>
                </div>
                <div>
                  <h3>Provider Execution</h3>
                  <div className="status-rows">
                    {report.provider_statuses.map((prov) => (
                      <div key={prov.provider_name} className="status-row">
                        <span>{prov.provider_name}</span>
                        <span className="mono">
                          {prov.status} · items={prov.item_count}
                          {prov.cached ? " (cached)" : ""}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
                <p className="muted">{report.limitations}</p>
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
