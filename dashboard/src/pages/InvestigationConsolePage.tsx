import { Download, Network, PlusCircle, ShieldAlert } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type {
  InvestigationPriority,
  InvestigationRecord,
  InvestigationReport,
  InvestigationStatus,
  NormalizedEntity,
} from "../types/api";

type WorkspaceTab = "graph" | "evidence" | "timeline" | "risk" | "notes";

export function InvestigationConsolePage() {
  const { client } = useAuth();
  const [investigations, setInvestigations] = useState<InvestigationRecord[]>([]);
  const [report, setReport] = useState<InvestigationReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [newTitle, setNewTitle] = useState("");
  const [newTarget, setNewTarget] = useState("");
  const [newPriority, setNewPriority] = useState<InvestigationPriority>("MEDIUM");
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("graph");

  const [addEntityInput, setAddEntityInput] = useState("");
  const [noteInput, setNoteInput] = useState("");
  const [evidenceInput, setEvidenceInput] = useState("");

  const [entityTypeFilter, setEntityTypeFilter] = useState("ALL");
  const [relKindFilter, setRelKindFilter] = useState("ALL");
  const [selectedNode, setSelectedNode] = useState<NormalizedEntity | null>(null);
  const [timelineSearch, setTimelineSearch] = useState("");

  async function refreshList() {
    try {
      const res = await client.listInvestigations(30);
      setInvestigations(res.items);
    } catch {
      // Optional list refresh
    }
  }

  useEffect(() => {
    void refreshList();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [client]);

  const overviewStats = useMemo(() => {
    const total = investigations.length;
    const openCount = investigations.filter(
      (i) => i.status === "OPEN" || i.status === "IN_PROGRESS"
    ).length;
    const highRiskCount = investigations.filter(
      (i) =>
        i.overall_risk_category === "CRITICAL" ||
        i.overall_risk_category === "HIGH"
    ).length;
    const entityTotal = investigations.reduce((acc, i) => acc + i.entity_count, 0);
    const evTotal = investigations.reduce((acc, i) => acc + i.evidence_count, 0);
    return { total, openCount, highRiskCount, entityTotal, evTotal };
  }, [investigations]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    const t = newTitle.trim();
    if (!t) {
      setError("Enter an investigation title.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const targets = newTarget.trim()
        ? newTarget
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean)
        : [];
      const rep = await client.createInvestigation({
        title: t,
        priority: newPriority,
        initial_targets: targets,
      });
      setReport(rep);
      setSelectedNode(rep.graph.nodes[0] ?? null);
      setNewTitle("");
      setNewTarget("");
      setActiveTab("graph");
      await refreshList();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed creating investigation."
      );
    } finally {
      setLoading(false);
    }
  }

  async function handleOpen(invId: string) {
    setLoading(true);
    setError(null);
    try {
      const rep = await client.getInvestigationReport(invId);
      setReport(rep);
      setSelectedNode(rep.graph.nodes[0] ?? null);
      setActiveTab("graph");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to load investigation.");
    } finally {
      setLoading(false);
    }
  }

  async function handleStatusChange(status: InvestigationStatus) {
    if (!report) return;
    setLoading(true);
    setError(null);
    try {
      await client.updateInvestigation(report.investigation.investigation_id, {
        status,
      });
      const updated = await client.getInvestigationReport(
        report.investigation.investigation_id
      );
      setReport(updated);
      await refreshList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Status update failed.");
    } finally {
      setLoading(false);
    }
  }

  async function handleAddEntity(e: FormEvent) {
    e.preventDefault();
    if (!report || !addEntityInput.trim()) return;
    setLoading(true);
    setError(null);
    try {
      const rep = await client.addInvestigationEntity(
        report.investigation.investigation_id,
        addEntityInput.trim()
      );
      setReport(rep);
      setAddEntityInput("");
      await refreshList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to add entity.");
    } finally {
      setLoading(false);
    }
  }

  async function handleAddNote(e: FormEvent) {
    e.preventDefault();
    if (!report || !noteInput.trim()) return;
    setLoading(true);
    setError(null);
    try {
      await client.addInvestigationNote(
        report.investigation.investigation_id,
        noteInput.trim()
      );
      setNoteInput("");
      const updated = await client.getInvestigationReport(
        report.investigation.investigation_id
      );
      setReport(updated);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to save note.");
    } finally {
      setLoading(false);
    }
  }

  async function handleAddEvidence(e: FormEvent) {
    e.preventDefault();
    if (!report || !evidenceInput.trim()) return;
    setLoading(true);
    setError(null);
    try {
      await client.addInvestigationEvidence(
        report.investigation.investigation_id,
        evidenceInput.trim()
      );
      setEvidenceInput("");
      const updated = await client.getInvestigationReport(
        report.investigation.investigation_id
      );
      setReport(updated);
      await refreshList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to add evidence.");
    } finally {
      setLoading(false);
    }
  }

  async function handleExpandNode(node: NormalizedEntity) {
    setSelectedNode(node);
    try {
      const expanded = await client.expandEntityGraph(
        node.entity_type,
        node.entity_id
      );
      if (!report) return;
      const mergedNodes = new Map<string, NormalizedEntity>();
      for (const n of report.graph.nodes) mergedNodes.set(n.entity_id, n);
      for (const n of expanded.nodes) mergedNodes.set(n.entity_id, n);
      const mergedEdges = new Map(
        report.graph.edges.map((ed) => [ed.relationship_id, ed])
      );
      for (const ed of expanded.edges) mergedEdges.set(ed.relationship_id, ed);
      setReport({
        ...report,
        graph: {
          ...report.graph,
          nodes: Array.from(mergedNodes.values()),
          edges: Array.from(mergedEdges.values()),
        },
      });
    } catch {
      // Non-fatal expand
    }
  }

  async function handleExport(format: "json" | "csv") {
    if (!report) return;
    try {
      const { blob, filename } = await client.downloadInvestigationExport(
        report.investigation.investigation_id,
        format
      );
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Export failed.");
    }
  }

  const visibleGraph = useMemo(() => {
    if (!report) return { nodes: [], edges: [] };
    const nodes = report.graph.nodes
      .filter((n) => entityTypeFilter === "ALL" || n.entity_type === entityTypeFilter)
      .slice(0, 60);
    const nodeIds = new Set(nodes.map((n) => n.entity_id));
    const edges = report.graph.edges.filter(
      (ed) =>
        nodeIds.has(ed.source_entity_id) &&
        nodeIds.has(ed.target_entity_id) &&
        (relKindFilter === "ALL" || ed.observation_kind === relKindFilter)
    );
    return { nodes, edges };
  }, [report, entityTypeFilter, relKindFilter]);

  const nodePositions = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    const total = Math.max(1, visibleGraph.nodes.length);
    visibleGraph.nodes.forEach((n, idx) => {
      const angle = (2 * Math.PI * idx) / total;
      const radius = idx === 0 ? 0 : total > 12 ? 155 : 120;
      map.set(n.entity_id, {
        x: 340 + radius * Math.cos(angle),
        y: 190 + radius * Math.sin(angle),
      });
    });
    return map;
  }, [visibleGraph.nodes]);

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1>Unified Intelligence &amp; Investigation Console</h1>
          <p className="muted">
            Correlates M8–M12 observations into normalized entities, evidence-backed graphs, timelines, and unified multi-dimension risk assessments.
          </p>
        </div>
      </div>

      <div className="card-grid-4">
        <div className="stat-card">
          <div className="stat-label">Total Investigations</div>
          <div className="stat-value">{overviewStats.total}</div>
          <div className="muted">Open/Active: {overviewStats.openCount}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">High &amp; Critical Risk</div>
          <div className="stat-value">{overviewStats.highRiskCount}</div>
          <div className="muted">Investigations needing triage</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Tracked Entities</div>
          <div className="stat-value">{overviewStats.entityTotal}</div>
          <div className="muted">Normalized across tenant</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Evidence Items</div>
          <div className="stat-value">{overviewStats.evTotal}</div>
          <div className="muted">Integrity-hashed records</div>
        </div>
      </div>

      <section className="panel stack-md">
        <div className="panel-title">
          <PlusCircle size={18} />
          <span>Create &amp; Correlate Unified Investigation</span>
        </div>

        <form className="scan-form stack-sm" onSubmit={(e) => void handleCreate(e)}>
          <div className="input-row">
            <input
              type="text"
              aria-label="Investigation title"
              placeholder="Investigation title (e.g., Q4 Edge Exposure Review)"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              disabled={loading}
            />
            <input
              type="text"
              aria-label="Initial targets"
              placeholder="Targets (comma-separated: example.com, owner/repo)"
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              disabled={loading}
            />
            <select
              aria-label="Investigation priority"
              value={newPriority}
              onChange={(e) => setNewPriority(e.target.value as InvestigationPriority)}
            >
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Working..." : "Create & Correlate"}
            </button>
          </div>
        </form>

        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}

        {investigations.length > 0 && (
          <div className="filter-row">
            {investigations.slice(0, 10).map((inv) => (
              <button
                key={inv.investigation_id}
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleOpen(inv.investigation_id)}
              >
                {inv.title} ({inv.status} · {inv.overall_risk_category})
              </button>
            ))}
          </div>
        )}
      </section>

      {report && (
        <section className="panel stack-md">
          <div className="panel-title-row">
            <div className="panel-title">
              <Network size={18} />
              <span>{report.investigation.title}</span>
            </div>
            <div className="filter-row">
              <select
                aria-label="Update investigation status"
                value={report.investigation.status}
                onChange={(e) =>
                  void handleStatusChange(e.target.value as InvestigationStatus)
                }
              >
                <option value="OPEN">OPEN</option>
                <option value="IN_PROGRESS">IN_PROGRESS</option>
                <option value="REVIEW">REVIEW</option>
                <option value="CLOSED">CLOSED</option>
                <option value="ARCHIVED">ARCHIVED</option>
              </select>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleExport("json")}
              >
                <Download size={14} /> JSON
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => void handleExport("csv")}
              >
                <Download size={14} /> CSV
              </button>
            </div>
          </div>

          <form className="input-row" onSubmit={(e) => void handleAddEntity(e)}>
            <input
              type="text"
              aria-label="Add entity target"
              placeholder="Attach additional entity (domain, IP, owner/repo, CVE)..."
              value={addEntityInput}
              onChange={(e) => setAddEntityInput(e.target.value)}
            />
            <button type="submit" className="btn btn-secondary" disabled={loading}>
              Add &amp; Correlate
            </button>
          </form>

          <div className="filter-row">
            <button
              type="button"
              className={`btn ${activeTab === "graph" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setActiveTab("graph")}
            >
              Entity Graph ({report.graph.nodes.length}/{report.graph.edges.length})
            </button>
            <button
              type="button"
              className={`btn ${activeTab === "risk" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setActiveTab("risk")}
            >
              Unified Risk ({report.investigation.overall_risk_category})
            </button>
            <button
              type="button"
              className={`btn ${activeTab === "evidence" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setActiveTab("evidence")}
            >
              Evidence ({report.evidence.length})
            </button>
            <button
              type="button"
              className={`btn ${activeTab === "timeline" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setActiveTab("timeline")}
            >
              Timeline ({report.timeline.length})
            </button>
            <button
              type="button"
              className={`btn ${activeTab === "notes" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => setActiveTab("notes")}
            >
              Notes ({report.notes.length})
            </button>
          </div>

          {activeTab === "graph" && (
            <div className="stack-md">
              <div className="filter-row">
                <select
                  aria-label="Filter graph entity type"
                  value={entityTypeFilter}
                  onChange={(e) => setEntityTypeFilter(e.target.value)}
                >
                  <option value="ALL">All Entity Types</option>
                  <option value="domain">Domains</option>
                  <option value="subdomain">Subdomains</option>
                  <option value="ipv4">IPv4</option>
                  <option value="repository">Repositories</option>
                  <option value="dependency">Dependencies</option>
                  <option value="cve">CVEs</option>
                  <option value="secret_finding">Masked Secrets</option>
                </select>
                <select
                  aria-label="Filter relationship kind"
                  value={relKindFilter}
                  onChange={(e) => setRelKindFilter(e.target.value)}
                >
                  <option value="ALL">Observed + Inferred</option>
                  <option value="observed">Observed Only (Solid)</option>
                  <option value="inferred">Inferred Only (Dashed)</option>
                </select>
              </div>

              <svg
                viewBox="0 0 680 380"
                className="panel"
                style={{ width: "100%", maxHeight: "380px", background: "#0b1220" }}
                role="img"
                aria-label="Unified entity relationship graph"
              >
                {visibleGraph.edges.map((ed) => {
                  const p1 = nodePositions.get(ed.source_entity_id);
                  const p2 = nodePositions.get(ed.target_entity_id);
                  if (!p1 || !p2) return null;
                  return (
                    <g key={ed.relationship_id}>
                      <line
                        x1={p1.x}
                        y1={p1.y}
                        x2={p2.x}
                        y2={p2.y}
                        stroke={ed.observation_kind === "inferred" ? "#f59e0b" : "#38bdf8"}
                        strokeDasharray={ed.observation_kind === "inferred" ? "5,4" : undefined}
                        strokeWidth={1.5}
                        opacity={0.75}
                      />
                    </g>
                  );
                })}
                {visibleGraph.nodes.map((n) => {
                  const pos = nodePositions.get(n.entity_id);
                  if (!pos) return null;
                  const isSel = selectedNode?.entity_id === n.entity_id;
                  return (
                    <g
                      key={n.entity_id}
                      style={{ cursor: "pointer" }}
                      onClick={() => void handleExpandNode(n)}
                    >
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={isSel ? 12 : 9}
                        fill={n.entity_type === "cve" || n.entity_type === "secret_finding" ? "#ef4444" : "#22d3ee"}
                        stroke="#ffffff"
                        strokeWidth={isSel ? 2.5 : 1}
                      />
                      <text
                        x={pos.x + 12}
                        y={pos.y + 4}
                        fill="#e2e8f0"
                        fontSize="10"
                      >
                        {n.display_value.slice(0, 26)}
                      </text>
                    </g>
                  );
                })}
              </svg>

              {selectedNode && (
                <div className="stat-card">
                  <strong>Selected Entity:</strong>{" "}
                  <span className="mono">
                    {selectedNode.entity_type}: {selectedNode.display_value}
                  </span>{" "}
                  | Confidence: {selectedNode.confidence} | Sources:{" "}
                  {selectedNode.source_references.join(", ") || "N/A"}
                </div>
              )}
            </div>
          )}

          {activeTab === "risk" && report.risk_assessment && (
            <div className="stack-md">
              <div className="stat-card">
                <div className="panel-title">
                  <ShieldAlert size={16} />
                  <span>
                    Unified Score: {report.risk_assessment.overall_risk_score ?? "N/A"}/100 (
                    {report.risk_assessment.overall_risk_category}) — Confidence:{" "}
                    {report.risk_assessment.confidence}
                  </span>
                </div>
                <p className="muted">
                  External Official CVSS Max: {report.risk_assessment.official_cvss_max ?? "N/A"} · KEV Matches:{" "}
                  {report.risk_assessment.kev_match_count}
                </p>
                <p className="mono">{report.risk_assessment.explanation}</p>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Dimension</th>
                      <th>Weight</th>
                      <th>Score</th>
                      <th>Subsystems</th>
                      <th>Explanation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.risk_assessment.dimensions.map((d) => (
                      <tr key={d.dimension}>
                        <td>{d.dimension}</td>
                        <td>{Math.round(d.weight * 100)}%</td>
                        <td>{d.score !== null ? `${d.score}/100` : "UNKNOWN"}</td>
                        <td>{d.source_subsystems.join(", ") || "None"}</td>
                        <td>{d.explanation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === "evidence" && (
            <div className="stack-md">
              <form className="input-row" onSubmit={(e) => void handleAddEvidence(e)}>
                <input
                  type="text"
                  aria-label="Manual evidence summary"
                  placeholder="Record external reference or observation summary..."
                  value={evidenceInput}
                  onChange={(e) => setEvidenceInput(e.target.value)}
                />
                <button type="submit" className="btn btn-secondary">
                  Add Evidence
                </button>
              </form>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Subsystem &amp; Type</th>
                      <th>Entity</th>
                      <th>Confidence</th>
                      <th>Summary</th>
                      <th>Integrity Hash</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.evidence.map((ev) => (
                      <tr key={ev.evidence_id}>
                        <td>
                          {ev.source_subsystem} · {ev.evidence_type}
                        </td>
                        <td className="mono">{ev.entity_id ?? "N/A"}</td>
                        <td>{ev.confidence}</td>
                        <td>{ev.summary}</td>
                        <td className="mono">{ev.integrity_hash.slice(0, 16)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === "timeline" && (
            <div className="stack-md">
              <input
                type="text"
                placeholder="Filter timeline events..."
                value={timelineSearch}
                onChange={(e) => setTimelineSearch(e.target.value)}
              />
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Event Time</th>
                      <th>Ingested Time</th>
                      <th>Subsystem &amp; Type</th>
                      <th>Summary</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.timeline
                      .filter(
                        (tl) =>
                          !timelineSearch.trim() ||
                          tl.summary.toLowerCase().includes(timelineSearch.toLowerCase()) ||
                          tl.event_type.toLowerCase().includes(timelineSearch.toLowerCase())
                      )
                      .map((tl) => (
                        <tr key={tl.event_id}>
                          <td className="mono">{tl.event_time.slice(0, 19)}</td>
                          <td className="mono">{tl.ingested_at.slice(0, 19)}</td>
                          <td>
                            {tl.source_subsystem} · {tl.event_type}
                          </td>
                          <td>{tl.summary}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {activeTab === "notes" && (
            <div className="stack-md">
              <form className="input-row" onSubmit={(e) => void handleAddNote(e)}>
                <input
                  type="text"
                  aria-label="Analyst note"
                  placeholder="Write analyst note..."
                  value={noteInput}
                  onChange={(e) => setNoteInput(e.target.value)}
                />
                <button type="submit" className="btn btn-secondary">
                  Save Note
                </button>
              </form>
              {report.notes.map((n) => (
                <div key={n.note_id} className="stat-card">
                  <div className="muted">
                    {n.author_label} · {n.created_at}
                  </div>
                  <p>{n.content}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
