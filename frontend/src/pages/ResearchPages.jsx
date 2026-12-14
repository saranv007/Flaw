import React, { useCallback, useEffect, useState } from "react";
import { Background, Controls, ReactFlow } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Bot, FileText, Fingerprint, Plus, Search, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

const VULN_CLASSES = [
  "XSS",
  "SQL Injection",
  "SSRF",
  "IDOR / BOLA",
  "Broken Access Control",
  "Authentication Weakness",
  "Authorization Flaw",
  "CSRF",
  "File Upload Issue",
  "Path Traversal",
  "Information Disclosure",
  "Business Logic Vulnerability",
  "API Security Issue",
  "Security Misconfiguration",
  "Race Condition",
];

const LIFECYCLE_STATUSES = [
  "draft",
  "under_review",
  "verified",
  "report_ready",
  "submitted",
  "triaged",
  "resolved",
  "duplicate",
  "informative",
];

export function VulnerabilityResearchPage() {
  const { activeWorkspaceId, navigate } = useApp();
  const [programs, setPrograms] = useState([]);
  const [selectedClass, setSelectedClass] = useState(VULN_CLASSES[3]);
  const [title, setTitle] = useState("");
  const [programId, setProgramId] = useState("");
  const [severity, setSeverity] = useState("high");
  const [cvssScore, setCvssScore] = useState("7.5");
  const [cvssVector, setCvssVector] = useState("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N");
  const [cweId, setCweId] = useState("CWE-639");
  const [owaspCat, setOwaspCat] = useState("API1:2023 Broken Object Level Authorization");
  const [asset, setAsset] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [param, setParam] = useState("");
  const [rootCause, setRootCause] = useState("");
  const [repro, setRepro] = useState("");
  const [impact, setImpact] = useState("");
  const [remediation, setRemediation] = useState("");
  const [hypothesis, setHypothesis] = useState(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!activeWorkspaceId) return;
    api.listPrograms(activeWorkspaceId).then((r) => setPrograms(r.items || [])).catch(() => {});
  }, [activeWorkspaceId]);

  const askHypothesis = async () => {
    setError("");
    try {
      const res = await api.executeAgent(activeWorkspaceId, "vulnerability_research_analyst", {
        question: `Suggest safe, non-destructive verification approaches for ${selectedClass} at ${endpoint || "target endpoint"}`,
        context: { vulnerability_type: selectedClass, program_id: programId || null },
      });
      setHypothesis(res);
    } catch (err) {
      setError(err.message);
    }
  };

  const submitFinding = async (e) => {
    e.preventDefault();
    setError("");
    setNotice("");
    try {
      const created = await api.createFinding(activeWorkspaceId, {
        title,
        vulnerability_type: selectedClass,
        severity,
        cvss_score: cvssScore ? Number(cvssScore) : null,
        cvss_vector: cvssVector,
        cwe_id: cweId,
        owasp_category: owaspCat,
        program_id: programId || null,
        affected_asset: asset,
        affected_endpoint: endpoint,
        affected_parameter: param,
        root_cause: rootCause,
        reproduction_steps: repro,
        impact,
        remediation,
      });
      setNotice(`Finding saved as Draft (fingerprint ${created.fingerprint_hash?.slice(0, 12)}).`);
      setTitle("");
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Vulnerability Research Workbench</h1>
          <p className="page-subtitle">Structured root-cause analysis, CVSS/CWE/OWASP mapping, and safe verification hypotheses (AI never executes payloads).</p>
        </div>
        <button className="btn btn-sm" onClick={() => navigate("/findings")}>
          View All Findings
        </button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-info">{notice}</div>}

      <div className="grid grid-3">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Research Taxonomy</h2>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            {VULN_CLASSES.map((cls) => (
              <button
                key={cls}
                type="button"
                className={`nav-item ${selectedClass === cls ? "active" : ""}`}
                onClick={() => setSelectedClass(cls)}
              >
                {cls}
              </button>
            ))}
          </div>
          <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--border-subtle)" }}>
            <button type="button" className="btn btn-sm" style={{ width: "100%" }} onClick={askHypothesis}>
              <Bot size={13} /> Ask Research Analyst ({selectedClass})
            </button>
          </div>
          {hypothesis && (
            <pre className="pre-box" style={{ marginTop: 10 }}>
              {JSON.stringify(hypothesis.output, null, 2)}
            </pre>
          )}
        </div>

        <form className="card" style={{ gridColumn: "span 2" }} onSubmit={submitFinding}>
          <div className="card-header">
            <h2 className="card-title">Document New Finding ({selectedClass})</h2>
          </div>
          <div className="field">
            <label className="field-label">Finding Title</label>
            <input className="input" required minLength={3} value={title} onChange={(e) => setTitle(e.target.value)} placeholder="IDOR on /api/v1/orders/{id} exposes cross-tenant receipts" />
          </div>
          <div className="grid grid-3">
            <div className="field">
              <label className="field-label">Program</label>
              <select className="select" value={programId} onChange={(e) => setProgramId(e.target.value)}>
                <option value="">Standalone</option>
                {programs.map((p) => (
                  <option key={p.id} value={p.id}>{p.name}</option>
                ))}
              </select>
            </div>
            <div className="field">
              <label className="field-label">Severity</label>
              <select className="select" value={severity} onChange={(e) => setSeverity(e.target.value)}>
                <option value="critical">critical</option>
                <option value="high">high</option>
                <option value="medium">medium</option>
                <option value="low">low</option>
                <option value="info">info</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label">CVSS 3.1 Score</label>
              <input className="input" type="number" step="0.1" min="0" max="10" value={cvssScore} onChange={(e) => setCvssScore(e.target.value)} />
            </div>
          </div>

          <div className="grid grid-3">
            <div className="field">
              <label className="field-label">CVSS Vector</label>
              <input className="input mono" value={cvssVector} onChange={(e) => setCvssVector(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label">CWE ID</label>
              <input className="input mono" value={cweId} onChange={(e) => setCweId(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label">OWASP Category</label>
              <input className="input" value={owaspCat} onChange={(e) => setOwaspCat(e.target.value)} />
            </div>
          </div>

          <div className="grid grid-3">
            <div className="field">
              <label className="field-label">Affected Asset</label>
              <input className="input mono" value={asset} onChange={(e) => setAsset(e.target.value)} placeholder="api.example.com" />
            </div>
            <div className="field">
              <label className="field-label">Affected Endpoint</label>
              <input className="input mono" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} placeholder="/api/v1/orders/123" />
            </div>
            <div className="field">
              <label className="field-label">Parameter</label>
              <input className="input mono" value={param} onChange={(e) => setParam(e.target.value)} placeholder="order_id" />
            </div>
          </div>

          <div className="field">
            <label className="field-label">Root Cause Analysis</label>
            <textarea className="textarea" rows={2} value={rootCause} onChange={(e) => setRootCause(e.target.value)} />
          </div>
          <div className="field">
            <label className="field-label">Reproduction Steps</label>
            <textarea className="textarea" rows={3} value={repro} onChange={(e) => setRepro(e.target.value)} />
          </div>
          <div className="grid grid-2">
            <div className="field">
              <label className="field-label">Security Impact</label>
              <textarea className="textarea" rows={2} value={impact} onChange={(e) => setImpact(e.target.value)} />
            </div>
            <div className="field">
              <label className="field-label">Remediation</label>
              <textarea className="textarea" rows={2} value={remediation} onChange={(e) => setRemediation(e.target.value)} />
            </div>
          </div>
          <button className="btn btn-primary">
            <Plus size={13} /> Save Finding to Lifecycle
          </button>
        </form>
      </div>
    </div>
  );
}

export function FindingsPage() {
  const { activeWorkspaceId, navigate, setInspectorData } = useApp();
  const [findings, setFindings] = useState([]);
  const [dupResult, setDupResult] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const res = await api.listFindings(activeWorkspaceId);
      setFindings(res.items || []);
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  const changeStatus = async (id, status) => {
    try {
      await api.updateFinding(activeWorkspaceId, id, { status });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const checkDups = async (f) => {
    try {
      const res = await api.checkDuplicates(activeWorkspaceId, f.id);
      setDupResult({ title: f.title, ...res });
    } catch (err) {
      setError(err.message);
    }
  };

  const generateReport = async (f) => {
    setError("");
    try {
      const rep = await api.generateReport(activeWorkspaceId, { finding_id: f.id, template_name: "standard_v1" });
      setNotice(`Generated report '${rep.title}'.`);
      navigate("/reports");
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Findings & Triage Lifecycle</h1>
          <p className="page-subtitle">Draft → Under Review → Verified → Report Ready → Submitted → Triaged → Resolved / Duplicate / Informative.</p>
        </div>
        <button className="btn btn-sm btn-primary" onClick={() => navigate("/vuln-research")}>
          <Plus size={12} /> New Finding
        </button>
      </div>

      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-info">{notice}</div>}

      <div className="table-wrap" style={{ marginBottom: 14 }}>
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Title</th>
              <th>Type</th>
              <th>Severity</th>
              <th>Status</th>
              <th>Fingerprint</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {findings.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ color: "var(--text-muted)" }}>
                  No findings recorded yet. Create one in Vulnerability Research.
                </td>
              </tr>
            ) : (
              findings.map((f) => (
                <tr key={f.id}>
                  <td
                    style={{ cursor: "pointer", fontWeight: 500 }}
                    onClick={() => setInspectorData({ title: f.title, subtitle: `${f.cwe_id} · CVSS ${f.cvss_score ?? "-"}`, payload: f })}
                  >
                    <div>{f.title}</div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {f.affected_asset} {f.affected_endpoint}
                    </div>
                  </td>
                  <td>{f.vulnerability_type}</td>
                  <td>
                    <StatusBadge value={f.severity} />
                  </td>
                  <td>
                    <select
                      className="select"
                      style={{ width: 138, padding: "3px 6px", fontSize: 11.5 }}
                      value={f.status}
                      onChange={(e) => changeStatus(f.id, e.target.value)}
                    >
                      {LIFECYCLE_STATUSES.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  </td>
                  <td className="mono">{f.fingerprint_hash ? f.fingerprint_hash.slice(0, 10) : "-"}</td>
                  <td>
                    <div className="row">
                      <button className="btn btn-sm" onClick={() => checkDups(f)} title="Check Duplicate Fingerprints">
                        <Fingerprint size={12} /> Duplicates
                      </button>
                      <button className="btn btn-sm" onClick={() => generateReport(f)} title="Generate Report">
                        <FileText size={12} /> Report
                      </button>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {dupResult && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Duplicate Fingerprint Candidates for: {dupResult.title}</h2>
          </div>
          {dupResult.candidates.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>No likely duplicate candidates detected in workspace.</div>
          ) : (
            <pre className="pre-box">{JSON.stringify(dupResult.candidates, null, 2)}</pre>
          )}
        </div>
      )}
    </div>
  );
}

export function ResearchGraphPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [graphData, setGraphData] = useState({ nodes: [], edges: [] });
  const [filterType, setFilterType] = useState("all");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!activeWorkspaceId) return;
    api.getGraph(activeWorkspaceId).then(setGraphData).catch((e) => setError(e.message));
  }, [activeWorkspaceId]);

  const filteredNodes = graphData.nodes.filter((n) => filterType === "all" || n.node_type === filterType);
  const visibleIds = new Set(filteredNodes.map((n) => n.id));

  const flowNodes = filteredNodes.map((n, idx) => ({
    id: n.id,
    position: { x: 60 + (idx % 4) * 240, y: 60 + Math.floor(idx / 4) * 110 },
    data: { label: `[${n.node_type}] ${n.label}` },
    style: {
      background: "#181D22",
      color: "#E6E8EB",
      border: "1px solid #2B323A",
      borderRadius: 6,
      fontSize: 11.5,
      padding: "6px 10px",
      width: 210,
    },
  }));

  const flowEdges = graphData.edges
    .filter((e) => visibleIds.has(e.source_node_id) && visibleIds.has(e.target_node_id))
    .map((e) => ({
      id: e.id,
      source: e.source_node_id,
      target: e.target_node_id,
      label: e.relation,
      style: { stroke: "#A9C4D9" },
      labelStyle: { fill: "#929CA7", fontSize: 10 },
    }));

  const nodeTypes = ["all", ...Array.from(new Set(graphData.nodes.map((n) => n.node_type)))];

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%" }}>
      <div
        style={{
          padding: "10px 16px",
          borderBottom: "1px solid var(--border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          background: "var(--bg-sidebar)",
        }}
      >
        <div>
          <strong style={{ fontSize: 14 }}>FLAW Research Graph</strong>
          <span style={{ marginLeft: 10, fontSize: 12, color: "var(--text-muted)" }}>
            {graphData.nodes.length} nodes · {graphData.edges.length} relationships
          </span>
        </div>
        <div className="row">
          <select className="select" style={{ width: 170 }} value={filterType} onChange={(e) => setFilterType(e.target.value)}>
            {nodeTypes.map((t) => (
              <option key={t} value={t}>{t === "all" ? "All Node Types" : t}</option>
            ))}
          </select>
        </div>
      </div>
      {error && <div className="banner banner-error" style={{ margin: 12 }}>{error}</div>}
      <div style={{ flex: 1, minHeight: 0 }}>
        <ReactFlow
          nodes={flowNodes}
          edges={flowEdges}
          fitView
          onNodeClick={(_evt, node) => {
            const raw = graphData.nodes.find((x) => x.id === node.id);
            if (raw) setInspectorData({ title: raw.label, subtitle: raw.node_type, payload: raw });
          }}
        >
          <Background color="#2B323A" gap={20} />
          <Controls />
        </ReactFlow>
      </div>
    </div>
  );
}

export function ResearchMemoryPage({ knowledgeBaseOnly = false }) {
  const { activeWorkspaceId } = useApp();
  const [items, setItems] = useState([]);
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState(knowledgeBaseOnly ? "knowledge_base" : "lesson_learned");
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [tags, setTags] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    const qs = new URLSearchParams();
    if (search.trim()) qs.set("q", search.trim());
    if (knowledgeBaseOnly) qs.set("category", "knowledge_base");
    try {
      const res = await api.listMemory(activeWorkspaceId, qs.toString() ? `?${qs.toString()}` : "");
      setItems(res.items || []);
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId, search, knowledgeBaseOnly]);

  useEffect(() => {
    load();
  }, [load]);

  const addEntry = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.createMemory(activeWorkspaceId, {
        category,
        title,
        summary,
        tags: tags.split(",").map((x) => x.trim()).filter(Boolean),
      });
      setTitle("");
      setSummary("");
      setTags("");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{knowledgeBaseOnly ? "Security Knowledge Base" : "Research Memory"}</h1>
          <p className="page-subtitle">Workspace-isolated security research memory, false-positive records, reproduction techniques, and playbooks.</p>
        </div>
        <div className="row">
          <Search size={14} color="var(--text-muted)" />
          <input className="input" style={{ width: 220 }} placeholder="Filter memory..." value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3">
        <form className="card" onSubmit={addEntry}>
          <div className="card-header">
            <h2 className="card-title">Store Knowledge Entry</h2>
          </div>
          <div className="field">
            <label className="field-label">Category</label>
            <select className="select" value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="lesson_learned">lesson_learned</option>
              <option value="verified_finding">verified_finding</option>
              <option value="false_positive">false_positive</option>
              <option value="reproduction_method">reproduction_method</option>
              <option value="program_note">program_note</option>
              <option value="knowledge_base">knowledge_base</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label">Title</label>
            <input className="input" required value={title} onChange={(e) => setTitle(e.target.value)} placeholder="OAuth state mismatch check pattern" />
          </div>
          <div className="field">
            <label className="field-label">Summary / Guidance</label>
            <textarea className="textarea" required rows={4} value={summary} onChange={(e) => setSummary(e.target.value)} />
          </div>
          <div className="field">
            <label className="field-label">Tags</label>
            <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="oauth, auth, api" />
          </div>
          <button className="btn btn-primary">Save Entry</button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Entries ({items.length})</h2>
          </div>
          {items.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>No memory entries recorded yet.</div>
          ) : (
            <div className="grid">
              {items.map((m) => (
                <div key={m.id} className="card-elevated">
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                    <div className="row">
                      <span className="badge badge-accent">{m.category}</span>
                      <strong>{m.title}</strong>
                    </div>
                    <button
                      className="btn btn-ghost btn-sm"
                      onClick={async () => {
                        await api.deleteMemory(activeWorkspaceId, m.id);
                        await load();
                      }}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                  <div style={{ color: "var(--text-secondary)", whiteSpace: "pre-wrap" }}>{m.summary}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
