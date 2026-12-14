import React, { useCallback, useEffect, useState } from "react";
import { Check, Copy, Pause, Play, RefreshCw, Square } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

export function WorkflowLibraryPage() {
  const { activeWorkspaceId, navigate } = useApp();
  const [templates, setTemplates] = useState([]);
  const [workflows, setWorkflows] = useState([]);
  const [programs, setPrograms] = useState([]);
  const [programId, setProgramId] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!activeWorkspaceId) return;
    Promise.all([
      api.listTemplates(activeWorkspaceId),
      api.listWorkflows(activeWorkspaceId),
      api.listPrograms(activeWorkspaceId),
    ])
      .then(([tplRes, wfs, progs]) => {
        setTemplates(tplRes.items || []);
        setWorkflows(wfs.items || []);
        setPrograms(progs.items || []);
      })
      .catch((e) => setError(e.message));
  }, [activeWorkspaceId]);

  const cloneTemplate = async (tpl) => {
    setError("");
    try {
      const created = await api.importTemplate(activeWorkspaceId, tpl.template_id, {
        program_id: programId || null,
      });
      localStorage.setItem("flaw_studio_selected_wf", created.id);
      navigate("/studio");
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Workflow Templates ({templates.length})</h1>
          <p className="page-subtitle">Import and customize 10 Scope-Guardian-ready security research workflows.</p>
        </div>
        <div className="row">
          <select className="select" style={{ width: 200 }} value={programId} onChange={(e) => setProgramId(e.target.value)}>
            <option value="">Bind Program (Optional)</option>
            {programs.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <button className="btn btn-sm btn-primary" onClick={() => navigate("/studio")}>
            Open Workflow Studio
          </button>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="card" style={{ marginBottom: 14 }}>
        <div className="card-header">
          <h2 className="card-title">v0.3.0 Security Automation Templates</h2>
        </div>
        <div className="grid grid-2">
          {templates.map((tpl) => (
            <div key={tpl.template_id} className="card-elevated">
              <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                <strong>{tpl.name}</strong>
                <div className="row">
                  <StatusBadge
                    value={tpl.risk_classification === "active_gated" ? "warning" : "available"}
                    label={tpl.risk_classification}
                  />
                  <span className="badge">{tpl.nodes.length} nodes</span>
                </div>
              </div>
              <div style={{ color: "var(--text-secondary)", marginBottom: 8 }}>{tpl.description}</div>
              <div className="mono" style={{ fontSize: 11, color: "var(--accent-steel)", marginBottom: 8 }}>
                {tpl.nodes.map((n) => n.label).join(" → ")}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 6 }}>
                <strong>Permissions:</strong> {(tpl.required_permissions || []).join(", ")}
                {tpl.required_integrations?.length > 0 && ` · Integrations: ${tpl.required_integrations.join(", ")}`}
              </div>
              <div style={{ fontSize: 11, color: "var(--text-muted)", marginBottom: 10 }}>
                <strong>Expected Outputs:</strong> {(tpl.expected_outputs || []).join(", ")} · {tpl.config_instructions}
              </div>
              <button className="btn btn-sm btn-primary" onClick={() => cloneTemplate(tpl)}>
                <Copy size={12} /> Import & Edit in Studio
              </button>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Workspace Workflows ({workflows.length})</h2>
        </div>
        {workflows.length === 0 ? (
          <div style={{ color: "var(--text-muted)" }}>No workflows saved yet.</div>
        ) : (
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Status</th>
                  <th>Version</th>
                  <th>Nodes</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {workflows.map((w) => (
                  <tr key={w.id}>
                    <td>{w.name}</td>
                    <td><StatusBadge value={w.status} /></td>
                    <td className="mono">v{w.version_number}</td>
                    <td className="mono">{w.nodes?.length || 0}</td>
                    <td>
                      <button
                        className="btn btn-sm"
                        onClick={() => {
                          localStorage.setItem("flaw_studio_selected_wf", w.id);
                          navigate("/studio");
                        }}
                      >
                        Edit in Studio
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export function ExecutionsPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [items, setItems] = useState([]);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const r = await api.listExecutions(activeWorkspaceId);
      setItems(r.items || []);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Workflow Executions</h1>
          <p className="page-subtitle">Inspect inputs, outputs, execution logs, approval gates, and cancellation controls.</p>
        </div>
        <button className="btn btn-sm" onClick={load}>
          <RefreshCw size={12} /> Refresh
        </button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Execution ID</th>
              <th>Trigger</th>
              <th>Status</th>
              <th>Duration</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {items.map((ex) => (
              <tr
                key={ex.id}
                style={{ cursor: "pointer" }}
                onClick={() => setInspectorData({ title: `Execution ${ex.id.slice(0, 8)}`, subtitle: ex.status, payload: ex })}
              >
                <td className="mono">{ex.id.slice(0, 12)}</td>
                <td>{ex.trigger_source}</td>
                <td><StatusBadge value={ex.status} /></td>
                <td className="mono">{ex.duration_ms != null ? `${ex.duration_ms}ms` : "-"}</td>
                <td>{new Date(ex.created_at).toLocaleString()}</td>
                <td onClick={(e) => e.stopPropagation()}>
                  <div className="row">
                    {ex.status === "paused_for_approval" && (
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={async () => {
                          await api.resumeExecution(activeWorkspaceId, ex.id, { approve_pending: true });
                          await load();
                        }}
                      >
                        <Check size={12} /> Approve & Resume
                      </button>
                    )}
                    {ex.status === "running" && (
                      <button
                        className="btn btn-sm"
                        onClick={async () => {
                          await api.pauseExecution(activeWorkspaceId, ex.id);
                          await load();
                        }}
                      >
                        <Pause size={12} />
                      </button>
                    )}
                    {["queued", "running", "paused", "paused_for_approval"].includes(ex.status) && (
                      <button
                        className="btn btn-sm btn-danger"
                        onClick={async () => {
                          await api.cancelExecution(activeWorkspaceId, ex.id);
                          await load();
                        }}
                      >
                        <Square size={12} />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function SchedulesPage() {
  const { activeWorkspaceId } = useApp();
  const [schedules, setSchedules] = useState([]);
  const [workflows, setWorkflows] = useState([]);
  const [workflowId, setWorkflowId] = useState("");
  const [cron, setCron] = useState("0 */6 * * *");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [sRes, wRes] = await Promise.all([
        api.listSchedules(activeWorkspaceId),
        api.listWorkflows(activeWorkspaceId),
      ]);
      setSchedules(sRes.items || []);
      const wList = wRes.items || [];
      setWorkflows(wList);
      if (wList.length && !workflowId) setWorkflowId(wList[0].id);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId, workflowId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.createSchedule(activeWorkspaceId, { workflow_id: workflowId, cron_expression: cron });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Scheduled Workflows</h1>
          <p className="page-subtitle">Configure recurring cron schedules for passive monitoring and policy change checks.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3">
        <form className="card" onSubmit={handleCreate}>
          <div className="card-header">
            <h2 className="card-title">Create Schedule</h2>
          </div>
          <div className="field">
            <label className="field-label">Workflow</label>
            <select className="select" required value={workflowId} onChange={(e) => setWorkflowId(e.target.value)}>
              {workflows.map((w) => (
                <option key={w.id} value={w.id}>{w.name}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Cron Expression (5 fields UTC)</label>
            <input className="input mono" required value={cron} onChange={(e) => setCron(e.target.value)} />
          </div>
          <button className="btn btn-primary" disabled={!workflowId}>Save Schedule</button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Active Schedules ({schedules.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Workflow</th>
                  <th>Cron</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {schedules.map((s) => (
                  <tr key={s.id}>
                    <td>{workflows.find((w) => w.id === s.workflow_id)?.name || s.workflow_id}</td>
                    <td className="mono">{s.cron_expression} ({s.timezone})</td>
                    <td><StatusBadge value={s.is_enabled ? "active" : "paused"} label={s.is_enabled ? "enabled" : "disabled"} /></td>
                    <td>
                      <button
                        className="btn btn-sm"
                        onClick={async () => {
                          await api.toggleSchedule(activeWorkspaceId, s.id, { is_enabled: !s.is_enabled });
                          await load();
                        }}
                      >
                        {s.is_enabled ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ToolCataloguePage({ filterIntegrationOnly = false }) {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [tools, setTools] = useState([]);
  const [catFilter, setCatFilter] = useState("all");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const res = await api.listTools(activeWorkspaceId);
      setTools(res.items || []);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  const refreshHealth = async () => {
    setBusy(true);
    try {
      const res = await api.refreshToolsHealth(activeWorkspaceId);
      setTools(res.items || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const visible = tools.filter((t) => {
    if (filterIntegrationOnly && !["integration", "ai", "infrastructure"].includes(t.category)) {
      return false;
    }
    return catFilter === "all" || t.category === catFilter;
  });

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{filterIntegrationOnly ? "Platform Integrations" : "FLAW Tool Catalogue"}</h1>
          <p className="page-subtitle">Real host inspection of adapters, binaries, versions, permissions, and Scope Guardian requirements.</p>
        </div>
        <div className="row">
          <select className="select" style={{ width: 150 }} value={catFilter} onChange={(e) => setCatFilter(e.target.value)}>
            <option value="all">All Categories</option>
            <option value="recon">recon</option>
            <option value="scanner">scanner</option>
            <option value="static_analysis">static_analysis</option>
            <option value="integration">integration</option>
            <option value="ai">ai</option>
            <option value="infrastructure">infrastructure</option>
          </select>
          <button className="btn btn-sm btn-primary" onClick={refreshHealth} disabled={busy}>
            <RefreshCw size={12} /> {busy ? "Probing Host..." : "Refresh Health"}
          </button>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Integration</th>
              <th>Category</th>
              <th>Classification</th>
              <th>Status</th>
              <th>Version / Path</th>
              <th>Install / Setup Requirements</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((t) => (
              <tr
                key={t.id}
                style={{ cursor: "pointer" }}
                onClick={() => setInspectorData({ title: t.name, subtitle: t.integration_id, payload: t })}
              >
                <td>
                  <div style={{ fontWeight: 500 }}>{t.name}</div>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{t.integration_id}</div>
                </td>
                <td className="mono">{t.category}</td>
                <td><StatusBadge value={t.permission_classification === "active" ? "warning" : "available"} label={t.permission_classification} /></td>
                <td><StatusBadge value={t.status} /></td>
                <td className="mono" style={{ fontSize: 11 }}>{t.binary_path || t.version}</td>
                <td style={{ fontSize: 11.5, color: "var(--text-secondary)", maxWidth: 280 }}>{t.install_requirements}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
