import React, { useCallback, useEffect, useState } from "react";
import { RefreshCw, Plus, Check } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

export function OverviewPage() {
  const { activeWorkspaceId, navigate, setInspectorData } = useApp();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    setLoading(true);
    setError("");
    try {
      setData(await api.getOverview(activeWorkspaceId));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  if (loading && !data) return <div style={{ color: "var(--text-secondary)" }}>Loading live workspace telemetry...</div>;
  if (error) return <div className="banner banner-error">{error}</div>;
  if (!data) return null;

  const m = data.metrics;
  const sev = m.findings_by_severity || {};
  const tc = m.tool_catalogue || {};

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{data.workspace_name} — Overview</h1>
          <p className="page-subtitle">Live operational state derived strictly from workspace records and audit logs.</p>
        </div>
        <div className="row">
          <button className="btn btn-sm" onClick={load}>
            <RefreshCw size={12} /> Refresh
          </button>
          <button className="btn btn-sm btn-primary" onClick={() => navigate("/programs")}>
            <Plus size={12} /> Register Program
          </button>
        </div>
      </div>

      <div className="grid grid-4" style={{ marginBottom: 14 }}>
        <div className="card">
          <div className="stat-label">Projects / Programs</div>
          <div className="stat-value">
            {m.projects} / {m.programs}
          </div>
        </div>
        <div className="card">
          <div className="stat-label">Assets (In-Scope / Total)</div>
          <div className="stat-value">
            {m.assets_in_scope} / {m.assets_total}
          </div>
        </div>
        <div className="card">
          <div className="stat-label">Findings (Total)</div>
          <div className="stat-value">{m.findings_total}</div>
        </div>
        <div className="card">
          <div className="stat-label">Pending Approvals</div>
          <div className="stat-value" style={{ color: m.pending_approvals > 0 ? "var(--warning)" : "var(--text-primary)" }}>
            {m.pending_approvals}
          </div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginBottom: 14 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Findings Severity Breakdown</h2>
            <button className="btn btn-ghost btn-sm" onClick={() => navigate("/findings")}>
              Open Findings
            </button>
          </div>
          <div className="row-wrap">
            {["critical", "high", "medium", "low", "info"].map((level) => (
              <div key={level} className="card-elevated" style={{ flex: "1 1 90px" }}>
                <div className="stat-label">{level}</div>
                <div className="stat-value" style={{ fontSize: 16 }}>
                  {sev[level] ?? 0}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Tool Integration Bridge Status</h2>
            <button className="btn btn-ghost btn-sm" onClick={() => navigate("/tools")}>
              Tool Catalogue
            </button>
          </div>
          <div className="row-wrap">
            {[
              ["installed", "Installed"],
              ["available", "Built-in"],
              ["requires_configuration", "Needs Config"],
              ["unavailable", "Unavailable"],
            ].map(([key, label]) => (
              <div key={key} className="card-elevated" style={{ flex: "1 1 100px" }}>
                <div className="stat-label">{label}</div>
                <div className="stat-value" style={{ fontSize: 16 }}>
                  {tc[key] ?? 0}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Recent Audit & Policy Events</h2>
            <button className="btn btn-ghost btn-sm" onClick={() => navigate("/audit-logs")}>
              All Logs
            </button>
          </div>
          {data.recent_activity.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>No recorded workspace activity yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="flaw-table">
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Decision</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_activity.map((ev) => (
                    <tr
                      key={ev.id}
                      style={{ cursor: "pointer" }}
                      onClick={() =>
                        setInspectorData({
                          title: ev.action,
                          subtitle: ev.created_at,
                          payload: ev,
                        })
                      }
                    >
                      <td className="mono">{ev.action}</td>
                      <td>{ev.resource_type}</td>
                      <td>
                        <StatusBadge value={ev.decision} />
                      </td>
                      <td style={{ color: "var(--text-muted)" }}>{new Date(ev.created_at).toLocaleTimeString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Recent Workflow Executions</h2>
            <button className="btn btn-ghost btn-sm" onClick={() => navigate("/executions")}>
              All Runs
            </button>
          </div>
          {data.recent_executions.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>
              No workflow runs yet. Open Workflow Studio or Workflow Library to launch an authorized pipeline.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="flaw-table">
                <thead>
                  <tr>
                    <th>Execution ID</th>
                    <th>Trigger</th>
                    <th>Status</th>
                    <th>Duration</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_executions.map((ex) => (
                    <tr key={ex.id}>
                      <td className="mono">{ex.id.slice(0, 8)}</td>
                      <td>{ex.trigger_source}</td>
                      <td>
                        <StatusBadge value={ex.status} />
                      </td>
                      <td className="mono">{ex.duration_ms != null ? `${ex.duration_ms} ms` : "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function ProjectsPage() {
  const { activeWorkspaceId } = useApp();
  const [items, setItems] = useState([]);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [authStatus, setAuthStatus] = useState("active");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const res = await api.listProjects(activeWorkspaceId);
      setItems(res.items || []);
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleCreate = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.createProject(activeWorkspaceId, {
        name,
        description,
        authorization_status: authStatus,
      });
      setName("");
      setDescription("");
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const toggleAuth = async (proj, nextAuth) => {
    try {
      await api.updateProject(activeWorkspaceId, proj.id, { authorization_status: nextAuth });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Authorized Research Projects</h1>
          <p className="page-subtitle">Scope Guardian requires an active project authorization window before permitting target tools.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3">
        <form className="card" onSubmit={handleCreate}>
          <div className="card-header">
            <h2 className="card-title">New Project</h2>
          </div>
          <div className="field">
            <label className="field-label">Project Name</label>
            <input className="input" required minLength={2} value={name} onChange={(e) => setName(e.target.value)} placeholder="Q4 Fintech Engagement" />
          </div>
          <div className="field">
            <label className="field-label">Authorization Status</label>
            <select className="select" value={authStatus} onChange={(e) => setAuthStatus(e.target.value)}>
              <option value="pending">pending (Scope Guardian denies scans)</option>
              <option value="active">active (Authorized)</option>
              <option value="suspended">suspended</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label">Description</label>
            <textarea className="textarea" rows={3} value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <button className="btn btn-primary" disabled={busy}>
            <Plus size={13} /> {busy ? "Creating..." : "Create Project"}
          </button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Workspace Projects ({items.length})</h2>
          </div>
          {items.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>No projects created yet.</div>
          ) : (
            <div className="table-wrap">
              <table className="flaw-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Authorization</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((p) => (
                    <tr key={p.id}>
                      <td>
                        <div style={{ fontWeight: 500 }}>{p.name}</div>
                        <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{p.description || p.slug}</div>
                      </td>
                      <td>
                        <StatusBadge value={p.authorization_status} />
                      </td>
                      <td>
                        <StatusBadge value={p.status} />
                      </td>
                      <td>
                        <div className="row">
                          {p.authorization_status !== "active" ? (
                            <button className="btn btn-sm" onClick={() => toggleAuth(p, "active")}>
                              Activate Auth
                            </button>
                          ) : (
                            <button className="btn btn-sm btn-danger" onClick={() => toggleAuth(p, "suspended")}>
                              Suspend Auth
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function ActivityPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [items, setItems] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!activeWorkspaceId) return;
    api.getActivity(activeWorkspaceId).then((r) => setItems(r.items || [])).catch((e) => setError(e.message));
  }, [activeWorkspaceId]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Workspace Activity Feed</h1>
          <p className="page-subtitle">Immutable chronological stream of operations, tool executions, and policy evaluations.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Decision</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {items.map((ev) => (
              <tr
                key={ev.id}
                style={{ cursor: "pointer" }}
                onClick={() => setInspectorData({ title: ev.action, subtitle: ev.created_at, payload: ev })}
              >
                <td className="mono">{new Date(ev.created_at).toLocaleString()}</td>
                <td className="mono">{ev.action}</td>
                <td>
                  {ev.resource_type} {ev.resource_id ? `(${ev.resource_id.slice(0, 8)})` : ""}
                </td>
                <td>
                  <StatusBadge value={ev.decision} />
                </td>
                <td className="mono" style={{ maxWidth: 320, overflow: "hidden", textOverflow: "ellipsis" }}>
                  {JSON.stringify(ev.details)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function NotificationsPage() {
  const { activeWorkspaceId, refreshNotifications } = useApp();
  const [items, setItems] = useState([]);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const res = await api.listNotifications(activeWorkspaceId);
      setItems(res.items || []);
      refreshNotifications();
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId, refreshNotifications]);

  useEffect(() => {
    load();
  }, [load]);

  const markRead = async (id) => {
    await api.markNotificationRead(activeWorkspaceId, id);
    await load();
  };

  const markAll = async () => {
    await api.markAllNotificationsRead(activeWorkspaceId);
    await load();
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Notifications</h1>
          <p className="page-subtitle">Approval gates, program policy diffs, and workflow status updates.</p>
        </div>
        <button className="btn btn-sm" onClick={markAll}>
          <Check size={12} /> Mark All Read
        </button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {items.length === 0 ? (
        <div className="card" style={{ color: "var(--text-muted)" }}>
          No notifications yet.
        </div>
      ) : (
        <div className="grid">
          {items.map((n) => (
            <div key={n.id} className="card row" style={{ justifyContent: "space-between", opacity: n.is_read ? 0.7 : 1 }}>
              <div>
                <div className="row" style={{ marginBottom: 4 }}>
                  <StatusBadge value={n.severity} />
                  <strong>{n.title}</strong>
                  <span className="badge">{n.category}</span>
                </div>
                <div style={{ color: "var(--text-secondary)" }}>{n.message}</div>
              </div>
              {!n.is_read && (
                <button className="btn btn-sm" onClick={() => markRead(n.id)}>
                  Mark Read
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
