import React, { useCallback, useEffect, useState } from "react";
import { KeyRound, Plus, RefreshCw, Square, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

export function UsersRolesPage() {
  const { activeWorkspaceId } = useApp();
  const [members, setMembers] = useState([]);
  const [roles, setRoles] = useState([]);
  const [tokens, setTokens] = useState([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("researcher");
  const [tokenName, setTokenName] = useState("");
  const [newRawToken, setNewRawToken] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [m, r, t] = await Promise.all([
        api.listMembers(activeWorkspaceId),
        api.listRoles(activeWorkspaceId),
        api.listTokens(),
      ]);
      setMembers(m.items || []);
      setRoles(r.items || []);
      setTokens(t.items || []);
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
          <h1 className="page-title">Users, Roles & API Tokens</h1>
          <p className="page-subtitle">Workspace isolation, RBAC permission boundaries, and scoped personal API tokens.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {newRawToken && (
        <div className="banner banner-warning">
          <span>Copy API Token now (shown once): <code className="mono">{newRawToken}</code></span>
        </div>
      )}

      <div className="grid grid-2" style={{ marginBottom: 14 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Workspace Members ({members.length})</h2>
          </div>
          <form
            className="row"
            style={{ marginBottom: 10 }}
            onSubmit={async (e) => {
              e.preventDefault();
              setError("");
              try {
                await api.addMember(activeWorkspaceId, { email: inviteEmail, role_name: inviteRole });
                setInviteEmail("");
                await load();
              } catch (err) {
                setError(err.message);
              }
            }}
          >
            <input className="input" type="email" required placeholder="member@org.dev" value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} />
            <select className="select" style={{ width: 130 }} value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
              <option value="researcher">researcher</option>
              <option value="reviewer">reviewer</option>
              <option value="admin">admin</option>
              <option value="viewer">viewer</option>
            </select>
            <button className="btn btn-sm btn-primary">Add</button>
          </form>

          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id}>
                    <td>
                      <div>{m.username}</div>
                      <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{m.email}</div>
                    </td>
                    <td>
                      <select
                        className="select"
                        style={{ width: 120, padding: "3px 6px" }}
                        value={m.role}
                        onChange={async (e) => {
                          await api.updateMemberRole(activeWorkspaceId, m.id, { role_name: e.target.value });
                          await load();
                        }}
                      >
                        {roles.map((r) => (
                          <option key={r.name} value={r.name}>{r.name}</option>
                        ))}
                      </select>
                    </td>
                    <td><StatusBadge value={m.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Personal API Tokens ({tokens.length})</h2>
          </div>
          <form
            className="row"
            style={{ marginBottom: 10 }}
            onSubmit={async (e) => {
              e.preventDefault();
              const res = await api.createToken({ name: tokenName, workspace_id: activeWorkspaceId });
              setNewRawToken(res.raw_token);
              setTokenName("");
              await load();
            }}
          >
            <input className="input" required placeholder="CLI / Desktop token label" value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
            <button className="btn btn-sm btn-primary">Generate Token</button>
          </form>
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Prefix</th>
                  <th>Status</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td>{t.name}</td>
                    <td className="mono">{t.token_prefix}…</td>
                    <td><StatusBadge value={t.revoked_at ? "deny" : "active"} label={t.revoked_at ? "revoked" : "active"} /></td>
                    <td>
                      {!t.revoked_at && (
                        <button
                          className="btn btn-sm btn-danger"
                          onClick={async () => {
                            await api.revokeToken(t.id);
                            await load();
                          }}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">RBAC Permission Matrix</h2>
        </div>
        <div className="grid grid-3">
          {roles.map((r) => (
            <div key={r.id} className="card-elevated">
              <div style={{ fontWeight: 600, marginBottom: 4 }}>{r.name}</div>
              <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 8 }}>{r.description}</div>
              <div className="row-wrap">
                {r.permissions.map((p) => (
                  <span key={p} className="badge">{p}</span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function CredentialsPage() {
  const { activeWorkspaceId } = useApp();
  const [items, setItems] = useState([]);
  const [name, setName] = useState("");
  const [provider, setProvider] = useState("hackerone");
  const [payloadJson, setPayloadJson] = useState('{"username": "", "api_token": ""}');
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const r = await api.listCredentials(activeWorkspaceId);
      setItems(r.items || []);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleSave = async (e) => {
    e.preventDefault();
    setError("");
    try {
      const parsed = JSON.parse(payloadJson);
      await api.createCredential(activeWorkspaceId, { name, provider, payload: parsed });
      setName("");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Encrypted Credential Vault</h1>
          <p className="page-subtitle">AES-256-GCM encrypted at rest via HKDF-derived master key. Secrets are never returned to the browser.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3">
        <form className="card" onSubmit={handleSave}>
          <div className="card-header">
            <h2 className="card-title">Store Encrypted Secret</h2>
          </div>
          <div className="field">
            <label className="field-label">Credential Name</label>
            <input className="input" required value={name} onChange={(e) => setName(e.target.value)} placeholder="HackerOne Primary" />
          </div>
          <div className="field">
            <label className="field-label">Provider</label>
            <select className="select" value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="hackerone">hackerone</option>
              <option value="openai">openai</option>
              <option value="ollama">ollama</option>
              <option value="github">github</option>
              <option value="slack">slack</option>
              <option value="discord">discord</option>
              <option value="zap">zap</option>
              <option value="burp">burp</option>
              <option value="webhook">webhook</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label">Secret JSON Payload</label>
            <textarea className="textarea" rows={4} value={payloadJson} onChange={(e) => setPayloadJson(e.target.value)} />
          </div>
          <button className="btn btn-primary">
            <KeyRound size={13} /> Encrypt & Store
          </button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Stored Credentials ({items.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Provider</th>
                  <th>Masked Preview</th>
                  <th>Last Rotated</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {items.map((c) => (
                  <tr key={c.id}>
                    <td style={{ fontWeight: 500 }}>{c.name}</td>
                    <td className="mono">{c.provider}</td>
                    <td className="mono">{c.redacted_preview}</td>
                    <td>{c.last_rotated_at ? new Date(c.last_rotated_at).toLocaleString() : "-"}</td>
                    <td>
                      <button
                        className="btn btn-ghost btn-sm"
                        onClick={async () => {
                          await api.deleteCredential(activeWorkspaceId, c.id);
                          await load();
                        }}
                      >
                        <Trash2 size={12} />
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

export function ModelProvidersPage() {
  const { activeWorkspaceId } = useApp();
  const [providers, setProviders] = useState([]);
  const [credentials, setCredentials] = useState([]);
  const [name, setName] = useState("");
  const [ptype, setPtype] = useState("ollama");
  const [baseUrl, setBaseUrl] = useState("http://127.0.0.1:11434");
  const [model, setModel] = useState("llama3.1");
  const [credId, setCredId] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [pRes, cRes] = await Promise.all([
        api.listModelProviders(activeWorkspaceId),
        api.listCredentials(activeWorkspaceId),
      ]);
      setProviders(pRes.items || []);
      setCredentials(cRes.items || []);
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
          <h1 className="page-title">AI Model Providers</h1>
          <p className="page-subtitle">Provider-independent inference registry supporting Ollama, OpenAI-compatible APIs, and built-in deterministic analysis.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3">
        <form
          className="card"
          onSubmit={async (e) => {
            e.preventDefault();
            setError("");
            try {
              await api.createModelProvider(activeWorkspaceId, {
                name,
                provider_type: ptype,
                base_url: baseUrl,
                default_model: model,
                credential_id: credId || null,
              });
              setName("");
              await load();
            } catch (err) {
              setError(err.message);
            }
          }}
        >
          <div className="card-header">
            <h2 className="card-title">Register Model Provider</h2>
          </div>
          <div className="field">
            <label className="field-label">Display Name</label>
            <input className="input" required value={name} onChange={(e) => setName(e.target.value)} placeholder="Local Ollama Lab" />
          </div>
          <div className="field">
            <label className="field-label">Provider Type</label>
            <select className="select" value={ptype} onChange={(e) => setPtype(e.target.value)}>
              <option value="ollama">ollama (Local)</option>
              <option value="openai_compatible">openai_compatible</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label">Base URL</label>
            <input className="input mono" required value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
          </div>
          <div className="field">
            <label className="field-label">Default Model</label>
            <input className="input mono" required value={model} onChange={(e) => setModel(e.target.value)} />
          </div>
          <div className="field">
            <label className="field-label">API Key Credential (for remote providers)</label>
            <select className="select" value={credId} onChange={(e) => setCredId(e.target.value)}>
              <option value="">None (Local)</option>
              {credentials.map((c) => (
                <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>
              ))}
            </select>
          </div>
          <button className="btn btn-primary"><Plus size={13} /> Add Provider</button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Configured Providers ({providers.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Type</th>
                  <th>Model</th>
                  <th>Endpoint</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {providers.map((p) => (
                  <tr key={p.id}>
                    <td>{p.name} {p.is_default && <span className="badge badge-accent">default</span>}</td>
                    <td className="mono">{p.provider_type}</td>
                    <td className="mono">{p.default_model}</td>
                    <td className="mono">{p.base_url || "-"}</td>
                    <td>
                      {p.provider_type !== "local_policy_analyzer" && (
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={async () => {
                            await api.deleteModelProvider(activeWorkspaceId, p.id);
                            await load();
                          }}
                        >
                          <Trash2 size={12} />
                        </button>
                      )}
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

export function WorkerManagementPage() {
  const { activeWorkspaceId } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      setData(await api.getWorkers(activeWorkspaceId));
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
          <h1 className="page-title">Worker & Queue Management</h1>
          <p className="page-subtitle">Concurrency boundaries, timeout enforcement, and Redis queue status.</p>
        </div>
        <button className="btn btn-sm" onClick={load}><RefreshCw size={12} /> Refresh</button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {data && (
        <>
          <div className="grid grid-4" style={{ marginBottom: 14 }}>
            <div className="card"><div className="stat-label">Execution Mode</div><div className="mono">{data.status.mode}</div></div>
            <div className="card"><div className="stat-label">Concurrency Cap</div><div className="stat-value">{data.status.max_concurrency}</div></div>
            <div className="card"><div className="stat-label">Running / Queued</div><div className="stat-value">{data.status.running_jobs} / {data.status.queued_jobs}</div></div>
            <div className="card"><div className="stat-label">Redis Queue</div><StatusBadge value={data.status.redis_status === "reachable" ? "healthy" : "requires_configuration"} label={data.status.redis_status} /></div>
          </div>

          <div className="card">
            <div className="card-header"><h2 className="card-title">Tracked Worker Jobs ({data.jobs.length})</h2></div>
            {data.jobs.length === 0 ? (
              <div style={{ color: "var(--text-muted)" }}>No background worker jobs queued in this session.</div>
            ) : (
              <div className="table-wrap">
                <table className="flaw-table">
                  <thead><tr><th>Job ID</th><th>Label</th><th>Status</th><th /></tr></thead>
                  <tbody>
                    {data.jobs.map((j) => (
                      <tr key={j.job_id}>
                        <td className="mono">{j.job_id.slice(0, 10)}</td>
                        <td>{j.label}</td>
                        <td><StatusBadge value={j.status} /></td>
                        <td>
                          {j.status === "running" && (
                            <button className="btn btn-sm btn-danger" onClick={() => api.cancelWorkerJob(activeWorkspaceId, j.job_id).then(load)}>
                              <Square size={12} /> Cancel
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

export function SettingsPage() {
  const { activeWorkspace, activeWorkspaceId, refreshSession } = useApp();
  const [name, setName] = useState(activeWorkspace?.name || "");
  const [newWsName, setNewWsName] = useState("");
  const [newWsType, setNewWsType] = useState("team");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    setName(activeWorkspace?.name || "");
  }, [activeWorkspace]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Workspace Settings</h1>
          <p className="page-subtitle">Configure workspace identity or create isolated team workspaces.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-info">{notice}</div>}

      <div className="grid grid-2">
        <form
          className="card"
          onSubmit={async (e) => {
            e.preventDefault();
            setError("");
            try {
              await api.updateWorkspace(activeWorkspaceId, { name });
              await refreshSession();
              setNotice("Workspace updated.");
            } catch (err) {
              setError(err.message);
            }
          }}
        >
          <div className="card-header"><h2 className="card-title">Active Workspace</h2></div>
          <div className="field">
            <label className="field-label">Workspace Name</label>
            <input className="input" required value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <button className="btn btn-primary">Save Settings</button>
        </form>

        <form
          className="card"
          onSubmit={async (e) => {
            e.preventDefault();
            setError("");
            try {
              await api.createWorkspace({ name: newWsName, workspace_type: newWsType });
              setNewWsName("");
              await refreshSession();
              setNotice("Created new isolated workspace.");
            } catch (err) {
              setError(err.message);
            }
          }}
        >
          <div className="card-header"><h2 className="card-title">Create Team / Personal Workspace</h2></div>
          <div className="field">
            <label className="field-label">Workspace Name</label>
            <input className="input" required value={newWsName} onChange={(e) => setNewWsName(e.target.value)} placeholder="AppSec Red Team" />
          </div>
          <div className="field">
            <label className="field-label">Type</label>
            <select className="select" value={newWsType} onChange={(e) => setNewWsType(e.target.value)}>
              <option value="team">Team Workspace</option>
              <option value="personal">Personal Workspace</option>
            </select>
          </div>
          <button className="btn btn-primary"><Plus size={13} /> Provision Workspace</button>
        </form>
      </div>
    </div>
  );
}

export function SystemHealthPage() {
  const [health, setHealth] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    api.getHealth().then(setHealth).catch((e) => setError(e.message));
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">System Health</h1>
          <p className="page-subtitle">Real-time database dialect, API version, worker pool, and WebSocket runtime status.</p>
        </div>
        <button className="btn btn-sm" onClick={load}><RefreshCw size={12} /> Probe</button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {health && (
        <div className="card">
          <div className="row" style={{ marginBottom: 10 }}>
            <StatusBadge value={health.status === "healthy" ? "healthy" : "degraded"} label={health.status} />
            <span className="mono">FLAW Core v{health.version}</span>
            <span className="badge">{health.environment}</span>
          </div>
          <pre className="pre-box">{JSON.stringify(health, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}

export function DocumentationPage() {
  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">FLAW Documentation & Safety Architecture</h1>
          <p className="page-subtitle">Reference guide for Scope Guardian, Workflow Studio, Tool Bridge SDK, and Tauri Desktop.</p>
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-header"><h2 className="card-title">Scope Guardian Enforcement Order</h2></div>
          <ol style={{ margin: 0, paddingLeft: 18, color: "var(--text-secondary)", lineHeight: 1.7 }}>
            <li>Default decision is strictly <strong>DENY</strong> if program, project, or policy is missing/expired.</li>
            <li>Verify linked project <code>authorization_status == "active"</code> and time window.</li>
            <li>Verify rate limit, concurrency, UTC window, and tool allow/block list.</li>
            <li>Evaluate <strong>OUT-OF-SCOPE exclusions before IN-SCOPE rules</strong> across domains, wildcards, IPs, CIDRs, and paths.</li>
            <li>Verify allowed HTTP methods, ports, DNS-resolved IPs, and redirect behavior.</li>
            <li>Require explicit approved <code>ApprovalRequest</code> for active tools.</li>
            <li>Write every ALLOW/DENY evaluation to immutable <code>audit_events</code>.</li>
          </ol>
        </div>

        <div className="card">
          <div className="card-header"><h2 className="card-title">Architecture & Developer Paths</h2></div>
          <ul style={{ margin: 0, paddingLeft: 18, color: "var(--text-secondary)", lineHeight: 1.7 }}>
            <li><strong>Backend Core:</strong> FastAPI + SQLAlchemy 2.0 + Alembic migrations (PostgreSQL 18 / SQLite local).</li>
            <li><strong>Tool Integration Bridge:</strong> Extend <code>BaseToolAdapter</code> via <code>sdk/flaw_sdk</code> with health probe & normalized schemas.</li>
            <li><strong>Workflow Studio:</strong> Native React Flow DAG editor + AST-sandboxed expressions + n8n JSON import/export.</li>
            <li><strong>AI Analysts:</strong> 8 specialized advisory agents supporting Ollama, OpenAI-compatible APIs, and local deterministic analysis.</li>
            <li><strong>Desktop Client:</strong> Tauri 2 native wrapper in <code>desktop/</code> with audited narrow IPC commands (no arbitrary shell exec).</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
