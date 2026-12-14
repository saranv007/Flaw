import React, { useCallback, useEffect, useState } from "react";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

export function ProgramsPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [programs, setPrograms] = useState([]);
  const [projects, setProjects] = useState([]);
  const [credentials, setCredentials] = useState([]);
  const [selectedId, setSelectedId] = useState("");
  const [notes, setNotes] = useState([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // Create program form
  const [name, setName] = useState("");
  const [handle, setHandle] = useState("");
  const [projectId, setProjectId] = useState("");
  const [platform, setPlatform] = useState("manual");
  const [policyMd, setPolicyMd] = useState("# Scope & Rules\nFollow responsible disclosure and rate limits.");
  const [maxRate, setMaxRate] = useState(30);
  const [inScopeDomain, setInScopeDomain] = useState("");

  // Scope form
  const [scopeType, setScopeType] = useState("wildcard");
  const [scopeIdent, setScopeIdent] = useState("");
  const [scopeIn, setScopeIn] = useState(true);

  // Policy update
  const [policyUpdateMd, setPolicyUpdateMd] = useState("");

  // HackerOne sync
  const [h1CredId, setH1CredId] = useState("");
  const [h1Handle, setH1Handle] = useState("");

  // Note form
  const [noteTitle, setNoteTitle] = useState("");
  const [noteBody, setNoteBody] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [pr, pj, cr] = await Promise.all([
        api.listPrograms(activeWorkspaceId),
        api.listProjects(activeWorkspaceId),
        api.listCredentials(activeWorkspaceId),
      ]);
      const list = pr.items || [];
      setPrograms(list);
      setProjects(pj.items || []);
      setCredentials((cr.items || []).filter((c) => c.provider === "hackerone"));
      if (list.length && !list.some((p) => p.id === selectedId)) {
        setSelectedId(list[0].id);
      }
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId, selectedId]);

  useEffect(() => {
    load();
  }, [load]);

  const selected = programs.find((p) => p.id === selectedId) || null;

  useEffect(() => {
    if (!activeWorkspaceId || !selectedId) return;
    api.listNotes(activeWorkspaceId, selectedId).then((r) => setNotes(r.items || [])).catch(() => {});
    if (selected?.policy?.versions?.[0]) {
      setPolicyUpdateMd(selected.policy.versions[0].policy_markdown || "");
    }
  }, [activeWorkspaceId, selectedId, selected]);

  const handleCreateProgram = async (e) => {
    e.preventDefault();
    setError("");
    setNotice("");
    try {
      const scope_entries = inScopeDomain.trim()
        ? [
            {
              asset_type: inScopeDomain.startsWith("*.") ? "wildcard" : "domain",
              identifier: inScopeDomain.trim(),
              is_in_scope: true,
            },
          ]
        : [];
      const created = await api.createProgram(activeWorkspaceId, {
        name,
        handle,
        project_id: projectId || null,
        platform,
        policy_markdown: policyMd,
        max_rate_rpm: Number(maxRate),
        scope_entries,
      });
      setName("");
      setHandle("");
      setInScopeDomain("");
      setSelectedId(created.id);
      setNotice(`Registered program '${created.name}' with initial policy v1.`);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleAddScope = async (e) => {
    e.preventDefault();
    if (!selected) return;
    setError("");
    try {
      await api.addScopeEntry(activeWorkspaceId, selected.id, {
        asset_type: scopeType,
        identifier: scopeIdent,
        is_in_scope: scopeIn,
      });
      setScopeIdent("");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleSavePolicy = async () => {
    if (!selected) return;
    setError("");
    try {
      await api.updatePolicy(activeWorkspaceId, selected.id, { policy_markdown: policyUpdateMd });
      setNotice("Saved new policy version and computed diff.");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleH1Sync = async () => {
    if (!h1CredId) return;
    setError("");
    setNotice("");
    try {
      const res = await api.syncHackerOne(activeWorkspaceId, {
        credential_id: h1CredId,
        handle: h1Handle.trim() || null,
      });
      setNotice(`HackerOne sync complete: ${res.synced.length} program(s) processed.`);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleCreateNote = async (e) => {
    e.preventDefault();
    if (!selected) return;
    try {
      await api.createNote(activeWorkspaceId, {
        title: noteTitle,
        content_markdown: noteBody,
        program_id: selected.id,
      });
      setNoteTitle("");
      setNoteBody("");
      const r = await api.listNotes(activeWorkspaceId, selected.id);
      setNotes(r.items || []);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Bug Bounty Programs & Scope Policies</h1>
          <p className="page-subtitle">Manage HackerOne or private programs, policy version diffs, in-scope/out-of-scope rules, and notes.</p>
        </div>
      </div>

      {error && <div className="banner banner-error">{error}</div>}
      {notice && <div className="banner banner-info">{notice}</div>}

      <div className="grid grid-3" style={{ marginBottom: 14 }}>
        <form className="card" onSubmit={handleCreateProgram}>
          <div className="card-header">
            <h2 className="card-title">Register Program</h2>
          </div>
          <div className="field">
            <label className="field-label">Program Name</label>
            <input className="input" required value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Bug Bounty" />
          </div>
          <div className="field">
            <label className="field-label">Handle</label>
            <input className="input" required value={handle} onChange={(e) => setHandle(e.target.value)} placeholder="acme-security" />
          </div>
          <div className="grid grid-2">
            <div className="field">
              <label className="field-label">Platform</label>
              <select className="select" value={platform} onChange={(e) => setPlatform(e.target.value)}>
                <option value="manual">Manual / Private</option>
                <option value="hackerone">HackerOne</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label">Max Rate (RPM)</label>
              <input className="input" type="number" min={1} max={600} value={maxRate} onChange={(e) => setMaxRate(e.target.value)} />
            </div>
          </div>
          <div className="field">
            <label className="field-label">Linked Authorized Project</label>
            <select className="select" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
              <option value="">None (Standalone)</option>
              {projects.map((pj) => (
                <option key={pj.id} value={pj.id}>
                  {pj.name} [{pj.authorization_status}]
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Initial In-Scope Domain / Wildcard</label>
            <input className="input" value={inScopeDomain} onChange={(e) => setInScopeDomain(e.target.value)} placeholder="*.example.com" />
          </div>
          <div className="field">
            <label className="field-label">Policy Markdown</label>
            <textarea className="textarea" rows={3} value={policyMd} onChange={(e) => setPolicyMd(e.target.value)} />
          </div>
          <button className="btn btn-primary">
            <Plus size={13} /> Register Program
          </button>

          <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border-subtle)" }}>
            <div className="card-title" style={{ marginBottom: 6 }}>HackerOne API v1 Sync</div>
            {credentials.length === 0 ? (
              <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                Add a <code>hackerone</code> credential (username + api_token) in System → Credentials to enable authorized API sync.
              </div>
            ) : (
              <>
                <div className="field">
                  <select className="select" value={h1CredId} onChange={(e) => setH1CredId(e.target.value)}>
                    <option value="">Select HackerOne Credential</option>
                    {credentials.map((c) => (
                      <option key={c.id} value={c.id}>{c.name}</option>
                    ))}
                  </select>
                </div>
                <div className="row">
                  <input className="input" placeholder="Optional handle" value={h1Handle} onChange={(e) => setH1Handle(e.target.value)} />
                  <button type="button" className="btn btn-sm" onClick={handleH1Sync}>
                    <RefreshCw size={12} /> Sync
                  </button>
                </div>
              </>
            )}
          </div>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Registered Programs ({programs.length})</h2>
            {selected && (
              <select className="select" style={{ width: 240 }} value={selectedId} onChange={(e) => setSelectedId(e.target.value)}>
                {programs.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} (@{p.handle})
                  </option>
                ))}
              </select>
            )}
          </div>

          {!selected ? (
            <div style={{ color: "var(--text-muted)" }}>Register a bug bounty program on the left to manage scope and policy versions.</div>
          ) : (
            <div>
              <div className="row-wrap" style={{ marginBottom: 12 }}>
                <StatusBadge value={selected.state} />
                <span className="badge">{selected.platform}</span>
                <span className="badge">default: {selected.policy?.default_decision || "DENY"}</span>
                <span className="badge">rate limit: {selected.policy?.max_rate_rpm || 0} rpm</span>
                <span className="badge">
                  active approval: {selected.policy?.require_approval_for_active ? "required" : "optional"}
                </span>
              </div>

              <div className="card-elevated" style={{ marginBottom: 12 }}>
                <div className="card-header">
                  <span className="card-title">Scope Rules ({selected.scope_entries.length})</span>
                </div>
                <form className="row" style={{ marginBottom: 10 }} onSubmit={handleAddScope}>
                  <select className="select" style={{ width: 120 }} value={scopeType} onChange={(e) => setScopeType(e.target.value)}>
                    <option value="wildcard">wildcard</option>
                    <option value="domain">domain</option>
                    <option value="ip">ip</option>
                    <option value="cidr">cidr</option>
                    <option value="url">url</option>
                    <option value="api">api</option>
                  </select>
                  <input
                    className="input"
                    required
                    placeholder="*.example.com or 198.51.100.0/24"
                    value={scopeIdent}
                    onChange={(e) => setScopeIdent(e.target.value)}
                  />
                  <select className="select" style={{ width: 140 }} value={String(scopeIn)} onChange={(e) => setScopeIn(e.target.value === "true")}>
                    <option value="true">IN SCOPE</option>
                    <option value="false">OUT OF SCOPE</option>
                  </select>
                  <button className="btn btn-sm btn-primary">Add Rule</button>
                </form>

                <div className="table-wrap">
                  <table className="flaw-table">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Type</th>
                        <th>Identifier</th>
                        <th>Methods</th>
                        <th>Ports</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {selected.scope_entries.map((s) => (
                        <tr key={s.id}>
                          <td>
                            <StatusBadge value={s.is_in_scope ? "allow" : "deny"} label={s.is_in_scope ? "IN SCOPE" : "EXCLUDED"} />
                          </td>
                          <td className="mono">{s.asset_type}</td>
                          <td className="mono">{s.identifier}</td>
                          <td className="mono">{(s.allowed_methods || []).join(",")}</td>
                          <td className="mono">{(s.allowed_ports || []).join(",")}</td>
                          <td>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={async () => {
                                await api.deleteScopeEntry(activeWorkspaceId, selected.id, s.id);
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

              <div className="grid grid-2">
                <div className="card-elevated">
                  <div className="card-header">
                    <span className="card-title">Policy & Version Diff</span>
                    <button className="btn btn-sm" onClick={handleSavePolicy}>Save Version</button>
                  </div>
                  <textarea className="textarea" rows={5} value={policyUpdateMd} onChange={(e) => setPolicyUpdateMd(e.target.value)} />
                  <div style={{ marginTop: 8 }}>
                    {(selected.policy?.versions || []).slice(0, 4).map((v) => (
                      <div
                        key={v.id}
                        style={{ fontSize: 11.5, padding: "4px 0", borderBottom: "1px solid var(--border-subtle)", cursor: "pointer" }}
                        onClick={() => setInspectorData({ title: `Policy v${v.version_number}`, subtitle: v.checksum.slice(0, 16), payload: v })}
                      >
                        <span className="mono">v{v.version_number}</span> · {new Date(v.created_at).toLocaleString()} · {v.checksum.slice(0, 10)}
                      </div>
                    ))}
                  </div>
                </div>

                <div className="card-elevated">
                  <div className="card-header">
                    <span className="card-title">Program Research Notes ({notes.length})</span>
                  </div>
                  <form onSubmit={handleCreateNote} style={{ marginBottom: 8 }}>
                    <input className="input" style={{ marginBottom: 6 }} required placeholder="Note title" value={noteTitle} onChange={(e) => setNoteTitle(e.target.value)} />
                    <textarea className="textarea" rows={2} style={{ marginBottom: 6 }} placeholder="Scope caveats, auth headers, test accounts..." value={noteBody} onChange={(e) => setNoteBody(e.target.value)} />
                    <button className="btn btn-sm">Add Note</button>
                  </form>
                  {notes.map((n) => (
                    <div key={n.id} style={{ padding: "6px 0", borderTop: "1px solid var(--border-subtle)" }}>
                      <div style={{ fontWeight: 500 }}>{n.title}</div>
                      <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>{n.content_markdown}</div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
