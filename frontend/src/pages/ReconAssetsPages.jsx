import React, { useCallback, useEffect, useState } from "react";
import { Play, ShieldCheck, Trash2, Check, X } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

export function AssetInventoryPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [assets, setAssets] = useState([]);
  const [techs, setTechs] = useState([]);
  const [programs, setPrograms] = useState([]);
  const [assetType, setAssetType] = useState("subdomain");
  const [value, setValue] = useState("");
  const [programId, setProgramId] = useState("");
  const [techInput, setTechInput] = useState("");
  const [inScope, setInScope] = useState(true);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [aRes, pRes] = await Promise.all([
        api.listAssets(activeWorkspaceId),
        api.listPrograms(activeWorkspaceId),
      ]);
      setAssets(aRes.items || []);
      setTechs(aRes.technology_inventory || []);
      setPrograms(pRes.items || []);
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleAdd = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.createAsset(activeWorkspaceId, {
        asset_type: assetType,
        value,
        program_id: programId || null,
        in_scope: inScope,
        technologies: techInput.split(",").map((t) => t.trim()).filter(Boolean),
      });
      setValue("");
      setTechInput("");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Asset Inventory & Technology Stack</h1>
          <p className="page-subtitle">Deduplicated inventory across passive discovery, DNS intelligence, and authorized HTTP metadata.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3" style={{ marginBottom: 14 }}>
        <form className="card" onSubmit={handleAdd}>
          <div className="card-header">
            <h2 className="card-title">Register Asset</h2>
          </div>
          <div className="field">
            <label className="field-label">Type</label>
            <select className="select" value={assetType} onChange={(e) => setAssetType(e.target.value)}>
              <option value="domain">domain</option>
              <option value="subdomain">subdomain</option>
              <option value="ip">ip</option>
              <option value="url">url</option>
              <option value="service">service</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label">Value</label>
            <input className="input" required value={value} onChange={(e) => setValue(e.target.value)} placeholder="api.example.com" />
          </div>
          <div className="field">
            <label className="field-label">Program</label>
            <select className="select" value={programId} onChange={(e) => setProgramId(e.target.value)}>
              <option value="">Unassigned</option>
              {programs.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Technologies (comma separated)</label>
            <input className="input" value={techInput} onChange={(e) => setTechInput(e.target.value)} placeholder="nginx, postgresql, react" />
          </div>
          <label className="row" style={{ marginBottom: 10, fontSize: 12 }}>
            <input type="checkbox" checked={inScope} onChange={(e) => setInScope(e.target.checked)} />
            Mark as verified in-scope
          </label>
          <button className="btn btn-primary">Upsert Asset</button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Detected Technology Fingerprint Summary</h2>
          </div>
          {techs.length === 0 ? (
            <div style={{ color: "var(--text-muted)", marginBottom: 12 }}>No technologies fingerprinted yet.</div>
          ) : (
            <div className="row-wrap" style={{ marginBottom: 14 }}>
              {techs.map((t) => (
                <span key={t.name} className="badge badge-accent">
                  {t.name}: {t.count}
                </span>
              ))}
            </div>
          )}

          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Scope</th>
                  <th>Source</th>
                  <th>Tech</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {assets.map((a) => (
                  <tr
                    key={a.id}
                    style={{ cursor: "pointer" }}
                    onClick={() => setInspectorData({ title: a.value, subtitle: a.asset_type, payload: a })}
                  >
                    <td className="mono">{a.asset_type}</td>
                    <td className="mono">{a.value}</td>
                    <td>
                      <StatusBadge value={a.in_scope ? "allow" : "pending"} label={a.in_scope ? "IN SCOPE" : "UNVERIFIED"} />
                    </td>
                    <td>{a.source_tool}</td>
                    <td>{(a.technologies || []).join(", ") || "-"}</td>
                    <td>
                      <button
                        className="btn btn-ghost btn-sm"
                        onClick={async (e) => {
                          e.stopPropagation();
                          await api.deleteAsset(activeWorkspaceId, a.id);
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

export function ReconnaissancePage() {
  const { activeWorkspaceId } = useApp();
  const [programs, setPrograms] = useState([]);
  const [tools, setTools] = useState([]);
  const [approvals, setApprovals] = useState([]);

  const [programId, setProgramId] = useState("");
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("passive");
  const [adapterId, setAdapterId] = useState("flaw_dns_intel");
  const [approvalId, setApprovalId] = useState("");
  const [rateRpm, setRateRpm] = useState(10);

  const [scopeResult, setScopeResult] = useState(null);
  const [reconResult, setReconResult] = useState(null);
  const [justification, setJustification] = useState("Authorized single-target posture verification");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [pRes, tRes, aRes] = await Promise.all([
        api.listPrograms(activeWorkspaceId),
        api.listTools(activeWorkspaceId),
        api.listApprovals(activeWorkspaceId),
      ]);
      const pList = pRes.items || [];
      setPrograms(pList);
      if (pList.length && !programId) setProgramId(pList[0].id);
      setTools((tRes.items || []).filter((t) => t.category === "recon" || t.category === "scanner"));
      setApprovals(aRes.items || []);
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId, programId]);

  useEffect(() => {
    load();
  }, [load]);

  const checkScope = async () => {
    setError("");
    try {
      const res = await api.evaluateScope(activeWorkspaceId, {
        program_id: programId || null,
        target,
        tool_id: adapterId,
        operation_mode: mode,
        requested_rate_rpm: Number(rateRpm),
        approval_id: approvalId || null,
      });
      setScopeResult(res);
    } catch (err) {
      setError(err.message);
    }
  };

  const runRecon = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const res = await api.runRecon(activeWorkspaceId, {
        program_id: programId,
        target,
        mode,
        adapter_ids: [adapterId],
        approval_id: approvalId || null,
        rate_rpm: Number(rateRpm),
      });
      setReconResult(res);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const requestApproval = async () => {
    if (!target) return;
    setError("");
    try {
      const req = await api.createApproval(activeWorkspaceId, {
        program_id: programId || null,
        operation_type: "tool_execution",
        target_identifier: target,
        tool_or_agent_id: adapterId,
        justification,
      });
      setApprovalId(req.id);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const decide = async (id, decision) => {
    try {
      await api.decideApproval(activeWorkspaceId, id, { decision, review_note: `Reviewed in UI (${decision})` });
      if (decision === "approved") setApprovalId(id);
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Reconnaissance Intelligence & Scope Guardian</h1>
          <p className="page-subtitle">Passive collection is strictly separated from active probing. Every target operation requires Scope Guardian ALLOW.</p>
        </div>
      </div>

      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-2" style={{ marginBottom: 14 }}>
        <form className="card" onSubmit={runRecon}>
          <div className="card-header">
            <h2 className="card-title">Scope-Gated Reconnaissance Runner</h2>
          </div>

          <div className="field">
            <label className="field-label">Authorized Program</label>
            <select className="select" required value={programId} onChange={(e) => setProgramId(e.target.value)}>
              <option value="">Select Program...</option>
              {programs.map((p) => (
                <option key={p.id} value={p.id}>{p.name} (@{p.handle})</option>
              ))}
            </select>
          </div>

          <div className="grid grid-2">
            <div className="field">
              <label className="field-label">Collection Mode</label>
              <select className="select" value={mode} onChange={(e) => setMode(e.target.value)}>
                <option value="passive">Passive Intelligence</option>
                <option value="active">Active Inspection (Approval Required)</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label">Tool Adapter</label>
              <select className="select" value={adapterId} onChange={(e) => setAdapterId(e.target.value)}>
                {tools.map((t) => (
                  <option key={t.integration_id} value={t.integration_id}>
                    {t.name} ({t.permission_classification} · {t.status})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-2">
            <div className="field">
              <label className="field-label">Target Domain / IP / URL</label>
              <input className="input" required value={target} onChange={(e) => setTarget(e.target.value)} placeholder="api.example.com" />
            </div>
            <div className="field">
              <label className="field-label">Rate Limit (RPM)</label>
              <input className="input" type="number" min={1} max={200} value={rateRpm} onChange={(e) => setRateRpm(e.target.value)} />
            </div>
          </div>

          {mode === "active" && (
            <div className="field">
              <label className="field-label">Approved Request ID (for active mode)</label>
              <select className="select" value={approvalId} onChange={(e) => setApprovalId(e.target.value)}>
                <option value="">None (Scope Guardian will require approval)</option>
                {approvals
                  .filter((a) => a.status === "approved")
                  .map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.tool_or_agent_id} → {a.target_identifier} ({a.id.slice(0, 8)})
                    </option>
                  ))}
              </select>
            </div>
          )}

          <div className="row-wrap">
            <button type="button" className="btn" onClick={checkScope}>
              <ShieldCheck size={13} /> Evaluate Scope Guardian
            </button>
            <button className="btn btn-primary" disabled={busy || !programId}>
              <Play size={13} /> {busy ? "Executing..." : "Run Authorized Recon"}
            </button>
            {mode === "active" && (
              <button type="button" className="btn" onClick={requestApproval}>
                Request Approval
              </button>
            )}
          </div>

          {scopeResult && (
            <div style={{ marginTop: 12 }} className="card-elevated">
              <div className="row" style={{ marginBottom: 6 }}>
                <StatusBadge value={scopeResult.decision} />
                <span style={{ fontWeight: 500 }}>{scopeResult.reason}</span>
              </div>
              <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                matched={scopeResult.matched_rule || "none"} · excluded={scopeResult.excluded_rule || "none"} · max_rpm={scopeResult.max_rate_rpm}
              </div>
            </div>
          )}
        </form>

        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Scope Guardian Approval Queue ({approvals.length})</h2>
          </div>
          <div className="field">
            <label className="field-label">Approval Justification (for new active request)</label>
            <input className="input" value={justification} onChange={(e) => setJustification(e.target.value)} />
          </div>
          {approvals.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>No approval requests queued.</div>
          ) : (
            <div className="table-wrap">
              <table className="flaw-table">
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {approvals.map((a) => (
                    <tr key={a.id}>
                      <td className="mono">{a.tool_or_agent_id}</td>
                      <td className="mono">{a.target_identifier}</td>
                      <td>
                        <StatusBadge value={a.status} />
                      </td>
                      <td>
                        {a.status === "pending" && (
                          <div className="row">
                            <button className="btn btn-sm" onClick={() => decide(a.id, "approved")}>
                              <Check size={12} /> Approve
                            </button>
                            <button className="btn btn-sm btn-danger" onClick={() => decide(a.id, "rejected")}>
                              <X size={12} />
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {reconResult && (
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Execution Output ({reconResult.mode})</h2>
            <span className="badge">
              Ingested: +{reconResult.total_ingested.created} created / {reconResult.total_ingested.updated} updated
            </span>
          </div>
          <pre className="pre-box">{JSON.stringify(reconResult.results, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}
