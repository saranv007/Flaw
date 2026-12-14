import React, { useCallback, useEffect, useState } from "react";
import { Bot, Compass, Play, RefreshCw, Save } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

export function AiAgentsPage() {
  const { activeWorkspaceId } = useApp();
  const [agents, setAgents] = useState([]);
  const [providers, setProviders] = useState([]);
  const [programs, setPrograms] = useState([]);
  const [findings, setFindings] = useState([]);
  const [history, setHistory] = useState({ totals: {}, items: [] });

  const [selectedKey, setSelectedKey] = useState("program_analyst");
  const [promptEdit, setPromptEdit] = useState("");
  const [question, setQuestion] = useState("Analyze stored scope and recommend safe next steps.");
  const [programId, setProgramId] = useState("");
  const [findingId, setFindingId] = useState("");
  const [providerId, setProviderId] = useState("");
  const [lastOutput, setLastOutput] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [agRes, prRes, pgRes, fdRes, hiRes] = await Promise.all([
        api.listAgents(activeWorkspaceId),
        api.listModelProviders(activeWorkspaceId),
        api.listPrograms(activeWorkspaceId),
        api.listFindings(activeWorkspaceId),
        api.getAgentHistory(activeWorkspaceId),
      ]);
      const agList = agRes.items || [];
      setAgents(agList);
      setProviders(prRes.items || []);
      setPrograms(pgRes.items || []);
      setFindings(fdRes.items || []);
      setHistory(hiRes);
      const cur = agList.find((a) => a.agent_key === selectedKey) || agList[0];
      if (cur) {
        setSelectedKey(cur.agent_key);
        setPromptEdit(cur.system_prompt);
      }
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId, selectedKey]);

  useEffect(() => {
    load();
  }, [load]);

  const currentAgent = agents.find((a) => a.agent_key === selectedKey) || null;

  const runAgent = async () => {
    if (!currentAgent) return;
    setBusy(true);
    setError("");
    try {
      const res = await api.executeAgent(activeWorkspaceId, currentAgent.agent_key, {
        question,
        provider_id: providerId || null,
        context: {
          program_id: programId || null,
          finding_id: findingId || null,
        },
      });
      setLastOutput(res);
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const savePrompt = async () => {
    if (!currentAgent) return;
    try {
      await api.updateAgent(activeWorkspaceId, currentAgent.agent_key, { system_prompt: promptEdit });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">FLAW Multi-Agent Research Intelligence</h1>
          <p className="page-subtitle">8 specialized research analysts with provider-independent execution, token/cost tracking, and advisory-only output gates.</p>
        </div>
        <div className="row">
          <span className="badge">Runs: {history.totals?.executions || 0}</span>
          <span className="badge">Tokens: {history.totals?.total_tokens || 0}</span>
          <span className="badge">Cost: ${(history.totals?.estimated_cost_usd || 0).toFixed(4)}</span>
        </div>
      </div>

      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3" style={{ marginBottom: 14 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">Specialized Agents ({agents.length})</h2>
          </div>
          {agents.map((a) => (
            <button
              key={a.agent_key}
              className={`nav-item ${selectedKey === a.agent_key ? "active" : ""}`}
              style={{ marginBottom: 4 }}
              onClick={() => {
                setSelectedKey(a.agent_key);
                setPromptEdit(a.system_prompt);
              }}
            >
              <Bot size={13} />
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ fontWeight: 500 }}>{a.name}</div>
                <div style={{ fontSize: 10.5, color: "var(--text-muted)" }}>{a.specialty}</div>
              </div>
            </button>
          ))}
        </div>

        <div className="card" style={{ gridColumn: "span 2" }}>
          {currentAgent && (
            <>
              <div className="card-header">
                <div>
                  <h2 className="card-title">{currentAgent.name}</h2>
                  <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>{currentAgent.description}</div>
                </div>
                <StatusBadge value={currentAgent.requires_human_approval ? "warning" : "available"} label="Advisory Only" />
              </div>

              <div className="grid grid-3">
                <div className="field">
                  <label className="field-label">Model Provider</label>
                  <select className="select" value={providerId} onChange={(e) => setProviderId(e.target.value)}>
                    <option value="">Workspace Default</option>
                    {providers.map((p) => (
                      <option key={p.id} value={p.id}>{p.name} ({p.default_model})</option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">Program Context</label>
                  <select className="select" value={programId} onChange={(e) => setProgramId(e.target.value)}>
                    <option value="">None</option>
                    {programs.map((p) => (
                      <option key={p.id} value={p.id}>{p.name}</option>
                    ))}
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">Finding Context</label>
                  <select className="select" value={findingId} onChange={(e) => setFindingId(e.target.value)}>
                    <option value="">None</option>
                    {findings.map((f) => (
                      <option key={f.id} value={f.id}>{f.title}</option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="field">
                <label className="field-label">Research Task / Question</label>
                <textarea className="textarea" rows={2} value={question} onChange={(e) => setQuestion(e.target.value)} />
              </div>

              <div className="field">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <label className="field-label">System Prompt</label>
                  <button className="btn btn-ghost btn-sm" onClick={savePrompt}>
                    <Save size={11} /> Save Prompt
                  </button>
                </div>
                <textarea className="textarea" rows={3} value={promptEdit} onChange={(e) => setPromptEdit(e.target.value)} />
              </div>

              <button className="btn btn-primary" onClick={runAgent} disabled={busy}>
                <Play size={13} /> {busy ? "Analyzing..." : `Run ${currentAgent.name}`}
              </button>

              {lastOutput && (
                <div style={{ marginTop: 12 }}>
                  <div className="row" style={{ marginBottom: 6 }}>
                    <StatusBadge value="allow" label={`${lastOutput.provider_used} · ${lastOutput.model_used}`} />
                    <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {lastOutput.prompt_tokens + lastOutput.completion_tokens} tokens · {lastOutput.duration_ms}ms
                    </span>
                  </div>
                  <div style={{ marginBottom: 6 }}>{lastOutput.explanation}</div>
                  <pre className="pre-box">{JSON.stringify(lastOutput.output, null, 2)}</pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h2 className="card-title">Agent Execution Audit History</h2>
        </div>
        <div className="table-wrap">
          <table className="flaw-table">
            <thead>
              <tr>
                <th>Agent</th>
                <th>Provider / Model</th>
                <th>Explanation</th>
                <th>Tokens</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {(history.items || []).map((h) => (
                <tr key={h.id}>
                  <td className="mono">{h.agent_key}</td>
                  <td className="mono">{h.provider_used} ({h.model_used})</td>
                  <td>{h.explanation}</td>
                  <td className="mono">{h.prompt_tokens + h.completion_tokens}</td>
                  <td>{new Date(h.created_at).toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function ResearchPlannerPage() {
  const { activeWorkspaceId } = useApp();
  const [programs, setPrograms] = useState([]);
  const [programId, setProgramId] = useState("");
  const [objective, setObjective] = useState("Map subdomains, verify HTTP security posture, and investigate API authorization boundaries.");
  const [plan, setPlan] = useState(null);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!activeWorkspaceId) return;
    api.listPrograms(activeWorkspaceId).then((r) => {
      const list = r.items || [];
      setPrograms(list);
      if (list.length) setProgramId(list[0].id);
    }).catch(() => {});
  }, [activeWorkspaceId]);

  const buildPlan = async (e) => {
    e.preventDefault();
    setError("");
    try {
      setPlan(await api.generatePlan(activeWorkspaceId, { program_id: programId, objective }));
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">FLAW Research Planner</h1>
          <p className="page-subtitle">Synthesizes multi-stage authorized investigation plans from program policy, scope, inventory, and tool readiness.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <form className="card" style={{ marginBottom: 14 }} onSubmit={buildPlan}>
        <div className="grid grid-3">
          <div className="field">
            <label className="field-label">Authorized Program</label>
            <select className="select" required value={programId} onChange={(e) => setProgramId(e.target.value)}>
              <option value="">Select Program...</option>
              {programs.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </div>
          <div className="field" style={{ gridColumn: "span 2" }}>
            <label className="field-label">Research Objective</label>
            <div className="row">
              <input className="input" required value={objective} onChange={(e) => setObjective(e.target.value)} />
              <button className="btn btn-primary" disabled={!programId}>
                <Compass size={13} /> Generate Plan
              </button>
            </div>
          </div>
        </div>
      </form>

      {plan && (
        <div className="grid">
          <div className="banner banner-warning">
            <span>Human review required before execution · Policy max rate: {plan.policy_limits.max_rate_rpm} rpm · Current assets: {plan.current_inventory_count}</span>
          </div>

          {plan.risks_and_restrictions.length > 0 && (
            <div className="card">
              <div className="card-title" style={{ marginBottom: 6 }}>Policy Risks & Restrictions</div>
              {plan.risks_and_restrictions.map((r, i) => (
                <div key={i} style={{ color: "var(--warning)", fontSize: 12 }}>• {r}</div>
              ))}
            </div>
          )}

          <div className="grid grid-2">
            {plan.stages.map((st) => (
              <div key={st.stage} className="card">
                <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                  <strong>Stage {st.stage}: {st.name}</strong>
                  <StatusBadge value={st.requires_human_approval ? "warning" : "available"} label={st.mode} />
                </div>
                <p style={{ color: "var(--text-secondary)", margin: "0 0 8px" }}>{st.description}</p>
                <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginBottom: 6 }}>
                  Expected evidence: {st.expected_evidence.join(", ")}
                </div>
                <div className="row-wrap">
                  {st.suggested_tools.map((t) => (
                    <span key={t.integration_id} className="badge">
                      {t.name}: {t.status}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export function CrossToolCorrelationPage() {
  const { activeWorkspaceId } = useApp();
  const [data, setData] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      setData(await api.getCorrelation(activeWorkspaceId));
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
          <h1 className="page-title">Cross-Tool Correlation Engine</h1>
          <p className="page-subtitle">Detects asset overlaps, technology-finding clusters, duplicate fingerprints, and posture gaps across adapters.</p>
        </div>
        <button className="btn btn-sm" onClick={load}>
          <RefreshCw size={12} /> Re-Correlate
        </button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      {data && (
        <>
          <div className="grid grid-4" style={{ marginBottom: 14 }}>
            <div className="card"><div className="stat-label">Assets</div><div className="stat-value">{data.summary.total_assets}</div></div>
            <div className="card"><div className="stat-label">Findings</div><div className="stat-value">{data.summary.total_findings}</div></div>
            <div className="card"><div className="stat-label">Relationships</div><div className="stat-value">{data.summary.asset_relationships}</div></div>
            <div className="card"><div className="stat-label">Correlations</div><div className="stat-value">{data.summary.correlations_detected}</div></div>
          </div>

          <div className="grid">
            {data.correlations.length === 0 ? (
              <div className="card" style={{ color: "var(--text-muted)" }}>No cross-tool correlations detected yet.</div>
            ) : (
              data.correlations.map((c, idx) => (
                <div key={idx} className="card">
                  <div className="row" style={{ marginBottom: 6 }}>
                    <StatusBadge value={c.severity} />
                    <strong>{c.title}</strong>
                    <span className="badge">{c.correlation_type}</span>
                  </div>
                  <div style={{ color: "var(--text-secondary)", marginBottom: 8 }}>{c.recommendation}</div>
                  <pre className="pre-box">{JSON.stringify(c.entities, null, 2)}</pre>
                </div>
              ))
            )}
          </div>
        </>
      )}
    </div>
  );
}

export function FindingFingerprintsPage() {
  const { activeWorkspaceId } = useApp();
  const [items, setItems] = useState([]);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!activeWorkspaceId) return;
    api.listFingerprints(activeWorkspaceId).then((r) => setItems(r.items || [])).catch((e) => setError(e.message));
  }, [activeWorkspaceId]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Finding Fingerprints</h1>
          <p className="page-subtitle">Canonical normalized signatures used to flag potential duplicates without auto-discarding findings.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}
      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Fingerprint SHA-256</th>
              <th>Canonical Signature</th>
              <th>Finding ID</th>
            </tr>
          </thead>
          <tbody>
            {items.map((fp) => (
              <tr key={fp.id}>
                <td className="mono">{fp.fingerprint_hash}</td>
                <td className="mono">{fp.canonical_signature}</td>
                <td className="mono">{fp.finding_id}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
