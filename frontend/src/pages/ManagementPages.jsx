import React, { useCallback, useEffect, useState } from "react";
import { Download, Eye, FileText, Send, Trash2, Upload } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

async function saveBlobResponse(response, fallbackFilename) {
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function EvidenceVaultPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [items, setItems] = useState([]);
  const [findings, setFindings] = useState([]);
  const [title, setTitle] = useState("");
  const [evType, setEvType] = useState("http_exchange");
  const [findingId, setFindingId] = useState("");
  const [fileName, setFileName] = useState("request.http");
  const [content, setContent] = useState("");
  const [uploadFile, setUploadFile] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [ev, fd] = await Promise.all([
        api.listEvidence(activeWorkspaceId),
        api.listFindings(activeWorkspaceId),
      ]);
      setItems(ev.items || []);
      setFindings(fd.items || []);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleSaveInline = async (e) => {
    e.preventDefault();
    setError("");
    try {
      if (uploadFile) {
        const form = new FormData();
        form.append("title", title || uploadFile.name);
        form.append("evidence_type", evType);
        if (findingId) form.append("finding_id", findingId);
        form.append("file", uploadFile);
        await api.uploadEvidence(activeWorkspaceId, form);
        setUploadFile(null);
      } else {
        await api.createInlineEvidence(activeWorkspaceId, {
          title,
          evidence_type: evType,
          finding_id: findingId || null,
          file_name: fileName,
          content,
        });
      }
      setTitle("");
      setContent("");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const preview = async (ev) => {
    try {
      const data = await api.previewEvidence(activeWorkspaceId, ev.id, true);
      setInspectorData({ title: `Sanitized Preview: ${ev.title}`, subtitle: `SHA-256: ${ev.sha256_hash.slice(0, 16)}`, payload: data.preview_text });
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Evidence Vault</h1>
          <p className="page-subtitle">SHA-256 hashed artifacts with provenance tracking, retention metadata, and automatic secret redaction on export.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="grid grid-3">
        <form className="card" onSubmit={handleSaveInline}>
          <div className="card-header">
            <h2 className="card-title">Store Evidence</h2>
          </div>
          <div className="field">
            <label className="field-label">Title</label>
            <input className="input" required value={title} onChange={(e) => setTitle(e.target.value)} placeholder="IDOR HTTP Response Capture" />
          </div>
          <div className="grid grid-2">
            <div className="field">
              <label className="field-label">Type</label>
              <select className="select" value={evType} onChange={(e) => setEvType(e.target.value)}>
                <option value="http_exchange">http_exchange</option>
                <option value="log">log</option>
                <option value="json">json</option>
                <option value="har">har</option>
                <option value="screenshot">screenshot</option>
                <option value="tool_output">tool_output</option>
                <option value="note">note</option>
              </select>
            </div>
            <div className="field">
              <label className="field-label">Linked Finding</label>
              <select className="select" value={findingId} onChange={(e) => setFindingId(e.target.value)}>
                <option value="">None</option>
                {findings.map((f) => (
                  <option key={f.id} value={f.id}>{f.title}</option>
                ))}
              </select>
            </div>
          </div>

          <div className="field">
            <label className="field-label">Upload File (Screenshot, HAR, JSON, Log)</label>
            <input type="file" className="input" onChange={(e) => setUploadFile(e.target.files?.[0] || null)} />
          </div>

          {!uploadFile && (
            <>
              <div className="field">
                <label className="field-label">File Name</label>
                <input className="input mono" value={fileName} onChange={(e) => setFileName(e.target.value)} />
              </div>
              <div className="field">
                <label className="field-label">Raw HTTP / Log Content (sanitized on export)</label>
                <textarea className="textarea" required rows={4} value={content} onChange={(e) => setContent(e.target.value)} />
              </div>
            </>
          )}
          <button className="btn btn-primary">
            <Upload size={13} /> Store & Hash Evidence
          </button>
        </form>

        <div className="card" style={{ gridColumn: "span 2" }}>
          <div className="card-header">
            <h2 className="card-title">Vault Records ({items.length})</h2>
          </div>
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Type</th>
                  <th>SHA-256</th>
                  <th>Size</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((ev) => (
                  <tr key={ev.id}>
                    <td>
                      <div style={{ fontWeight: 500 }}>{ev.title}</div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{ev.file_name}</div>
                    </td>
                    <td><span className="badge">{ev.evidence_type}</span></td>
                    <td className="mono">{ev.sha256_hash.slice(0, 14)}…</td>
                    <td className="mono">{ev.size_bytes} B</td>
                    <td>
                      <div className="row">
                        <button className="btn btn-sm" onClick={() => preview(ev)} title="Sanitized Preview">
                          <Eye size={12} />
                        </button>
                        <button
                          className="btn btn-sm"
                          onClick={async () => {
                            const resp = await api.downloadEvidence(activeWorkspaceId, ev.id, true);
                            await saveBlobResponse(resp, `sanitized_${ev.file_name}`);
                          }}
                          title="Export Sanitized"
                        >
                          <Download size={12} />
                        </button>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={async () => {
                            await api.deleteEvidence(activeWorkspaceId, ev.id);
                            await load();
                          }}
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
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

export function ReportsPage() {
  const { activeWorkspaceId, setInspectorData, navigate } = useApp();
  const [reports, setReports] = useState([]);
  const [findings, setFindings] = useState([]);
  const [findingId, setFindingId] = useState("");
  const [template, setTemplate] = useState("standard_v1");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [rRes, fRes] = await Promise.all([
        api.listReports(activeWorkspaceId),
        api.listFindings(activeWorkspaceId),
      ]);
      setReports(rRes.items || []);
      const fl = fRes.items || [];
      setFindings(fl);
      if (fl.length && !findingId) setFindingId(fl[0].id);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId, findingId]);

  useEffect(() => {
    load();
  }, [load]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.generateReport(activeWorkspaceId, { finding_id: findingId, template_name: template });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Vulnerability Reports</h1>
          <p className="page-subtitle">Generate secret-sanitized disclosure drafts and export as Markdown or PDF.</p>
        </div>
        <button className="btn btn-sm" onClick={() => navigate("/submissions")}>
          Go to Submissions
        </button>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <form className="card" style={{ marginBottom: 14 }} onSubmit={handleGenerate}>
        <div className="grid grid-3">
          <div className="field">
            <label className="field-label">Finding</label>
            <select className="select" required value={findingId} onChange={(e) => setFindingId(e.target.value)}>
              <option value="">Select Finding...</option>
              {findings.map((f) => (
                <option key={f.id} value={f.id}>{f.title}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Report Template</label>
            <select className="select" value={template} onChange={(e) => setTemplate(e.target.value)}>
              <option value="standard_v1">Standard Technical Disclosure</option>
              <option value="hackerone_disclosure_v1">HackerOne Structured Draft</option>
              <option value="executive_summary_v1">Executive Summary</option>
            </select>
          </div>
          <div className="field" style={{ justifyContent: "flex-end" }}>
            <button className="btn btn-primary" disabled={!findingId}>
              <FileText size={13} /> Generate Sanitized Report
            </button>
          </div>
        </div>
      </form>

      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Title</th>
              <th>Template</th>
              <th>Status</th>
              <th>Created</th>
              <th>Exports</th>
            </tr>
          </thead>
          <tbody>
            {reports.map((r) => (
              <tr
                key={r.id}
                style={{ cursor: "pointer" }}
                onClick={() => setInspectorData({ title: r.title, subtitle: r.template_name, payload: r.sanitized_content })}
              >
                <td style={{ fontWeight: 500 }}>{r.title}</td>
                <td className="mono">{r.template_name}</td>
                <td><StatusBadge value={r.status} /></td>
                <td>{new Date(r.created_at).toLocaleString()}</td>
                <td onClick={(e) => e.stopPropagation()}>
                  <div className="row">
                    <button
                      className="btn btn-sm"
                      onClick={async () => {
                        const resp = await api.downloadReportMarkdown(activeWorkspaceId, r.id);
                        await saveBlobResponse(resp, `flaw-report-${r.id.slice(0, 8)}.md`);
                      }}
                    >
                      <Download size={12} /> .md
                    </button>
                    <button
                      className="btn btn-sm"
                      onClick={async () => {
                        const resp = await api.downloadReportPdf(activeWorkspaceId, r.id);
                        await saveBlobResponse(resp, `flaw-report-${r.id.slice(0, 8)}.pdf`);
                      }}
                    >
                      <Download size={12} /> .pdf
                    </button>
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

export function SubmissionTrackingPage() {
  const { activeWorkspaceId } = useApp();
  const [submissions, setSubmissions] = useState([]);
  const [reports, setReports] = useState([]);
  const [reportId, setReportId] = useState("");
  const [platform, setPlatform] = useState("manual_export");
  const [extRef, setExtRef] = useState("");
  const [humanConfirmed, setHumanConfirmed] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [sRes, rRes] = await Promise.all([
        api.listSubmissions(activeWorkspaceId),
        api.listReports(activeWorkspaceId),
      ]);
      setSubmissions(sRes.items || []);
      const rl = rRes.items || [];
      setReports(rl);
      if (rl.length && !reportId) setReportId(rl[0].id);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId, reportId]);

  useEffect(() => {
    load();
  }, [load]);

  const submitConfirmed = async (e) => {
    e.preventDefault();
    setError("");
    try {
      await api.createSubmission(activeWorkspaceId, {
        report_id: reportId,
        platform,
        external_reference: extRef,
        human_confirmed: humanConfirmed,
      });
      setHumanConfirmed(false);
      setExtRef("");
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Submission Tracking</h1>
          <p className="page-subtitle">Automated external report submission is strictly blocked. Explicit human confirmation is mandatory.</p>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <form className="card" style={{ marginBottom: 14 }} onSubmit={submitConfirmed}>
        <div className="grid grid-3">
          <div className="field">
            <label className="field-label">Sanitized Report</label>
            <select className="select" required value={reportId} onChange={(e) => setReportId(e.target.value)}>
              <option value="">Select Report...</option>
              {reports.map((r) => (
                <option key={r.id} value={r.id}>{r.title}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label">Channel</label>
            <select className="select" value={platform} onChange={(e) => setPlatform(e.target.value)}>
              <option value="manual_export">Manual Portal Submission (Sanitized Draft)</option>
              <option value="hackerone_api">HackerOne Authorized Tracking</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label">External Reference / H1 Report #</label>
            <input className="input mono" value={extRef} onChange={(e) => setExtRef(e.target.value)} placeholder="H1-2948102" />
          </div>
        </div>
        <label className="row" style={{ marginBottom: 10, fontSize: 12 }}>
          <input type="checkbox" checked={humanConfirmed} onChange={(e) => setHumanConfirmed(e.target.checked)} />
          I confirm a human researcher reviewed this report, verified scope authorization, and checked all evidence for secret sanitization.
        </label>
        <button className="btn btn-primary" disabled={!reportId || !humanConfirmed}>
          <Send size={13} /> Confirm & Record Submission
        </button>
      </form>

      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Submission ID</th>
              <th>Platform</th>
              <th>External Ref</th>
              <th>Human Confirmed</th>
              <th>Status</th>
              <th>Update Triage State</th>
            </tr>
          </thead>
          <tbody>
            {submissions.map((s) => (
              <tr key={s.id}>
                <td className="mono">{s.id.slice(0, 10)}</td>
                <td>{s.platform}</td>
                <td className="mono">{s.external_reference || "-"}</td>
                <td><StatusBadge value={s.human_confirmed ? "allow" : "deny"} label={s.human_confirmed ? "CONFIRMED" : "UNCONFIRMED"} /></td>
                <td><StatusBadge value={s.status} /></td>
                <td>
                  <select
                    className="select"
                    style={{ width: 140, padding: "3px 6px" }}
                    value={s.status}
                    onChange={async (e) => {
                      await api.updateSubmission(activeWorkspaceId, s.id, { status: e.target.value });
                      await load();
                    }}
                  >
                    <option value="confirmed_manual">confirmed_manual</option>
                    <option value="submitted">submitted</option>
                    <option value="triaged">triaged</option>
                    <option value="resolved">resolved</option>
                    <option value="duplicate">duplicate</option>
                    <option value="informative">informative</option>
                  </select>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function AuditLogsPage() {
  const { activeWorkspaceId, setInspectorData } = useApp();
  const [items, setItems] = useState([]);
  const [actionFilter, setActionFilter] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const r = await api.getAuditLogs(activeWorkspaceId, actionFilter, decisionFilter);
      setItems(r.items || []);
    } catch (e) {
      setError(e.message);
    }
  }, [activeWorkspaceId, actionFilter, decisionFilter]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Audit Logs</h1>
          <p className="page-subtitle">Tamper-evident workspace trail of Scope Guardian decisions, credentials, approvals, and tool executions.</p>
        </div>
        <div className="row">
          <input className="input" style={{ width: 180 }} placeholder="Filter action..." value={actionFilter} onChange={(e) => setActionFilter(e.target.value)} />
          <select className="select" style={{ width: 120 }} value={decisionFilter} onChange={(e) => setDecisionFilter(e.target.value)}>
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
            <option value="ERROR">ERROR</option>
          </select>
        </div>
      </div>
      {error && <div className="banner banner-error">{error}</div>}

      <div className="table-wrap">
        <table className="flaw-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Decision</th>
              <th>IP</th>
            </tr>
          </thead>
          <tbody>
            {items.map((e) => (
              <tr
                key={e.id}
                style={{ cursor: "pointer" }}
                onClick={() => setInspectorData({ title: e.action, subtitle: e.created_at, payload: e })}
              >
                <td className="mono">{new Date(e.created_at).toLocaleString()}</td>
                <td className="mono">{e.action}</td>
                <td>{e.resource_type} ({e.resource_id.slice(0, 12)})</td>
                <td><StatusBadge value={e.decision} /></td>
                <td className="mono">{e.ip_address || "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
