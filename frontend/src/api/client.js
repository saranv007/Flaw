const API_BASE = import.meta.env.VITE_API_BASE || "/api/v1";

export class ApiError extends Error {
  constructor(message, status, details = null) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

function getToken() {
  return localStorage.getItem("flaw_access_token") || "";
}

export async function apiRequest(path, options = {}) {
  const token = getToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    body:
      options.body && !(options.body instanceof FormData) && typeof options.body !== "string"
        ? JSON.stringify(options.body)
        : options.body,
  });

  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    let details = null;
    try {
      const errJson = await res.json();
      details = errJson;
      if (typeof errJson.detail === "string") {
        msg = errJson.detail;
      } else if (Array.isArray(errJson.detail)) {
        msg = errJson.detail.map((d) => `${d.loc?.join(".")}: ${d.msg}`).join("; ");
      }
    } catch {
      msg = res.statusText || msg;
    }
    throw new ApiError(msg, res.status, details);
  }

  if (options.rawResponse) {
    return res;
  }
  const ctype = res.headers.get("content-type") || "";
  if (ctype.includes("application/json")) {
    return res.json();
  }
  return res.text();
}

export const api = {
  // Auth
  register: (body) => apiRequest("/auth/register", { method: "POST", body }),
  login: (body) => apiRequest("/auth/login", { method: "POST", body }),
  me: () => apiRequest("/auth/me"),
  oauthProviders: () => apiRequest("/auth/oauth/providers"),
  listTokens: () => apiRequest("/auth/tokens"),
  createToken: (body) => apiRequest("/auth/tokens", { method: "POST", body }),
  revokeToken: (id) => apiRequest(`/auth/tokens/${id}`, { method: "DELETE" }),

  // Workspaces & Core
  listWorkspaces: () => apiRequest("/workspaces"),
  createWorkspace: (body) => apiRequest("/workspaces", { method: "POST", body }),
  getWorkspace: (wsId) => apiRequest(`/workspaces/${wsId}`),
  updateWorkspace: (wsId, body) => apiRequest(`/workspaces/${wsId}`, { method: "PATCH", body }),
  getOverview: (wsId) => apiRequest(`/workspaces/${wsId}/overview`),
  listMembers: (wsId) => apiRequest(`/workspaces/${wsId}/members`),
  addMember: (wsId, body) => apiRequest(`/workspaces/${wsId}/members`, { method: "POST", body }),
  updateMemberRole: (wsId, memberId, body) => apiRequest(`/workspaces/${wsId}/members/${memberId}`, { method: "PATCH", body }),
  listRoles: (wsId) => apiRequest(`/workspaces/${wsId}/roles`),
  listProjects: (wsId) => apiRequest(`/workspaces/${wsId}/projects`),
  createProject: (wsId, body) => apiRequest(`/workspaces/${wsId}/projects`, { method: "POST", body }),
  updateProject: (wsId, id, body) => apiRequest(`/workspaces/${wsId}/projects/${id}`, { method: "PATCH", body }),
  getActivity: (wsId) => apiRequest(`/workspaces/${wsId}/activity`),
  listNotifications: (wsId) => apiRequest(`/workspaces/${wsId}/notifications`),
  markNotificationRead: (wsId, id) => apiRequest(`/workspaces/${wsId}/notifications/${id}/read`, { method: "POST" }),
  markAllNotificationsRead: (wsId) => apiRequest(`/workspaces/${wsId}/notifications/read-all`, { method: "POST" }),
  globalSearch: (wsId, q) => apiRequest(`/workspaces/${wsId}/search?q=${encodeURIComponent(q)}`),

  // Programs, Policies, Scope Guardian & Approvals
  listPrograms: (wsId) => apiRequest(`/workspaces/${wsId}/programs`),
  createProgram: (wsId, body) => apiRequest(`/workspaces/${wsId}/programs`, { method: "POST", body }),
  updatePolicy: (wsId, progId, body) => apiRequest(`/workspaces/${wsId}/programs/${progId}/policy`, { method: "POST", body }),
  addScopeEntry: (wsId, progId, body) => apiRequest(`/workspaces/${wsId}/programs/${progId}/scope`, { method: "POST", body }),
  deleteScopeEntry: (wsId, progId, entryId) => apiRequest(`/workspaces/${wsId}/programs/${progId}/scope/${entryId}`, { method: "DELETE" }),
  syncHackerOne: (wsId, body) => apiRequest(`/workspaces/${wsId}/programs/sync/hackerone`, { method: "POST", body }),
  listNotes: (wsId, programId = "") => apiRequest(`/workspaces/${wsId}/notes${programId ? `?program_id=${programId}` : ""}`),
  createNote: (wsId, body) => apiRequest(`/workspaces/${wsId}/notes`, { method: "POST", body }),
  evaluateScope: (wsId, body) => apiRequest(`/workspaces/${wsId}/scope-guardian/evaluate`, { method: "POST", body }),
  listApprovals: (wsId) => apiRequest(`/workspaces/${wsId}/approvals`),
  createApproval: (wsId, body) => apiRequest(`/workspaces/${wsId}/approvals`, { method: "POST", body }),
  decideApproval: (wsId, id, body) => apiRequest(`/workspaces/${wsId}/approvals/${id}/decide`, { method: "POST", body }),

  // Assets, Recon & Tool Bridge
  listAssets: (wsId) => apiRequest(`/workspaces/${wsId}/assets`),
  createAsset: (wsId, body) => apiRequest(`/workspaces/${wsId}/assets`, { method: "POST", body }),
  deleteAsset: (wsId, id) => apiRequest(`/workspaces/${wsId}/assets/${id}`, { method: "DELETE" }),
  runRecon: (wsId, body) => apiRequest(`/workspaces/${wsId}/recon/run`, { method: "POST", body }),
  listTools: (wsId) => apiRequest(`/workspaces/${wsId}/tools`),
  refreshToolsHealth: (wsId) => apiRequest(`/workspaces/${wsId}/tools/refresh-health`, { method: "POST" }),
  executeTool: (wsId, integrationId, body) => apiRequest(`/workspaces/${wsId}/tools/${integrationId}/execute`, { method: "POST", body }),

  // Workflows & Studio
  getWorkflowNodes: (wsId) => apiRequest(`/workspaces/${wsId}/workflow-nodes`),
  listNodes: (wsId) => apiRequest(`/workspaces/${wsId}/nodes`),
  listTemplates: (wsId) => apiRequest(`/workspaces/${wsId}/templates`),
  importTemplate: (wsId, templateId, body = {}) => apiRequest(`/workspaces/${wsId}/templates/${templateId}/import`, { method: "POST", body }),
  listWorkflows: (wsId) => apiRequest(`/workspaces/${wsId}/workflows`),
  createWorkflow: (wsId, body) => apiRequest(`/workspaces/${wsId}/workflows`, { method: "POST", body }),
  updateWorkflowMeta: (wsId, wfId, body) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}`, { method: "PUT", body }),
  deleteWorkflow: (wsId, wfId) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}`, { method: "DELETE" }),
  saveWorkflowGraph: (wsId, wfId, body) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/graph`, { method: "PUT", body }),
  validateWorkflow: (wsId, wfId, body = {}) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/validate`, { method: "POST", body }),
  testWorkflowNode: (wsId, wfId, body) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/test-node`, { method: "POST", body }),
  listWorkflowVersions: (wsId, wfId) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/versions`),
  restoreWorkflowVersion: (wsId, wfId, body) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/restore`, { method: "POST", body }),
  publishWorkflow: (wsId, wfId) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/publish`, { method: "POST" }),
  executeWorkflow: (wsId, wfId, body) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/execute`, { method: "POST", body }),
  exportN8n: (wsId, wfId) => apiRequest(`/workspaces/${wsId}/workflows/${wfId}/export-n8n`, { method: "POST" }),
  importN8n: (wsId, body) => apiRequest(`/workspaces/${wsId}/workflows/import-n8n`, { method: "POST", body }),
  listExecutions: (wsId) => apiRequest(`/workspaces/${wsId}/executions`),
  pauseExecution: (wsId, execId) => apiRequest(`/workspaces/${wsId}/executions/${execId}/pause`, { method: "POST" }),
  cancelExecution: (wsId, execId) => apiRequest(`/workspaces/${wsId}/executions/${execId}/cancel`, { method: "POST" }),
  resumeExecution: (wsId, execId, body) => apiRequest(`/workspaces/${wsId}/executions/${execId}/resume`, { method: "POST", body }),
  listSchedules: (wsId) => apiRequest(`/workspaces/${wsId}/schedules`),
  createSchedule: (wsId, body) => apiRequest(`/workspaces/${wsId}/schedules`, { method: "POST", body }),
  toggleSchedule: (wsId, id, body) => apiRequest(`/workspaces/${wsId}/schedules/${id}`, { method: "PATCH", body }),

  // Intelligence, Findings, Graph, Memory, Planner & AI
  listFindings: (wsId) => apiRequest(`/workspaces/${wsId}/findings`),
  createFinding: (wsId, body) => apiRequest(`/workspaces/${wsId}/findings`, { method: "POST", body }),
  updateFinding: (wsId, id, body) => apiRequest(`/workspaces/${wsId}/findings/${id}`, { method: "PATCH", body }),
  checkDuplicates: (wsId, id) => apiRequest(`/workspaces/${wsId}/findings/${id}/duplicates`),
  listFingerprints: (wsId) => apiRequest(`/workspaces/${wsId}/fingerprints`),
  getCorrelation: (wsId) => apiRequest(`/workspaces/${wsId}/correlation`),
  generatePlan: (wsId, body) => apiRequest(`/workspaces/${wsId}/planner`, { method: "POST", body }),
  getGraph: (wsId) => apiRequest(`/workspaces/${wsId}/graph`),
  listMemory: (wsId, params = "") => apiRequest(`/workspaces/${wsId}/memory${params}`),
  createMemory: (wsId, body) => apiRequest(`/workspaces/${wsId}/memory`, { method: "POST", body }),
  deleteMemory: (wsId, id) => apiRequest(`/workspaces/${wsId}/memory/${id}`, { method: "DELETE" }),
  listAgents: (wsId) => apiRequest(`/workspaces/${wsId}/agents`),
  updateAgent: (wsId, key, body) => apiRequest(`/workspaces/${wsId}/agents/${key}`, { method: "PATCH", body }),
  executeAgent: (wsId, key, body) => apiRequest(`/workspaces/${wsId}/agents/${key}/execute`, { method: "POST", body }),
  getAgentHistory: (wsId) => apiRequest(`/workspaces/${wsId}/agents/history`),
  listModelProviders: (wsId) => apiRequest(`/workspaces/${wsId}/model-providers`),
  createModelProvider: (wsId, body) => apiRequest(`/workspaces/${wsId}/model-providers`, { method: "POST", body }),
  deleteModelProvider: (wsId, id) => apiRequest(`/workspaces/${wsId}/model-providers/${id}`, { method: "DELETE" }),

  // Evidence, Reports & Submissions
  listEvidence: (wsId) => apiRequest(`/workspaces/${wsId}/evidence`),
  createInlineEvidence: (wsId, body) => apiRequest(`/workspaces/${wsId}/evidence`, { method: "POST", body }),
  uploadEvidence: (wsId, formData) => apiRequest(`/workspaces/${wsId}/evidence/upload`, { method: "POST", body: formData }),
  previewEvidence: (wsId, id, sanitize = true) => apiRequest(`/workspaces/${wsId}/evidence/${id}/preview?sanitize=${sanitize}`),
  downloadEvidence: (wsId, id, sanitize = true) => apiRequest(`/workspaces/${wsId}/evidence/${id}/export?sanitize=${sanitize}`, { rawResponse: true }),
  deleteEvidence: (wsId, id) => apiRequest(`/workspaces/${wsId}/evidence/${id}`, { method: "DELETE" }),
  listReports: (wsId) => apiRequest(`/workspaces/${wsId}/reports`),
  generateReport: (wsId, body) => apiRequest(`/workspaces/${wsId}/reports/generate`, { method: "POST", body }),
  downloadReportMarkdown: (wsId, id) => apiRequest(`/workspaces/${wsId}/reports/${id}/export/markdown`, { rawResponse: true }),
  downloadReportPdf: (wsId, id) => apiRequest(`/workspaces/${wsId}/reports/${id}/export/pdf`, { rawResponse: true }),
  listSubmissions: (wsId) => apiRequest(`/workspaces/${wsId}/submissions`),
  createSubmission: (wsId, body) => apiRequest(`/workspaces/${wsId}/submissions`, { method: "POST", body }),
  updateSubmission: (wsId, id, body) => apiRequest(`/workspaces/${wsId}/submissions/${id}`, { method: "PATCH", body }),

  // System, Credentials, Workers & Audit
  listCredentials: (wsId) => apiRequest(`/workspaces/${wsId}/credentials`),
  createCredential: (wsId, body) => apiRequest(`/workspaces/${wsId}/credentials`, { method: "POST", body }),
  rotateCredential: (wsId, id, body) => apiRequest(`/workspaces/${wsId}/credentials/${id}/rotate`, { method: "POST", body }),
  deleteCredential: (wsId, id) => apiRequest(`/workspaces/${wsId}/credentials/${id}`, { method: "DELETE" }),
  getWorkers: (wsId) => apiRequest(`/workspaces/${wsId}/workers`),
  cancelWorkerJob: (wsId, jobId) => apiRequest(`/workspaces/${wsId}/workers/${jobId}/cancel`, { method: "POST" }),
  getAuditLogs: (wsId, action = "", decision = "") => {
    const qs = new URLSearchParams();
    if (action) qs.set("action", action);
    if (decision) qs.set("decision", decision);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return apiRequest(`/workspaces/${wsId}/audit-logs${suffix}`);
  },
  getHealth: () => apiRequest("/health"),
};
