import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  addEdge,
  Background,
  Controls,
  Handle,
  MiniMap,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  FlaskConical,
  FolderPlus,
  History,
  LayoutGrid,
  MoreHorizontal,
  Pause,
  Play,
  Plus,
  Redo2,
  RotateCcw,
  Save,
  Search,
  ShieldAlert,
  Square,
  Trash2,
  Undo2,
  Upload,
} from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";
import { StatusBadge } from "../components/StatusBadge";

const CATEGORY_META = [
  { key: "trigger", label: "A. Triggers", color: "#A9C4D9" },
  { key: "scope", label: "B. Scope & Authorization", color: "#52A87E" },
  { key: "recon", label: "C. Reconnaissance", color: "#6BA6CD" },
  { key: "analysis", label: "D. Analysis", color: "#D19F52" },
  { key: "logic", label: "E. Logic", color: "#929CA7" },
  { key: "ai", label: "F. AI Intelligence", color: "#C59FD9" },
  { key: "integration", label: "G. Integrations", color: "#7A9BB8" },
  { key: "output", label: "H. Outputs", color: "#DCE7EF" },
  { key: "intelligence", label: "Legacy Intelligence", color: "#52A87E" },
];

const COLOR_BY_CAT = Object.fromEntries(CATEGORY_META.map((c) => [c.key, c.color]));

function FlawWorkflowNode({ data, selected }) {
  const accent = COLOR_BY_CAT[data.category] || "#929CA7";
  const execState = data.execState;
  const isIf = data.node_type === "if_branch";
  const isGroup = data.node_type === "group_box";

  if (isGroup) {
    const collapsed = Boolean(data.config?.collapsed);
    return (
      <div
        className={`flaw-flow-node ${selected ? "selected" : ""}`}
        style={{
          minWidth: collapsed ? 210 : 320,
          minHeight: collapsed ? 54 : 180,
          background: "rgba(24, 29, 34, 0.55)",
          borderStyle: "dashed",
        }}
      >
        <div className="flaw-flow-node-head">
          <strong style={{ fontSize: 11.5 }}>{data.label}</strong>
          <span className="badge">{collapsed ? "collapsed" : "group"}</span>
        </div>
        {!collapsed && (
          <div className="flaw-flow-node-body" style={{ color: "var(--text-muted)", fontSize: 11 }}>
            {data.config?.notes || "Visual workflow group container"}
          </div>
        )}
      </div>
    );
  }

  return (
    <div
      className={`flaw-flow-node ${selected ? "selected" : ""}`}
      style={{
        borderColor:
          execState?.status === "failed"
            ? "var(--critical)"
            : execState?.status === "paused_for_approval"
            ? "var(--warning)"
            : execState?.status === "completed"
            ? "var(--success)"
            : undefined,
      }}
    >
      {data.category !== "trigger" && <Handle type="target" position={Position.Left} id="in" />}

      <div className="flaw-flow-node-head">
        <div className="row" style={{ gap: 6, minWidth: 0 }}>
          <span style={{ width: 7, height: 7, borderRadius: 2, background: accent, flexShrink: 0 }} />
          <strong style={{ fontSize: 11.5, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {data.label}
          </strong>
        </div>
        {(data.requires_approval || data.node_type === "human_review") && (
          <ShieldAlert size={12} color="var(--warning)" title="Requires Approval Gate" />
        )}
      </div>

      <div className="flaw-flow-node-body">
        <div className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
          {data.node_type}
        </div>
        {data.config?.target && (
          <div className="mono" style={{ fontSize: 10.5, color: "var(--accent-steel)", marginTop: 2 }}>
            {data.config.target}
          </div>
        )}
        {execState && (
          <div className="row" style={{ marginTop: 5, justifyContent: "space-between" }}>
            <StatusBadge value={execState.status} />
            {execState.duration_ms != null && (
              <span className="mono" style={{ fontSize: 10, color: "var(--text-muted)" }}>
                {execState.duration_ms}ms
              </span>
            )}
          </div>
        )}
      </div>

      {isIf ? (
        <>
          <Handle type="source" position={Position.Right} id="true" style={{ top: "36%", background: "#52A87E" }} />
          <Handle type="source" position={Position.Right} id="false" style={{ top: "70%", background: "#CF6666" }} />
        </>
      ) : (
        <Handle type="source" position={Position.Right} id="out" />
      )}
    </div>
  );
}

const NODE_TYPES = { flawNode: FlawWorkflowNode };

function StudioInner() {
  const { activeWorkspaceId, lastWsEvent } = useApp();
  const reactFlow = useReactFlow();

  const [catalog, setCatalog] = useState([]);
  const [workflows, setWorkflows] = useState([]);
  const [programs, setPrograms] = useState([]);
  const [credentials, setCredentials] = useState([]);
  const [selectedWfId, setSelectedWfId] = useState("");
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);

  // Studio tabs & panels
  const [studioTab, setStudioTab] = useState("editor"); // editor | executions | history
  const [rightTab, setRightTab] = useState("library"); // library | config
  const [consoleTab, setConsoleTab] = useState("logs"); // logs | variables | input | output | errors
  const [consoleOpen, setConsoleOpen] = useState(true);
  const [selectedNodeId, setSelectedNodeId] = useState("");
  const [collapsedCats, setCollapsedCats] = useState({});
  const [paletteFilter, setPaletteFilter] = useState("");
  const [moreOpen, setMoreOpen] = useState(false);

  // Workflow metadata & saving
  const [wfName, setWfName] = useState("");
  const [wfDesc, setWfDesc] = useState("");
  const [wfProgramId, setWfProgramId] = useState("");
  const [newName, setNewName] = useState("");
  const [dirty, setDirty] = useState(false);
  const [autoSave, setAutoSave] = useState(false);
  const [lastSavedAt, setLastSavedAt] = useState("");

  // Execution, validation, versions, test node
  const [execInputJson, setExecInputJson] = useState('{"target": "api.example.com"}');
  const [activeExecution, setActiveExecution] = useState(null);
  const [wfExecutions, setWfExecutions] = useState([]);
  const [versions, setVersions] = useState([]);
  const [validationResult, setValidationResult] = useState(null);
  const [nodeTestResult, setNodeTestResult] = useState(null);
  const [logFilter, setLogFilter] = useState("");
  const [expandedLogId, setExpandedLogId] = useState("");

  // Undo/Redo & clipboard
  const historyRef = useRef({ past: [], future: [] });
  const clipboardRef = useRef([]);
  const suppressDirtyRef = useRef(false);

  // Import/Export modal
  const [jsonModal, setJsonModal] = useState({ open: false, mode: "n8n", text: "" });
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  const pushUndoSnapshot = useCallback((currNodes, currEdges) => {
    historyRef.current.past.push({
      nodes: JSON.parse(JSON.stringify(currNodes)),
      edges: JSON.parse(JSON.stringify(currEdges)),
    });
    if (historyRef.current.past.length > 35) historyRef.current.past.shift();
    historyRef.current.future = [];
  }, []);

  const loadStudio = useCallback(async () => {
    if (!activeWorkspaceId) return;
    try {
      const [catRes, wfRes, prRes, crRes] = await Promise.all([
        api.getWorkflowNodes(activeWorkspaceId),
        api.listWorkflows(activeWorkspaceId),
        api.listPrograms(activeWorkspaceId),
        api.listCredentials(activeWorkspaceId),
      ]);
      setCatalog(catRes.items || []);
      const wfList = wfRes.items || [];
      setWorkflows(wfList);
      setPrograms(prRes.items || []);
      setCredentials(crRes.items || []);

      const targetWfId =
        localStorage.getItem("flaw_studio_selected_wf") ||
        (wfList.some((w) => w.id === selectedWfId) ? selectedWfId : wfList[0]?.id || "");
      if (targetWfId) {
        localStorage.removeItem("flaw_studio_selected_wf");
        setSelectedWfId(targetWfId);
      }
    } catch (err) {
      setError(err.message);
    }
  }, [activeWorkspaceId, selectedWfId]);

  useEffect(() => {
    loadStudio();
  }, [loadStudio]);

  const currentWf = workflows.find((w) => w.id === selectedWfId) || null;

  const refreshWorkflowAux = useCallback(
    async (wfId) => {
      if (!activeWorkspaceId || !wfId) return;
      try {
        const [exRes, verRes] = await Promise.all([
          api.listExecutions(activeWorkspaceId),
          api.listWorkflowVersions(activeWorkspaceId, wfId),
        ]);
        const runs = (exRes.items || []).filter((x) => x.workflow_id === wfId);
        setWfExecutions(runs);
        setVersions(verRes.items || []);
      } catch {
        // ignore transient refresh
      }
    },
    [activeWorkspaceId]
  );

  useEffect(() => {
    if (!currentWf) {
      setNodes([]);
      setEdges([]);
      return;
    }
    suppressDirtyRef.current = true;
    setWfName(currentWf.name);
    setWfDesc(currentWf.description || "");
    setWfProgramId(currentWf.program_id || "");
    setLastSavedAt(currentWf.updated_at ? new Date(currentWf.updated_at).toLocaleTimeString() : "");
    setDirty(false);
    historyRef.current = { past: [], future: [] };

    const states = activeExecution?.workflow_id === currentWf.id ? activeExecution.node_states || {} : {};
    setNodes(
      (currentWf.nodes || []).map((n) => ({
        id: n.node_key,
        type: "flawNode",
        position: { x: n.position_x || 0, y: n.position_y || 0 },
        data: { ...n, execState: states[n.node_key] || null },
      }))
    );
    setEdges(
      (currentWf.edges || []).map((e) => ({
        id: e.edge_key,
        source: e.source_node_key,
        target: e.target_node_key,
        sourceHandle: e.source_handle || "out",
        targetHandle: e.target_handle || "in",
        label: e.condition_label || (e.source_handle !== "out" ? e.source_handle : ""),
        style: { stroke: "#A9C4D9" },
      }))
    );
    refreshWorkflowAux(currentWf.id);
    setTimeout(() => {
      suppressDirtyRef.current = false;
    }, 50);
  }, [currentWf, setNodes, setEdges, refreshWorkflowAux]);

  // Apply execution node states cleanly without resetting graph positions
  useEffect(() => {
    if (!activeExecution || !currentWf || activeExecution.workflow_id !== currentWf.id) return;
    const states = activeExecution.node_states || {};
    setNodes((prev) =>
      prev.map((n) => ({
        ...n,
        data: { ...n.data, execState: states[n.id] || null },
      }))
    );
  }, [activeExecution, currentWf, setNodes]);

  useEffect(() => {
    if (lastWsEvent?.event?.startsWith("execution.") && activeExecution?.id === lastWsEvent.payload?.execution_id) {
      api
        .listExecutions(activeWorkspaceId)
        .then((r) => {
          const found = (r.items || []).find((x) => x.id === activeExecution.id);
          if (found) setActiveExecution(found);
        })
        .catch(() => {});
    }
  }, [lastWsEvent, activeExecution, activeWorkspaceId]);

  const handleNodesChange = useCallback(
    (changes) => {
      onNodesChange(changes);
      if (!suppressDirtyRef.current && changes.some((c) => c.type !== "select")) {
        setDirty(true);
      }
    },
    [onNodesChange]
  );

  const handleEdgesChange = useCallback(
    (changes) => {
      onEdgesChange(changes);
      if (!suppressDirtyRef.current && changes.some((c) => c.type !== "select")) {
        setDirty(true);
      }
    },
    [onEdgesChange]
  );

  const isValidConnection = useCallback(
    (conn) => {
      if (!conn.source || !conn.target || conn.source === conn.target) return false;
      const targetNode = nodes.find((n) => n.id === conn.target);
      if (targetNode?.data?.category === "trigger") return false;
      return true;
    },
    [nodes]
  );

  const onConnect = useCallback(
    (params) => {
      pushUndoSnapshot(nodes, edges);
      setEdges((eds) =>
        addEdge(
          {
            ...params,
            id: `e_${Date.now()}`,
            label: params.sourceHandle && params.sourceHandle !== "out" ? params.sourceHandle : "",
            style: { stroke: "#A9C4D9" },
          },
          eds
        )
      );
      setDirty(true);
    },
    [nodes, edges, pushUndoSnapshot, setEdges]
  );

  const addNodeToCanvas = useCallback(
    (item, position) => {
      pushUndoSnapshot(nodes, edges);
      const key = `node_${Date.now().toString().slice(-5)}_${nodes.length + 1}`;
      const pos = position || { x: 180 + (nodes.length % 5) * 60, y: 100 + (nodes.length % 4) * 80 };
      setNodes((prev) => [
        ...prev,
        {
          id: key,
          type: "flawNode",
          position: pos,
          data: {
            node_key: key,
            node_type: item.node_type,
            category: item.category,
            label: item.label,
            config: {},
            retry_count: 0,
            timeout_seconds: 30,
            requires_approval: Boolean(item.requires_approval_default),
            credential_id: null,
          },
        },
      ]);
      setSelectedNodeId(key);
      setRightTab("config");
      setNodeTestResult(null);
      setDirty(true);
    },
    [nodes, edges, pushUndoSnapshot, setNodes]
  );

  const onDragOver = useCallback((event) => {
    event.preventDefault();
    event.dataTransfer.dropEffect = "move";
  }, []);

  const onDrop = useCallback(
    (event) => {
      event.preventDefault();
      const raw = event.dataTransfer.getData("application/flaw-node");
      if (!raw) return;
      try {
        const item = JSON.parse(raw);
        const pos = reactFlow.screenToFlowPosition({ x: event.clientX, y: event.clientY });
        addNodeToCanvas(item, pos);
      } catch {
        // ignore invalid drag
      }
    },
    [reactFlow, addNodeToCanvas]
  );

  const serializeGraphPayload = useCallback(
    (changeSummary = "Updated workflow graph") => ({
      program_id: wfProgramId || null,
      description: wfDesc,
      change_summary: changeSummary,
      nodes: nodes.map((n) => ({
        node_key: n.id,
        node_type: n.data.node_type,
        category: n.data.category,
        label: n.data.label,
        position_x: Math.round(n.position.x),
        position_y: Math.round(n.position.y),
        config: n.data.config || {},
        retry_count: Number(n.data.retry_count || 0),
        timeout_seconds: Number(n.data.timeout_seconds || 30),
        requires_approval: Boolean(n.data.requires_approval),
        credential_id: n.data.credential_id || null,
      })),
      edges: edges.map((e, idx) => ({
        edge_key: e.id || `edge_${idx + 1}`,
        source_node_key: e.source,
        target_node_key: e.target,
        source_handle: e.sourceHandle || "out",
        target_handle: e.targetHandle || "in",
        condition_label: typeof e.label === "string" ? e.label : "",
      })),
    }),
    [wfProgramId, wfDesc, nodes, edges]
  );

  const handleSave = useCallback(async () => {
    if (!currentWf) return;
    setError("");
    try {
      if (wfName.trim() && wfName.trim() !== currentWf.name) {
        await api.updateWorkflowMeta(activeWorkspaceId, currentWf.id, {
          name: wfName.trim(),
          description: wfDesc,
          program_id: wfProgramId || null,
        });
      }
      const saved = await api.saveWorkflowGraph(
        activeWorkspaceId,
        currentWf.id,
        serializeGraphPayload("Saved from Workflow Studio")
      );
      setDirty(false);
      setLastSavedAt(new Date().toLocaleTimeString());
      setNotice(`Saved workflow v${saved.version_number}.`);
      await loadStudio();
    } catch (err) {
      setError(err.message);
    }
  }, [currentWf, wfName, wfDesc, wfProgramId, activeWorkspaceId, serializeGraphPayload, loadStudio]);

  // Auto-save every 6s when enabled and dirty
  useEffect(() => {
    if (!autoSave || !dirty || !currentWf) return;
    const t = setTimeout(() => {
      handleSave();
    }, 6000);
    return () => clearTimeout(t);
  }, [autoSave, dirty, currentWf, handleSave]);

  // Undo / Redo / Copy / Paste / Duplicate / Save keyboard shortcuts
  useEffect(() => {
    const onKey = (e) => {
      const tag = document.activeElement?.tagName?.toLowerCase();
      if (["input", "textarea", "select"].includes(tag)) return;

      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        handleSave();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "z" && !e.shiftKey) {
        e.preventDefault();
        const prev = historyRef.current.past.pop();
        if (prev) {
          historyRef.current.future.push({ nodes, edges });
          setNodes(prev.nodes);
          setEdges(prev.edges);
          setDirty(true);
        }
      } else if ((e.metaKey || e.ctrlKey) && (e.key.toLowerCase() === "y" || (e.key.toLowerCase() === "z" && e.shiftKey))) {
        e.preventDefault();
        const next = historyRef.current.future.pop();
        if (next) {
          historyRef.current.past.push({ nodes, edges });
          setNodes(next.nodes);
          setEdges(next.edges);
          setDirty(true);
        }
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "c") {
        const selected = nodes.filter((n) => n.selected);
        if (selected.length) clipboardRef.current = JSON.parse(JSON.stringify(selected));
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "v") {
        if (clipboardRef.current.length) {
          e.preventDefault();
          pushUndoSnapshot(nodes, edges);
          const clones = clipboardRef.current.map((n, i) => {
            const key = `node_${Date.now().toString().slice(-5)}_${i}`;
            return {
              ...n,
              id: key,
              selected: true,
              position: { x: n.position.x + 40, y: n.position.y + 40 },
              data: { ...n.data, node_key: key, execState: null },
            };
          });
          setNodes((prev) => prev.map((x) => ({ ...x, selected: false })).concat(clones));
          setDirty(true);
        }
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "d") {
        const selected = nodes.filter((n) => n.selected);
        if (selected.length) {
          e.preventDefault();
          pushUndoSnapshot(nodes, edges);
          const clones = selected.map((n, i) => {
            const key = `node_${Date.now().toString().slice(-5)}_d${i}`;
            return {
              ...n,
              id: key,
              selected: true,
              position: { x: n.position.x + 35, y: n.position.y + 35 },
              data: { ...n.data, node_key: key, execState: null },
            };
          });
          setNodes((prev) => prev.map((x) => ({ ...x, selected: false })).concat(clones));
          setDirty(true);
        }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [nodes, edges, handleSave, pushUndoSnapshot, setNodes, setEdges]);

  const handleValidate = async () => {
    if (!currentWf) return;
    setError("");
    try {
      const payload = serializeGraphPayload();
      const res = await api.validateWorkflow(activeWorkspaceId, currentWf.id, {
        nodes: payload.nodes,
        edges: payload.edges,
        program_id: wfProgramId || null,
      });
      setValidationResult(res);
      if (res.valid) {
        setNotice(`Validation passed (${res.warnings.length} warning(s), order: ${res.execution_order.join(" → ")}).`);
      } else {
        setError(`Validation failed: ${res.errors.map((e) => e.message).join(" | ")}`);
      }
    } catch (err) {
      setError(err.message);
    }
  };

  const handlePublish = async () => {
    if (!currentWf) return;
    setError("");
    try {
      await api.saveWorkflowGraph(activeWorkspaceId, currentWf.id, serializeGraphPayload("Pre-publish save"));
      const pub = await api.publishWorkflow(activeWorkspaceId, currentWf.id);
      setDirty(false);
      setNotice(
        pub.generated_webhook_secret
          ? `Published v${pub.version_number}. Webhook secret (save now): ${pub.generated_webhook_secret}`
          : `Published v${pub.version_number}.`
      );
      await loadStudio();
    } catch (err) {
      setError(err.message);
    }
  };

  const handleExecute = async () => {
    if (!currentWf) return;
    setError("");
    setNotice("");
    try {
      const parsedInputs = JSON.parse(execInputJson || "{}");
      await api.saveWorkflowGraph(activeWorkspaceId, currentWf.id, serializeGraphPayload("Run snapshot"));
      setDirty(false);
      const ex = await api.executeWorkflow(activeWorkspaceId, currentWf.id, {
        inputs: parsedInputs,
        program_id: wfProgramId || null,
      });
      setActiveExecution(ex);
      setConsoleOpen(true);
      setConsoleTab(ex.error_message ? "errors" : "logs");
      await refreshWorkflowAux(currentWf.id);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleAutoLayout = () => {
    pushUndoSnapshot(nodes, edges);
    const inDeg = Object.fromEntries(nodes.map((n) => [n.id, 0]));
    const adj = Object.fromEntries(nodes.map((n) => [n.id, []]));
    edges.forEach((e) => {
      if (adj[e.source] && inDeg[e.target] !== undefined) {
        adj[e.source].push(e.target);
        inDeg[e.target] += 1;
      }
    });
    const depth = Object.fromEntries(nodes.map((n) => [n.id, 0]));
    const q = nodes.filter((n) => inDeg[n.id] === 0).map((n) => n.id);
    while (q.length) {
      const cur = q.shift();
      for (const nxt of adj[cur] || []) {
        depth[nxt] = Math.max(depth[nxt], depth[cur] + 1);
        inDeg[nxt] -= 1;
        if (inDeg[nxt] === 0) q.push(nxt);
      }
    }
    const byCol = {};
    nodes.forEach((n) => {
      const col = depth[n.id] || 0;
      byCol[col] = byCol[col] || [];
      byCol[col].push(n.id);
    });
    setNodes((prev) =>
      prev.map((n) => {
        const col = depth[n.id] || 0;
        const row = byCol[col].indexOf(n.id);
        return { ...n, position: { x: 60 + col * 260, y: 60 + row * 125 } };
      })
    );
    setDirty(true);
    setTimeout(() => reactFlow.fitView({ padding: 0.2 }), 50);
  };

  const handleTestSelectedNode = async () => {
    if (!currentWf || !selectedNode) return;
    setError("");
    try {
      const parsedInputs = JSON.parse(execInputJson || "{}");
      const res = await api.testWorkflowNode(activeWorkspaceId, currentWf.id, {
        node: {
          node_key: selectedNode.id,
          node_type: selectedNode.data.node_type,
          category: selectedNode.data.category,
          label: selectedNode.data.label,
          config: selectedNode.data.config || {},
          requires_approval: Boolean(selectedNode.data.requires_approval),
          credential_id: selectedNode.data.credential_id || null,
        },
        inputs: parsedInputs,
        program_id: wfProgramId || null,
      });
      setNodeTestResult(res);
    } catch (err) {
      setError(err.message);
    }
  };

  const selectedNode = nodes.find((n) => n.id === selectedNodeId) || null;
  const selectedSpec = useMemo(
    () => catalog.find((c) => c.node_type === selectedNode?.data?.node_type) || null,
    [catalog, selectedNode]
  );

  const updateSelectedNodeData = (patch) => {
    setNodes((prev) =>
      prev.map((n) => (n.id === selectedNodeId ? { ...n, data: { ...n.data, ...patch } } : n))
    );
    setDirty(true);
  };

  const filteredCatalog = catalog.filter(
    (c) =>
      !paletteFilter ||
      c.label.toLowerCase().includes(paletteFilter.toLowerCase()) ||
      c.node_type.toLowerCase().includes(paletteFilter.toLowerCase()) ||
      c.category.toLowerCase().includes(paletteFilter.toLowerCase())
  );

  const filteredLogs = (activeExecution?.logs || []).filter(
    (l) =>
      !logFilter ||
      l.node_key.toLowerCase().includes(logFilter.toLowerCase()) ||
      l.message.toLowerCase().includes(logFilter.toLowerCase()) ||
      l.status.toLowerCase().includes(logFilter.toLowerCase())
  );

  return (
    <div style={{ display: "flex", flexDirection: "column", height: "100%" }}>
      {/* Workflow Header */}
      <div
        style={{
          padding: "8px 14px",
          background: "var(--bg-sidebar)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          flexWrap: "wrap",
          gap: 8,
        }}
      >
        <div className="row-wrap">
          <select
            className="select"
            style={{ width: 210 }}
            value={selectedWfId}
            onChange={(e) => setSelectedWfId(e.target.value)}
          >
            <option value="">Select Workflow...</option>
            {workflows.map((w) => (
              <option key={w.id} value={w.id}>
                {w.name} (v{w.version_number} · {w.status})
              </option>
            ))}
          </select>

          {currentWf && (
            <>
              <input
                className="input"
                style={{ width: 185, fontWeight: 600 }}
                value={wfName}
                onChange={(e) => {
                  setWfName(e.target.value);
                  setDirty(true);
                }}
              />
              <StatusBadge value={currentWf.status} />
              {dirty ? (
                <span className="badge badge-warning">Unsaved changes</span>
              ) : (
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Saved {lastSavedAt || "now"}
                </span>
              )}
              <label className="row" style={{ fontSize: 11, color: "var(--text-secondary)", gap: 4 }}>
                <input type="checkbox" checked={autoSave} onChange={(e) => setAutoSave(e.target.checked)} />
                Auto-save
              </label>
            </>
          )}

          <form
            className="row"
            onSubmit={async (e) => {
              e.preventDefault();
              if (!newName.trim()) return;
              const wf = await api.createWorkflow(activeWorkspaceId, {
                name: newName.trim(),
                program_id: wfProgramId || null,
              });
              setNewName("");
              await loadStudio();
              setSelectedWfId(wf.id);
            }}
          >
            <input
              className="input"
              style={{ width: 145 }}
              placeholder="New workflow..."
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
            <button className="btn btn-sm">
              <Plus size={12} /> New
            </button>
          </form>
        </div>

        <div className="row-wrap">
          <select
            className="select"
            style={{ width: 165 }}
            value={wfProgramId}
            onChange={(e) => {
              setWfProgramId(e.target.value);
              setDirty(true);
            }}
          >
            <option value="">Program: None</option>
            {programs.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>

          <button className="btn btn-sm" onClick={handleValidate} disabled={!currentWf}>
            <CheckCircle2 size={12} /> Validate
          </button>
          <button className="btn btn-sm" onClick={handleSave} disabled={!currentWf}>
            <Save size={12} /> Save
          </button>
          <button className="btn btn-sm" onClick={handlePublish} disabled={!currentWf}>
            Publish
          </button>
          <button className="btn btn-sm btn-primary" onClick={handleExecute} disabled={!currentWf}>
            <Play size={12} /> Test Workflow
          </button>

          <div style={{ position: "relative" }}>
            <button className="btn btn-sm" onClick={() => setMoreOpen((o) => !o)}>
              <MoreHorizontal size={13} />
            </button>
            {moreOpen && (
              <div
                className="card"
                style={{
                  position: "absolute",
                  right: 0,
                  top: "105%",
                  width: 210,
                  zIndex: 50,
                  padding: 6,
                  display: "flex",
                  flexDirection: "column",
                  gap: 3,
                }}
                onMouseLeave={() => setMoreOpen(false)}
              >
                <button className="nav-item" onClick={() => { handleAutoLayout(); setMoreOpen(false); }}>
                  <LayoutGrid size={12} /> Auto-Layout DAG
                </button>
                <button
                  className="nav-item"
                  onClick={() => {
                    addNodeToCanvas({ node_type: "group_box", category: "logic", label: "Research Group" });
                    setMoreOpen(false);
                  }}
                >
                  <FolderPlus size={12} /> Add Group Box
                </button>
                <button
                  className="nav-item"
                  onClick={() => {
                    setJsonModal({ open: true, mode: "flaw", text: JSON.stringify(serializeGraphPayload(), null, 2) });
                    setMoreOpen(false);
                  }}
                >
                  <Download size={12} /> Export / Import FLAW JSON
                </button>
                <button
                  className="nav-item"
                  onClick={async () => {
                    if (!currentWf) return;
                    const data = await api.exportN8n(activeWorkspaceId, currentWf.id);
                    setJsonModal({ open: true, mode: "n8n", text: JSON.stringify(data, null, 2) });
                    setMoreOpen(false);
                  }}
                >
                  <Upload size={12} /> Export / Import n8n JSON
                </button>
                <button
                  className="nav-item"
                  style={{ color: "var(--critical)" }}
                  onClick={async () => {
                    if (!currentWf) return;
                    await api.deleteWorkflow(activeWorkspaceId, currentWf.id);
                    setSelectedWfId("");
                    setMoreOpen(false);
                    await loadStudio();
                  }}
                >
                  <Trash2 size={12} /> Delete Workflow
                </button>
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Sub-header Tabs: Editor / Executions / History */}
      <div
        style={{
          padding: "5px 14px",
          background: "var(--bg-card)",
          borderBottom: "1px solid var(--border-subtle)",
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
        }}
      >
        <div className="row">
          {[
            ["editor", "Editor"],
            ["executions", `Executions (${wfExecutions.length})`],
            ["history", `History (${versions.length})`],
          ].map(([k, lbl]) => (
            <button
              key={k}
              className={`btn btn-sm ${studioTab === k ? "btn-primary" : "btn-ghost"}`}
              onClick={() => setStudioTab(k)}
            >
              {lbl}
            </button>
          ))}
        </div>

        <div className="row" style={{ gap: 6 }}>
          <input
            className="input"
            style={{ width: 250, padding: "3px 8px", fontSize: 11.5 }}
            placeholder="Workflow description..."
            value={wfDesc}
            onChange={(e) => {
              setWfDesc(e.target.value);
              setDirty(true);
            }}
          />
          <button
            className="btn btn-sm btn-ghost"
            title="Undo (Ctrl+Z)"
            onClick={() => {
              const prev = historyRef.current.past.pop();
              if (prev) {
                historyRef.current.future.push({ nodes, edges });
                setNodes(prev.nodes);
                setEdges(prev.edges);
                setDirty(true);
              }
            }}
          >
            <Undo2 size={12} />
          </button>
          <button
            className="btn btn-sm btn-ghost"
            title="Redo (Ctrl+Y)"
            onClick={() => {
              const next = historyRef.current.future.pop();
              if (next) {
                historyRef.current.past.push({ nodes, edges });
                setNodes(next.nodes);
                setEdges(next.edges);
                setDirty(true);
              }
            }}
          >
            <Redo2 size={12} />
          </button>
        </div>
      </div>

      {error && <div className="banner banner-error" style={{ margin: "6px 12px 0" }}>{error}</div>}
      {notice && <div className="banner banner-info" style={{ margin: "6px 12px 0" }}>{notice}</div>}
      {validationResult && !validationResult.valid && (
        <div className="banner banner-warning" style={{ margin: "6px 12px 0" }}>
          <span>Validation: {validationResult.errors.map((e) => e.message).join(" · ")}</span>
        </div>
      )}

      {/* TAB 1: EDITOR */}
      {studioTab === "editor" && (
        <div style={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}>
          <div style={{ flex: 1, minHeight: 0, display: "flex" }}>
            {/* Main Interactive Canvas */}
            <div style={{ flex: 1, minWidth: 0, position: "relative" }} onDragOver={onDragOver} onDrop={onDrop}>
              <ReactFlow
                nodes={nodes}
                edges={edges}
                nodeTypes={NODE_TYPES}
                onNodesChange={handleNodesChange}
                onEdgesChange={handleEdgesChange}
                onConnect={onConnect}
                isValidConnection={isValidConnection}
                selectionOnDrag
                multiSelectionKeyCode="Shift"
                onNodeClick={(_e, n) => {
                  setSelectedNodeId(n.id);
                  setRightTab("config");
                  setNodeTestResult(null);
                }}
                onPaneClick={() => setSelectedNodeId("")}
                fitView
              >
                <Background color="#242C36" gap={20} />
                <Controls />
                <MiniMap nodeColor="#20262D" maskColor="rgba(16, 21, 27, 0.8)" />
              </ReactFlow>
            </div>

            {/* Right Sidebar: Searchable Node Library + Node Config Inspector */}
            <div
              style={{
                width: 325,
                borderLeft: "1px solid var(--border-subtle)",
                background: "var(--bg-sidebar)",
                display: "flex",
                flexDirection: "column",
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  padding: "8px 10px",
                  borderBottom: "1px solid var(--border-subtle)",
                  display: "flex",
                  gap: 6,
                }}
              >
                <button
                  className={`btn btn-sm ${rightTab === "library" ? "btn-primary" : ""}`}
                  style={{ flex: 1 }}
                  onClick={() => setRightTab("library")}
                >
                  Node Library ({catalog.length})
                </button>
                <button
                  className={`btn btn-sm ${rightTab === "config" ? "btn-primary" : ""}`}
                  style={{ flex: 1 }}
                  disabled={!selectedNode}
                  onClick={() => setRightTab("config")}
                >
                  Node Config
                </button>
              </div>

              {rightTab === "library" && (
                <>
                  <div style={{ padding: 8, borderBottom: "1px solid var(--border-subtle)" }}>
                    <div className="row" style={{ background: "var(--bg-main)", border: "1px solid var(--border-subtle)", borderRadius: 4, padding: "0 8px" }}>
                      <Search size={12} color="var(--text-muted)" />
                      <input
                        className="input"
                        style={{ border: "none", padding: "5px 4px" }}
                        placeholder="Search 8 categories (drag or click)..."
                        value={paletteFilter}
                        onChange={(e) => setPaletteFilter(e.target.value)}
                      />
                    </div>
                  </div>
                  <div style={{ flex: 1, overflowY: "auto", padding: 8 }}>
                    {CATEGORY_META.map((cat) => {
                      const catItems = filteredCatalog.filter((c) => c.category === cat.key);
                      if (catItems.length === 0) return null;
                      const closed = Boolean(collapsedCats[cat.key]) && !paletteFilter;
                      return (
                        <div key={cat.key} style={{ marginBottom: 8 }}>
                          <div
                            className="nav-section-header"
                            onClick={() => setCollapsedCats((p) => ({ ...p, [cat.key]: !p[cat.key] }))}
                          >
                            <span className="row" style={{ gap: 6 }}>
                              <span style={{ width: 6, height: 6, borderRadius: 1, background: cat.color }} />
                              {cat.label} ({catItems.length})
                            </span>
                            {closed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                          </div>
                          {!closed &&
                            catItems.map((item) => (
                              <button
                                key={item.node_type}
                                type="button"
                                draggable
                                onDragStart={(e) => {
                                  e.dataTransfer.setData("application/flaw-node", JSON.stringify(item));
                                  e.dataTransfer.effectAllowed = "move";
                                }}
                                className="nav-item"
                                style={{
                                  marginBottom: 3,
                                  border: "1px solid var(--border-subtle)",
                                  background: "var(--bg-card)",
                                }}
                                onClick={() => addNodeToCanvas(item)}
                                title={item.description}
                              >
                                <div style={{ minWidth: 0, flex: 1 }}>
                                  <div style={{ fontSize: 11.5, fontWeight: 500 }}>{item.label}</div>
                                  <div style={{ fontSize: 10, color: "var(--text-muted)", overflow: "hidden", textOverflow: "ellipsis" }}>
                                    {item.description}
                                  </div>
                                </div>
                                <Plus size={11} />
                              </button>
                            ))}
                        </div>
                      );
                    })}
                  </div>
                </>
              )}

              {rightTab === "config" && selectedNode && (
                <div style={{ flex: 1, overflowY: "auto", padding: 12 }}>
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 8 }}>
                    <div>
                      <div style={{ fontWeight: 600 }}>{selectedNode.data.label}</div>
                      <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        {selectedNode.id} · {selectedNode.data.node_type}
                      </div>
                    </div>
                    <button
                      className="btn btn-danger btn-sm"
                      onClick={() => {
                        pushUndoSnapshot(nodes, edges);
                        setNodes((prev) => prev.filter((n) => n.id !== selectedNode.id));
                        setEdges((prev) => prev.filter((e) => e.source !== selectedNode.id && e.target !== selectedNode.id));
                        setSelectedNodeId("");
                        setRightTab("library");
                        setDirty(true);
                      }}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>

                  {selectedSpec && (
                    <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 10 }}>
                      {selectedSpec.documentation}
                    </div>
                  )}

                  <div className="field">
                    <label className="field-label">Label</label>
                    <input
                      className="input"
                      value={selectedNode.data.label}
                      onChange={(e) => updateSelectedNodeData({ label: e.target.value })}
                    />
                  </div>

                  <div className="field">
                    <label className="field-label">Target Override (or mapped from input.target)</label>
                    <input
                      className="input mono"
                      value={selectedNode.data.config?.target || ""}
                      onChange={(e) =>
                        updateSelectedNodeData({
                          config: { ...(selectedNode.data.config || {}), target: e.target.value },
                        })
                      }
                      placeholder="api.example.com"
                    />
                  </div>

                  {(selectedSpec?.config_fields || []).map((cf) => (
                    <div key={cf.name} className="field">
                      <label className="field-label">
                        {cf.name} {cf.required ? "*" : ""}
                      </label>
                      {cf.type === "select" ? (
                        <select
                          className="select"
                          value={selectedNode.data.config?.[cf.name] ?? cf.default ?? ""}
                          onChange={(e) =>
                            updateSelectedNodeData({
                              config: { ...(selectedNode.data.config || {}), [cf.name]: e.target.value },
                            })
                          }
                        >
                          {(cf.options || []).map((opt) => (
                            <option key={opt} value={opt}>{opt}</option>
                          ))}
                        </select>
                      ) : cf.type === "code" ? (
                        <textarea
                          className="textarea"
                          rows={4}
                          value={selectedNode.data.config?.[cf.name] ?? cf.default ?? ""}
                          onChange={(e) =>
                            updateSelectedNodeData({
                              config: { ...(selectedNode.data.config || {}), [cf.name]: e.target.value },
                            })
                          }
                        />
                      ) : (
                        <input
                          className="input mono"
                          type={cf.type === "number" ? "number" : "text"}
                          value={selectedNode.data.config?.[cf.name] ?? cf.default ?? ""}
                          onChange={(e) =>
                            updateSelectedNodeData({
                              config: { ...(selectedNode.data.config || {}), [cf.name]: e.target.value },
                            })
                          }
                        />
                      )}
                    </div>
                  ))}

                  <div className="field">
                    <label className="field-label">Parameters JSON</label>
                    <textarea
                      className="textarea"
                      rows={3}
                      value={JSON.stringify(selectedNode.data.config || {}, null, 2)}
                      onChange={(e) => {
                        try {
                          updateSelectedNodeData({ config: JSON.parse(e.target.value) });
                        } catch {
                          // allow incomplete JSON typing
                        }
                      }}
                    />
                  </div>

                  <div className="grid grid-2">
                    <div className="field">
                      <label className="field-label">Retries (0–5)</label>
                      <input
                        className="input"
                        type="number"
                        min={0}
                        max={5}
                        value={selectedNode.data.retry_count || 0}
                        onChange={(e) => updateSelectedNodeData({ retry_count: Number(e.target.value) })}
                      />
                    </div>
                    <div className="field">
                      <label className="field-label">Timeout (s)</label>
                      <input
                        className="input"
                        type="number"
                        min={1}
                        max={300}
                        value={selectedNode.data.timeout_seconds || 30}
                        onChange={(e) => updateSelectedNodeData({ timeout_seconds: Number(e.target.value) })}
                      />
                    </div>
                  </div>

                  <div className="field">
                    <label className="field-label">Credentials Selector</label>
                    <select
                      className="select"
                      value={selectedNode.data.credential_id || ""}
                      onChange={(e) => updateSelectedNodeData({ credential_id: e.target.value || null })}
                    >
                      <option value="">None</option>
                      {credentials.map((c) => (
                        <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>
                      ))}
                    </select>
                  </div>

                  <label className="row" style={{ fontSize: 12, marginBottom: 10 }}>
                    <input
                      type="checkbox"
                      checked={Boolean(selectedNode.data.requires_approval)}
                      onChange={(e) => updateSelectedNodeData({ requires_approval: e.target.checked })}
                    />
                    Require Human Authorization Gate
                  </label>

                  <button className="btn btn-sm btn-primary" style={{ width: "100%", marginBottom: 8 }} onClick={handleTestSelectedNode}>
                    <FlaskConical size={12} /> Test Node
                  </button>

                  {nodeTestResult && (
                    <div className="card-elevated">
                      <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                        <StatusBadge value={nodeTestResult.success ? "completed" : "failed"} />
                        <span className="mono" style={{ fontSize: 10.5 }}>{nodeTestResult.duration_ms}ms</span>
                      </div>
                      {nodeTestResult.error && (
                        <div style={{ color: "var(--critical)", fontSize: 11.5, marginBottom: 4 }}>{nodeTestResult.error}</div>
                      )}
                      <pre className="pre-box" style={{ maxHeight: 160 }}>
                        {JSON.stringify(nodeTestResult.output, null, 2)}
                      </pre>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Bottom Live Execution Console */}
          <div
            style={{
              height: consoleOpen ? 225 : 42,
              borderTop: "1px solid var(--border-subtle)",
              background: "var(--bg-sidebar)",
              display: "flex",
              flexDirection: "column",
            }}
          >
            <div
              style={{
                padding: "6px 12px",
                borderBottom: consoleOpen ? "1px solid var(--border-subtle)" : "none",
                display: "flex",
                alignItems: "center",
                justifyContent: "space-between",
                gap: 8,
              }}
            >
              <div className="row">
                <button className="btn btn-ghost btn-sm" onClick={() => setConsoleOpen((o) => !o)}>
                  {consoleOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                  <strong>Console</strong>
                </button>
                {[
                  ["logs", "Execution Logs"],
                  ["variables", `Variables (${activeExecution?.variables?.length || 0})`],
                  ["input", "Input"],
                  ["output", "Output"],
                  ["errors", "Errors"],
                ].map(([k, lbl]) => (
                  <button
                    key={k}
                    className={`btn btn-sm ${consoleTab === k ? "btn-primary" : "btn-ghost"}`}
                    onClick={() => {
                      setConsoleTab(k);
                      setConsoleOpen(true);
                    }}
                  >
                    {lbl}
                  </button>
                ))}
              </div>

              <div className="row">
                <span style={{ fontSize: 11, color: "var(--text-muted)" }}>Inputs:</span>
                <input
                  className="input mono"
                  style={{ width: 220, padding: "2px 7px", fontSize: 11.5 }}
                  value={execInputJson}
                  onChange={(e) => setExecInputJson(e.target.value)}
                />
                {activeExecution && (
                  <>
                    <StatusBadge value={activeExecution.status} />
                    {activeExecution.status === "paused_for_approval" && (
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={async () =>
                          setActiveExecution(
                            await api.resumeExecution(activeWorkspaceId, activeExecution.id, {
                              approve_pending: true,
                              review_note: "Approved in Studio Console",
                            })
                          )
                        }
                      >
                        <Check size={12} /> Approve & Resume
                      </button>
                    )}
                    {["queued", "running", "paused", "paused_for_approval"].includes(activeExecution.status) && (
                      <button
                        className="btn btn-sm btn-danger"
                        onClick={async () =>
                          setActiveExecution(await api.cancelExecution(activeWorkspaceId, activeExecution.id))
                        }
                      >
                        <Square size={12} /> Cancel
                      </button>
                    )}
                    <button
                      className="btn btn-sm"
                      title="Copy execution logs"
                      onClick={() => navigator.clipboard?.writeText(JSON.stringify(activeExecution.logs || [], null, 2))}
                    >
                      <Copy size={12} />
                    </button>
                    <button
                      className="btn btn-sm"
                      title="Download execution logs JSON"
                      onClick={() => {
                        const blob = new Blob([JSON.stringify(activeExecution, null, 2)], { type: "application/json" });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement("a");
                        a.href = url;
                        a.download = `flaw-exec-${activeExecution.id.slice(0, 8)}.json`;
                        a.click();
                        URL.revokeObjectURL(url);
                      }}
                    >
                      <Download size={12} />
                    </button>
                  </>
                )}
              </div>
            </div>

            {consoleOpen && (
              <div style={{ flex: 1, overflowY: "auto", padding: "8px 12px" }}>
                {!activeExecution ? (
                  <div style={{ color: "var(--text-muted)", fontSize: 12 }}>
                    Click <strong>Test Workflow</strong> to run the workflow and inspect live node logs, variables, and outputs.
                  </div>
                ) : consoleTab === "logs" ? (
                  <>
                    <div className="row" style={{ marginBottom: 6 }}>
                      <input
                        className="input"
                        style={{ width: 230, padding: "3px 8px" }}
                        placeholder="Filter logs by node, status, or text..."
                        value={logFilter}
                        onChange={(e) => setLogFilter(e.target.value)}
                      />
                      <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        Run {activeExecution.id.slice(0, 8)} · Total {activeExecution.duration_ms ?? 0}ms
                      </span>
                    </div>
                    <table className="flaw-table">
                      <thead>
                        <tr>
                          <th>Time</th>
                          <th>Node</th>
                          <th>Status</th>
                          <th>Duration</th>
                          <th>Details</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredLogs.map((l) => (
                          <React.Fragment key={l.id}>
                            <tr
                              style={{ cursor: "pointer" }}
                              onClick={() => setExpandedLogId((id) => (id === l.id ? "" : l.id))}
                            >
                              <td className="mono">{new Date(l.created_at).toLocaleTimeString()}</td>
                              <td className="mono">{l.node_key}</td>
                              <td><StatusBadge value={l.status} /></td>
                              <td className="mono">{l.duration_ms}ms</td>
                              <td>{l.message}</td>
                            </tr>
                            {expandedLogId === l.id && (
                              <tr>
                                <td colSpan={5}>
                                  <pre className="pre-box" style={{ maxHeight: 130 }}>
                                    {JSON.stringify({ inputs: l.inputs, outputs: l.outputs }, null, 2)}
                                  </pre>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        ))}
                      </tbody>
                    </table>
                  </>
                ) : consoleTab === "variables" ? (
                  <table className="flaw-table">
                    <thead><tr><th>Variable</th><th>Source Node</th><th>Value</th></tr></thead>
                    <tbody>
                      {(activeExecution.variables || []).map((v) => (
                        <tr key={v.key}>
                          <td className="mono">{v.key}</td>
                          <td className="mono">{v.source_node_key}</td>
                          <td className="mono">{JSON.stringify(v.value)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : consoleTab === "input" ? (
                  <pre className="pre-box">{JSON.stringify(activeExecution.inputs, null, 2)}</pre>
                ) : consoleTab === "output" ? (
                  <pre className="pre-box">{JSON.stringify(activeExecution.outputs, null, 2)}</pre>
                ) : (
                  <div style={{ color: activeExecution.error_message ? "var(--critical)" : "var(--text-muted)" }}>
                    {activeExecution.error_message || "No errors recorded in this execution."}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: WORKFLOW EXECUTIONS */}
      {studioTab === "executions" && (
        <div className="page-scroll">
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Execution ID</th>
                  <th>Trigger</th>
                  <th>Status</th>
                  <th>Duration</th>
                  <th>Started</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {wfExecutions.map((ex) => (
                  <tr key={ex.id}>
                    <td className="mono">{ex.id}</td>
                    <td>{ex.trigger_source}</td>
                    <td><StatusBadge value={ex.status} /></td>
                    <td className="mono">{ex.duration_ms ?? "-"} ms</td>
                    <td>{ex.started_at ? new Date(ex.started_at).toLocaleString() : "-"}</td>
                    <td>
                      <button
                        className="btn btn-sm"
                        onClick={() => {
                          setActiveExecution(ex);
                          setStudioTab("editor");
                          setConsoleOpen(true);
                        }}
                      >
                        Inspect in Console
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: VERSION HISTORY & RESTORE */}
      {studioTab === "history" && (
        <div className="page-scroll">
          <div className="table-wrap">
            <table className="flaw-table">
              <thead>
                <tr>
                  <th>Version</th>
                  <th>State</th>
                  <th>Author</th>
                  <th>Change Summary</th>
                  <th>Graph</th>
                  <th>Modified</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {versions.map((v) => (
                  <tr key={v.id}>
                    <td className="mono">v{v.version_number}</td>
                    <td>
                      <StatusBadge value={v.is_published ? "published" : "draft"} label={v.is_published ? "published" : "draft"} />{" "}
                      {v.is_active && <span className="badge badge-accent">active</span>}
                    </td>
                    <td>{v.author_username}</td>
                    <td>{v.change_summary}</td>
                    <td className="mono">{v.node_count} nodes · {v.edge_count} edges</td>
                    <td>{new Date(v.created_at).toLocaleString()}</td>
                    <td>
                      {!v.is_active && (
                        <button
                          className="btn btn-sm"
                          onClick={async () => {
                            await api.restoreWorkflowVersion(activeWorkspaceId, currentWf.id, { version_id: v.id });
                            setNotice(`Restored v${v.version_number} as a new draft version.`);
                            await loadStudio();
                            setStudioTab("editor");
                          }}
                        >
                          <RotateCcw size={12} /> Restore
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Import / Export JSON Modal */}
      {jsonModal.open && (
        <div className="modal-backdrop" onClick={() => setJsonModal({ open: false, mode: "n8n", text: "" })}>
          <div className="card" style={{ width: 620, maxWidth: "94vw" }} onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">{jsonModal.mode === "n8n" ? "n8n Workflow JSON" : "FLAW Workflow JSON"}</h2>
              <button className="btn btn-sm" onClick={() => setJsonModal({ open: false, mode: "n8n", text: "" })}>Close</button>
            </div>
            <textarea
              className="textarea"
              rows={14}
              value={jsonModal.text}
              onChange={(e) => setJsonModal((m) => ({ ...m, text: e.target.value }))}
            />
            <div className="row" style={{ marginTop: 10, justifyContent: "flex-end" }}>
              <button
                className="btn btn-primary"
                onClick={async () => {
                  try {
                    const parsed = JSON.parse(jsonModal.text);
                    if (jsonModal.mode === "n8n") {
                      const imp = await api.importN8n(activeWorkspaceId, {
                        n8n_json: parsed,
                        program_id: wfProgramId || null,
                      });
                      setSelectedWfId(imp.id);
                    } else if (currentWf) {
                      await api.saveWorkflowGraph(activeWorkspaceId, currentWf.id, parsed);
                    }
                    setJsonModal({ open: false, mode: "n8n", text: "" });
                    await loadStudio();
                  } catch (err) {
                    setError(err.message);
                  }
                }}
              >
                Import JSON
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function WorkflowStudioPage() {
  return (
    <ReactFlowProvider>
      <StudioInner />
    </ReactFlowProvider>
  );
}
