import React, { useRef, useState } from "react";
import {
  Activity,
  Bell,
  BookOpen,
  Bot,
  CalendarClock,
  ChevronDown,
  ChevronRight,
  Compass,
  Cpu,
  Database,
  FileCheck2,
  FileText,
  Fingerprint,
  FolderKanban,
  GitBranch,
  Globe,
  HardDrive,
  HeartPulse,
  KeyRound,
  Layers,
  LayoutDashboard,
  Library,
  LogOut,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  Play,
  Plug,
  Radar,
  Search,
  Send,
  Settings,
  Shield,
  ShieldAlert,
  Sparkles,
  Users,
  Wrench,
  X,
} from "lucide-react";
import { useApp } from "../state/AppContext";
import { CommandPalette } from "./CommandPalette";

export const NAV_SECTIONS = [
  {
    section: "WORKSPACE",
    items: [
      { route: "/overview", label: "Overview", icon: LayoutDashboard },
      { route: "/projects", label: "Projects", icon: FolderKanban },
      { route: "/programs", label: "Programs", icon: Shield },
      { route: "/activity", label: "Activity", icon: Activity },
      { route: "/notifications", label: "Notifications", icon: Bell },
    ],
  },
  {
    section: "RESEARCH",
    items: [
      { route: "/assets", label: "Asset Inventory", icon: Globe },
      { route: "/recon", label: "Reconnaissance", icon: Radar },
      { route: "/vuln-research", label: "Vulnerability Research", icon: ShieldAlert },
      { route: "/findings", label: "Findings", icon: FileCheck2 },
      { route: "/graph", label: "Research Graph", icon: Network },
      { route: "/memory", label: "Research Memory", icon: Database },
    ],
  },
  {
    section: "AUTOMATION",
    items: [
      { route: "/studio", label: "Workflow Studio", icon: GitBranch },
      { route: "/library", label: "Workflow Library", icon: Library },
      { route: "/executions", label: "Executions", icon: Play },
      { route: "/schedules", label: "Schedules", icon: CalendarClock },
      { route: "/integrations", label: "Integrations", icon: Plug },
      { route: "/tools", label: "Tool Catalogue", icon: Wrench },
    ],
  },
  {
    section: "INTELLIGENCE",
    items: [
      { route: "/agents", label: "AI Agents", icon: Bot },
      { route: "/planner", label: "Research Planner", icon: Compass },
      { route: "/correlation", label: "Cross-Tool Correlation", icon: Layers },
      { route: "/fingerprints", label: "Finding Fingerprints", icon: Fingerprint },
      { route: "/knowledge", label: "Security Knowledge Base", icon: BookOpen },
    ],
  },
  {
    section: "MANAGEMENT",
    items: [
      { route: "/evidence", label: "Evidence Vault", icon: HardDrive },
      { route: "/reports", label: "Reports", icon: FileText },
      { route: "/submissions", label: "Submission Tracking", icon: Send },
      { route: "/audit-logs", label: "Audit Logs", icon: Shield },
    ],
  },
  {
    section: "SYSTEM",
    items: [
      { route: "/users-roles", label: "Users & Roles", icon: Users },
      { route: "/credentials", label: "Credentials", icon: KeyRound },
      { route: "/providers", label: "Model Providers", icon: Sparkles },
      { route: "/workers", label: "Worker Management", icon: Cpu },
      { route: "/settings", label: "Settings", icon: Settings },
      { route: "/health", label: "System Health", icon: HeartPulse },
      { route: "/docs", label: "Documentation", icon: BookOpen },
    ],
  },
];

export const FLAT_NAV_ITEMS = NAV_SECTIONS.flatMap((s) =>
  s.items.map((item) => ({ ...item, section: s.section }))
);

export function AppShell({ children }) {
  const {
    user,
    workspaces,
    activeWorkspace,
    activeWorkspaceId,
    activeRoute,
    unreadNotifications,
    inspectorData,
    setInspectorData,
    setCommandOpen,
    navigate,
    switchWorkspace,
    logout,
  } = useApp();

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [collapsedSections, setCollapsedSections] = useState({});
  const [inspectorWidth, setInspectorWidth] = useState(320);
  const draggingRef = useRef(false);

  const currentNav = FLAT_NAV_ITEMS.find((n) => n.route === activeRoute) || FLAT_NAV_ITEMS[0];
  const fullBleed = activeRoute === "/studio" || activeRoute === "/graph";

  const toggleSection = (name) => {
    setCollapsedSections((prev) => ({ ...prev, [name]: !prev[name] }));
  };

  const startResize = (e) => {
    e.preventDefault();
    draggingRef.current = true;
    const onMove = (ev) => {
      if (!draggingRef.current) return;
      const next = Math.max(240, Math.min(540, window.innerWidth - ev.clientX));
      setInspectorWidth(next);
    };
    const onUp = () => {
      draggingRef.current = false;
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  return (
    <div className="flaw-shell">
      <aside className={`flaw-sidebar ${sidebarCollapsed ? "collapsed" : ""}`}>
        <div className="sidebar-brand">
          {!sidebarCollapsed && (
            <div className="brand-mark">
              <span className="brand-badge">F</span>
              <div>
                <div>FLAW</div>
                <div style={{ fontSize: 10, color: "var(--text-muted)", fontWeight: 400, letterSpacing: 0 }}>
                  Find What Others Miss
                </div>
              </div>
            </div>
          )}
          <button
            className="btn btn-ghost btn-sm"
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setSidebarCollapsed((c) => !c)}
          >
            {sidebarCollapsed ? <PanelLeftOpen size={14} /> : <PanelLeftClose size={14} />}
          </button>
        </div>

        <nav className="sidebar-nav">
          {NAV_SECTIONS.map((sec) => {
            const isClosed = !!collapsedSections[sec.section];
            return (
              <div key={sec.section}>
                {!sidebarCollapsed && (
                  <div className="nav-section-header" onClick={() => toggleSection(sec.section)}>
                    <span>{sec.section}</span>
                    {isClosed ? <ChevronRight size={12} /> : <ChevronDown size={12} />}
                  </div>
                )}
                {(!isClosed || sidebarCollapsed) &&
                  sec.items.map((item) => {
                    const Icon = item.icon;
                    const active = activeRoute === item.route;
                    return (
                      <button
                        key={item.route}
                        className={`nav-item ${active ? "active" : ""}`}
                        onClick={() => navigate(item.route)}
                        title={item.label}
                      >
                        <Icon size={14} />
                        {!sidebarCollapsed && (
                          <span style={{ flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {item.label}
                          </span>
                        )}
                        {!sidebarCollapsed && item.route === "/notifications" && unreadNotifications > 0 && (
                          <span className="badge badge-warning">{unreadNotifications}</span>
                        )}
                      </button>
                    );
                  })}
              </div>
            );
          })}
        </nav>

        {!sidebarCollapsed && user && (
          <div
            style={{
              padding: "10px 12px",
              borderTop: "1px solid var(--border-subtle)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
            }}
          >
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 12, fontWeight: 500, overflow: "hidden", textOverflow: "ellipsis" }}>
                {user.username}
              </div>
              <div style={{ fontSize: 10.5, color: "var(--text-muted)", overflow: "hidden", textOverflow: "ellipsis" }}>
                {activeWorkspace?.role || "member"}
              </div>
            </div>
            <button className="btn btn-ghost btn-sm" onClick={logout} title="Sign out">
              <LogOut size={13} />
            </button>
          </div>
        )}
      </aside>

      <div className="flaw-main-col">
        <header className="flaw-topbar">
          <div className="topbar-left">
            <select
              className="select"
              style={{ width: 210, padding: "4px 8px" }}
              value={activeWorkspaceId}
              onChange={(e) => switchWorkspace(e.target.value)}
              aria-label="Active Workspace"
            >
              {workspaces.map((w) => (
                <option key={w.id} value={w.id}>
                  {w.name} ({w.workspace_type})
                </option>
              ))}
            </select>

            <div className="breadcrumb">
              <span>{currentNav.section}</span>
              <span>/</span>
              <strong>{currentNav.label}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <button
              className="btn btn-sm"
              style={{ minWidth: 210, justifyContent: "space-between", color: "var(--text-secondary)" }}
              onClick={() => setCommandOpen(true)}
            >
              <span className="row" style={{ gap: 6 }}>
                <Search size={13} />
                <span>Search or command...</span>
              </span>
              <span className="mono" style={{ fontSize: 10.5, color: "var(--text-muted)" }}>
                Ctrl+K
              </span>
            </button>

            <button
              className="btn btn-sm"
              onClick={() => navigate("/notifications")}
              title="Notifications"
            >
              <Bell size={13} />
              {unreadNotifications > 0 && <span>{unreadNotifications}</span>}
            </button>

            {inspectorData && (
              <button
                className="btn btn-sm"
                onClick={() => setInspectorData(null)}
                title="Close Inspector"
              >
                <PanelRightClose size={13} />
              </button>
            )}
          </div>
        </header>

        <div className="workspace-body">
          <main className={`page-scroll ${fullBleed ? "full-bleed" : ""}`}>{children}</main>

          {inspectorData && (
            <>
              <div className="split-handle" onMouseDown={startResize} />
              <aside className="inspector-panel" style={{ width: inspectorWidth }}>
                <div
                  style={{
                    padding: "10px 12px",
                    borderBottom: "1px solid var(--border-subtle)",
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                  }}
                >
                  <div>
                    <div style={{ fontSize: 12.5, fontWeight: 600 }}>{inspectorData.title || "Inspector"}</div>
                    {inspectorData.subtitle && (
                      <div style={{ fontSize: 11, color: "var(--text-muted)" }}>{inspectorData.subtitle}</div>
                    )}
                  </div>
                  <button className="btn btn-ghost btn-sm" onClick={() => setInspectorData(null)}>
                    <X size={13} />
                  </button>
                </div>
                <div style={{ padding: 12, overflowY: "auto", flex: 1 }}>
                  <pre className="pre-box" style={{ maxHeight: "none" }}>
                    {typeof inspectorData.payload === "string"
                      ? inspectorData.payload
                      : JSON.stringify(inspectorData.payload, null, 2)}
                  </pre>
                </div>
              </aside>
            </>
          )}
        </div>
      </div>

      <CommandPalette navItems={FLAT_NAV_ITEMS} />
    </div>
  );
}
