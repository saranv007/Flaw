import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "../api/client";

const AppContext = createContext(null);

export function AppProvider({ children }) {
  const [user, setUser] = useState(null);
  const [workspaces, setWorkspaces] = useState([]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState(
    () => localStorage.getItem("flaw_active_workspace") || ""
  );
  const [activeRoute, setActiveRoute] = useState(() => {
    const hash = window.location.hash.replace(/^#/, "");
    return hash || "/overview";
  });
  const [authLoading, setAuthLoading] = useState(true);
  const [unreadNotifications, setUnreadNotifications] = useState(0);
  const [commandOpen, setCommandOpen] = useState(false);
  const [inspectorData, setInspectorData] = useState(null);
  const [lastWsEvent, setLastWsEvent] = useState(null);

  const navigate = useCallback((route) => {
    setActiveRoute(route);
    window.location.hash = route;
  }, []);

  const refreshSession = useCallback(async () => {
    const token = localStorage.getItem("flaw_access_token");
    if (!token) {
      setAuthLoading(false);
      return;
    }
    try {
      const data = await api.me();
      setUser(data.user);
      setWorkspaces(data.workspaces || []);
      if (data.workspaces?.length) {
        const stored = localStorage.getItem("flaw_active_workspace");
        const exists = data.workspaces.some((w) => w.id === stored);
        const chosen = exists ? stored : data.workspaces[0].id;
        setActiveWorkspaceId(chosen);
        localStorage.setItem("flaw_active_workspace", chosen);
      }
    } catch {
      localStorage.removeItem("flaw_access_token");
      setUser(null);
      setWorkspaces([]);
    } finally {
      setAuthLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();
  }, [refreshSession]);

  const setAuthenticated = useCallback((authResp) => {
    localStorage.setItem("flaw_access_token", authResp.access_token);
    if (authResp.refresh_token) {
      localStorage.setItem("flaw_refresh_token", authResp.refresh_token);
    }
    setUser(authResp.user);
    setWorkspaces(authResp.workspaces || []);
    if (authResp.workspaces?.length) {
      const id = authResp.workspaces[0].id;
      setActiveWorkspaceId(id);
      localStorage.setItem("flaw_active_workspace", id);
    }
  }, []);

  const logout = useCallback(() => {
    localStorage.removeItem("flaw_access_token");
    localStorage.removeItem("flaw_refresh_token");
    setUser(null);
    setWorkspaces([]);
    setActiveWorkspaceId("");
  }, []);

  const switchWorkspace = useCallback((wsId) => {
    setActiveWorkspaceId(wsId);
    localStorage.setItem("flaw_active_workspace", wsId);
    setInspectorData(null);
  }, []);

  const refreshNotifications = useCallback(async () => {
    if (!activeWorkspaceId || !user) return;
    try {
      const data = await api.listNotifications(activeWorkspaceId);
      setUnreadNotifications(data.unread_count || 0);
    } catch {
      // ignore transient errors
    }
  }, [activeWorkspaceId, user]);

  useEffect(() => {
    refreshNotifications();
  }, [refreshNotifications]);

  // WebSocket live event stream
  useEffect(() => {
    const token = localStorage.getItem("flaw_access_token");
    if (!activeWorkspaceId || !token) return;
    const proto = window.location.protocol === "https:" ? "wss" : "ws";
    const host = window.location.host;
    const ws = new WebSocket(`${proto}://${host}/ws/workspaces/${activeWorkspaceId}?token=${encodeURIComponent(token)}`);
    ws.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data);
        setLastWsEvent(parsed);
        if (parsed.event?.startsWith("execution.")) {
          refreshNotifications();
        }
      } catch {
        // ignore
      }
    };
    return () => {
      ws.close();
    };
  }, [activeWorkspaceId, user, refreshNotifications]);

  // Global keyboard shortcuts (Cmd/Ctrl+K)
  useEffect(() => {
    const handler = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setCommandOpen(false);
      }
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  const activeWorkspace = workspaces.find((w) => w.id === activeWorkspaceId) || null;

  return (
    <AppContext.Provider
      value={{
        user,
        workspaces,
        activeWorkspace,
        activeWorkspaceId,
        activeRoute,
        authLoading,
        unreadNotifications,
        commandOpen,
        inspectorData,
        lastWsEvent,
        setCommandOpen,
        setInspectorData,
        navigate,
        setAuthenticated,
        logout,
        switchWorkspace,
        refreshSession,
        refreshNotifications,
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useApp() {
  return useContext(AppContext);
}
