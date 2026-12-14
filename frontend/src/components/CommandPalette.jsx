import React, { useEffect, useState } from "react";
import { Search, CornerDownLeft } from "lucide-react";
import { api } from "../api/client";
import { useApp } from "../state/AppContext";

export function CommandPalette({ navItems }) {
  const { commandOpen, setCommandOpen, activeWorkspaceId, navigate } = useApp();
  const [query, setQuery] = useState("");
  const [remoteResults, setRemoteResults] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!commandOpen) {
      setQuery("");
      setRemoteResults(null);
      return;
    }
  }, [commandOpen]);

  useEffect(() => {
    const trimmed = query.trim();
    if (!commandOpen || trimmed.length < 2 || !activeWorkspaceId) {
      setRemoteResults(null);
      return;
    }
    let active = true;
    const timer = setTimeout(async () => {
      setLoading(true);
      try {
        const res = await api.globalSearch(activeWorkspaceId, trimmed);
        if (active) setRemoteResults(res.results);
      } catch {
        if (active) setRemoteResults(null);
      } finally {
        if (active) setLoading(false);
      }
    }, 180);
    return () => {
      active = false;
      clearTimeout(timer);
    };
  }, [query, commandOpen, activeWorkspaceId]);

  if (!commandOpen) return null;

  const q = query.trim().toLowerCase();
  const matchedNav = navItems.filter(
    (item) => !q || item.label.toLowerCase().includes(q) || item.section.toLowerCase().includes(q)
  );

  const flatEntities = remoteResults
    ? Object.entries(remoteResults).flatMap(([group, items]) =>
        (items || []).map((item) => ({ ...item, group }))
      )
    : [];

  return (
    <div className="modal-backdrop" onClick={() => setCommandOpen(false)}>
      <div className="command-palette" onClick={(e) => e.stopPropagation()}>
        <div className="row" style={{ padding: "0 12px", background: "var(--bg-main)", borderBottom: "1px solid var(--border-subtle)" }}>
          <Search size={14} color="var(--text-muted)" />
          <input
            autoFocus
            className="command-input"
            style={{ borderBottom: "none" }}
            placeholder="Jump to module or search programs, assets, findings, memory, workflows..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="badge">ESC</span>
        </div>

        <div className="command-results">
          {loading && <div style={{ padding: "8px 10px", color: "var(--text-muted)" }}>Searching workspace...</div>}

          {flatEntities.length > 0 && (
            <>
              <div className="nav-section-header">Workspace Matches</div>
              {flatEntities.map((item) => (
                <button
                  key={`${item.group}-${item.id}`}
                  className="command-item"
                  onClick={() => {
                    navigate(item.route);
                    setCommandOpen(false);
                  }}
                >
                  <div>
                    <div>{item.label}</div>
                    <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                      {item.group} · {item.subtitle}
                    </div>
                  </div>
                  <CornerDownLeft size={12} color="var(--text-muted)" />
                </button>
              ))}
            </>
          )}

          <div className="nav-section-header">Navigation</div>
          {matchedNav.slice(0, 14).map((item) => (
            <button
              key={item.route}
              className="command-item"
              onClick={() => {
                navigate(item.route);
                setCommandOpen(false);
              }}
            >
              <span>{item.label}</span>
              <span className="badge">{item.section}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
