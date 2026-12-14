import React from "react";

const TONE_MAP = {
  // Decisions & auth
  allow: "badge-success",
  active: "badge-success",
  approved: "badge-success",
  completed: "badge-success",
  healthy: "badge-success",
  installed: "badge-success",
  available: "badge-accent",
  verified: "badge-success",
  resolved: "badge-success",
  published: "badge-success",
  confirmed_manual: "badge-success",
  submitted: "badge-accent",

  // Warnings & pending
  pending: "badge-warning",
  paused: "badge-warning",
  paused_for_approval: "badge-warning",
  require_approval: "badge-warning",
  requires_configuration: "badge-warning",
  under_review: "badge-warning",
  medium: "badge-warning",
  warning: "badge-warning",
  degraded: "badge-warning",
  draft: "badge-accent",
  ready_for_review: "badge-accent",
  triaged: "badge-accent",

  // Critical & Denied
  deny: "badge-critical",
  rejected: "badge-critical",
  failed: "badge-critical",
  critical: "badge-critical",
  high: "badge-critical",
  suspended: "badge-critical",
  expired: "badge-critical",
  unavailable: "badge-critical",
  cancelled: "badge-critical",
  blocked_mode_mismatch: "badge-critical",
  scope_denied: "badge-critical",
};

export function StatusBadge({ value, label }) {
  const norm = String(value || "").toLowerCase();
  const cls = TONE_MAP[norm] || "";
  return <span className={`badge ${cls}`}>{label || value || "unknown"}</span>;
}
