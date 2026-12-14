from __future__ import annotations

from collections import defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.models.bounty import Asset, AssetRelationship
from flaw.models.intelligence import Finding, FindingFingerprint


def correlate_workspace_intelligence(db: Session, workspace_id: str) -> dict[str, Any]:
    """Correlate assets, technologies, findings, and fingerprints across tools."""
    assets = db.scalars(
        select(Asset).where(Asset.workspace_id == workspace_id, Asset.deleted_at.is_(None))
    ).all()
    findings = db.scalars(
        select(Finding).where(Finding.workspace_id == workspace_id, Finding.deleted_at.is_(None))
    ).all()
    rels = db.scalars(
        select(AssetRelationship).where(AssetRelationship.workspace_id == workspace_id)
    ).all()
    fps = db.scalars(
        select(FindingFingerprint).where(FindingFingerprint.workspace_id == workspace_id)
    ).all()

    correlations: list[dict[str, Any]] = []

    # 1. Duplicate/overlapping asset observations across normalized values
    by_norm: dict[str, list[Asset]] = defaultdict(list)
    for a in assets:
        by_norm[a.normalized_value].append(a)
    for norm, group in by_norm.items():
        if len(group) > 1:
            correlations.append(
                {
                    "correlation_type": "cross_type_asset_overlap",
                    "severity": "info",
                    "title": f"Asset '{norm}' observed across multiple types/tools",
                    "entities": [{"id": x.id, "type": x.asset_type, "source": x.source_tool} for x in group],
                    "recommendation": "Review asset relationship links to consolidate subdomain/URL/IP records.",
                }
            )

    # 2. Technology hotspots with associated findings
    asset_by_val = {a.normalized_value: a for a in assets}
    tech_findings: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        key = (f.affected_asset or "").strip().lower().rstrip("/")
        asset = asset_by_val.get(key)
        if asset:
            for tech in asset.technologies_json or []:
                tech_findings[tech].append(f)
    for tech, f_list in tech_findings.items():
        correlations.append(
            {
                "correlation_type": "technology_vulnerability_cluster",
                "severity": "medium" if len(f_list) > 1 else "low",
                "title": f"Technology '{tech}' associated with {len(f_list)} finding(s)",
                "entities": [{"finding_id": f.id, "title": f.title, "severity": f.severity} for f in f_list],
                "recommendation": f"Inspect all workspace assets running '{tech}' for shared root causes.",
            }
        )

    # 3. Duplicate fingerprint clusters
    by_hash: dict[str, list[FindingFingerprint]] = defaultdict(list)
    for fp in fps:
        by_hash[fp.fingerprint_hash].append(fp)
    finding_map = {f.id: f for f in findings}
    for fhash, group in by_hash.items():
        if len(group) > 1:
            correlations.append(
                {
                    "correlation_type": "duplicate_fingerprint_cluster",
                    "severity": "warning",
                    "title": f"{len(group)} findings share fingerprint {fhash[:12]}",
                    "entities": [
                        {
                            "finding_id": g.finding_id,
                            "title": finding_map[g.finding_id].title if g.finding_id in finding_map else g.finding_id,
                        }
                        for g in group
                    ],
                    "recommendation": "Review duplicate candidates manually before submission.",
                }
            )

    # 4. Assets with missing HTTP security headers detected by HTTP Metadata adapter
    for a in assets:
        missing_hdrs = (a.http_metadata_json or {}).get("missing_security_headers", [])
        if missing_hdrs:
            correlations.append(
                {
                    "correlation_type": "security_posture_gap",
                    "severity": "low",
                    "title": f"{a.value} missing {len(missing_hdrs)} security header(s)",
                    "entities": [{"asset_id": a.id, "missing_headers": missing_hdrs}],
                    "recommendation": "Verify CSP / HSTS / X-Frame-Options hardening in program scope.",
                }
            )

    return {
        "summary": {
            "total_assets": len(assets),
            "total_findings": len(findings),
            "asset_relationships": len(rels),
            "correlations_detected": len(correlations),
        },
        "correlations": correlations,
    }
