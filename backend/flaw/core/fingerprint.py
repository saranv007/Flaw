from __future__ import annotations

import hashlib
import re
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.models.intelligence import Finding, FindingFingerprint

TOKEN_RE = re.compile(r"[a-z0-9_]+")


def compute_finding_fingerprint(finding: Finding) -> tuple[str, str, dict[str, Any]]:
    asset = (finding.affected_asset or "").strip().lower().rstrip("/")
    endpoint = re.sub(r"/\d+", "/{id}", (finding.affected_endpoint or "").strip().lower())
    param = (finding.affected_parameter or "").strip().lower()
    vuln_type = (finding.vulnerability_type or "").strip().lower()
    root_cause_tokens = sorted(set(TOKEN_RE.findall((finding.root_cause or "").lower())))[:12]
    components = {
        "asset": asset,
        "endpoint": endpoint,
        "parameter": param,
        "vulnerability_type": vuln_type,
        "root_cause_tokens": root_cause_tokens,
    }
    canonical = f"{vuln_type}|{asset}|{endpoint}|{param}|{' '.join(root_cause_tokens)}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return digest, canonical, components


def upsert_fingerprint_for_finding(db: Session, finding: Finding) -> FindingFingerprint:
    digest, canonical, components = compute_finding_fingerprint(finding)
    fp = db.scalar(
        select(FindingFingerprint).where(FindingFingerprint.finding_id == finding.id)
    )
    if fp is None:
        fp = FindingFingerprint(
            workspace_id=finding.workspace_id,
            finding_id=finding.id,
            fingerprint_hash=digest,
            canonical_signature=canonical,
            components_json=components,
        )
        db.add(fp)
    else:
        fp.fingerprint_hash = digest
        fp.canonical_signature = canonical
        fp.components_json = components
    db.flush()
    return fp


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def find_duplicate_candidates(
    db: Session, workspace_id: str, target_finding: Finding
) -> list[dict[str, Any]]:
    """Recommend possible duplicate findings using weighted fingerprint similarity (advisory only)."""
    target_hash, _, target_comp = compute_finding_fingerprint(target_finding)
    target_tokens = set(TOKEN_RE.findall(f"{target_finding.title} {target_finding.root_cause} {target_finding.affected_endpoint}".lower()))

    others = db.scalars(
        select(Finding).where(
            Finding.workspace_id == workspace_id,
            Finding.id != target_finding.id,
            Finding.deleted_at.is_(None),
        )
    ).all()

    candidates: list[dict[str, Any]] = []
    for other in others:
        other_hash, _, other_comp = compute_finding_fingerprint(other)
        exact = target_hash == other_hash
        other_tokens = set(TOKEN_RE.findall(f"{other.title} {other.root_cause} {other.affected_endpoint}".lower()))

        score = 0.0
        reasons: list[str] = []
        if exact:
            score = 1.0
            reasons.append("Exact canonical fingerprint hash match")
        else:
            if target_comp["vulnerability_type"] == other_comp["vulnerability_type"] and target_comp["vulnerability_type"]:
                score += 0.25
                reasons.append(f"Same vulnerability class ({other.vulnerability_type})")
            if target_comp["asset"] == other_comp["asset"] and target_comp["asset"]:
                score += 0.20
                reasons.append(f"Same affected asset ({other.affected_asset})")
            if target_comp["endpoint"] == other_comp["endpoint"] and target_comp["endpoint"]:
                score += 0.25
                reasons.append(f"Normalized endpoint match ({other.affected_endpoint})")
            if target_comp["parameter"] and target_comp["parameter"] == other_comp["parameter"]:
                score += 0.15
                reasons.append(f"Same parameter ({other.affected_parameter})")
            text_sim = _jaccard(target_tokens, other_tokens)
            score += 0.15 * text_sim
            if text_sim >= 0.35:
                reasons.append(f"Root-cause & description token similarity ({text_sim:.0%})")

        if score >= 0.40:
            candidates.append(
                {
                    "candidate_finding_id": other.id,
                    "candidate_title": other.title,
                    "candidate_status": other.status,
                    "candidate_severity": other.severity,
                    "similarity_score": round(min(score, 1.0), 3),
                    "exact_fingerprint_match": exact,
                    "reasons": reasons,
                    "advisory": "Potential duplicate — requires human verification before marking duplicate.",
                }
            )

    candidates.sort(key=lambda c: c["similarity_score"], reverse=True)
    return candidates
