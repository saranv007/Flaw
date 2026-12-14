from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.core.security import utcnow
from flaw.models.bounty import Asset, AssetRelationship
from flaw.models.intelligence import ResearchGraphEdge, ResearchGraphNode


def upsert_graph_node(
    db: Session,
    *,
    workspace_id: str,
    node_type: str,
    entity_id: str,
    label: str,
    properties: dict[str, Any] | None = None,
) -> ResearchGraphNode:
    node = db.scalar(
        select(ResearchGraphNode).where(
            ResearchGraphNode.workspace_id == workspace_id,
            ResearchGraphNode.node_type == node_type,
            ResearchGraphNode.entity_id == entity_id,
        )
    )
    if node is None:
        node = ResearchGraphNode(
            workspace_id=workspace_id,
            node_type=node_type,
            entity_id=entity_id,
            label=label[:320],
            properties_json=properties or {},
        )
        db.add(node)
        db.flush()
    else:
        node.label = label[:320]
        if properties:
            merged = dict(node.properties_json or {})
            merged.update(properties)
            node.properties_json = merged
    return node


def upsert_graph_edge(
    db: Session,
    *,
    workspace_id: str,
    source_node_id: str,
    target_node_id: str,
    relation: str,
    weight: float = 1.0,
    properties: dict[str, Any] | None = None,
) -> ResearchGraphEdge:
    edge = db.scalar(
        select(ResearchGraphEdge).where(
            ResearchGraphEdge.workspace_id == workspace_id,
            ResearchGraphEdge.source_node_id == source_node_id,
            ResearchGraphEdge.target_node_id == target_node_id,
            ResearchGraphEdge.relation == relation,
        )
    )
    if edge is None:
        edge = ResearchGraphEdge(
            workspace_id=workspace_id,
            source_node_id=source_node_id,
            target_node_id=target_node_id,
            relation=relation,
            weight=weight,
            properties_json=properties or {},
        )
        db.add(edge)
        db.flush()
    return edge


def ingest_normalized_assets(
    db: Session,
    *,
    workspace_id: str,
    program_id: str | None,
    project_id: str | None,
    assets_data: list[dict[str, Any]],
    in_scope: bool = True,
) -> dict[str, Any]:
    created_count = 0
    updated_count = 0
    saved_assets: list[Asset] = []
    now = utcnow()

    prog_node: ResearchGraphNode | None = None
    if program_id:
        prog_node = db.scalar(
            select(ResearchGraphNode).where(
                ResearchGraphNode.workspace_id == workspace_id,
                ResearchGraphNode.node_type == "program",
                ResearchGraphNode.entity_id == program_id,
            )
        )

    asset_by_value: dict[str, Asset] = {}
    for item in assets_data:
        atype = str(item.get("asset_type", "subdomain")).strip().lower()
        val = str(item.get("value", "")).strip()
        if not val:
            continue
        norm = val.lower().rstrip("/")
        asset = db.scalar(
            select(Asset).where(
                Asset.workspace_id == workspace_id,
                Asset.asset_type == atype,
                Asset.normalized_value == norm,
            )
        )
        if asset is None:
            asset = db.scalar(
                select(Asset).where(
                    Asset.workspace_id == workspace_id,
                    Asset.asset_type == atype,
                    Asset.value == val,
                )
            )

        if asset is None:
            asset = Asset(
                workspace_id=workspace_id,
                project_id=project_id,
                program_id=program_id,
                asset_type=atype,
                value=val[:1024],
                normalized_value=norm[:1024],
                source_tool=str(item.get("source_tool", "manual")),
                in_scope=in_scope,
                status="discovered",
                technologies_json=list(item.get("technologies", [])),
                dns_records_json=dict(item.get("dns_records", {})),
                http_metadata_json=dict(item.get("http_metadata", {})),
                metadata_json=dict(item.get("metadata", {})),
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(asset)
            db.flush()
            created_count += 1
        else:
            asset.deleted_at = None
            asset.last_seen_at = now
            if in_scope:
                asset.in_scope = True
            if program_id and not asset.program_id:
                asset.program_id = program_id
            existing_techs = set(asset.technologies_json or [])
            for t in item.get("technologies", []) or []:
                existing_techs.add(str(t))
            asset.technologies_json = sorted(existing_techs)
            if item.get("dns_records"):
                merged_dns = dict(asset.dns_records_json or {})
                merged_dns.update(item["dns_records"])
                asset.dns_records_json = merged_dns
            if item.get("http_metadata"):
                merged_http = dict(asset.http_metadata_json or {})
                merged_http.update(item["http_metadata"])
                asset.http_metadata_json = merged_http
            updated_count += 1

        saved_assets.append(asset)
        asset_by_value[norm] = asset

        anode = upsert_graph_node(
            db,
            workspace_id=workspace_id,
            node_type=atype if atype in {"domain", "subdomain", "ip", "service", "url", "technology"} else "domain",
            entity_id=asset.id,
            label=asset.value,
            properties={"source_tool": asset.source_tool, "in_scope": asset.in_scope},
        )
        if prog_node is not None:
            upsert_graph_edge(
                db,
                workspace_id=workspace_id,
                source_node_id=prog_node.id,
                target_node_id=anode.id,
                relation="owns_asset",
            )

        # Technology nodes
        for tech in asset.technologies_json or []:
            tnode = upsert_graph_node(
                db,
                workspace_id=workspace_id,
                node_type="technology",
                entity_id=tech.lower(),
                label=tech,
            )
            upsert_graph_edge(
                db,
                workspace_id=workspace_id,
                source_node_id=anode.id,
                target_node_id=tnode.id,
                relation="uses_tech",
            )

    # Link parent_host relationships (e.g. subdomain resolves_to ip)
    for item in assets_data:
        parent_host = str(item.get("parent_host", "")).strip().lower()
        val = str(item.get("value", "")).strip().lower().rstrip("/")
        if parent_host and val in asset_by_value:
            target_asset = asset_by_value[val]
            parent_asset = db.scalar(
                select(Asset).where(
                    Asset.workspace_id == workspace_id,
                    Asset.normalized_value == parent_host,
                    Asset.deleted_at.is_(None),
                )
            )
            if parent_asset and parent_asset.id != target_asset.id:
                existing_rel = db.scalar(
                    select(AssetRelationship).where(
                        AssetRelationship.source_asset_id == parent_asset.id,
                        AssetRelationship.target_asset_id == target_asset.id,
                        AssetRelationship.relation_type == "resolves_to",
                    )
                )
                if existing_rel is None:
                    db.add(
                        AssetRelationship(
                            workspace_id=workspace_id,
                            source_asset_id=parent_asset.id,
                            target_asset_id=target_asset.id,
                            relation_type="resolves_to",
                        )
                    )
                pnode = upsert_graph_node(
                    db,
                    workspace_id=workspace_id,
                    node_type=parent_asset.asset_type,
                    entity_id=parent_asset.id,
                    label=parent_asset.value,
                )
                tnode = upsert_graph_node(
                    db,
                    workspace_id=workspace_id,
                    node_type=target_asset.asset_type,
                    entity_id=target_asset.id,
                    label=target_asset.value,
                )
                upsert_graph_edge(
                    db,
                    workspace_id=workspace_id,
                    source_node_id=pnode.id,
                    target_node_id=tnode.id,
                    relation="resolves_to",
                )

    db.flush()
    return {
        "created": created_count,
        "updated": updated_count,
        "total": len(saved_assets),
        "asset_ids": [a.id for a in saved_assets],
    }
