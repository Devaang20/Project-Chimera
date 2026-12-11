"""Convert CFG blocks into a bounded Cytoscape.js elements payload."""

from typing import Any

MAX_NODES = 300


def export_cytoscape(cfg: dict[str, Any], max_nodes: int = MAX_NODES) -> dict[str, Any]:
    source_nodes = cfg.get("nodes", [])
    selected = source_nodes[:max_nodes]
    identifiers = {str(node["id"]) for node in selected}
    nodes = [{"data": {"id": str(node["id"]), "label": str(node.get("label", node["id"])),
                       "insns": node.get("insns", [])},
              "classes": " ".join(node.get("classes", []))} for node in selected]
    edges = [{"data": {"source": str(edge["source"]), "target": str(edge["target"]),
                       "kind": str(edge.get("kind", "flow"))}}
             for edge in cfg.get("edges", []) if edge.get("source") in identifiers and edge.get("target") in identifiers]
    return {"nodes": nodes, "edges": edges, "truncated": len(source_nodes) > max_nodes}