"""Translate internal analysis records to the backend's established JSON shape."""

from typing import Any

from .cytoscape import export_cytoscape

_CAPABILITY_LABELS = {
    "network": "network", "process_creation": "process creation", "injection": "code injection",
    "persistence": "persistence", "file_ops": "file operations", "anti_analysis": "anti-analysis",
    "dynamic_loading": "dynamic loading",
}
_STRING_KINDS = {"ipv4": "ip", "file_path": "path", "registry_key": "registry"}


def to_backend_shape(normalized: dict[str, Any], strings: list[dict[str, Any]], clues: list[dict[str, Any]],
                     instructions: list[dict[str, Any]], functions: list[dict[str, Any]], cfg: dict[str, Any],
                     include_disassembly: bool = False, call_graph: dict[str, Any] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any]]:
    cap_by_import: dict[str, str] = {}
    for clue in clues:
        label = _CAPABILITY_LABELS.get(clue["category"])
        if label:
            for name in clue["imports"]:
                cap_by_import.setdefault(name.lower(), label)
    for imported in normalized["imports"]:
        imported["capability"] = cap_by_import.get(imported["func"].lower())

    for item in strings:
        item["kind"] = _STRING_KINDS.get(item["kind"], item["kind"])
    normalized["strings"] = strings
    flags = []
    for warning in normalized.get("warnings", []):
        text = warning.lower()
        if "high entropy" in text:
            flags.append("high_entropy_section")
        if "writable and executable" in text:
            flags.append("writable_executable_section")
        if "outside executable" in text:
            flags.append("entry_point_outside_executable")
        if "odd section name" in text:
            flags.append("odd_section_name")
    normalized["flags"] = sorted(set(flags))
    normalized.setdefault("dataflow_findings", [])
    normalized["engine"] = "static-analysis"

    disassembly = [{**item, "addr": item["address"], "text": f"{item['mnemonic']} {item['op_str']}".strip()} for item in instructions]
    normalized["disassembly"] = disassembly if include_disassembly else disassembly[:200]

    summaries = []
    ordered_functions = sorted(functions, key=lambda item: int(item["address_int"]))
    for index, function in enumerate(ordered_functions):
        start = int(function["address_int"])
        size = int(function.get("size", 0))
        next_start = int(ordered_functions[index + 1]["address_int"]) if index + 1 < len(ordered_functions) else None
        upper = start + size if size > 0 else next_start
        body = [item for item in instructions if int(item["address_int"]) >= start and (upper is None or int(item["address_int"]) < upper)]
        summary = {key: function[key] for key in ("name", "address", "size", "source") if key in function}
        summary["instruction_count"] = len(body)
        if body:
            summary["first_instruction"] = f"{body[0]['mnemonic']} {body[0]['op_str']}".strip()
            summary["last_instruction"] = f"{body[-1]['mnemonic']} {body[-1]['op_str']}".strip()
        summaries.append(summary)

    cytoscape = export_cytoscape(cfg, 300)
    ids = {node["data"]["id"] for node in cytoscape["nodes"]}
    nodes = [{"id": node["data"]["id"], "label": node["data"]["label"], "insns": node["data"]["insns"][:3],
              "classes": node["classes"]} for node in cytoscape["nodes"]]
    edges = [{"from": edge["data"]["source"], "to": edge["data"]["target"],
              "label": edge["data"]["kind"], "kind": edge["data"]["kind"]}
             for edge in cytoscape["edges"] if edge["data"]["source"] in ids and edge["data"]["target"] in ids]
    api_cfg = {"nodes": nodes, "edges": edges, "truncated": cytoscape["truncated"]}
    normalized["cfg"] = api_cfg
    if call_graph:
        graph_nodes = call_graph.get("nodes", [])
        selected_graph_nodes = graph_nodes[:300]
        graph_ids = {node["id"] for node in selected_graph_nodes}
        normalized["call_graph"] = {
            "nodes": selected_graph_nodes,
            "edges": [edge for edge in call_graph.get("edges", []) if edge["source"] in graph_ids and edge["target"] in graph_ids],
            "truncated": len(graph_nodes) > 300,
        }
    normalized["capabilities"] = clues
    return normalized, summaries, api_cfg