"""Basic-block and control-flow graph construction for discovered functions."""

from collections import defaultdict
from typing import Any, Iterable


def build_cfg(instructions: list[dict[str, Any]], functions: list[dict[str, Any]], suspicious_imports: Iterable[str] = ()) -> dict[str, Any]:
    ordered = sorted(instructions, key=lambda item: int(item["address_int"]))
    if not ordered:
        return {"functions": [], "nodes": [], "edges": []}
    if not functions:
        first = ordered[0]["address_int"]
        functions = [{"name": "unknown", "address": hex(first), "address_int": first, "size": 0}]
    suspicious = {name.lower() for name in suspicious_imports}
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    function_results: list[dict[str, Any]] = []

    starts = sorted({int(item["address_int"]) for item in functions})
    for index, function in enumerate(sorted(functions, key=lambda item: int(item["address_int"]))):
        start = int(function["address_int"])
        next_start = starts[index + 1] if index + 1 < len(starts) else None
        size = int(function.get("size", 0))
        upper = start + size if size > 0 else next_start
        body = [item for item in ordered if int(item["address_int"]) >= start and (upper is None or int(item["address_int"]) < upper)]
        if not body:
            continue
        addresses = {int(item["address_int"]) for item in body}
        by_address = {int(item["address_int"]): item for item in body}
        leaders = {start} & addresses
        for offset, insn in enumerate(body):
            address = int(insn["address_int"])
            next_address = address + int(insn["size"])
            target = int(insn["target"], 16) if insn.get("target") else None
            if target in addresses and insn["flow"] in ("jmp", "jcc"):
                leaders.add(target)
            if insn["flow"] in ("jmp", "jcc", "ret") and next_address in addresses:
                leaders.add(next_address)
            if offset + 1 < len(body) and next_address != int(body[offset + 1]["address_int"]):
                leaders.add(int(body[offset + 1]["address_int"]))

        blocks: list[dict[str, Any]] = []
        current: list[dict[str, Any]] = []
        for insn in body:
            address = int(insn["address_int"])
            if current and address in leaders:
                blocks.append({"instructions": current})
                current = []
            current.append(insn)
        if current:
            blocks.append({"instructions": current})
        block_for: dict[int, str] = {}
        for block in blocks:
            first = block["instructions"][0]
            block_id = f"b_{int(first['address_int']):x}"
            block["id"] = block_id
            for insn in block["instructions"]:
                block_for[int(insn["address_int"])] = block_id

        local_edges: list[dict[str, str]] = []
        incoming: dict[str, list[str]] = defaultdict(list)
        for block_index, block in enumerate(blocks):
            last = block["instructions"][-1]
            address = int(last["address_int"])
            next_address = address + int(last["size"])
            target = int(last["target"], 16) if last.get("target") else None
            fallthrough = block_for.get(next_address)
            if last["flow"] == "jmp" and target in block_for:
                local_edges.append({"source": block["id"], "target": block_for[target], "kind": "jump"})
            elif last["flow"] == "jcc":
                if target in block_for:
                    local_edges.append({"source": block["id"], "target": block_for[target], "kind": "conditional_taken"})
                if fallthrough:
                    local_edges.append({"source": block["id"], "target": fallthrough, "kind": "conditional_fallthrough"})
            elif last["flow"] != "ret" and fallthrough:
                local_edges.append({"source": block["id"], "target": fallthrough, "kind": "fallthrough"})
            del block_index
        for edge in local_edges:
            incoming[edge["target"]].append(edge["kind"])

        for block in blocks:
            first = block["instructions"][0]
            body_insns = block["instructions"]
            classes: list[str] = []
            if any((item.get("resolved_import") or "").lower() in suspicious for item in body_insns):
                classes.append("suspicious_import")
            if any(item["mnemonic"].lower().startswith("xor") for item in body_insns) and any(
                edge["source"] == block["id"] and int(block["id"][2:], 16) >= int(edge["target"][2:], 16)
                for edge in local_edges
            ):
                classes.append("xor_loop")
            if any(item.get("indirect") for item in body_insns):
                classes.append("indirect_transfer")
            if incoming.get(block["id"]) and all(kind == "conditional_taken" for kind in incoming[block["id"]]):
                classes.append("conditional_only")
            node = {"id": block["id"], "address": hex(int(first["address_int"])),
                    "label": f"{first['address']}: {first['mnemonic']} {first['op_str']}",
                    "insns": [{"address": item["address"], "mnemonic": item["mnemonic"], "op_str": item["op_str"]} for item in body_insns],
                    "function": str(function.get("name", hex(start))), "classes": classes}
            nodes.append(node)
        edges.extend(local_edges)
        function_results.append({"name": str(function.get("name", hex(start))), "entry": hex(start), "blocks": [b["id"] for b in blocks]})
    return {"functions": function_results, "nodes": nodes, "edges": edges}