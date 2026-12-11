"""Symbol-first function discovery with bounded recursive-descent fallback."""

from collections import deque
from pathlib import Path
from typing import Any

import lief
import networkx as nx


def discover_functions(path: str | Path, instructions: list[dict[str, Any]]) -> dict[str, Any]:
    binary = lief.parse(Path(path).read_bytes())
    if not isinstance(binary, (lief.ELF.Binary, lief.PE.Binary)):
        return {"functions": [], "call_graph": {"nodes": [], "edges": []}}

    functions: list[dict[str, Any]] = []
    graph = nx.DiGraph()
    for symbol in binary.functions:
        address = int(symbol.address)
        if not address:
            continue
        item = {"name": str(symbol.name) or hex(address), "address": hex(address), "address_int": address,
                "size": int(symbol.size), "source": "symbol"}
        functions.append(item)
        graph.add_node(hex(address), name=item["name"])

    by_address = {int(item["address_int"]): item for item in instructions}
    if not functions:
        entry = int(binary.entrypoint)
        pending = deque([entry])
        discovered: set[int] = set()
        while pending and len(discovered) < 3000:
            start = pending.popleft()
            if start in discovered or start not in by_address:
                continue
            discovered.add(start)
            item = {"name": "entry" if start == entry else hex(start), "address": hex(start),
                    "address_int": start, "size": 0, "source": "recursive_descent"}
            functions.append(item)
            graph.add_node(hex(start), name=item["name"])
            visited: set[int] = set()
            work = [start]
            while work and len(visited) < len(instructions):
                address = work.pop()
                insn = by_address.get(address)
                if insn is None or address in visited:
                    continue
                visited.add(address)
                item["size"] += int(insn["size"])
                next_address = address + int(insn["size"])
                target = int(insn["target"], 16) if insn.get("target") else None
                if insn["flow"] == "call":
                    if target in by_address and not insn.get("resolved_import"):
                        graph.add_node(hex(target), name=hex(target))
                        graph.add_edge(hex(start), hex(target))
                        if target not in discovered:
                            pending.append(target)
                    work.append(next_address)
                elif insn["flow"] == "jcc":
                    if target is not None:
                        work.append(target)
                    work.append(next_address)
                elif insn["flow"] == "jmp":
                    if target is not None:
                        work.append(target)
                elif insn["flow"] != "ret":
                    work.append(next_address)
    else:
        sorted_functions = sorted(functions, key=lambda item: int(item["address_int"]))
        for insn in instructions:
            if insn.get("flow") != "call" or insn.get("resolved_import") or not insn.get("target"):
                continue
            target = int(insn["target"], 16)
            if not graph.has_node(hex(target)):
                continue
            caller = int(insn["address_int"])
            owner = None
            for index, function in enumerate(sorted_functions):
                start = int(function["address_int"])
                size = int(function.get("size", 0))
                next_start = int(sorted_functions[index + 1]["address_int"]) if index + 1 < len(sorted_functions) else None
                upper = start + size if size > 0 else next_start
                if caller >= start and (upper is None or caller < upper):
                    owner = function
            if owner is not None:
                graph.add_edge(hex(int(owner["address_int"])), hex(target))

    nodes = [{"id": node, **attrs} for node, attrs in graph.nodes(data=True)]
    edges = [{"source": source, "target": target} for source, target in graph.edges()]
    return {"functions": functions, "call_graph": {"nodes": nodes, "edges": edges}}