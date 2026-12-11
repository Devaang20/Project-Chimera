"""Build calibrated observations from imports, strings, warnings, and CFG blocks."""

from typing import Any

_NETWORK_IMPORTS = {"connect", "socket", "getaddrinfo", "gethostbyname", "inet_pton", "send", "sendto"}
_FILE_IMPORTS = {"fopen", "open", "openat", "read", "fgets"}
_VM_MARKERS = ("/sys/class/dmi/", "qemu", "kvm", "virtualbox", "vmware", "hyper-v")


def build_findings(warnings: list[str], clues: list[dict[str, Any]], strings: list[dict[str, Any]],
                   imports: list[dict[str, Any]], cfg: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for warning in warnings:
        lowered = warning.lower()
        if any(term in lowered for term in ("writable and executable", "outside executable", "high entropy", "odd section name")):
            section = warning.rsplit(":", 1)[-1].strip()
            findings.append({"type": "section_anomaly", "category": "packing" if "entropy" in lowered else "injection",
                             "description": warning, "confidence": 0.2, "raw_references": [{"section": section, "observation": warning}]})

    findings.extend(clues)
    imported_names = {str(item.get("func", "")).lower() for item in imports}
    net_match = sorted(imported_names & _NETWORK_IMPORTS)
    if net_match:
        for item in strings:
            if item.get("kind") in {"ipv4", "url", "domain"}:
                findings.append({"type": "string_import_match", "category": "network", "match_kind": "string_import",
                                 "confidence": 0.62, "description": "A network indicator string coexists with a network API import.",
                                 "legitimate_uses": "Network clients, configuration files, test fixtures, and update services may contain both.",
                                 "raw_references": [{"offset": item["offset"], "value": item["value"][:240]},
                                                     {"import_name": net_match[0]}]})
                break

    file_match = sorted(imported_names & _FILE_IMPORTS)
    vm_strings = [item for item in strings if any(marker in item.get("value", "").lower() for marker in _VM_MARKERS)]
    if file_match and vm_strings:
        findings.append({"type": "virtualization_artifact", "category": "anti_analysis", "match_kind": "string_import",
                         "confidence": 0.58, "description": "Virtual-machine or DMI markers coexist with file-reading APIs.",
                         "legitimate_uses": "Compatibility checks, diagnostics, and virtualization-aware applications commonly inspect these markers.",
                         "raw_references": [{"offset": item["offset"], "value": item["value"][:240]} for item in vm_strings[:5]] +
                                            [{"import_name": file_match[0]}]})

    for class_name in ("xor_loop", "conditional_only", "indirect_transfer"):
        matches = [node for node in cfg.get("nodes", []) if class_name in node.get("classes", [])]
        if matches:
            findings.append({"type": class_name, "category": "anti_analysis" if class_name == "conditional_only" else "injection",
                             "confidence": 0.15, "description": f"Heuristic CFG highlight: {class_name.replace('_', ' ')}.",
                             "raw_references": [{"block": node["id"], "address": node.get("address")} for node in matches[:20]]})
    return findings