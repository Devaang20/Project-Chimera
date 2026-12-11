"""Convert static observations to the backend Evidence and frontend UI shape."""

from typing import Any, Iterable

_CATEGORY_MAP = {"process_creation": "process", "file_ops": "file"}


def to_evidence(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        finding_type = str(finding.get("type", "static_observation"))
        allowed_medium = bool(finding.get("combined")) or finding.get("match_kind") == "string_import"
        confidence = float(finding.get("confidence", 0.62 if allowed_medium else 0.2))
        if not allowed_medium:
            confidence = min(confidence, 0.35)
        category = _CATEGORY_MAP.get(str(finding.get("category", "anomaly")), str(finding.get("category", "anomaly")))
        references = finding.get("raw_references", [])
        import_names = [str(ref["import_name"]) for ref in references if isinstance(ref, dict) and ref.get("import_name")]
        source_ref = f"STATIC_{finding_type.upper()}"
        if import_names:
            source_ref += ":" + ("+".join(import_names) if allowed_medium else import_names[0])
        static_refs = []
        for reference in references:
            if not isinstance(reference, dict):
                static_refs.append(str(reference))
                continue
            if reference.get("import_name"):
                static_refs.append(f"imports:{reference['import_name']}")
            if reference.get("offset"):
                static_refs.append(f"strings:{reference['offset']}")
            if reference.get("address"):
                static_refs.append(f"addresses:{reference['address']}")
            if reference.get("block"):
                static_refs.append(f"blocks:{reference['block']}")
            if reference.get("section"):
                static_refs.append(f"sections:{reference['section']}")
        item = {
            "evidence_id": f"static_{index:04d}",
            "source": "static",
            "source_ref": source_ref,
            "category": category,
            "strength": confidence,
            "rule_confidence": confidence,
            "event_ids": [],
            "static_refs": static_refs,
            "type": finding_type,
            "description": str(finding.get("description", finding.get("why_it_matters", "Static observation"))),
            "confidence": confidence,
            "raw_references": references,
            "legitimate_uses": str(finding.get("legitimate_uses", "This static observation may also occur in legitimate software.")),
        }
        evidence.append(item)
    return evidence