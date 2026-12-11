"""Convert preserved static observations into the draft Evidence JSON shape."""

from typing import Any, Iterable


def to_evidence(findings: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    for index, finding in enumerate(findings, start=1):
        item = {
            "evidence_id": f"static_{index:04d}",
            "source": "static",
            "type": str(finding.get("type", "static_observation")),
            "description": str(finding.get("description", finding.get("why_it_matters", "Static observation"))),
            "confidence": float(finding.get("confidence", 0.6)),
            "raw_references": finding.get("raw_references", []),
        }
        if "category" in finding:
            item["category"] = str(finding["category"])
        evidence.append(item)
    return evidence