"""Map imports to explainable capability clues; never assign verdicts or scores."""

from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

import yaml


@lru_cache(maxsize=1)
def _rules() -> dict[str, Any]:
    rules_path = Path(__file__).with_name("capabilities.yaml")
    return yaml.safe_load(rules_path.read_text(encoding="utf-8"))


def classify_imports(imports: Iterable[dict[str, Any]], platform: str) -> list[dict[str, Any]]:
    platform_key = {"elf": "linux", "pe": "windows"}.get(platform.lower(), platform.lower())
    mappings = _rules().get(platform_key, {})
    observed = list(imports)
    names = {str(item.get("func", item.get("name", ""))).lower(): item for item in observed}
    clues: list[dict[str, Any]] = []

    def clue(category: str, functions: list[str], rule: dict[str, Any], combined: bool = False) -> dict[str, Any]:
        refs = [{"import_name": name, "library": names.get(name.lower(), {}).get("lib")} for name in functions]
        return {"type": "capability_clue", "clue": True, "category": category, "imports": functions,
                "why_it_matters": rule["why"], "legitimate_uses": rule["legitimate_uses"],
                "raw_references": refs, "combined": combined}

    for category, rule in mappings.items():
        matches = [name for name in rule["imports"] if name.lower() in names]
        for name in matches:
            clues.append(clue(category, [name], rule))
    for rule in _rules().get("combinations", []):
        if rule["platform"] != platform_key:
            continue
        matches = [name for name in rule["imports"] if name.lower() in names]
        if len(matches) == len(rule["imports"]):
            clues.append(clue(rule["category"], matches, rule, combined=True))
    return clues