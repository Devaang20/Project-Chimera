"""Bounded static-analysis entry point for the backend and CLI."""

import multiprocessing
from pathlib import Path
from queue import Empty
from typing import Any

import jsonschema

MAX_FILE_SIZE = 64 * 1024 * 1024
ANALYSIS_TIMEOUT_SECONDS = 45


def _failure(message: str) -> dict[str, Any]:
    return {"normalized_static": None, "functions": [], "cfg": [], "evidence": [], "warnings": [message]}


def _analyze_path(path_text: str) -> dict[str, Any]:
    from backend.static_analysis.adapters.elf import normalize_elf
    from backend.static_analysis.adapters.pe import normalize_pe
    from backend.static_analysis.capabilities import classify_imports
    from backend.static_analysis.cfg import build_cfg
    from backend.static_analysis.disasm import MAX_INSTRUCTIONS, disassemble
    from backend.static_analysis.evidence import to_evidence
    from backend.static_analysis.functions import discover_functions
    from backend.static_analysis.strings import extract_strings

    path = Path(path_text)
    with path.open("rb") as stream:
        signature = stream.read(4)
    if signature.startswith(b"\x7fELF"):
        normalized = normalize_elf(path)
        platform = "linux"
    elif signature.startswith(b"MZ"):
        normalized = normalize_pe(path)
        platform = "windows"
    else:
        return _failure("Unsupported or truncated executable format")

    warnings = list(normalized.pop("warnings", [])) + list(normalized.pop("errors", []))
    strings = extract_strings(path, max_count=10000)
    capabilities = classify_imports(normalized["imports"], platform)
    instructions, disasm_warnings = disassemble(path, MAX_INSTRUCTIONS)
    warnings.extend(disasm_warnings)
    function_result = discover_functions(path, instructions)
    suspicious = {name for clue in capabilities if clue["category"] in {"injection", "anti_analysis", "persistence"} for name in clue["imports"]}
    cfg = build_cfg(instructions, function_result["functions"], suspicious)
    cfg["call_graph"] = function_result["call_graph"]
    normalized["strings"] = strings
    normalized["capabilities"] = capabilities
    normalized["disassembly"] = instructions
    normalized["cfg"] = cfg

    findings: list[dict[str, Any]] = []
    for warning in warnings:
        lowered = warning.lower()
        if any(term in lowered for term in ("writable and executable", "outside executable", "high entropy", "odd section name")):
            kind = "section_anomaly" if "section" in lowered else "entry_point_anomaly"
            findings.append({"type": kind, "description": warning, "confidence": 0.65, "raw_references": [{"observation": warning}]})
    findings.extend(capabilities)

    schemas = Path(__file__).with_name("schemas")
    try:
        normalized_schema = jsonschema.Draft202012Validator(
            __import__("json").loads((schemas / "normalized_static.schema.json").read_text(encoding="utf-8"))
        )
        evidence_schema = jsonschema.Draft202012Validator(
            __import__("json").loads((schemas / "evidence.schema.json").read_text(encoding="utf-8"))
        )
        normalized_schema.validate(normalized)
        evidence = to_evidence(findings)
        for item in evidence:
            evidence_schema.validate(item)
    except Exception as exc:
        warnings.append(f"Schema validation failed: {type(exc).__name__}: {exc}")
        evidence = to_evidence(findings)
    return {"normalized_static": normalized, "functions": function_result["functions"], "cfg": cfg, "evidence": evidence, "warnings": warnings}


def _worker(path_text: str, output: Any) -> None:
    try:
        output.put(_analyze_path(path_text))
    except Exception as exc:
        output.put(_failure(f"Static analysis failed: {type(exc).__name__}: {exc}"))


def analyze_static(path: str) -> dict[str, Any]:
    """Analyze a file without executing it; return a bounded, schema-checked result."""
    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        return _failure(f"Cannot access input: {exc}")
    if size > MAX_FILE_SIZE:
        return _failure(f"File exceeds the {MAX_FILE_SIZE}-byte analysis limit")

    context = multiprocessing.get_context("spawn")
    output = context.Queue(maxsize=1)
    process = context.Process(target=_worker, args=(str(source.resolve()), output), daemon=True)
    try:
        process.start()
    except Exception as exc:
        output.close()
        return _failure(f"Could not start analysis worker: {type(exc).__name__}: {exc}")
    try:
        result = output.get(timeout=ANALYSIS_TIMEOUT_SECONDS)
    except Empty:
        process.terminate()
        return _failure(f"Static analysis exceeded {ANALYSIS_TIMEOUT_SECONDS} seconds")
    finally:
        process.join(timeout=1)
        if process.is_alive():
            process.terminate()
            process.join()
        output.close()
    return result