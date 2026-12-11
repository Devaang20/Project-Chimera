import json
import struct
import subprocess
from pathlib import Path

import pytest
from jsonschema import validate

from backend.static_analysis.adapters.elf import normalize_elf
from backend.static_analysis.adapters.pe import normalize_pe
from backend.static_analysis.capabilities import classify_imports
from backend.static_analysis.cfg import build_cfg
from backend.static_analysis.cytoscape import export_cytoscape
from backend.static_analysis.disasm import disassemble
from backend.static_analysis.evidence import to_evidence
from backend.static_analysis.strings import extract_strings

ROOT = Path(__file__).resolve().parents[3]
ELF_SAMPLE = ROOT / "samples" / "linux" / "benign_util"
PE_FIXTURE = Path(__file__).parent / "fixtures" / "notepad.exe"


def test_elf_adapter_on_demo_sample():
    if not ELF_SAMPLE.is_file():
        pytest.skip("demo-safe ELF fixture missing; build samples/linux first")
    result = normalize_elf(ELF_SAMPLE)
    assert result["format"] == "ELF" and result["sections"] and result["sha256"]


def test_pe_imports_and_strings():
    if not PE_FIXTURE.is_file():
        pytest.skip("ignored PE fixture missing; copy Windows notepad.exe per setup notes")
    result = normalize_pe(PE_FIXTURE)
    assert result["format"] == "PE" and result["imports"] and result["sections"]
    assert extract_strings(PE_FIXTURE, max_count=100)


def test_string_classes_and_capability_combination():
    separator = bytes([0])
    values = [b"https://site.test/a", b"192.168.1.4", b"analyst@example.test", b"powershell.exe", b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="]
    strings = extract_strings(separator.join(values), max_count=20)
    assert {item["kind"] for item in strings} >= {"url", "ipv4", "email", "shell_command", "base64_blob"}
    imports = [{"func": name} for name in ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")]
    clues = classify_imports(imports, "PE")
    assert any(item["combined"] and item["category"] == "injection" for item in clues)
    assert all(item["clue"] and item["legitimate_uses"] for item in clues)


def test_evidence_matches_draft_schema():
    schema = json.loads((ROOT / "backend/static_analysis/schemas/evidence.schema.json").read_text())
    item = to_evidence([{"type": "import_clue", "description": "Import observed", "raw_references": [{"import_name": "connect"}]}])[0]
    validate(item, schema)
    assert item["source"] == "static" and "score" not in item and "verdict" not in item


def test_full_analysis_shape_and_schema():
    if not PE_FIXTURE.is_file():
        pytest.skip("ignored PE fixture missing; copy Windows notepad.exe per setup notes")
    from backend.static_analysis.analyze import analyze_static

    result = analyze_static(str(PE_FIXTURE))
    normalized_schema = json.loads((ROOT / "backend/static_analysis/schemas/normalized_static.schema.json").read_text())
    evidence_schema = json.loads((ROOT / "backend/static_analysis/schemas/evidence.schema.json").read_text())
    validate(result["normalized_static"], normalized_schema)
    for item in result["evidence"]:
        validate(item, evidence_schema)
    assert set(result) == {"normalized_static", "functions", "cfg", "evidence", "warnings"}
    assert result["cfg"]["nodes"] and result["normalized_static"]["disassembly"]


def test_cfg_edges_and_cytoscape_cap():
    instructions = [
        {"address": "0x1000", "address_int": 0x1000, "size": 2, "mnemonic": "jne", "op_str": "0x1004", "flow": "jcc", "target": "0x1004"},
        {"address": "0x1002", "address_int": 0x1002, "size": 2, "mnemonic": "xor", "op_str": "eax, eax", "flow": "next", "target": None},
        {"address": "0x1004", "address_int": 0x1004, "size": 1, "mnemonic": "ret", "op_str": "", "flow": "ret", "target": None},
    ]
    cfg = build_cfg(instructions, [{"name": "f", "address_int": 0x1000, "size": 5}])
    assert {edge["kind"] for edge in cfg["edges"]} == {"conditional_taken", "conditional_fallthrough", "fallthrough"}
    cytoscape = export_cytoscape({"nodes": cfg["nodes"] * 301, "edges": []})
    assert len(cytoscape["nodes"]) == 300 and cytoscape["truncated"]


def test_pe_no_sections_and_malformed_inputs_warn(tmp_path):
    if not PE_FIXTURE.is_file():
        pytest.skip("ignored PE fixture missing; copy Windows notepad.exe per setup notes")
    data = bytearray(PE_FIXTURE.read_bytes())
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<H", data, pe_offset + 6, 0)
    no_sections = tmp_path / "no_sections.exe"
    no_sections.write_bytes(data)
    assert normalize_pe(no_sections)["warnings"]
    for payload in (b"", b"MZ\x00", b"random bytes", b"\x7fELF\x02"):
        path = tmp_path / f"bad_{len(payload)}"
        path.write_bytes(payload)
        assert normalize_pe(path)["warnings"]
        assert normalize_elf(path)["warnings"]


def test_benign_sample_has_no_injection_clues():
    candidate = next((path for path in (ELF_SAMPLE, ROOT / "samples/windows/target/release/benign_util.exe") if path.is_file()), None)
    if candidate is None:
        pytest.skip("demo-safe benign ELF/PE sample missing; build a sample first")
    from backend.static_analysis.analyze import analyze_static

    result = analyze_static(str(candidate))
    assert not any(item.get("category") in {"injection", "anti_analysis"} for item in result["evidence"])


def test_elf_plt_annotations_match_objdump():
    if not ELF_SAMPLE.is_file():
        pytest.skip("demo-safe ELF fixture missing; build samples/linux first")
    path_result = subprocess.run(["wsl", "wslpath", "-u", str(ELF_SAMPLE)], capture_output=True, text=True, timeout=15)
    if path_result.returncode:
        pytest.skip("WSL could not map the ELF fixture path")
    resolved = {item["resolved_import"] for item in disassemble(ELF_SAMPLE)[0] if item.get("resolved_import")}
    listing = subprocess.run(["wsl", "objdump", "-d", path_result.stdout.strip()], capture_output=True, text=True, timeout=30, check=True).stdout
    assert resolved and any(f"{name}@plt" in listing for name in resolved)