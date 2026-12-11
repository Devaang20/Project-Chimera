"""Read-only ELF normalization using LIEF 1.x."""

import hashlib
import re
from pathlib import Path
from typing import Any

import lief


def normalize_elf(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    data = b""
    warnings: list[str] = []
    errors: list[str] = []
    result: dict[str, Any] = {
        "sha256": "", "format": "ELF", "architecture": "unknown", "arch": "unknown",
        "size": 0, "entry_point": None, "sections": [], "imports": [], "exports": [],
        "metadata": {}, "warnings": warnings, "errors": errors,
    }
    try:
        data = source.read_bytes()
        result["sha256"] = hashlib.sha256(data).hexdigest()
        result["size"] = len(data)
        if not data.startswith(b"\x7fELF"):
            warnings.append("Input does not have an ELF signature")
        elif len(data) < (64 if len(data) > 4 and data[4] == 2 else 52):
            warnings.append("Truncated ELF header")
        binary = lief.parse(data)
        if not isinstance(binary, lief.ELF.Binary):
            warnings.append("LIEF could not parse an ELF binary")
            return result

        architecture = str(binary.header.machine_type).rsplit(".", 1)[-1].lower()
        architecture = {"x86_64": "x86_64", "i386": "x86", "aarch64": "aarch64"}.get(architecture, architecture)
        entry = int(binary.entrypoint)
        result.update(architecture=architecture, arch=architecture, entry_point=hex(entry))
        header_sections = int(binary.header.numberof_sections)
        if header_sections != len(binary.sections):
            warnings.append("Truncated ELF section table")

        executable_ranges: list[tuple[int, int]] = []
        for section in binary.sections:
            name = str(section.name)
            flag_names = {str(flag).rsplit(".", 1)[-1] for flag in section.flags_list}
            flags = "".join(letter for flag, letter in (("ALLOC", "r"), ("WRITE", "w"), ("EXECINSTR", "x")) if flag in flag_names)
            address, size = int(section.virtual_address), int(section.size)
            result["sections"].append({"name": name, "vaddr": hex(address), "size": size, "entropy": float(section.entropy), "flags": flags, "perms": flags})
            if name and not re.fullmatch(r"[A-Za-z0-9._$-]+", name):
                warnings.append(f"Odd section name: {name!r}")
            if "w" in flags and "x" in flags:
                warnings.append(f"Writable and executable section: {name}")
            if "x" in flags:
                executable_ranges.append((address, address + size))
            if float(section.entropy) > 7.0:
                warnings.append(f"High entropy section: {name}")
        if executable_ranges and not any(start <= entry < end for start, end in executable_ranges):
            warnings.append("Entry point is outside executable sections")
        elif not executable_ranges:
            warnings.append("No executable sections found")

        result["imports"] = [{"lib": None, "func": symbol.name, "capability": None} for symbol in binary.dynamic_symbols if symbol.name and symbol.imported]
        result["exports"] = [symbol.name for symbol in binary.dynamic_symbols if symbol.name and symbol.exported]
        result["metadata"] = {"interpreter": str(binary.interpreter) if binary.has_interpreter else None, "needed_libraries": [str(name) for name in binary.libraries]}
    except Exception as exc:
        errors.append(f"ELF parse error: {type(exc).__name__}: {exc}")
        warnings.append("ELF analysis was incomplete")
    return result