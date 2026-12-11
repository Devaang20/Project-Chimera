"""Read-only PE normalization using LIEF 1.x."""

import hashlib
import re
from pathlib import Path
from typing import Any

import lief


def normalize_pe(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    warnings: list[str] = []
    errors: list[str] = []
    result: dict[str, Any] = {
        "sha256": "", "format": "PE", "architecture": "unknown", "arch": "unknown",
        "size": 0, "entry_point": None, "sections": [], "imports": [], "exports": [],
        "metadata": {}, "warnings": warnings, "errors": errors,
    }
    try:
        data = source.read_bytes()
        result["sha256"] = hashlib.sha256(data).hexdigest()
        result["size"] = len(data)
        if not data.startswith(b"MZ"):
            warnings.append("Input does not have a PE DOS signature")
        elif len(data) < 64:
            warnings.append("Truncated PE DOS header")
        binary = lief.parse(data)
        if not isinstance(binary, lief.PE.Binary):
            warnings.append("LIEF could not parse a PE binary")
            return result

        architecture = str(binary.header.machine).rsplit(".", 1)[-1].lower()
        architecture = {"amd64": "x86_64", "i386": "x86", "arm64": "aarch64"}.get(architecture, architecture)
        entry = int(binary.entrypoint)
        imagebase = int(binary.optional_header.imagebase)
        result.update(architecture=architecture, arch=architecture, entry_point=hex(entry))
        if int(binary.header.numberof_sections) != len(binary.sections):
            warnings.append("Truncated PE section table")

        executable_ranges: list[tuple[int, int]] = []
        for section in binary.sections:
            name = str(section.name)
            flags_set = {str(flag).rsplit(".", 1)[-1] for flag in section.characteristics_lists}
            flags = "".join(letter for flag, letter in (("MEM_READ", "r"), ("MEM_WRITE", "w"), ("MEM_EXECUTE", "x")) if flag in flags_set)
            address = imagebase + int(section.virtual_address)
            size = max(int(section.virtual_size), int(section.size))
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

        result["imports"] = [{"lib": str(library.name), "func": str(item.name) if item.name else f"ordinal_{item.ordinal}", "capability": None, "iat": hex(int(item.iat_address))} for library in binary.imports for item in library.entries]
        result["exports"] = [str(item.name) for item in binary.exported_functions if item.name]
        result["metadata"] = {"compile_timestamp": int(binary.header.time_date_stamps), "imagebase": hex(imagebase)}
    except Exception as exc:
        errors.append(f"PE parse error: {type(exc).__name__}: {exc}")
        warnings.append("PE analysis was incomplete")
    return result