"""Bounded x86/x86-64 disassembly and imported-call resolution."""

import re
from pathlib import Path
from typing import Any

import capstone
import lief

MAX_INSTRUCTIONS = 50000


def _memory_target(operand: str, address: int, size: int) -> int | None:
    rip = re.search(r"\[rip\s*([+-])\s*(0x[0-9a-f]+|[0-9]+)\]", operand, re.I)
    if rip:
        displacement = int(rip.group(2), 0) * (1 if rip.group(1) == "+" else -1)
        return address + size + displacement
    absolute = re.search(r"\[(0x[0-9a-f]+)\]", operand, re.I)
    return int(absolute.group(1), 0) if absolute else None


def _direct_target(operand: str) -> int | None:
    match = re.match(r"\s*(0x[0-9a-f]+|[0-9]+)\b", operand, re.I)
    return int(match.group(1), 0) if match else None


def disassemble(path: str | Path, max_instructions: int = MAX_INSTRUCTIONS) -> tuple[list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    output: list[dict[str, Any]] = []
    try:
        data = Path(path).read_bytes()
        binary = lief.parse(data)
        if isinstance(binary, lief.ELF.Binary):
            arch = str(binary.header.machine_type).rsplit(".", 1)[-1].lower()
            imagebase, fmt = 0, "ELF"
        elif isinstance(binary, lief.PE.Binary):
            arch = str(binary.header.machine).rsplit(".", 1)[-1].lower()
            imagebase, fmt = int(binary.optional_header.imagebase), "PE"
        else:
            return output, ["Unsupported binary for disassembly"]
        mode = capstone.CS_MODE_64 if arch in ("x86_64", "amd64") else capstone.CS_MODE_32 if arch in ("i386", "x86") else None
        if mode is None:
            return output, [f"Unsupported disassembly architecture: {arch}"]
        engine = capstone.Cs(capstone.CS_ARCH_X86, mode)
        engine.detail = True

        imports: dict[int, str] = {}
        if fmt == "PE":
            for library in binary.imports:
                for item in library.entries:
                    name = str(item.name) if item.name else f"ordinal_{item.ordinal}"
                    imports[int(item.iat_address)] = name
                    imports[imagebase + int(item.iat_address)] = name
        else:
            relocations = {int(rel.address): str(rel.symbol.name) for rel in binary.pltgot_relocations if rel.symbol and rel.symbol.name}
            for section in binary.sections:
                if section.name not in (".plt", ".plt.sec"):
                    continue
                base = int(section.virtual_address)
                for insn in engine.disasm(bytes(section.content), base):
                    if insn.mnemonic.startswith("jmp"):
                        slot = _memory_target(insn.op_str, insn.address, insn.size)
                        if slot in relocations:
                            stub = base + ((insn.address - base) // 16) * 16
                            imports[stub] = relocations[slot]

        for section in binary.sections:
            flags = [str(flag).rsplit(".", 1)[-1] for flag in (section.flags_list if fmt == "ELF" else section.characteristics_lists)]
            executable = "EXECINSTR" in flags if fmt == "ELF" else "MEM_EXECUTE" in flags
            if not executable:
                continue
            base = int(section.virtual_address) + (imagebase if fmt == "PE" else 0)
            for insn in engine.disasm(bytes(section.content), base):
                if len(output) >= max_instructions:
                    warnings.append(f"Instruction limit reached ({max_instructions})")
                    return output, warnings
                is_call = insn.group(capstone.CS_GRP_CALL)
                is_jump = insn.group(capstone.CS_GRP_JUMP)
                is_ret = insn.group(capstone.CS_GRP_RET)
                target = _memory_target(insn.op_str, insn.address, insn.size) if "[" in insn.op_str else _direct_target(insn.op_str)
                flow = "call" if is_call else "ret" if is_ret else "jmp" if is_jump and insn.mnemonic in ("jmp", "ljmp") else "jcc" if is_jump else "next"
                output.append({"address": hex(insn.address), "address_int": insn.address, "size": insn.size,
                               "mnemonic": insn.mnemonic, "op_str": insn.op_str, "bytes": insn.bytes.hex(),
                               "flow": flow, "target": hex(target) if target is not None else None,
                               "resolved_import": imports.get(target) if (is_call or is_jump) and target is not None else None,
                               "indirect": (is_call or is_jump) and target is None or "[" in insn.op_str and (is_call or is_jump)})
    except Exception as exc:
        warnings.append(f"Disassembly error: {type(exc).__name__}: {exc}")
    return output, warnings