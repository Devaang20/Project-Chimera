# Static engine (stand-in, Person 3 replaces analyze())

import math
import re
from collections import Counter

import lief

from .capabilities import CAPABILITY_LABELS, IMPORT_CAPABILITIES

lief.logging.disable()

STRING_RE = re.compile(rb"[ -~]{5,}")
URL_RE = re.compile(r"https?://\S+")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PATH_RE = re.compile(r"^(/(tmp|etc|home|var|bin|usr|dev|proc)/\S*|[A-Za-z]:\\\S+)")
REG_RE = re.compile(r"^(HKEY_|HKLM\\|HKCU\\|SOFTWARE\\)", re.I)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts.values()), 2)


def section_perms(binary, section) -> str:
    if binary.format == lief.Binary.FORMATS.ELF:
        flags = lief.ELF.Section.FLAGS
        return "".join([
            "r",
            "w" if section.has(flags.WRITE) else "",
            "x" if section.has(flags.EXECINSTR) else "",
        ])
    if binary.format == lief.Binary.FORMATS.PE:
        chars = lief.PE.Section.CHARACTERISTICS
        return "".join([
            "r" if section.has_characteristic(chars.MEM_READ) else "",
            "w" if section.has_characteristic(chars.MEM_WRITE) else "",
            "x" if section.has_characteristic(chars.MEM_EXECUTE) else "",
        ])
    return ""


def classify_strings(data: bytes, limit: int = 200) -> list:
    found = []
    for m in STRING_RE.finditer(data):
        value = m.group().decode("ascii", "replace")
        kind = None
        if URL_RE.search(value):
            kind = "url"
        elif IP_RE.search(value):
            kind = "ip"
        elif PATH_RE.match(value):
            kind = "path"
        elif REG_RE.match(value):
            kind = "registry"
        if kind:
            found.append({"value": value, "kind": kind, "offset": hex(m.start())})
        if len(found) >= limit:
            break
    return found


def disassemble_entry(binary, max_instructions: int = 40) -> list:
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    except ImportError:
        return []
    mode = CS_MODE_64 if binary.abstract.header.is_64 else CS_MODE_32
    entry = binary.entrypoint
    code = bytes(binary.get_content_from_virtual_address(entry, 16 * max_instructions))
    md = Cs(CS_ARCH_X86, mode)
    return [
        {"addr": hex(i.address), "text": f"{i.mnemonic} {i.op_str}".strip()}
        for i in md.disasm(code, entry, max_instructions)
    ]


def analyze(path: str) -> dict:
    data = open(path, "rb").read()
    binary = lief.parse(path)
    flags = []

    sections = []
    for s in binary.sections:
        if not s.name:
            continue
        perms = section_perms(binary, s)
        ent = entropy(bytes(s.content))
        sections.append({
            "name": s.name,
            "vaddr": hex(s.virtual_address),
            "size": s.size,
            "entropy": ent,
            "perms": perms,
        })
        if ent > 7.2 and "high_entropy_section" not in flags:
            flags.append("high_entropy_section")
        if "w" in perms and "x" in perms and "writable_executable_section" not in flags:
            flags.append("writable_executable_section")

    imports = []
    seen = set()
    for f in binary.imported_functions:
        name = f.name.split("@")[0]
        if not name or name in seen:
            continue
        seen.add(name)
        lib = getattr(f, "library", None)
        lib_name = lib.name if lib is not None and hasattr(lib, "name") else ""
        cap = IMPORT_CAPABILITIES.get(name)
        imports.append({"lib": lib_name, "func": name, "capability": CAPABILITY_LABELS.get(cap) if cap else None})

    if len(imports) < 5:
        flags.append("few_imports")

    exports = sorted({f.name.split("@")[0] for f in binary.exported_functions if f.name})[:200]

    try:
        disassembly = disassemble_entry(binary)
    except Exception:
        disassembly = []

    return {
        "format": "ELF" if binary.format == lief.Binary.FORMATS.ELF else "PE",
        "arch": binary.abstract.header.architecture.name.lower(),
        "entry_point": hex(binary.entrypoint),
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "strings": classify_strings(data),
        "disassembly": disassembly,
        "cfg": {"nodes": [], "edges": []},
        "dataflow_findings": [],
        "flags": flags,
        "engine": "stand-in",
    }
