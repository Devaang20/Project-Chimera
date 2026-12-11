# Static engine adapter for Person 3's isolated analysis module

import math
import re
from collections import Counter

import lief

from .capabilities import CAPABILITY_LABELS, IMPORT_CAPABILITIES

try:
    from static_analysis.analyze import analyze_static
except ImportError:
    from backend.static_analysis.analyze import analyze_static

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
    return analyze_static(path)
