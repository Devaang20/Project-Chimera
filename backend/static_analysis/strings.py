"""Bounded extraction and lightweight classification of printable strings."""

import ipaddress
import re
from pathlib import Path
from typing import Any

_ASCII = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s'\"<>]{3,}")
_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_DOMAIN = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_REGISTRY = re.compile(r"(?i)\b(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\")
_COMMAND = re.compile(r"(?i)\b(?:cmd(?:\.exe)?|powershell(?:\.exe)?|rundll32|regsvr32|bash|/bin/sh|sh -c)\b")
_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\|/)(?:[^\s<>\"|?*]+[\\/])*[^\s<>\"|?*]*")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")


def classify_string(value: str) -> str | None:
    if _URL.search(value):
        return "url"
    for candidate in _IP.findall(value):
        try:
            ipaddress.ip_address(candidate)
            return "ipv4"
        except ValueError:
            continue
    if _REGISTRY.search(value):
        return "registry_key"
    if _EMAIL.search(value):
        return "email"
    if _COMMAND.search(value):
        return "shell_command"
    if _PATH.search(value):
        return "file_path"
    if _DOMAIN.search(value):
        return "domain"
    if _BASE64.search(value):
        return "base64_blob"
    return None


def extract_strings(source: str | Path | bytes, min_length: int = 4, max_count: int = 10000) -> list[dict[str, Any]]:
    if max_count <= 0:
        return []
    data = source if isinstance(source, bytes) else Path(source).read_bytes()
    found: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    patterns = (("ascii", _ASCII), ("utf-16le", _UTF16))
    for encoding, pattern in patterns:
        for match in pattern.finditer(data):
            raw = match.group()
            value = raw.decode("ascii", errors="ignore") if encoding == "ascii" else raw.decode("utf-16le", errors="ignore")
            if len(value) < min_length or (match.start(), value) in seen:
                continue
            seen.add((match.start(), value))
            found.append({"value": value, "kind": classify_string(value), "offset": hex(match.start()), "encoding": encoding})
            if len(found) >= max_count:
                return found
    return found