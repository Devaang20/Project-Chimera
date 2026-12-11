# Upload: size check, hashing, PE/ELF detection, quarantine

import hashlib
import os
from pathlib import Path

import lief

from .. import config

lief.logging.disable()


class RejectedSample(Exception):
    pass


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def identify(data: bytes) -> dict:
    if data[:4] == b"\x7fELF":
        kind = "ELF"
    elif data[:2] == b"MZ":
        kind = "PE"
    else:
        raise RejectedSample("Not a PE or ELF executable")

    binary = lief.parse(list(data))
    if binary is None:
        raise RejectedSample(f"Malformed {kind} file: could not be parsed")

    arch = binary.abstract.header.architecture.name.lower()
    bits = "64" if binary.abstract.header.is_64 else "32"
    return {
        "format": kind,
        "arch": "x86_64" if arch == "x86_64" or (arch == "x86" and bits == "64") else arch,
        "platform": "linux" if kind == "ELF" else "windows",
    }


def quarantine(data: bytes, digest: str) -> Path:
    config.QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    path = config.QUARANTINE_DIR / digest
    if not path.exists():
        path.write_bytes(data)
        os.chmod(path, 0o400)
    return path


def validate_and_store(data: bytes) -> dict:
    if not data:
        raise RejectedSample("Empty file")
    if len(data) > config.MAX_UPLOAD_MB * 1024 * 1024:
        raise RejectedSample(f"File larger than {config.MAX_UPLOAD_MB} MB")
    digest = sha256_of(data)
    info = identify(data)
    path = quarantine(data, digest)
    return {"sha256": digest, "size": len(data), "quarantine_path": str(path), **info}
