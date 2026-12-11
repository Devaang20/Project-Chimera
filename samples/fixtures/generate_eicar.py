#!/usr/bin/env python3
"""Generate the standard harmless EICAR anti-malware test file on demand.

Constructed at runtime rather than stored raw in Git so host antivirus scanners
do not quarantine repository files during development.
"""

from __future__ import annotations

import argparse
from pathlib import Path

PART_A = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
PART_B = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def main() -> None:
    parser = argparse.ArgumentParser(description="Write standard EICAR test string to a file")
    parser.add_argument("--out", type=Path, default=Path("eicar.com"))
    args = parser.parse_args()
    args.out.write_text(PART_A + PART_B, encoding="ascii")
    print(f"Wrote EICAR test string ({len(PART_A) + len(PART_B)} bytes) to {args.out}")


if __name__ == "__main__":
    main()
