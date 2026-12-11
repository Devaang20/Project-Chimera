"""Run static analysis as ``py -m backend.static_analysis <path>``."""

import argparse
import json

from backend.static_analysis.analyze import analyze_static


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze an ELF or PE file without executing it")
    parser.add_argument("path", help="path to an ELF or PE file")
    parser.add_argument("--full", action="store_true", help="include all decoded instructions")
    arguments = parser.parse_args()
    print(json.dumps(analyze_static(arguments.path, include_disassembly=arguments.full), indent=2))


if __name__ == "__main__":
    main()