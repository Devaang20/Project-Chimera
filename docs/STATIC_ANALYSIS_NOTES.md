# Static Analysis Notes

## Run

From the repository root with `.venv` active:

```powershell
py -m backend.static_analysis path\to\sample.exe
py -m pytest backend/static_analysis/tests -q
```

The CLI prints the analysis result as JSON. It does not execute the input. The public entry point is `analyze_static(path: str) -> dict`; there is no backend or Celery task in this checkout, so no task integration was possible.

## Contracts and Assumptions

- No team-owned Normalized Static or Evidence JSON Schemas were found. The schemas in `backend/static_analysis/schemas/` are drafts based on `frontend/src/mock/data.js`; new normalized fields are optional to preserve compatibility with that mock.
- The frontend mock uses `arch` and section `perms`; output includes those aliases alongside `architecture` and `flags`.
- ELF and PE parsing uses LIEF 1.0.0. Adapter attributes were inspected against real ELF and PE binaries before use. `pefile` and `pyelftools` are not currently needed as fallbacks.
- The PE fixture is a local copy of `C:\Windows\System32\notepad.exe` under the ignored `backend/static_analysis/tests/fixtures/` directory. It is read as bytes only.
- Linux sample outputs are ignored by `samples/.gitignore`. The available WSL distro lacked GCC; installing Alpine `build-base` ran out of space before GCC was extracted. No cleanup was attempted. ELF-dependent tests skip with an explicit reason when the fixture is absent.
- Limits: 64 MiB input, 45 seconds total analysis time in a terminable worker process, 50,000 decoded instructions, and 10,000 extracted strings.

## Heuristics and Limitations

- ELF PLT mapping uses `.plt`/`.plt.sec` 16-byte stub slots and `pltgot_relocations` GOT addresses. PE imports resolve through IAT addresses. PLT and function recovery are heuristic and can miss unusual linker layouts, stripped code, indirect transfers, or overlapping functions.
- An objdump cross-check on the available WSL ELF confirmed the `__libc_start_main` PLT tail jump (`0x6f05` to stub `0x6020`). The demo ELF fixture was unavailable, so the project-sample comparison test is skipped until it is built.
- When LIEF exposes function symbols, those are used. Otherwise recursive descent follows direct calls and conditional/unconditional branches from the entry point; indirect targets are not recovered.
- CFG highlights are heuristics and are not verdicts. `xor_loop` can flag benign control flow; high-entropy resources and common APIs can also be benign.
- Cytoscape export truncates after 300 nodes. Node class names are `suspicious_import`, `xor_loop`, `indirect_transfer`, and `conditional_only`; edge kinds are `jump`, `conditional_taken`, `conditional_fallthrough`, and `fallthrough`.
- Evidence contains observations, confidence, and raw references only. No risk score or verdict is calculated. String classification and capability mappings are clues with documented legitimate uses.
- Data-flow analysis and Ghidra integration were explicitly skipped. No backend integration or real HTTP upload test was possible because backend code is absent.