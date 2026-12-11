# Static Analysis Notes

## Run

From the repository root with `.venv` active:

```powershell
py -m backend.static_analysis path\to\sample.exe
py -m backend.static_analysis path\to\sample.exe --full
py -m pytest backend/static_analysis/tests -q
py scripts/e2e_static.py samples/linux/benign_util
```

The CLI prints JSON and never executes the input. Default output includes the first 200 instructions and per-function instruction summaries; `--full` returns all decoded instructions. CFG payloads are capped at 300 nodes and include `truncated`.

## Backend Integration

- The backend worker calls `app.engines.static_engine.analyze(path)`, which delegates to `analyze_static(path, include_disassembly=False)`.
- `app.services.isolate.run_static(path)` keeps the existing worker subprocess timeout and POSIX CPU/address-space limits. The analyzer additionally enforces 64 MiB input, 45 seconds, and 50,000 instructions.
- `pipeline.run_pipeline()` unwraps `normalized_static` into `Job.static_result` and persists analysis evidence to the evidence table. `GET /api/jobs/{id}/static` returns that normalized object; `GET /api/jobs/{id}/evidence` returns evidence records.
- Static failures are stored as frontend-safe error results with `error` and `warnings`; the pipeline continues to dynamic analysis rather than failing the job.
- No team-authored static/evidence JSON Schemas exist. The local draft schemas follow backend/frontend fields. Evidence retains the backend fields `evidence_id`, `source`, `source_ref`, `category`, `strength`, `rule_confidence`, `event_ids`, and `static_refs`, plus optional static details.
- Backend dependencies are declared in `backend/requirements.txt` and `backend/static_analysis/requirements.txt`.
- `scripts/e2e_static.py` exercises upload and result endpoints on a host where backend dependencies can load. This Windows environment currently blocks SQLAlchemy's `_immutabledict_cy` extension under Application Control, preventing local TestClient startup.

## Contracts and Assumptions

- No team-owned Normalized Static or Evidence JSON Schemas were found. The schemas in `backend/static_analysis/schemas/` are drafts based on the backend stand-in and frontend mock; enrichment fields remain optional.
- The frontend mock uses `arch` and section `perms`; output includes those aliases alongside `architecture` and `flags`.
- ELF and PE parsing uses LIEF 1.0.0. Adapter attributes were inspected against real ELF and PE binaries before use. `pefile` and `pyelftools` are not currently needed as fallbacks.
- The PE fixture is a local copy of `C:\Windows\System32\notepad.exe` under the ignored `backend/static_analysis/tests/fixtures/` directory. It is read as bytes only.
- Linux demo ELF outputs are ignored by `samples/.gitignore`; current fixture binaries are present under `samples/linux/` and are only parsed as bytes.
- Limits: 64 MiB input, 45 seconds total analysis time in a terminable process, 50,000 decoded instructions, 10,000 extracted strings, 200 default instructions, and 300 CFG nodes.
- The benign ELF normalized JSON was approximately 60 KB in the current environment; notepad's capped normalized object was approximately 630 KB.

## Heuristics and Limitations

- ELF PLT mapping uses `.plt`/`.plt.sec` 16-byte stub slots and `pltgot_relocations` GOT addresses. PE imports resolve through IAT addresses. PLT and function recovery are heuristic and can miss unusual linker layouts, stripped code, indirect transfers, or overlapping functions.
- The objdump test compares resolved imports against the built demo ELF when WSL objdump is available; otherwise it skips with a reason.
- When LIEF exposes function symbols, those are used. Otherwise recursive descent follows direct calls and conditional/unconditional branches from the entry point; indirect targets are not recovered.
- CFG highlights are heuristics and are not verdicts. `xor_loop`, `conditional_only`, indirect transfers, anomalies, and individual imports are low-confidence; the XOR heuristic can flag benign control flow.
- Only API combinations and string-plus-import matches receive medium confidence. Every evidence item retains raw offsets/imports/addresses and a legitimate-use note; the static engine does not calculate risk scores or verdicts.
- Cytoscape export truncates after 300 nodes. Node classes are `suspicious_import`, `xor_loop`, `indirect_transfer`, and `conditional_only`; edge kinds are `jump`, `conditional_taken`, `conditional_fallthrough`, and `fallthrough`.
- Data-flow analysis and Ghidra integration were explicitly skipped. Live HTTP endpoint verification could not run here because Application Control blocks SQLAlchemy's native extension; use `scripts/e2e_static.py` on a compatible host.