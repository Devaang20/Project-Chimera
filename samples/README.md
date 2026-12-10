# CHIMERA Demo-Safe Test Samples

> **Safety Policy (Section 6.1):** Never commit real malware to Git, and never execute real malware on a laptop host OS or venue Wi-Fi. All samples in this directory are harmless, self-written programs designed to exercise CHIMERA's PE & ELF static analysis, dynamic sandbox, rule engine, sliding-window thresholds, and coverage classification.

## Linux ELF Samples (`samples/linux/`)

Build on Linux / WSL2 / Alpine Docker:
```bash
cd samples/linux
make
```

## Windows PE Samples (`samples/windows/`)

Build on Windows with Rust (`cargo`):
```powershell
cd samples\windows
cargo build --release
```
Compiled `.exe` binaries appear under `samples\windows\target\release\`.

## Sample Matrix (Linux ELF & Windows PE)

| Binary | Behavior | Expected Coverage | Expected Verdict |
|---|---|---|---|
| `benign_util` | Writes harmless status lines in temp dir and exits cleanly | `FULL` (1.0) | `LIKELY_BENIGN` |
| `dropper_demo` | XOR decode loop + URL string, drops temp script, spawns child, 18 TCP connects to `10.13.37.1:4444` within 60s | `FULL` (1.0) | `MALICIOUS` |
| `evasive_sleeper` | Checks VM artifacts (CPUID/DMI on Linux; BIOS registry on Windows), sleeps, exits | `EVASION_SUSPECTED` (0.3) | `INCONCLUSIVE` |
| `crasher_demo` | Deliberate `SIGSEGV` (Linux) / `abort()` (Windows) after 1s | `CRASHED` (0.5) | `INCONCLUSIVE` |

## EICAR Test Fixture (`samples/fixtures/`)

Generate the standard harmless EICAR test file on demand (constructed at runtime so host AV does not quarantine the repo):
```bash
python3 samples/fixtures/generate_eicar.py --out eicar.com
```
