# CHIMERA Sandbox & Monitoring (Person 2)

Implements **Stage 0** (hypervisor/watchdog safety limits & golden images), **Stage 3** (disposable KVM/QEMU dynamic analysis, Rust telemetry agents, CES JSON → Redis Streams, host-side PCAP & fake DNS/HTTP), and **Stage 5** (analyst VM controls & coverage classification).

See [SAFETY.md](SAFETY.md) for the security & isolation architecture and [../samples/README.md](../samples/README.md) for demo-safe test binaries.

---

## 1. How It Works (End-to-End Data & Control Flow)

```text
Person 1 (Celery dynamic_task)
   │  run_dynamic_job(job_id, sample_path, admin_limits)
   ▼
SandboxVMManager (sandbox/controller)
   ├── 1. Clamps duration: effective = min(requested, admin_max)
   ├── 2. Creates ephemeral qcow2 overlay on read-only golden base (snapshot: clean)
   ├── 3. Renders hardened libvirt XML (seccomp, CPU/RAM quota, isolated bridge, virtio-serial)
   ├── 4. Starts host tcpdump (capture.pcap) on chimera-br0 & boots VM (virsh create)
   ├── 5. Spawns host-relay + watchdog
   │
   ▼
KVM/QEMU Guest VM (Ubuntu 24.04, no Internet/NAT, no shared folders/USB)
   ├── chimera-linux-agent opens /dev/virtio-ports/org.chimera.agent.0 -> sends agent.heartbeat
   ├── host-relay receives heartbeat -> sends sample.push (SHA-256 + base64) & sample.exec
   ├── Guest runs sample; collects /proc (pid, start_time), inotify, & auditd -> bounded ring buffer
   └── Streams 4-byte length-prefixed JSON frames (<= 64 KiB) back over virtio-serial
          │
          ▼
   host-relay (Rust, treats guest frames as untrusted input)
   ├── Validates schema, size cap, & job_id; detects seq gaps & evasion indicators
   └── XADD chimera:events:<job_id> ──▶ Redis Streams ──▶ Person 4 (Behavioral Engine / UI)
          ▲
          │
   watchdog (Rust, host-side 250ms loop)
   ├── Polls QEMU PID / cgroup v2 (cpu.stat, memory.current, io.stat), tap NIC pps, & deadline_s
   └── Immediately runs `virsh destroy` on breach (never asks backend) -> SAFETY_STOPPED
          │
          ▼
   Cleanup & Coverage (finally block)
   └── virsh destroy -> flush & summarize PCAP (tshark) -> delete overlay.qcow2 -> RunResult JSON
```

### Analyst Live Controls (Stage 5)
- `control_dynamic_job(job_id=..., action=...)` executes:
  - `pause` → `virsh suspend <domain>` (`PAUSED`)
  - `resume` → `virsh resume <domain>` (`ANALYZING`)
  - `extend` → clamps `requested_duration_s` (or `extend_sec` delta) to `admin_max`, writes `deadline_s`, and `watchdog` updates its wall-clock timer live (also enforced against `--admin-max-wall-clock-s` inside Rust)
  - `terminate` → writes `terminated.flag` and executes `virsh destroy <domain>` (`ANALYST_TERMINATED`)

---

## 2. How Person 2 Passes Values to Other Components

### To Person 1 (FastAPI Backend & Celery Orchestrator)
Install `sandbox/controller` into the worker environment (`pip install -e sandbox/controller`) and call:
- `chimera_sandbox.run_dynamic_job(...)` from Celery `dynamic_task`:
  - **Inputs:** `job_id`, `sample_path`, `platform` (`"linux" | "windows"`), `requested_duration_s`, `redis_url`, `admin_limits` (from PostgreSQL `safety_limits`; accepts both backend names like `max_memory_mib`/`max_disk_write_bytes`/`max_packets_per_sec` and `frontend/` `SafetyLimits.jsx` names like `max_duration_sec`/`max_memory_mb`/`max_disk_write_mb`/`max_packets_per_s`).
  - **Output:** Dictionary matching [schemas/run_result.schema.json](schemas/run_result.schema.json) (`coverage`, `coverage_factor`, `termination_reason`, `events_total`, `events_lost`, `watchdog_trigger`, `evasion_indicators`, `pcap_path`, `network_summary`).
- `chimera_sandbox.control_dynamic_job(...)` from FastAPI analyst control endpoints:
  - **Inputs:** `job_id`, `action` (`"pause" | "resume" | "extend" | "terminate"`), `admin_limits`, and `requested_duration_s` or `extend_sec` (frontend sends `{ extend_sec: 60 }`).

### To Person 3 (Static Analysis)
- Demo-safe ELF and PE executables built from [../samples/linux/](../samples/linux/) and [../samples/windows/](../samples/windows/) (`benign_util`, `dropper_demo`, `evasive_sleeper`, `crasher_demo`), plus [../samples/fixtures/generate_eicar.py](../samples/fixtures/generate_eicar.py).

### To Person 4 (Behavioral Engine, Scoring & React UI)
- **Live event stream:** Redis Stream key `chimera:events:<job_id>` (consume via `XREADGROUP`).
  - Each stream entry contains fields: `event_id`, `seq`, `type`, `payload`.
  - `payload` is a JSON string matching [schemas/ces_event.schema.json](schemas/ces_event.schema.json) (identical shape for Linux and Windows, with `pid`, `ppid`, `process_name`, `process_start_time`, and `details`).
- **Coverage invariant:** Scoring checks `RunResult.coverage` (`FULL` = `1.0`, `EXITED_EARLY` = `0.7`, `CRASHED` = `0.5`, `STALLED` = `0.4`, `EVASION_SUSPECTED` = `0.3`, `SAFETY_STOPPED` = `0.6`). Any `coverage != "FULL"` blocks `LIKELY_BENIGN`.
- **Offline / No-KVM integration fixtures:** Use [replay/replay_to_redis.py](replay/replay_to_redis.py) to feed [replay/linux_dropper_sample.jsonl](replay/linux_dropper_sample.jsonl) (24 events including 18 `net.connect` events for the `> 15 connections / 60s` rule) or [replay/windows_etw_sample.jsonl](replay/windows_etw_sample.jsonl) (100 real captured Windows ETW events) into Redis Streams.

---

## 3. Directory Layout

- `schemas/` — Canonical JSON Schemas (`ces_event.schema.json`, `control_protocol.schema.json`, `run_result.schema.json`).
- `rust/` — Cargo workspace:
  - `ces-common` — Shared CES structs, ULID, `SeqCounter`, `SeqGapTracker`, 64 KiB guest wire framing & validation.
  - `host-relay` — Bidirectional `virtio-serial`/TCP relay: waits for guest heartbeat, pushes sample, validates guest CES frames, tracks `seq` gaps & evasion indicators, publishes `XADD chimera:events:<job_id>`.
  - `watchdog` — Host cgroup v2 (`cpu.stat`, `memory.current`, `io.stat`), tap NIC packet rate, and wall-clock poller (`250 ms`) calling `virsh destroy` on breach.
  - `linux-agent` — Linux guest agent (`/proc` with `(pid, start_time)` PID-reuse protection, `inotify`, `auditd` `AuditBatcher`, optional `aya` eBPF loader, 10,000-event ring buffer).
  - `linux-agent-ebpf` — `#![no_std]` Aya eBPF tracepoint crate (`sched_process_exec/fork/exit`, `sys_enter_connect`, `sys_enter_mprotect`).
  - `windows-agent` — Native Windows ETW agent (`ferrisetw`: Kernel-Process, Kernel-File, Kernel-Registry, Kernel-Network, DNS-Client) emitting identical CES JSON.
- `libvirt/` — Hardened domain templates (`domain-linux.xml.j2`, `domain-windows.xml.j2`) and isolated network (`network-isolated.xml`).
- `images/` — Golden image provisioning scripts (`build-linux-golden.sh`, `build-windows-golden.ps1`).
- `controller/` — Python `chimera_sandbox` package (`vm_manager.py`, `controls.py`, `coverage.py`, `pcap_capture.py`, `dynamic_worker.py`) + `tests/`.
- `network-sim/` — Host-side `fake_dns.py` and `fake_http.py` (INetSim-style) bound strictly to `10.13.37.1`.
- `replay/` — Recorded Linux dropper & Windows ETW JSONL fixtures + `replay_to_redis.py`.

---

## 4. Installation & Setup Prerequisites

### Hardware / OS Requirements
- **Linux host (Ubuntu 24.04 LTS)** with hardware virtualization (`/dev/kvm`), **or** **Windows 11 + WSL2 (`Ubuntu-24.04`)** with `systemd=true` in `/etc/wsl.conf` and `/dev/kvm` exposed.
- **Required tools:** Rust (`rustup` / `cargo` stable), Python `3.11+`, Docker or local Redis `7+` on port `6379`.

### Step 1 — Install Linux KVM & Sandbox Host Packages
```bash
sudo apt-get update
sudo apt-get install -y \
  qemu-kvm libvirt-daemon-system libvirt-clients bridge-utils \
  guestfs-tools tcpdump tshark build-essential python3-venv python3-pip \
  pkg-config libssl-dev curl
sudo usermod -aG kvm,libvirt "$USER"
sudo systemctl enable --now libvirtd

# Only if running inside WSL2 where /boot/vmlinuz-* is empty (needed by libguestfs/supermin):
sudo apt-get install -y linux-image-kvm
sudo chmod +r /boot/vmlinuz-*
```

### Step 2 — Start Redis (if not already running)
```bash
docker run -d --name chimera-redis -p 6379:6379 redis:7-alpine
```

### Step 3 — Build & Install Rust Binaries + Python Controller + Samples
```bash
# 1. Build Linux release binaries
cd sandbox/rust
cargo test --workspace
cargo build --release -p linux-agent -p host-relay -p watchdog

# 2. Install host daemons & stage guest agent binary
sudo mkdir -p /var/lib/chimera/{bin,samples,images,runs} /var/log/chimera
sudo install -m 0755 target/release/host-relay /usr/local/bin/host-relay
sudo install -m 0755 target/release/watchdog /usr/local/bin/watchdog
sudo install -m 0755 target/release/linux-agent /var/lib/chimera/bin/linux-agent

# 3. Compile demo-safe Linux ELF samples
cd ../../samples/linux && make
sudo cp benign_util dropper_demo evasive_sleeper crasher_demo /var/lib/chimera/samples/
make clean

# 4. Install Python controller in venv and run tests
cd ../../
python3 -m venv /var/lib/chimera/venv
/var/lib/chimera/venv/bin/pip install -e "./sandbox/controller[dev]"
/var/lib/chimera/venv/bin/pytest -v sandbox/controller/tests
```

### Step 4 — Configure Isolated Network, Golden Image & Fake Services (Stage 0)
```bash
# 1. Define & start isolated libvirt bridge (10.13.37.1/24, no NAT/Internet, DNS disabled for fake_dns)
sudo virsh net-define sandbox/libvirt/network-isolated.xml
sudo virsh net-start chimera-isolated
sudo virsh net-autostart chimera-isolated

# 2. Build read-only Ubuntu 24.04 golden image with 'clean' snapshot
sudo AGENT_BIN=/var/lib/chimera/bin/linux-agent LIBGUESTFS_BACKEND=direct \
  bash sandbox/images/build-linux-golden.sh

# 3. Start host-side fake DNS & HTTP responders on isolated bridge
sudo /var/lib/chimera/venv/bin/python sandbox/network-sim/fake_dns.py --bind 10.13.37.1 --port 53 &
sudo /var/lib/chimera/venv/bin/python sandbox/network-sim/fake_http.py --bind 10.13.37.1 --port 80 &
```

---

## 5. Running & Verifying

### Run Unit & Security Regression Tests (Windows or Linux)
```bash
cd sandbox/rust && cargo test --workspace
cd ../controller && pytest -v
```

### Run a Live Disposable KVM Sandbox Analysis
```bash
sudo /var/lib/chimera/venv/bin/python - <<'PY'
import json
from chimera_sandbox import run_dynamic_job

result = run_dynamic_job(
    job_id="demo_dropper_live",
    sample_path="/var/lib/chimera/samples/dropper_demo",
    requested_duration_s=45,
    redis_url="redis://127.0.0.1:6379/0",
)
print(json.dumps(result, indent=2))
PY

# Inspect streamed CES events in Redis:
redis-cli XLEN chimera:events:demo_dropper_live
redis-cli XRANGE chimera:events:demo_dropper_live - + COUNT 5
```

### Run Replay Fallback Without KVM
```bash
python3 sandbox/replay/replay_to_redis.py --input sandbox/replay/linux_dropper_sample.jsonl --job-id demo_dropper_1
python3 sandbox/replay/replay_to_redis.py --input sandbox/replay/windows_etw_sample.jsonl --job-id demo_win_1
```

### Known Limitations & Scoping Notes
- **Guest Linux monitoring:** Currently collects live events inside KVM via `auditd` (`AuditBatcher`), `/proc` polling, and `inotify`. The `linux-agent-ebpf` Aya kernel probe crate is implemented (`--features ebpf`) and requires Rust `nightly` + `bpf-linker` to compile kernel bytecode.
- **Windows dynamic analysis (Stretch):** `windows-agent` (`ferrisetw`) is verified natively on Windows -> Redis Streams, and `domain-windows.xml.j2` / `build-windows-golden.ps1` are ready; if a full Windows 10 KVM image is not loaded, use `replay/windows_etw_sample.jsonl` as the recorded-replay fallback.
