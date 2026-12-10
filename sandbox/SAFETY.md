# CHIMERA Sandbox Safety Story (Person 2 Ownership)

This document summarizes CHIMERA's two-layer safety architecture and isolation controls (PDF Sections 4, 6, and 9B).

## 1. Two-Layer Control (Admin Safety vs. Analyst Investigation)
- **Layer 1 — Admin Safety Limits (enforced below the application):**
  - Stored in PostgreSQL `safety_limits` (admin-only write; `chimera_analyst` DB role has no `UPDATE` grant).
  - Enforced by **KVM/QEMU + libvirt domain XML** (`<vcpu>`, `<memory>`, `<cputune>` CPU quota) and the host-side **Rust Watchdog** (`sandbox/rust/watchdog/`).
  - The Rust watchdog polls VM cgroup v2 stats (`cpu.stat`, `memory.current`, `io.stat`), virtual tap packet rates, and wall-clock time every `250 ms`. When any limit is exceeded, it immediately executes `virsh destroy` without asking the backend, then reports `termination_reason = SAFETY_STOP` (`SAFETY_STOPPED`, coverage factor `0.6`).
- **Layer 2 — Analyst Investigation Controls:**
  - Analysts can `pause` (`virsh suspend`), `resume` (`virsh resume`), `extend`, and `terminate` (`virsh destroy`) live runs.
  - Run duration is always clamped: `effective = min(analyst_value, admin_max)`. A 10-hour analyst request is clamped by both the controller and the host watchdog.

## 2. VM Escape & Containment Defense-in-Depth
- **Hardware virtualization:** KVM/QEMU (`q35` machine).
- **QEMU sandboxing:** Unprivileged QEMU user with seccomp (`-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`) and AppArmor/sVirt dynamic confinement (`<seclabel type="dynamic" model="apparmor" relabel="yes"/>`).
- **Zero host-facing guest devices:** No shared folders (`<filesystem>`), no clipboard/drag-drop, no USB passthrough (`<controller type="usb" model="none"/>`), no guest tools with host access.
- **Disposable storage:** Read-only golden base image (`chmod 0444`, snapshot `clean`); every run creates a fresh `qcow2` overlay that is deleted immediately after `virsh destroy`.
- **Network isolation:** Libvirt virtual bridge `chimera-br0` (`10.13.37.0/24`) with **no `<forward>` element** (no NAT, no route to host LAN or Internet). Host-side `fake_dns.py` and `fake_http.py` (INetSim-style) bind strictly to `10.13.37.1` so malware believes it is online without ever reaching external networks.
- **Honest acknowledgement:** Rare hypervisor 0-day escapes exist; production deployments run CHIMERA sandboxes on dedicated bare-metal air-gapped KVM hosts.

## 3. Untrusted Guest Input & Anti-Tampering
- **Virtio-serial channel:** Samples and telemetry travel strictly over `virtio-serial` (`org.chimera.agent.0`), never network shares.
- **Untrusted input validation:** `host-relay` enforces a strict `64 KiB` guest frame cap, validates every JSON event against the CES schema and expected `job_id`, and rejects malformed/host-only frames.
- **Tampering resistance:**
  - PCAP is captured on the **host** (`chimera-br0` via `tcpdump`), where in-VM malware cannot tamper with it.
  - Resource/limit enforcement runs on the **host** (`watchdog`), never inside the guest.
  - Monotonic per-job `seq` numbers allow `host-relay` to detect dropped or suppressed events (`events_lost`), lowering confidence.
  - Agent silence or evasion attempts trigger `STALLED` (`0.4`) or `EVASION_SUSPECTED` (`0.3`), which hard-blocks `LIKELY_BENIGN` (`coverage != FULL => never LIKELY_BENIGN`).

## 4. Safe Demo Samples Policy (Legal & Operational)
- **Never** execute real malware on a personal laptop host OS or venue Wi-Fi, and **never** commit real malware to Git.
- All demonstration binaries in `samples/linux/` (ELF) and `samples/windows/` (PE) are harmless, self-written programs mimicking real techniques (XOR decode loop, temp file drop, child spawn, 18 TCP connects/60s, VM artifact checks, deliberate crash), plus an on-demand EICAR generator (`samples/fixtures/generate_eicar.py`).
