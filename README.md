# Project-Chimera

Hybrid static + dynamic malware analysis platform with explainable, policy-driven verdicts.

## Modules & Documentation

- **Sandbox & Monitoring (Person 2):** Disposable KVM/QEMU sandboxes, isolated networking (`chimera-isolated`, no NAT/Internet), host PCAP + fake DNS/HTTP, Rust `host-relay` (`virtio-serial` → Redis Streams `chimera:events:<job_id>`), Rust 250 ms safety `watchdog`, Linux (`auditd`/`/proc`/`inotify`/Aya eBPF) & Windows (`ferrisetw` ETW) agents, analyst VM controls, coverage classification, and demo-safe ELF/PE test binaries.
  - Setup, architecture, & inter-component contracts: [sandbox/README.md](sandbox/README.md)
  - Two-layer safety & isolation design: [sandbox/SAFETY.md](sandbox/SAFETY.md)
  - Demo-safe ELF & PE test samples: [samples/README.md](samples/README.md)
  - Integration contracts for Backend/Engine: [sandbox/schemas/](sandbox/schemas/ces_event.schema.json) & [`chimera_sandbox.run_dynamic_job`](sandbox/controller/chimera_sandbox/dynamic_worker.py)
