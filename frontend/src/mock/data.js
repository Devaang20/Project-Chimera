export const users = [
  { username: "admin", password: "admin", role: "admin" },
  { username: "analyst", password: "analyst", role: "analyst" },
];

export const jobs = [
  {
    id: "j_001",
    filename: "dropper.elf",
    sha256: "da7589974ba91d33ead2da06bcbd5967bb5337653f44cc3e248e1f6710d3efb3",
    format: "ELF",
    arch: "x86_64",
    size: 16360,
    state: "REPORTED",
    coverage: "FULL",
    risk: 0.91,
    confidence: 0.82,
    verdict: "MALICIOUS",
    policy_version: 3,
    created_at: "2026-12-09T16:30:00Z",
    duration_s: 120,
  },
  {
    id: "j_002",
    filename: "sleeper.elf",
    sha256: "7c1e2f9a0b44d8e1f5a3c2b1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1",
    format: "ELF",
    arch: "x86_64",
    size: 14800,
    state: "REPORTED",
    coverage: "STALLED",
    risk: 0.12,
    confidence: 0.31,
    verdict: "INCONCLUSIVE",
    policy_version: 3,
    created_at: "2026-12-09T17:05:00Z",
    duration_s: 120,
  },
  {
    id: "j_003",
    filename: "ls",
    sha256: "3b5a9f0c2d1e4f6a8b7c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a",
    format: "ELF",
    arch: "x86_64",
    size: 142312,
    state: "REPORTED",
    coverage: "FULL",
    risk: 0.04,
    confidence: 0.78,
    verdict: "LIKELY_BENIGN",
    policy_version: 3,
    created_at: "2026-12-09T17:20:00Z",
    duration_s: 120,
  },
  {
    id: "j_004",
    filename: "beacon.elf",
    sha256: "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c2b1a0f9e8d",
    format: "ELF",
    arch: "x86_64",
    size: 18200,
    state: "ANALYZING",
    coverage: null,
    risk: null,
    confidence: null,
    verdict: null,
    policy_version: 3,
    created_at: "2026-12-10T01:40:00Z",
    duration_s: 180,
  },
];

export const staticResults = {
  j_001: {
    sha256: "da7589974ba91d33ead2da06bcbd5967bb5337653f44cc3e248e1f6710d3efb3",
    format: "ELF",
    arch: "x86_64",
    entry_point: "0x1180",
    sections: [
      { name: ".text", vaddr: "0x1180", size: 516, entropy: 6.1, perms: "rx" },
      { name: ".rodata", vaddr: "0x2000", size: 39, entropy: 4.2, perms: "r" },
      { name: ".data", vaddr: "0x4000", size: 16, entropy: 0.8, perms: "rw" },
      { name: ".packed", vaddr: "0x5000", size: 4096, entropy: 7.6, perms: "rwx" },
    ],
    imports: [
      { lib: "libc.so.6", func: "fork", capability: "process creation" },
      { lib: "libc.so.6", func: "execlp", capability: "runs another program" },
      { lib: "libc.so.6", func: "socket", capability: "network" },
      { lib: "libc.so.6", func: "connect", capability: "network" },
      { lib: "libc.so.6", func: "fopen", capability: null },
      { lib: "libc.so.6", func: "fwrite", capability: null },
    ],
    exports: ["main", "_start"],
    strings: [
      { value: "/tmp/x", kind: "path", offset: "0x2004" },
      { value: "10.0.0.5", kind: "ip", offset: "0x2010" },
      { value: "http://evil.example/payload", kind: "url", offset: "0x2020" },
    ],
    disassembly: [
      { addr: "0x1180", text: "endbr64" },
      { addr: "0x1184", text: "push rbp" },
      { addr: "0x1185", text: "mov rbp, rsp" },
      { addr: "0x1189", text: "call fork@plt" },
      { addr: "0x118e", text: "test eax, eax" },
      { addr: "0x1190", text: "jne 0x11a5" },
      { addr: "0x1192", text: "lea rdi, [rip+0xe6b]" },
      { addr: "0x1199", text: "call execlp@plt" },
      { addr: "0x11a5", text: "call socket@plt" },
      { addr: "0x11c0", text: "call connect@plt" },
      { addr: "0x11c5", text: "ret" },
    ],
    cfg: {
      nodes: [
        { id: "b1", label: "0x1180: call fork; test eax; jne" },
        { id: "b2", label: "0x1192: call execlp" },
        { id: "b3", label: "0x11a5: call socket; call connect" },
      ],
      edges: [
        { from: "b1", to: "b2", label: "eax == 0" },
        { from: "b1", to: "b3", label: "eax != 0" },
      ],
    },
    dataflow_findings: [],
    flags: ["high_entropy_section", "writable_executable_section"],
  },
};

export const events = {
  j_001: [
    { event_id: "e1", type: "process.create", ts: "16:30:01.100", seq: 1, pid: 4300, ppid: 1, process_name: "dropper.elf", details: { exe: "/sample/dropper.elf" } },
    { event_id: "e2", type: "file.create", ts: "16:30:01.250", seq: 2, pid: 4300, ppid: 1, process_name: "dropper.elf", details: { path: "/tmp/x" } },
    { event_id: "e3", type: "process.create", ts: "16:30:01.400", seq: 3, pid: 4312, ppid: 4300, process_name: "x", details: { exe: "/tmp/x", cmdline: "/tmp/x -d" } },
    { event_id: "e4", type: "net.connect", ts: "16:30:02.010", seq: 4, pid: 4312, ppid: 4300, process_name: "x", details: { ip: "10.0.0.5", port: 4444 } },
    { event_id: "e5", type: "net.connect", ts: "16:30:05.020", seq: 5, pid: 4312, ppid: 4300, process_name: "x", details: { ip: "10.0.0.5", port: 4444 } },
    { event_id: "e6", type: "memory.protect", ts: "16:30:06.300", seq: 6, pid: 4312, ppid: 4300, process_name: "x", details: { perms: "rwx" } },
    { event_id: "e7", type: "process.exit", ts: "16:32:01.000", seq: 7, pid: 4312, ppid: 4300, process_name: "x", details: { code: 0 } },
  ],
};

export const evidence = {
  j_001: [
    { evidence_id: "ev_1", source: "rule", source_ref: "DROP_AND_EXECUTE@v2", category: "dropper", strength: 0.85, rule_confidence: 0.8, event_ids: ["e2", "e3"], static_refs: [] },
    { evidence_id: "ev_2", source: "threshold", source_ref: "net.connect > 15/60s", category: "network", strength: 0.7, rule_confidence: 0.75, event_ids: ["e4", "e5"], static_refs: [] },
    { evidence_id: "ev_3", source: "static", source_ref: "high_entropy_section", category: "packing", strength: 0.5, rule_confidence: 0.6, event_ids: [], static_refs: ["sections[3]"] },
    { evidence_id: "ev_4", source: "rule", source_ref: "NETWORK_CONFIRMED@v1", category: "network", strength: 0.8, rule_confidence: 0.85, event_ids: ["e4"], static_refs: ["imports[3]", "strings[1]"] },
  ],
};

export const alerts = {
  j_001: [
    { id: "a1", ts: "16:30:01.400", source: "rule", message: "DROP_AND_EXECUTE: wrote /tmp/x then executed it" },
    { id: "a2", ts: "16:30:02.010", source: "rule", message: "NETWORK_CONFIRMED: connect in imports and observed at runtime" },
    { id: "a3", ts: "16:30:59.000", source: "threshold", message: "18 connections in 60 s (limit 15)" },
    { id: "a4", ts: "16:32:01.500", source: "anomaly", message: "Anomaly score 0.88 (mainly: net.connect count, child processes)" },
  ],
  j_004: [
    { id: "a5", ts: "01:40:12.000", source: "rule", message: "NETWORK_CONFIRMED: connect in imports and observed at runtime" },
  ],
};

export const reports = {
  j_001: {
    verdict: "MALICIOUS",
    risk: 0.91,
    confidence: 0.82,
    coverage: "FULL",
    policy_version: 3,
    policy_hash: "sha256:4f2a…c91e",
    why: [
      { category: "dropper", score: 0.85, evidence_ids: ["ev_1"] },
      { category: "network", score: 0.8, evidence_ids: ["ev_2", "ev_4"] },
      { category: "packing", score: 0.5, evidence_ids: ["ev_3"] },
    ],
    matched_rules: ["DROP_AND_EXECUTE@v2", "NETWORK_CONFIRMED@v1"],
    can_vs_did: [
      { capability: "network", static: true, dynamic: true, status: "confirmed" },
      { capability: "process creation", static: true, dynamic: true, status: "confirmed" },
      { capability: "memory rwx", static: false, dynamic: true, status: "hidden" },
    ],
    blind_spots: ["String http://evil.example/payload was never contacted during the run"],
    deciding_evidence: ["ev_1", "ev_4"],
    network: { dns: [], http: [], ips: ["10.0.0.5:4444"] },
    notes: [{ author: "analyst", ts: "16:31:10", text: "Beacon interval looks like ~3 s" }],
  },
  j_002: {
    verdict: "INCONCLUSIVE",
    risk: 0.12,
    confidence: 0.31,
    coverage: "STALLED",
    policy_version: 3,
    policy_hash: "sha256:4f2a…c91e",
    why: [],
    matched_rules: [],
    can_vs_did: [{ capability: "network", static: true, dynamic: false, status: "dormant" }],
    blind_spots: ["Program slept for 115 s of a 120 s run", "Network capability present but never used"],
    deciding_evidence: [],
    network: { dns: [], http: [], ips: [] },
    notes: [],
  },
};

export const policies = [
  { version: 3, is_active: true, created_by: "admin", created_at: "2026-12-08" },
  { version: 2, is_active: false, created_by: "admin", created_at: "2026-12-05" },
];

export const thresholdProfiles = ["default", "strict", "ransomware-watch"];

export const safetyLimits = {
  max_duration_s: 300,
  max_vcpus: 2,
  max_memory_mb: 2048,
  max_disk_write_mb: 500,
  max_packets_per_s: 1000,
};

export const auditLog = [
  { id: 1, ts: "2026-12-09 16:29:58", user: "analyst", role: "analyst", action: "upload", job_id: "j_001", hash: "a1b2…" },
  { id: 2, ts: "2026-12-09 16:31:10", user: "analyst", role: "analyst", action: "note", job_id: "j_001", hash: "c3d4…" },
  { id: 3, ts: "2026-12-09 16:31:40", user: "analyst", role: "analyst", action: "pause", job_id: "j_001", hash: "e5f6…" },
  { id: 4, ts: "2026-12-09 16:31:55", user: "analyst", role: "analyst", action: "resume", job_id: "j_001", hash: "a7b8…" },
  { id: 5, ts: "2026-12-09 18:00:00", user: "admin", role: "admin", action: "activate_policy", job_id: null, hash: "c9d0…" },
];
