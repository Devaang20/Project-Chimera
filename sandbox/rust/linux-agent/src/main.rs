mod ebpf;

use base64::Engine;
use ces_common::{
    read_frame, write_frame, CesEvent, EventType, Platform, SeqCounter, WireFrame,
    MAX_GUEST_FRAME_BYTES, MAX_HOST_FRAME_BYTES,
};
use chrono::Utc;
use clap::Parser;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

const LOCAL_BUFFER_CAPACITY: usize = 10_000;

#[derive(Parser, Debug)]
#[command(
    name = "chimera-linux-agent",
    about = "CHIMERA Linux Guest Agent: eBPF/auditd + /proc + inotify -> CES JSON over virtio-serial"
)]
struct Args {
    /// Initial analysis job ID (updated dynamically when host sends sample.push/sample.exec).
    #[arg(long, default_value = "idle")]
    job_id: String,

    /// Virtio-serial device path inside Linux VM.
    #[arg(long, default_value = "/dev/virtio-ports/org.chimera.agent.0")]
    virtio_dev: PathBuf,

    /// Optional TCP relay endpoint (used for container/dev testing without virtio-serial).
    #[arg(long)]
    tcp_addr: Option<String>,

    /// Working directory where pushed samples are written and executed.
    #[arg(long, default_value = "/tmp/chimera_work")]
    work_dir: PathBuf,

    /// Path to auditd log file.
    #[arg(long, default_value = "/var/log/audit/audit.log")]
    audit_log: PathBuf,

    /// Path to compiled Aya eBPF ELF object (used when built with --features ebpf).
    #[arg(long, default_value = "/usr/local/lib/chimera/chimera-ebpf.o")]
    ebpf_obj: PathBuf,
}

/// Bounded local buffer so events survive temporary virtio-serial stalls.
pub struct EventBuffer {
    queue: VecDeque<CesEvent>,
    capacity: usize,
}

impl EventBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            queue: VecDeque::with_capacity(capacity.min(1024)),
            capacity,
        }
    }

    pub fn push(&mut self, event: CesEvent) {
        if self.queue.len() >= self.capacity {
            // Drop oldest on overflow; host relay detects the resulting seq gap.
            self.queue.pop_front();
        }
        self.queue.push_back(event);
    }

    pub fn push_sequenced(&mut self, mut event: CesEvent, seq: &SeqCounter) {
        event.seq = seq.next();
        self.push(event);
    }

    pub fn pop(&mut self) -> Option<CesEvent> {
        self.queue.pop_front()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn clear(&mut self) {
        self.queue.clear();
    }
}

/// Process identity keyed by (pid, start_time) to prevent PID-reuse collisions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProcKey {
    pub pid: u32,
    pub start_time: u64,
}

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub start_time: u64,
    pub name: String,
    pub cmdline: String,
    pub exe: String,
    pub rss_pages: u64,
    pub open_fds: usize,
}

/// Parse Linux `/proc/<pid>/stat` fields: (comm, ppid, starttime, rss).
pub fn parse_proc_stat(stat_line: &str) -> Option<(String, u32, u64, u64)> {
    let lparen = stat_line.find('(')?;
    let rparen = stat_line.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = stat_line[lparen + 1..rparen].to_string();
    let rest: Vec<&str> = stat_line[rparen + 2..].split_whitespace().collect();
    // After ')': index 0=state, 1=ppid, ..., 19=starttime, 21=rss
    if rest.len() < 22 {
        return None;
    }
    let ppid = rest[1].parse::<u32>().ok()?;
    let starttime = rest[19].parse::<u64>().ok()?;
    let rss = rest[21].parse::<u64>().ok()?;
    Some((comm, ppid, starttime, rss))
}

/// Decode Linux auditd hex `saddr=` for AF_INET (`0200<port_be_hex><ip4_hex>...`) into `(ip, port)`.
pub fn parse_auditd_sockaddr_ipv4(saddr_hex: &str) -> Option<(String, u16)> {
    let clean = saddr_hex.trim().trim_matches('"');
    let bytes = hex::decode(clean).ok()?;
    // struct sockaddr_in: family (2 bytes LE: 0x02, 0x00), port (2 bytes BE), addr (4 bytes)
    if bytes.len() < 8 || bytes[0] != 2 || bytes[1] != 0 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = format!("{}.{}.{}.{}", bytes[4], bytes[5], bytes[6], bytes[7]);
    Some((ip, port))
}

fn decode_audit_arg(raw: &str) -> String {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        return raw[1..raw.len() - 1].to_string();
    }
    // auditd hex-encodes unquoted arguments containing spaces/special bytes
    if raw.len() >= 2 && raw.len() % 2 == 0 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(raw) {
            if let Ok(text) = String::from_utf8(bytes) {
                return text;
            }
        }
    }
    raw.to_string()
}

fn format_mprotect_perms(prot: u64) -> String {
    let mut s = String::new();
    if (prot & 1) != 0 {
        s.push('r');
    }
    if (prot & 2) != 0 {
        s.push('w');
    }
    if (prot & 4) != 0 {
        s.push('x');
    }
    s
}

fn extract_audit_serial(line: &str) -> Option<&str> {
    let start = line.find("msg=audit(")?;
    let rest = &line[start + "msg=audit(".len()..];
    let end = rest.find(')')?;
    Some(&rest[..end])
}

struct PendingAudit {
    syscall_line: Option<String>,
    sockaddr_dst: Option<(String, u16)>,
    execve_args: BTreeMap<usize, String>,
    paths: Vec<String>,
    last_updated: Instant,
}

impl PendingAudit {
    fn new() -> Self {
        Self {
            syscall_line: None,
            sockaddr_dst: None,
            execve_args: BTreeMap::new(),
            paths: Vec::new(),
            last_updated: Instant::now(),
        }
    }

    fn into_event(self, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
        let syscall_line = self.syscall_line?;
        let mut ev = parse_auditd_line(&syscall_line, job_id, seq)?;
        if let Some(obj) = ev.details.as_object_mut() {
            if let Some((ip, port)) = self.sockaddr_dst {
                obj.insert("ip".into(), json!(ip));
                obj.insert("port".into(), json!(port));
                obj.insert("dst_ip".into(), json!(ip));
                obj.insert("dst_port".into(), json!(port));
                obj.insert("dst".into(), json!(format!("{ip}:{port}")));
            }
            if !self.execve_args.is_empty() {
                let cmdline = self.execve_args.into_values().collect::<Vec<_>>().join(" ");
                obj.insert("cmdline".into(), json!(cmdline));
            }
            if let Some(first_path) = self.paths.into_iter().find(|p| !p.is_empty()) {
                obj.insert("path".into(), json!(first_path));
            }
        }
        Some(ev)
    }
}

/// Groups multi-line auditd records (`SYSCALL`, `EXECVE`, `SOCKADDR`, `PATH`) by `msg=audit(TS:ID)`
/// so interleaved records across multiple vCPUs are reassembled intact.
#[derive(Default)]
pub struct AuditBatcher {
    pending: BTreeMap<String, PendingAudit>,
}

impl AuditBatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_line(&mut self, line: &str, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
        let serial = extract_audit_serial(line)?.to_string();
        if line.contains("type=EOE") {
            return self
                .pending
                .remove(&serial)
                .and_then(|rec| rec.into_event(job_id, seq));
        }

        let rec = self
            .pending
            .entry(serial)
            .or_insert_with(PendingAudit::new);
        rec.last_updated = Instant::now();

        if line.contains("type=SYSCALL") {
            rec.syscall_line = Some(line.to_string());
        } else if line.contains("type=EXECVE") {
            for token in line.split_whitespace() {
                if let Some((k, v)) = token.split_once('=') {
                    if let Some(idx_str) = k.strip_prefix('a') {
                        if let Ok(idx) = idx_str.parse::<usize>() {
                            rec.execve_args.insert(idx, decode_audit_arg(v));
                        }
                    }
                }
            }
        } else if line.contains("type=SOCKADDR") {
            let mut laddr: Option<String> = None;
            let mut lport: Option<u16> = None;
            for token in line.split_whitespace() {
                if let Some(saddr) = token.strip_prefix("saddr=") {
                    if let Some(parsed) = parse_auditd_sockaddr_ipv4(saddr) {
                        rec.sockaddr_dst = Some(parsed);
                    }
                } else if let Some(addr) = token.strip_prefix("laddr=") {
                    laddr = Some(addr.trim_matches('"').to_string());
                } else if let Some(port) = token.strip_prefix("lport=") {
                    lport = port.trim_matches('"').parse::<u16>().ok();
                }
            }
            if rec.sockaddr_dst.is_none() {
                if let (Some(ip), Some(port)) = (laddr, lport) {
                    rec.sockaddr_dst = Some((ip, port));
                }
            }
        } else if line.contains("type=PATH") {
            for token in line.split_whitespace() {
                if let Some(name) = token.strip_prefix("name=") {
                    let clean = name.trim_matches('"');
                    if !clean.is_empty() && !clean.starts_with("(null)") {
                        rec.paths.push(clean.to_string());
                    }
                }
            }
        }
        None
    }

    pub fn flush_stale_all(
        &mut self,
        job_id: &str,
        seq: &SeqCounter,
        max_age: Duration,
    ) -> Vec<CesEvent> {
        let ready_keys: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, rec)| rec.last_updated.elapsed() >= max_age)
            .map(|(k, _)| k.clone())
            .collect();
        let mut out = Vec::new();
        for key in ready_keys {
            if let Some(rec) = self.pending.remove(&key) {
                if let Some(ev) = rec.into_event(job_id, seq) {
                    out.push(ev);
                }
            }
        }
        out
    }

    pub fn flush_if_stale(
        &mut self,
        job_id: &str,
        seq: &SeqCounter,
        max_age: Duration,
    ) -> Option<CesEvent> {
        self.flush_stale_all(job_id, seq, max_age).into_iter().next()
    }

    pub fn finish(&mut self, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
        let first_key = self.pending.keys().next()?.clone();
        self.pending
            .remove(&first_key)
            .and_then(|rec| rec.into_event(job_id, seq))
    }
}

/// Parse an auditd SYSCALL line into a normalized CES event.
pub fn parse_auditd_line(line: &str, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
    if !line.contains("type=SYSCALL") {
        return None;
    }
    let mut kv: HashMap<&str, &str> = HashMap::new();
    for token in line.split_whitespace() {
        if let Some((k, v)) = token.split_once('=') {
            kv.insert(k, v.trim_matches('"'));
        }
    }
    let pid = kv.get("pid")?.parse::<u32>().ok()?;
    let ppid = kv.get("ppid").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
    let syscall_nr = kv.get("syscall").copied().unwrap_or("unknown");
    let comm = kv.get("comm").copied().unwrap_or("unknown");
    let exe = kv.get("exe").copied().unwrap_or("");
    let success = kv.get("success").copied().unwrap_or("");

    // Map key x86_64 Linux syscall numbers to semantic CES types:
    // 42 = connect, 10 = mprotect, 59 = execve, 101 = ptrace
    let event_type = match syscall_nr {
        "42" => EventType::NetConnect,
        "10" => EventType::MemoryProtect,
        "59" => EventType::ProcessCreate,
        _ => EventType::Syscall,
    };

    let mut details = serde_json::Map::new();
    details.insert("source".into(), json!("auditd"));
    details.insert("syscall".into(), json!(syscall_nr));
    details.insert("exe".into(), json!(exe));
    details.insert("success".into(), json!(success));
    if let Some(key) = kv.get("key") {
        if !key.is_empty() && *key != "(null)" {
            details.insert("audit_key".into(), json!(key));
        }
    }
    if syscall_nr == "10" {
        if let Some(a2) = kv.get("a2") {
            if let Ok(prot) = u64::from_str_radix(a2, 16) {
                details.insert("perms".into(), json!(format_mprotect_perms(prot)));
            }
        }
    }

    Some(CesEvent::new(
        job_id,
        Platform::Linux,
        event_type,
        seq.next(),
        pid,
        ppid,
        comm,
        None,
        serde_json::Value::Object(details),
    ))
}

/// Verify SHA-256 and write pushed sample into the isolated guest work directory.
pub fn write_verified_sample(
    work_dir: &Path,
    filename: &str,
    expected_sha256: &str,
    content_b64: &str,
) -> Result<PathBuf, String> {
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err("invalid sample filename".into());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(content_b64)
        .map_err(|e| format!("base64 decode failed: {e}"))?;
    let actual_sha = hex::encode(Sha256::digest(&bytes));
    if actual_sha != expected_sha256.to_lowercase() {
        return Err(format!(
            "sha256 mismatch: expected {expected_sha256}, got {actual_sha}"
        ));
    }
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let target = work_dir.join(filename);
    fs::write(&target, &bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(target)
}

#[cfg(target_os = "linux")]
fn scan_proc_once() -> HashMap<ProcKey, ProcInfo> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let pdir = entry.path();
        let Ok(stat) = fs::read_to_string(pdir.join("stat")) else {
            continue;
        };
        let Some((name, ppid, start_time, rss_pages)) = parse_proc_stat(&stat) else {
            continue;
        };
        let cmdline = fs::read(pdir.join("cmdline"))
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .replace('\0', " ")
                    .trim()
                    .to_string()
            })
            .unwrap_or_default();
        let exe = fs::read_link(pdir.join("exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let open_fds = fs::read_dir(pdir.join("fd")).map(|d| d.count()).unwrap_or(0);
        map.insert(
            ProcKey { pid, start_time },
            ProcInfo {
                pid,
                ppid,
                start_time,
                name,
                cmdline,
                exe,
                rss_pages,
                open_fds,
            },
        );
    }
    map
}

fn current_job_id(job_id: &Arc<RwLock<String>>) -> String {
    job_id
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "idle".to_string())
}

fn is_idle_job(jid: &str) -> bool {
    jid == "idle" || jid == "default"
}

#[derive(Default)]
pub struct SampleScope {
    root_pid: AtomicU32,
    sample_name: RwLock<String>,
    pids: RwLock<HashSet<u32>>,
    announced_pids: RwLock<HashSet<u32>>,
}

impl SampleScope {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset_for_push(&self, filename: &str) {
        self.root_pid.store(0, Ordering::SeqCst);
        if let Ok(mut name) = self.sample_name.write() {
            *name = filename.to_string();
        }
        if let Ok(mut pids) = self.pids.write() {
            pids.clear();
        }
        if let Ok(mut announced) = self.announced_pids.write() {
            announced.clear();
        }
    }

    pub fn register_exec(&self, pid: u32) {
        self.root_pid.store(pid, Ordering::SeqCst);
        if let Ok(mut pids) = self.pids.write() {
            pids.insert(pid);
        }
        if let Ok(mut announced) = self.announced_pids.write() {
            announced.insert(pid);
        }
    }

    pub fn mark_process_created(&self, pid: u32) -> bool {
        self.announced_pids
            .write()
            .map(|mut announced| announced.insert(pid))
            .unwrap_or(true)
    }

    pub fn root_pid(&self) -> u32 {
        self.root_pid.load(Ordering::SeqCst)
    }

    pub fn sample_name(&self) -> String {
        self.sample_name
            .read()
            .map(|n| n.clone())
            .unwrap_or_default()
    }

    pub fn is_tracked(&self, pid: u32) -> bool {
        self.pids
            .read()
            .map(|pids| pids.contains(&pid))
            .unwrap_or(false)
    }

    pub fn track_if_descendant(&self, pid: u32, ppid: u32, exe: &str, name: &str) -> bool {
        if pid == 0 {
            return false;
        }
        if self.is_tracked(pid) {
            return true;
        }
        let sname = self.sample_name();
        let matched = self.is_tracked(ppid)
            || (!exe.is_empty() && exe.starts_with("/tmp/chimera_work/"))
            || (self.root_pid() == 0 && !sname.is_empty() && name == sname);
        if matched {
            if let Ok(mut pids) = self.pids.write() {
                pids.insert(pid);
            }
            if self.root_pid() == 0 && (!exe.starts_with("/tmp/chimera_work/") || name == sname) {
                self.root_pid.store(pid, Ordering::SeqCst);
            }
            return true;
        }
        false
    }
}

fn should_emit_audit_event(ev: &CesEvent, scope: &SampleScope) -> bool {
    let exe = ev.details.get("exe").and_then(|v| v.as_str()).unwrap_or("");
    if !scope.track_if_descendant(ev.pid, ev.ppid, exe, &ev.process_name) {
        return false;
    }
    if ev.event_type == EventType::ProcessCreate {
        // Root sample already emitted process.create via source="exec".
        if ev.pid == scope.root_pid() {
            return false;
        }
        scope.mark_process_created(ev.pid);
    }
    // Skip non-executable mprotect (e.g. ld-linux RELRO) so benign ELFs do not trigger memory alerts
    if ev.event_type == EventType::MemoryProtect {
        let perms = ev.details.get("perms").and_then(|v| v.as_str()).unwrap_or("");
        if !perms.contains('x') {
            return false;
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn is_noisy_tmp_path(name: &str, full_path: &str) -> bool {
    name.is_empty()
        || name.starts_with("systemd-private-")
        || name.starts_with("snap-private-tmp")
        || name.starts_with("snap.")
        || name.starts_with("pollinate.")
        || name.starts_with("syscheck-")
        || name.starts_with(".X11-unix")
        || name.starts_with(".font-unix")
        || name.starts_with(".ICE-unix")
        || full_path.starts_with("/tmp/chimera_work")
}

#[cfg(target_os = "linux")]
fn spawn_inotify_watcher(
    job_id: Arc<RwLock<String>>,
    scope: Arc<SampleScope>,
    seq: Arc<SeqCounter>,
    buffer: Arc<Mutex<EventBuffer>>,
) {
    use inotify::{Inotify, WatchMask};
    thread::spawn(move || {
        let Ok(mut inotify) = Inotify::init() else {
            warn!("inotify init failed");
            return;
        };
        let watched_dirs = ["/tmp", "/var/tmp", "/home", "/etc"];
        let mut wd_to_dir = HashMap::new();
        for dir in watched_dirs {
            if Path::new(dir).exists() {
                if let Ok(wd) = inotify.watches().add(
                    dir,
                    WatchMask::CREATE
                        | WatchMask::MODIFY
                        | WatchMask::DELETE
                        | WatchMask::MOVED_TO,
                ) {
                    wd_to_dir.insert(wd, dir.to_string());
                }
            }
        }
        let mut raw_buf = [0u8; 4096];
        loop {
            let Ok(events) = inotify.read_events_blocking(&mut raw_buf) else {
                thread::sleep(Duration::from_millis(100));
                continue;
            };
            let jid = current_job_id(&job_id);
            let root_pid = scope.root_pid();
            if is_idle_job(&jid) || root_pid == 0 {
                continue;
            }
            let proc_name = scope.sample_name();
            let pname = if proc_name.is_empty() {
                "inotify".to_string()
            } else {
                proc_name
            };
            for ev in events {
                let dir = wd_to_dir.get(&ev.wd).map(String::as_str).unwrap_or("");
                let name = ev
                    .name
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let full_path = format!("{dir}/{name}");
                if is_noisy_tmp_path(&name, &full_path) {
                    continue;
                }
                let ev_type = if ev.mask.contains(inotify::EventMask::CREATE) {
                    EventType::FileCreate
                } else if ev.mask.contains(inotify::EventMask::DELETE) {
                    EventType::FileDelete
                } else if ev.mask.contains(inotify::EventMask::MOVED_TO) {
                    EventType::FileRename
                } else {
                    EventType::FileWrite
                };
                let ces = CesEvent::new(
                    &jid,
                    Platform::Linux,
                    ev_type,
                    0,
                    root_pid,
                    0,
                    &pname,
                    None,
                    json!({"source": "inotify", "path": full_path}),
                );
                if let Ok(mut guard) = buffer.lock() {
                    guard.push_sequenced(ces, &seq);
                }
            }
        }
    });
}

fn spawn_proc_and_audit_collectors(
    job_id: Arc<RwLock<String>>,
    scope: Arc<SampleScope>,
    audit_log: PathBuf,
    audit_state: Arc<Mutex<(u64, AuditBatcher)>>,
    seq: Arc<SeqCounter>,
    buffer: Arc<Mutex<EventBuffer>>,
) {
    #[cfg(target_os = "linux")]
    {
        let j1 = Arc::clone(&job_id);
        let sc1 = Arc::clone(&scope);
        let s1 = Arc::clone(&seq);
        let b1 = Arc::clone(&buffer);
        thread::spawn(move || {
            let mut prev = scan_proc_once();
            let mut tick = 0u64;
            loop {
                thread::sleep(Duration::from_millis(150));
                tick += 1;
                let jid = current_job_id(&j1);
                let cur = scan_proc_once();
                if is_idle_job(&jid) || sc1.root_pid() == 0 {
                    prev = cur;
                    continue;
                }
                if let Ok(mut guard) = b1.lock() {
                    let root_pid = sc1.root_pid();
                    let mut entries: Vec<(&ProcKey, &ProcInfo)> = cur.iter().collect();
                    // Sort chronologically so parent PIDs enter SampleScope before their children.
                    entries.sort_by_key(|(_, info)| (info.start_time, info.pid));
                    for (k, info) in entries {
                        let was_tracked = sc1.is_tracked(info.pid);
                        if !sc1.track_if_descendant(info.pid, info.ppid, &info.exe, &info.name) {
                            continue;
                        }
                        if (!prev.contains_key(k) || !was_tracked)
                            && info.pid != root_pid
                            && sc1.mark_process_created(info.pid)
                        {
                            guard.push_sequenced(
                                CesEvent::new(
                                    &jid,
                                    Platform::Linux,
                                    EventType::ProcessCreate,
                                    0,
                                    info.pid,
                                    info.ppid,
                                    &info.name,
                                    Some(info.start_time),
                                    json!({
                                        "source": "proc",
                                        "cmdline": info.cmdline,
                                        "exe": info.exe,
                                        "open_fds": info.open_fds
                                    }),
                                ),
                                &s1,
                            );
                        } else if tick % 10 == 0 {
                            guard.push_sequenced(
                                CesEvent::new(
                                    &jid,
                                    Platform::Linux,
                                    EventType::ResourceSample,
                                    0,
                                    info.pid,
                                    info.ppid,
                                    &info.name,
                                    Some(info.start_time),
                                    json!({
                                        "source": "proc",
                                        "rss_pages": info.rss_pages,
                                        "open_fds": info.open_fds
                                    }),
                                ),
                                &s1,
                            );
                        }
                    }
                    for (k, old) in &prev {
                        if !cur.contains_key(k) && sc1.is_tracked(old.pid) {
                            guard.push_sequenced(
                                CesEvent::new(
                                    &jid,
                                    Platform::Linux,
                                    EventType::ProcessExit,
                                    0,
                                    old.pid,
                                    old.ppid,
                                    &old.name,
                                    Some(old.start_time),
                                    json!({"source": "proc"}),
                                ),
                                &s1,
                            );
                        }
                    }
                }
                prev = cur;
            }
        });

        spawn_inotify_watcher(
            Arc::clone(&job_id),
            Arc::clone(&scope),
            Arc::clone(&seq),
            Arc::clone(&buffer),
        );
    }

    // Tail auditd log incrementally using SeekFrom::Start and shared offset/batcher
    thread::spawn(move || {
        // Throwaway counter so filtered-out OS daemon records never burn real event seq numbers.
        let audit_seq = SeqCounter::new();
        loop {
            let jid = current_job_id(&job_id);
            let mut pending = Vec::new();
            if let Ok(mut file) = File::open(&audit_log) {
                let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
                if let Ok(mut st) = audit_state.lock() {
                    if file_len < st.0 {
                        st.0 = 0;
                    }
                    if file_len > st.0 {
                        if file.seek(SeekFrom::Start(st.0)).is_ok() {
                            let mut raw = Vec::new();
                            if file.read_to_end(&mut raw).is_ok() && !raw.is_empty() {
                                // Only consume complete newline-terminated lines so half-written records are never split
                                let complete_len = raw
                                    .iter()
                                    .rposition(|&b| b == b'\n')
                                    .map(|idx| idx + 1)
                                    .unwrap_or(0);
                                if complete_len > 0 {
                                    let text = String::from_utf8_lossy(&raw[..complete_len]);
                                    if !is_idle_job(&jid) {
                                        for line in text.lines() {
                                            if let Some(ev) = st.1.push_line(line, &jid, &audit_seq) {
                                                if should_emit_audit_event(&ev, &scope) {
                                                    pending.push(ev);
                                                }
                                            }
                                        }
                                    }
                                    st.0 += complete_len as u64;
                                }
                            }
                        }
                    }
                    if !is_idle_job(&jid) {
                        for ev in
                            st.1.flush_stale_all(&jid, &audit_seq, Duration::from_millis(200))
                        {
                            if should_emit_audit_event(&ev, &scope) {
                                pending.push(ev);
                            }
                        }
                    }
                }
            } else if !is_idle_job(&jid) {
                if let Ok(mut st) = audit_state.lock() {
                    for ev in st.1.flush_stale_all(&jid, &audit_seq, Duration::from_millis(200)) {
                        if should_emit_audit_event(&ev, &scope) {
                            pending.push(ev);
                        }
                    }
                }
            }
            if !pending.is_empty() {
                if let Ok(mut guard) = buffer.lock() {
                    for ev in pending {
                        guard.push_sequenced(ev, &seq);
                    }
                }
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
}

fn run_agent_loop<R, W>(
    mut reader: R,
    writer: Arc<Mutex<W>>,
    work_dir: PathBuf,
    audit_log: PathBuf,
    job_id: Arc<RwLock<String>>,
    scope: Arc<SampleScope>,
    audit_state: Arc<Mutex<(u64, AuditBatcher)>>,
    seq: Arc<SeqCounter>,
    buffer: Arc<Mutex<EventBuffer>>,
) where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let running = Arc::new(AtomicBool::new(true));

    // Reader thread: receives host commands (sample.push / sample.exec) without blocking telemetry flush.
    let reader_handle = {
        let running = Arc::clone(&running);
        let writer = Arc::clone(&writer);
        let job_id = Arc::clone(&job_id);
        let scope = Arc::clone(&scope);
        let audit_state = Arc::clone(&audit_state);
        let seq = Arc::clone(&seq);
        let buffer = Arc::clone(&buffer);
        thread::spawn(move || {
            let mut sample_path: Option<PathBuf> = None;
            while running.load(Ordering::Relaxed) {
                match read_frame(&mut reader, MAX_HOST_FRAME_BYTES) {
                    Ok(Some(WireFrame::SamplePush {
                        job_id: new_job_id,
                        filename,
                        sha256,
                        content_b64,
                    })) => {
                        let new_off = fs::metadata(&audit_log).map(|m| m.len()).unwrap_or(0);
                        if let Ok(mut st) = audit_state.lock() {
                            st.0 = new_off;
                            st.1 = AuditBatcher::new();
                        }
                        scope.reset_for_push(&filename);
                        if let Ok(mut jid) = job_id.write() {
                            *jid = new_job_id.clone();
                        }
                        seq.reset();
                        if let Ok(mut b) = buffer.lock() {
                            b.clear();
                        }
                        match write_verified_sample(&work_dir, &filename, &sha256, &content_b64) {
                            Ok(path) => {
                                info!(job_id = %new_job_id, ?path, "sample received and verified over virtio-serial");
                                sample_path = Some(path);
                            }
                            Err(err) => error!(job_id = %new_job_id, %err, "failed to store pushed sample"),
                        }
                    }
                    Ok(Some(WireFrame::SampleExec {
                        job_id: exec_job_id,
                        args: exec_args,
                    })) => {
                        if let Ok(mut jid) = job_id.write() {
                            *jid = exec_job_id.clone();
                        }
                        if let Some(ref path) = sample_path {
                            let exec_path = path.clone();
                            let w_ref = Arc::clone(&writer);
                            let sc_ref = Arc::clone(&scope);
                            let seq_ref = Arc::clone(&seq);
                            let buf_ref = Arc::clone(&buffer);
                            let jid = exec_job_id.clone();
                            thread::spawn(move || {
                                let started = Instant::now();
                                info!(job_id = %jid, ?exec_path, ?exec_args, "executing sample inside sandbox");
                                match Command::new(&exec_path).args(&exec_args).spawn() {
                                    Ok(mut child) => {
                                        let pid = child.id();
                                        sc_ref.register_exec(pid);
                                        let sname = exec_path
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or("sample")
                                            .to_string();
                                        let init_ev = CesEvent::new(
                                            &jid,
                                            Platform::Linux,
                                            EventType::ProcessCreate,
                                            0,
                                            pid,
                                            std::process::id(),
                                            &sname,
                                            None,
                                            json!({
                                                "source": "exec",
                                                "exe": exec_path.to_string_lossy(),
                                                "cmdline": exec_path.to_string_lossy(),
                                            }),
                                        );
                                        if let Ok(mut guard) = buf_ref.lock() {
                                            guard.push_sequenced(init_ev, &seq_ref);
                                        }
                                        match child.wait() {
                                            Ok(status) => {
                                                #[cfg(unix)]
                                                let signal = {
                                                    use std::os::unix::process::ExitStatusExt;
                                                    status.signal()
                                                };
                                                #[cfg(not(unix))]
                                                let signal = None;
                                                if let Ok(mut w) = w_ref.lock() {
                                                    let _ = write_frame(
                                                        &mut *w,
                                                        &WireFrame::SampleExited {
                                                            job_id: jid,
                                                            pid,
                                                            exit_code: status.code(),
                                                            signal,
                                                            elapsed_ms: started.elapsed().as_millis() as u64,
                                                        },
                                                        MAX_GUEST_FRAME_BYTES,
                                                    );
                                                }
                                            }
                                            Err(err) => error!(%err, "failed waiting on sample"),
                                        }
                                    }
                                    Err(err) => error!(%err, "failed to spawn sample"),
                                }
                            });
                        }
                    }
                    Ok(None) => {
                        info!("host channel closed; exiting linux-agent");
                        running.store(false, Ordering::Relaxed);
                        break;
                    }
                    Ok(Some(_)) => {}
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })
    };

    // Main/writer loop: flush EventBuffer CES events and emit periodic AgentHeartbeat.
    let mut last_hb = Instant::now() - Duration::from_secs(2);
    while running.load(Ordering::Relaxed) {
        let jid = current_job_id(&job_id);
        if is_idle_job(&jid) {
            if last_hb.elapsed() >= Duration::from_secs(1) {
                if let Ok(mut w) = writer.lock() {
                    let _ = write_frame(
                        &mut *w,
                        &WireFrame::AgentHeartbeat {
                            job_id: "idle".to_string(),
                            seq_last: 0,
                            ts: Utc::now(),
                            buffered_events: 0,
                        },
                        MAX_GUEST_FRAME_BYTES,
                    );
                }
                last_hb = Instant::now();
            }
            thread::sleep(Duration::from_millis(100));
            continue;
        }

        // 1. Flush locally buffered CES events over virtio-serial
        let mut flushed_any = false;
        loop {
            let next_ev = buffer.lock().ok().and_then(|mut b| b.pop());
            let Some(ev) = next_ev else { break };
            if is_idle_job(&ev.job_id) {
                continue;
            }
            let write_res = if let Ok(mut w) = writer.lock() {
                write_frame(
                    &mut *w,
                    &WireFrame::CesEvent { event: ev.clone() },
                    MAX_GUEST_FRAME_BYTES,
                )
            } else {
                continue;
            };
            if let Err(err) = write_res {
                warn!(%err, "virtio-serial write stalled; re-queuing event locally");
                if let Ok(mut b) = buffer.lock() {
                    b.push(ev);
                }
                thread::sleep(Duration::from_millis(200));
                break;
            }
            flushed_any = true;
        }

        // 2. Periodic agent heartbeat (lets host detect agent silence)
        if last_hb.elapsed() >= Duration::from_secs(2) {
            let buffered = buffer.lock().map(|b| b.len()).unwrap_or(0);
            if let Ok(mut w) = writer.lock() {
                let _ = write_frame(
                    &mut *w,
                    &WireFrame::AgentHeartbeat {
                        job_id: jid,
                        seq_last: seq.current(),
                        ts: Utc::now(),
                        buffered_events: buffered,
                    },
                    MAX_GUEST_FRAME_BYTES,
                );
            }
            last_hb = Instant::now();
        }

        if !flushed_any {
            thread::sleep(Duration::from_millis(50));
        }
    }

    let _ = reader_handle.join();
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let job_id = Arc::new(RwLock::new(args.job_id.clone()));
    let scope = Arc::new(SampleScope::new());
    let init_audit_off = fs::metadata(&args.audit_log).map(|m| m.len()).unwrap_or(0);
    let audit_state = Arc::new(Mutex::new((init_audit_off, AuditBatcher::new())));
    let seq = Arc::new(SeqCounter::new());
    let buffer = Arc::new(Mutex::new(EventBuffer::new(LOCAL_BUFFER_CAPACITY)));

    spawn_proc_and_audit_collectors(
        Arc::clone(&job_id),
        Arc::clone(&scope),
        args.audit_log.clone(),
        Arc::clone(&audit_state),
        Arc::clone(&seq),
        Arc::clone(&buffer),
    );

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    ebpf::spawn_ebpf_collector(
        args.ebpf_obj.clone(),
        current_job_id(&job_id),
        Arc::clone(&seq),
        Arc::clone(&buffer),
    );

    if let Some(ref addr) = args.tcp_addr {
        let stream = TcpStream::connect(addr).expect("connect to host TCP relay");
        let writer_stream = stream.try_clone().expect("clone TCP stream");
        let writer = Arc::new(Mutex::new(writer_stream));
        run_agent_loop(
            stream,
            writer,
            args.work_dir,
            args.audit_log,
            job_id,
            scope,
            audit_state,
            seq,
            buffer,
        );
    } else {
        let dev_read = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&args.virtio_dev)
            .expect("open virtio-serial device");
        let dev_write = dev_read.try_clone().expect("clone virtio-serial handle");
        let writer = Arc::new(Mutex::new(dev_write));
        run_agent_loop(
            dev_read,
            writer,
            args.work_dir,
            args.audit_log,
            job_id,
            scope,
            audit_state,
            seq,
            buffer,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_stat_with_spaces_in_comm() {
        let line = "4312 (my dropper) R 4300 4312 4300 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 123456 512 18446744073709551615";
        let (comm, ppid, starttime, rss) = parse_proc_stat(line).expect("parsed");
        assert_eq!(comm, "my dropper");
        assert_eq!(ppid, 4300);
        assert_eq!(starttime, 987654);
        assert_eq!(rss, 512);
    }

    #[test]
    fn parses_auditd_connect_syscall_to_ces() {
        let seq = SeqCounter::new();
        let line = r#"type=SYSCALL msg=audit(1700000000.123:45): arch=c000003e syscall=42 success=yes pid=4312 ppid=4300 comm="dropper" exe="/tmp/x""#;
        let ev = parse_auditd_line(line, "j_123", &seq).expect("ces event");
        assert_eq!(ev.event_type, EventType::NetConnect);
        assert_eq!(ev.pid, 4312);
        assert_eq!(ev.seq, 1);
        ev.validate().unwrap();
    }

    #[test]
    fn local_buffer_drops_oldest_on_overflow() {
        let mut buf = EventBuffer::new(2);
        for s in 1..=3 {
            buf.push(CesEvent::new("j_1", Platform::Linux, EventType::Syscall, s, 1, 0, "p", None, json!({})));
        }
        assert_eq!(buf.len(), 2);
        assert_eq!(buf.pop().unwrap().seq, 2);
        assert_eq!(buf.pop().unwrap().seq, 3);
    }

    #[test]
    fn audit_batcher_attaches_sockaddr_ipv4_execve_cmdline_and_dmi_path() {
        let seq = SeqCounter::new();
        let mut batcher = AuditBatcher::new();
        let l1 = r#"type=SYSCALL msg=audit(1700000001.100:12): arch=c000003e syscall=42 success=no pid=658 ppid=648 comm="dropper_demo" exe="/tmp/chimera_work/dropper_demo""#;
        let l2 = r#"type=PROCTITLE msg=audit(1700000001.100:12): proctitle=64726F70"#;
        let l3 = r#"type=SOCKADDR msg=audit(1700000001.100:12): saddr=0200115C0A0D25010000000000000000"#;
        assert!(batcher.push_line(l1, "j_1", &seq).is_none());
        assert!(batcher.push_line(l2, "j_1", &seq).is_none());
        assert!(batcher.push_line(l3, "j_1", &seq).is_none());
        let net_ev = batcher.finish("j_1", &seq).expect("net event");
        assert_eq!(net_ev.event_type, EventType::NetConnect);
        assert_eq!(net_ev.details["ip"], "10.13.37.1");
        assert_eq!(net_ev.details["port"], 4444);
        assert_eq!(net_ev.details["dst"], "10.13.37.1:4444");

        let e1 = r#"type=SYSCALL msg=audit(1700000001.500:14): arch=c000003e syscall=59 success=yes pid=659 ppid=658 comm="sh" exe="/usr/bin/dash""#;
        let e2 = r#"type=EXECVE msg=audit(1700000001.500:14): argc=2 a0="sh" a1="/tmp/chimera_drop_x""#;
        assert!(batcher.push_line(e1, "j_1", &seq).is_none());
        assert!(batcher.push_line(e2, "j_1", &seq).is_none());
        let exec_ev = batcher.finish("j_1", &seq).expect("execve event");
        assert_eq!(exec_ev.event_type, EventType::ProcessCreate);
        assert_eq!(exec_ev.details["cmdline"], "sh /tmp/chimera_drop_x");

        let p1 = r#"type=SYSCALL msg=audit(1700000002.200:13): arch=c000003e syscall=257 success=yes pid=700 ppid=648 comm="evasive_sleeper" exe="/tmp/chimera_work/evasive_sleeper""#;
        let p2 = r#"type=PATH msg=audit(1700000002.200:13): item=0 name="/sys/class/dmi/id/product_name" inode=12"#;
        assert!(batcher.push_line(p1, "j_1", &seq).is_none());
        assert!(batcher.push_line(p2, "j_1", &seq).is_none());
        let dmi_ev = batcher.finish("j_1", &seq).expect("dmi event");
        assert_eq!(dmi_ev.details["path"], "/sys/class/dmi/id/product_name");

        let scope = SampleScope::new();
        scope.reset_for_push("dropper_demo");
        scope.register_exec(658);
        assert!(should_emit_audit_event(&net_ev, &scope));
        assert!(should_emit_audit_event(&exec_ev, &scope));
        let daemon = parse_auditd_line(
            r#"type=SYSCALL msg=audit(1700000003.000:15): arch=c000003e syscall=42 success=no pid=999 ppid=1 comm="dbus-daemon" exe="/usr/bin/dbus-daemon""#,
            "j_1",
            &seq,
        ).unwrap();
        assert!(!should_emit_audit_event(&daemon, &scope));

        let relro = parse_auditd_line(
            r#"type=SYSCALL msg=audit(1700000003.100:16): arch=c000003e syscall=10 a2=1 success=yes pid=658 ppid=648 comm="dropper_demo" exe="/tmp/chimera_work/dropper_demo""#,
            "j_1",
            &seq,
        ).unwrap();
        assert!(!should_emit_audit_event(&relro, &scope));
        let rwx = parse_auditd_line(
            r#"type=SYSCALL msg=audit(1700000003.200:17): arch=c000003e syscall=10 a2=7 success=yes pid=658 ppid=648 comm="dropper_demo" exe="/tmp/chimera_work/dropper_demo""#,
            "j_1",
            &seq,
        ).unwrap();
        assert_eq!(rwx.details["perms"], "rwx");
        assert!(should_emit_audit_event(&rwx, &scope));
    }
}
