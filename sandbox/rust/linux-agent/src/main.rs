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
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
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
    let bytes = hex::decode(saddr_hex.trim()).ok()?;
    // struct sockaddr_in: family (2 bytes LE: 0x02, 0x00), port (2 bytes BE), addr (4 bytes)
    if bytes.len() < 8 || bytes[0] != 2 || bytes[1] != 0 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let ip = format!("{}.{}.{}.{}", bytes[4], bytes[5], bytes[6], bytes[7]);
    Some((ip, port))
}

fn extract_audit_serial(line: &str) -> Option<&str> {
    let start = line.find("msg=audit(")?;
    let rest = &line[start + "msg=audit(".len()..];
    let end = rest.find(')')?;
    Some(&rest[..end])
}

/// Groups multi-line auditd records (`SYSCALL`, `SOCKADDR`, `PATH`) sharing the same `msg=audit(TS:ID)`.
#[derive(Default)]
pub struct AuditBatcher {
    current_serial: Option<String>,
    pending_syscall: Option<String>,
    sockaddr_dst: Option<(String, u16)>,
    paths: Vec<String>,
}

impl AuditBatcher {
    pub fn new() -> Self {
        Self::default()
    }

    fn flush(&mut self, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
        let syscall_line = self.pending_syscall.take()?;
        let dst = self.sockaddr_dst.take();
        let paths = std::mem::take(&mut self.paths);

        let mut ev = parse_auditd_line(&syscall_line, job_id, seq)?;
        if let Some(obj) = ev.details.as_object_mut() {
            if let Some((ip, port)) = dst {
                obj.insert("dst_ip".into(), json!(ip));
                obj.insert("dst_port".into(), json!(port));
                obj.insert("dst".into(), json!(format!("{ip}:{port}")));
            }
            if let Some(first_path) = paths.into_iter().find(|p| !p.is_empty()) {
                obj.insert("path".into(), json!(first_path));
            }
        }
        Some(ev)
    }

    pub fn push_line(&mut self, line: &str, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
        let serial = extract_audit_serial(line)?.to_string();
        let mut emitted = None;
        if self.current_serial.as_deref() != Some(serial.as_str()) {
            emitted = self.flush(job_id, seq);
            self.current_serial = Some(serial);
        }

        if line.contains("type=SYSCALL") {
            self.pending_syscall = Some(line.to_string());
        } else if line.contains("type=SOCKADDR") {
            for token in line.split_whitespace() {
                if let Some(saddr) = token.strip_prefix("saddr=") {
                    if let Some(parsed) = parse_auditd_sockaddr_ipv4(saddr) {
                        self.sockaddr_dst = Some(parsed);
                    }
                }
            }
        } else if line.contains("type=PATH") {
            for token in line.split_whitespace() {
                if let Some(name) = token.strip_prefix("name=") {
                    let clean = name.trim_matches('"');
                    if !clean.is_empty() && !clean.starts_with("(null)") {
                        self.paths.push(clean.to_string());
                    }
                }
            }
        } else if line.contains("type=EOE") {
            if let Some(ev) = self.flush(job_id, seq) {
                emitted = Some(ev);
            }
        }
        emitted
    }

    pub fn finish(&mut self, job_id: &str, seq: &SeqCounter) -> Option<CesEvent> {
        self.flush(job_id, seq)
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

    Some(CesEvent::new(
        job_id,
        Platform::Linux,
        event_type,
        seq.next(),
        pid,
        ppid,
        comm,
        None,
        json!({
            "source": "auditd",
            "syscall": syscall_nr,
            "exe": exe,
            "success": success,
        }),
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

#[cfg(target_os = "linux")]
fn spawn_inotify_watcher(
    job_id: Arc<RwLock<String>>,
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
            if is_idle_job(&jid) {
                continue;
            }
            for ev in events {
                let dir = wd_to_dir.get(&ev.wd).map(String::as_str).unwrap_or("");
                let name = ev
                    .name
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let full_path = format!("{dir}/{name}");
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
                    seq.next(),
                    0,
                    0,
                    "inotify",
                    None,
                    json!({"source": "inotify", "path": full_path}),
                );
                if let Ok(mut guard) = buffer.lock() {
                    guard.push(ces);
                }
            }
        }
    });
}

fn spawn_proc_and_audit_collectors(
    job_id: Arc<RwLock<String>>,
    audit_log: PathBuf,
    audit_reset: Arc<std::sync::atomic::AtomicBool>,
    seq: Arc<SeqCounter>,
    buffer: Arc<Mutex<EventBuffer>>,
) {
    #[cfg(target_os = "linux")]
    {
        let j1 = Arc::clone(&job_id);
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
                if is_idle_job(&jid) {
                    prev = cur;
                    continue;
                }
                if let Ok(mut guard) = b1.lock() {
                    for (k, info) in &cur {
                        if !prev.contains_key(k) {
                            guard.push(CesEvent::new(
                                &jid,
                                Platform::Linux,
                                EventType::ProcessCreate,
                                s1.next(),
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
                            ));
                        } else if tick % 10 == 0 {
                            guard.push(CesEvent::new(
                                &jid,
                                Platform::Linux,
                                EventType::ResourceSample,
                                s1.next(),
                                info.pid,
                                info.ppid,
                                &info.name,
                                Some(info.start_time),
                                json!({
                                    "source": "proc",
                                    "rss_pages": info.rss_pages,
                                    "open_fds": info.open_fds
                                }),
                            ));
                        }
                    }
                    for (k, old) in &prev {
                        if !cur.contains_key(k) {
                            guard.push(CesEvent::new(
                                &jid,
                                Platform::Linux,
                                EventType::ProcessExit,
                                s1.next(),
                                old.pid,
                                old.ppid,
                                &old.name,
                                Some(old.start_time),
                                json!({"source": "proc"}),
                            ));
                        }
                    }
                }
                prev = cur;
            }
        });

        spawn_inotify_watcher(Arc::clone(&job_id), Arc::clone(&seq), Arc::clone(&buffer));
    }

    // Tail auditd log (seeks to EOF whenever a new job starts to skip OS boot backlog)
    thread::spawn(move || {
        use std::sync::atomic::Ordering;
        let mut offset = fs::metadata(&audit_log).map(|m| m.len()).unwrap_or(0);
        let mut batcher = AuditBatcher::new();
        loop {
            if audit_reset.swap(false, Ordering::SeqCst) {
                offset = fs::metadata(&audit_log).map(|m| m.len()).unwrap_or(0);
                batcher = AuditBatcher::new();
            }
            if let Ok(content) = fs::read_to_string(&audit_log) {
                if (content.len() as u64) < offset {
                    offset = 0;
                }
                if (content.len() as u64) > offset {
                    let slice = &content[offset as usize..];
                    let jid = current_job_id(&job_id);
                    if !is_idle_job(&jid) {
                        for line in slice.lines() {
                            if let Some(ev) = batcher.push_line(line, &jid, &seq) {
                                if let Ok(mut guard) = buffer.lock() {
                                    guard.push(ev);
                                }
                            }
                        }
                        if let Some(ev) = batcher.finish(&jid, &seq) {
                            if let Ok(mut guard) = buffer.lock() {
                                guard.push(ev);
                            }
                        }
                    }
                    offset = content.len() as u64;
                }
            }
            thread::sleep(Duration::from_millis(150));
        }
    });
}

fn run_agent_loop<R, W>(
    mut reader: R,
    writer: Arc<Mutex<W>>,
    work_dir: PathBuf,
    job_id: Arc<RwLock<String>>,
    audit_reset: Arc<std::sync::atomic::AtomicBool>,
    seq: Arc<SeqCounter>,
    buffer: Arc<Mutex<EventBuffer>>,
) where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    use std::sync::atomic::{AtomicBool, Ordering};
    let running = Arc::new(AtomicBool::new(true));

    // Reader thread: receives host commands (sample.push / sample.exec) without blocking telemetry flush.
    let reader_handle = {
        let running = Arc::clone(&running);
        let writer = Arc::clone(&writer);
        let job_id = Arc::clone(&job_id);
        let audit_reset = Arc::clone(&audit_reset);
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
                        audit_reset.store(true, Ordering::SeqCst);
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
                            let jid = exec_job_id.clone();
                            thread::spawn(move || {
                                let started = Instant::now();
                                info!(job_id = %jid, ?exec_path, ?exec_args, "executing sample inside sandbox");
                                match Command::new(&exec_path).args(&exec_args).spawn() {
                                    Ok(mut child) => {
                                        let pid = child.id();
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
    let audit_reset = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seq = Arc::new(SeqCounter::new());
    let buffer = Arc::new(Mutex::new(EventBuffer::new(LOCAL_BUFFER_CAPACITY)));

    spawn_proc_and_audit_collectors(
        Arc::clone(&job_id),
        args.audit_log.clone(),
        Arc::clone(&audit_reset),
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
        run_agent_loop(stream, writer, args.work_dir, job_id, audit_reset, seq, buffer);
    } else {
        let dev_read = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&args.virtio_dev)
            .expect("open virtio-serial device");
        let dev_write = dev_read.try_clone().expect("clone virtio-serial handle");
        let writer = Arc::new(Mutex::new(dev_write));
        run_agent_loop(dev_read, writer, args.work_dir, job_id, audit_reset, seq, buffer);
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
    fn audit_batcher_attaches_sockaddr_ipv4_and_dmi_path() {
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
        assert_eq!(net_ev.details["dst"], "10.13.37.1:4444");

        let p1 = r#"type=SYSCALL msg=audit(1700000002.200:13): arch=c000003e syscall=257 success=yes pid=700 ppid=648 comm="evasive_sleeper" exe="/tmp/chimera_work/evasive_sleeper""#;
        let p2 = r#"type=PATH msg=audit(1700000002.200:13): item=0 name="/sys/class/dmi/id/product_name" inode=12"#;
        assert!(batcher.push_line(p1, "j_1", &seq).is_none());
        assert!(batcher.push_line(p2, "j_1", &seq).is_none());
        let dmi_ev = batcher.finish("j_1", &seq).expect("dmi event");
        assert_eq!(dmi_ev.details["path"], "/sys/class/dmi/id/product_name");
    }
}
