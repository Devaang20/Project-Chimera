#![allow(dead_code)]
//! Aya eBPF userspace loader for CHIMERA `linux-agent`.
//!
//! Attaches tracepoints (`sched_process_exec/fork/exit`, `sys_enter_connect`,
//! `sys_enter_mprotect`) and converts `CHIMERA_EVENTS` ring-buffer records into
//! canonical CES JSON events.

use ces_common::{CesEvent, EventType, Platform, SeqCounter};
use serde_json::json;

pub const KIND_EXEC: u32 = 1;
pub const KIND_FORK: u32 = 2;
pub const KIND_EXIT: u32 = 3;
pub const KIND_CONNECT: u32 = 4;
pub const KIND_MPROTECT: u32 = 5;

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct EbpfRawEvent {
    pub kind: u32,
    pub pid: u32,
    pub tgid: u32,
    pub comm: [u8; 16],
}

/// Normalize a raw eBPF ring-buffer event into a canonical CES event.
pub fn normalize_ebpf_event(
    raw: &EbpfRawEvent,
    job_id: &str,
    seq: &SeqCounter,
) -> Option<CesEvent> {
    let event_type = match raw.kind {
        KIND_EXEC | KIND_FORK => EventType::ProcessCreate,
        KIND_EXIT => EventType::ProcessExit,
        KIND_CONNECT => EventType::NetConnect,
        KIND_MPROTECT => EventType::MemoryProtect,
        _ => return None,
    };
    let nul = raw.comm.iter().position(|&b| b == 0).unwrap_or(raw.comm.len());
    let comm = String::from_utf8_lossy(&raw.comm[..nul]).to_string();

    Some(CesEvent::new(
        job_id,
        Platform::Linux,
        event_type,
        seq.next(),
        raw.tgid,
        0,
        comm,
        None,
        json!({
            "source": "ebpf_aya",
            "tid": raw.pid,
            "kind": raw.kind,
        }),
    ))
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub fn spawn_ebpf_collector(
    ebpf_obj_path: std::path::PathBuf,
    job_id: String,
    seq: std::sync::Arc<SeqCounter>,
    buffer: std::sync::Arc<std::sync::Mutex<crate::EventBuffer>>,
) {
    use aya::{maps::RingBuf, programs::TracePoint, Ebpf};
    use std::time::Duration;
    use tracing::{info, warn};

    std::thread::spawn(move || {
        let Ok(mut bpf) = Ebpf::load_file(&ebpf_obj_path) else {
            warn!(?ebpf_obj_path, "eBPF object not found; falling back to auditd + /proc + inotify");
            return;
        };

        let hooks = [
            ("handle_exec", "sched", "sched_process_exec"),
            ("handle_fork", "sched", "sched_process_fork"),
            ("handle_exit", "sched", "sched_process_exit"),
            ("handle_connect", "syscalls", "sys_enter_connect"),
            ("handle_mprotect", "syscalls", "sys_enter_mprotect"),
        ];

        for (fn_name, cat, tp) in hooks {
            if let Some(prog) = bpf.program_mut(fn_name) {
                if let Ok(tp_prog) = <&mut TracePoint>::try_from(prog) {
                    if tp_prog.load().is_ok() && tp_prog.attach(cat, tp).is_ok() {
                        info!(fn_name, cat, tp, "attached Aya eBPF tracepoint");
                    }
                }
            }
        }

        let Some(map) = bpf.map_mut("CHIMERA_EVENTS") else {
            warn!("CHIMERA_EVENTS ringbuf missing in eBPF object");
            return;
        };
        let Ok(mut ring) = RingBuf::try_from(map) else {
            warn!("failed to open CHIMERA_EVENTS RingBuf");
            return;
        };

        loop {
            while let Some(item) = ring.next() {
                if item.len() >= std::mem::size_of::<EbpfRawEvent>() {
                    let raw = unsafe { std::ptr::read_unaligned(item.as_ptr() as *const EbpfRawEvent) };
                    if let Some(ev) = normalize_ebpf_event(&raw, &job_id, &seq) {
                        if let Ok(mut guard) = buffer.lock() {
                            guard.push(ev);
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_ebpf_raw_events_to_ces() {
        let seq = SeqCounter::new();
        let mut comm = [0u8; 16];
        comm[..7].copy_from_slice(b"dropper");
        let raw = EbpfRawEvent {
            kind: KIND_CONNECT,
            pid: 4312,
            tgid: 4312,
            comm,
        };
        let ev = normalize_ebpf_event(&raw, "j_ebpf", &seq).expect("valid event");
        assert_eq!(ev.event_type, EventType::NetConnect);
        assert_eq!(ev.process_name, "dropper");
        assert_eq!(ev.pid, 4312);
        ev.validate().unwrap();
    }
}
