#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

/// Event kind tags shared with `linux-agent/src/ebpf.rs`.
pub const KIND_EXEC: u32 = 1;
pub const KIND_FORK: u32 = 2;
pub const KIND_EXIT: u32 = 3;
pub const KIND_CONNECT: u32 = 4;
pub const KIND_MPROTECT: u32 = 5;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct EbpfRawEvent {
    pub kind: u32,
    pub pid: u32,
    pub tgid: u32,
    pub comm: [u8; 16],
}

#[map(name = "CHIMERA_EVENTS")]
static CHIMERA_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[inline(always)]
fn emit(kind: u32) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = (pid_tgid & 0xFFFF_FFFF) as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    if let Some(mut entry) = CHIMERA_EVENTS.reserve::<EbpfRawEvent>(0) {
        entry.write(EbpfRawEvent {
            kind,
            pid,
            tgid,
            comm,
        });
        entry.submit(0);
    }
    Ok(0)
}

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn handle_exec(_ctx: TracePointContext) -> u32 {
    emit(KIND_EXEC).unwrap_or(0)
}

#[tracepoint(category = "sched", name = "sched_process_fork")]
pub fn handle_fork(_ctx: TracePointContext) -> u32 {
    emit(KIND_FORK).unwrap_or(0)
}

#[tracepoint(category = "sched", name = "sched_process_exit")]
pub fn handle_exit(_ctx: TracePointContext) -> u32 {
    emit(KIND_EXIT).unwrap_or(0)
}

#[tracepoint(category = "syscalls", name = "sys_enter_connect")]
pub fn handle_connect(_ctx: TracePointContext) -> u32 {
    emit(KIND_CONNECT).unwrap_or(0)
}

#[tracepoint(category = "syscalls", name = "sys_enter_mprotect")]
pub fn handle_mprotect(_ctx: TracePointContext) -> u32 {
    emit(KIND_MPROTECT).unwrap_or(0)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
