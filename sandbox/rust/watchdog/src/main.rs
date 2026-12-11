use chrono::{DateTime, Utc};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Polling cadence specified in CHIMERA architecture (~250 ms).
const POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Parser, Debug)]
#[command(
    name = "chimera-watchdog",
    about = "CHIMERA Host Safety Watchdog: polls cgroup/NIC stats every 250ms and calls virsh destroy on limit breach"
)]
struct Args {
    /// Libvirt domain name (e.g. chimera-j_123).
    #[arg(long)]
    domain: String,

    /// Analysis job ID.
    #[arg(long)]
    job_id: String,

    /// Path to VM cgroup v2 directory (e.g. /sys/fs/cgroup/machine.slice/machine-qemu...scope).
    #[arg(long)]
    cgroup_dir: PathBuf,

    /// Optional QEMU host PID; when provided, exit detection checks /proc/<pid> instead of cgroup_dir.
    #[arg(long)]
    qemu_pid: Option<u32>,

    /// Host tap interface name for packet-rate monitoring (e.g. vnet0).
    #[arg(long)]
    tap_iface: Option<String>,

    /// Maximum wall-clock seconds (initial effective limit).
    #[arg(long, default_value_t = 300)]
    max_wall_clock_s: u64,

    /// Hard admin ceiling on wall-clock seconds (never exceeded even via deadline_file).
    #[arg(long)]
    admin_max_wall_clock_s: Option<u64>,

    /// Optional control file containing updated wall-clock seconds written by VMController.extend().
    #[arg(long)]
    deadline_file: Option<PathBuf>,

    /// Maximum cumulative CPU usage in microseconds.
    #[arg(long, default_value_t = 240_000_000)]
    max_cpu_usec: u64,

    /// Maximum memory in bytes (default 4 GiB).
    #[arg(long, default_value_t = 4 * 1024 * 1024 * 1024)]
    max_memory_bytes: u64,

    /// Maximum cumulative disk write bytes (default 2 GiB).
    #[arg(long, default_value_t = 2 * 1024 * 1024 * 1024)]
    max_disk_write_bytes: u64,

    /// Maximum packet rate (packets per second) on the isolated bridge.
    #[arg(long, default_value_t = 5000)]
    max_packets_per_sec: u64,

    /// Output path for the watchdog report JSON.
    #[arg(long)]
    report_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyLimits {
    pub max_wall_clock_s: u64,
    pub max_cpu_usec: u64,
    pub max_memory_bytes: u64,
    pub max_disk_write_bytes: u64,
    pub max_packets_per_sec: u64,
}

#[derive(Debug, Clone, Default)]
pub struct CgroupSample {
    pub elapsed_s: u64,
    pub cpu_usec: u64,
    pub memory_bytes: u64,
    pub disk_write_bytes: u64,
    pub packets_per_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitBreach {
    WallClock,
    CpuQuota,
    MemoryBytes,
    DiskWriteBytes,
    PacketRate,
}

#[derive(Debug, Serialize)]
pub struct WatchdogReport {
    pub job_id: String,
    pub domain: String,
    pub termination_reason: String,
    pub breach: Option<LimitBreach>,
    pub detail: String,
    pub triggered_at: DateTime<Utc>,
    pub peak_memory_bytes: u64,
    pub total_cpu_usec: u64,
    pub total_disk_write_bytes: u64,
    pub peak_packets_per_sec: u64,
}

pub fn check_limits(sample: &CgroupSample, limits: &SafetyLimits) -> Option<(LimitBreach, String)> {
    if sample.elapsed_s >= limits.max_wall_clock_s {
        return Some((
            LimitBreach::WallClock,
            format!("wall clock {}s >= limit {}s", sample.elapsed_s, limits.max_wall_clock_s),
        ));
    }
    if sample.cpu_usec > limits.max_cpu_usec {
        return Some((
            LimitBreach::CpuQuota,
            format!("cpu_usec {} > limit {}", sample.cpu_usec, limits.max_cpu_usec),
        ));
    }
    if sample.memory_bytes > limits.max_memory_bytes {
        return Some((
            LimitBreach::MemoryBytes,
            format!("memory {}B > limit {}B", sample.memory_bytes, limits.max_memory_bytes),
        ));
    }
    if sample.disk_write_bytes > limits.max_disk_write_bytes {
        return Some((
            LimitBreach::DiskWriteBytes,
            format!(
                "disk_write {}B > limit {}B",
                sample.disk_write_bytes, limits.max_disk_write_bytes
            ),
        ));
    }
    if sample.packets_per_sec > limits.max_packets_per_sec {
        return Some((
            LimitBreach::PacketRate,
            format!(
                "packet_rate {} pps > limit {} pps",
                sample.packets_per_sec, limits.max_packets_per_sec
            ),
        ));
    }
    None
}

/// Parse cgroup v2 `cpu.stat` (`usage_usec <N>`).
pub fn parse_cpu_stat(content: &str) -> u64 {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("usage_usec ") {
            if let Ok(val) = rest.trim().parse::<u64>() {
                return val;
            }
        }
    }
    0
}

/// Parse cgroup v2 `io.stat` summing all `wbytes=<N>` fields.
pub fn parse_io_write_bytes(content: &str) -> u64 {
    let mut total = 0u64;
    for line in content.lines() {
        for token in line.split_whitespace() {
            if let Some(val) = token.strip_prefix("wbytes=") {
                if let Ok(n) = val.parse::<u64>() {
                    total = total.saturating_add(n);
                }
            }
        }
    }
    total
}

fn read_u64_file(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_nic_packets(tap_iface: &str) -> u64 {
    let base = Path::new("/sys/class/net").join(tap_iface).join("statistics");
    read_u64_file(&base.join("tx_packets")) + read_u64_file(&base.join("rx_packets"))
}

/// Immediately destroy the libvirt domain — does NOT ask the backend first.
fn virsh_destroy(domain: &str) {
    warn!(domain, "SAFETY LIMIT BREACHED: executing virsh destroy immediately");
    match Command::new("virsh").args(["destroy", domain]).status() {
        Ok(status) if status.success() => info!(domain, "virsh destroy succeeded"),
        Ok(status) => error!(domain, code = ?status.code(), "virsh destroy exited non-zero"),
        Err(err) => error!(domain, %err, "failed to invoke virsh destroy"),
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let admin_max_wall_s = args.admin_max_wall_clock_s.unwrap_or(args.max_wall_clock_s);
    let mut limits = SafetyLimits {
        max_wall_clock_s: args.max_wall_clock_s.min(admin_max_wall_s),
        max_cpu_usec: args.max_cpu_usec,
        max_memory_bytes: args.max_memory_bytes,
        max_disk_write_bytes: args.max_disk_write_bytes,
        max_packets_per_sec: args.max_packets_per_sec,
    };

    let start = Instant::now();
    let mut last_packets = args
        .tap_iface
        .as_deref()
        .map(read_nic_packets)
        .unwrap_or(0);
    let mut last_tick = Instant::now();

    let mut peak_mem = 0u64;
    let mut peak_pps = 0u64;
    let mut last_cpu = 0u64;
    let mut last_disk = 0u64;

    info!(job_id = %args.job_id, domain = %args.domain, "watchdog armed (250ms poll)");

    let (termination_reason, breach, detail) = loop {
        thread::sleep(POLL_INTERVAL);

        if let Some(ref df) = args.deadline_file {
            if let Ok(raw) = fs::read_to_string(df) {
                if let Ok(new_wall_s) = raw.trim().parse::<u64>() {
                    let clamped = new_wall_s.min(admin_max_wall_s);
                    if clamped != limits.max_wall_clock_s && clamped > 0 {
                        info!(
                            domain = %args.domain,
                            old_s = limits.max_wall_clock_s,
                            new_s = clamped,
                            "updated effective wall-clock limit from deadline file"
                        );
                        limits.max_wall_clock_s = clamped;
                    }
                }
            }
        }

        if let Some(qpid) = args.qemu_pid {
            if !Path::new(&format!("/proc/{qpid}")).exists() {
                info!(domain = %args.domain, qemu_pid = qpid, "QEMU process exited; run ended normally");
                break ("NORMAL_EXIT".to_string(), None, "VM exited before limit breach".to_string());
            }
        } else if !args.cgroup_dir.exists() {
            info!(domain = %args.domain, "VM cgroup disappeared; run ended normally");
            break ("NORMAL_EXIT".to_string(), None, "VM exited before limit breach".to_string());
        }

        let cpu_usec = fs::read_to_string(args.cgroup_dir.join("cpu.stat"))
            .map(|c| parse_cpu_stat(&c))
            .unwrap_or(0);
        let memory_bytes = read_u64_file(&args.cgroup_dir.join("memory.current"));
        let disk_write_bytes = fs::read_to_string(args.cgroup_dir.join("io.stat"))
            .map(|c| parse_io_write_bytes(&c))
            .unwrap_or(0);

        let now = Instant::now();
        let dt_ms = now.duration_since(last_tick).as_millis().max(1) as u64;
        let packets_per_sec = if let Some(ref iface) = args.tap_iface {
            let cur = read_nic_packets(iface);
            let delta = cur.saturating_sub(last_packets);
            last_packets = cur;
            (delta * 1000) / dt_ms
        } else {
            0
        };
        last_tick = now;

        peak_mem = peak_mem.max(memory_bytes);
        peak_pps = peak_pps.max(packets_per_sec);
        last_cpu = cpu_usec;
        last_disk = disk_write_bytes;

        let sample = CgroupSample {
            elapsed_s: start.elapsed().as_secs(),
            cpu_usec,
            memory_bytes,
            disk_write_bytes,
            packets_per_sec,
        };

        if let Some((b, msg)) = check_limits(&sample, &limits) {
            virsh_destroy(&args.domain);
            break ("SAFETY_STOP".to_string(), Some(b), msg);
        }
    };

    let report = WatchdogReport {
        job_id: args.job_id,
        domain: args.domain,
        termination_reason,
        breach,
        detail,
        triggered_at: Utc::now(),
        peak_memory_bytes: peak_mem,
        total_cpu_usec: last_cpu,
        total_disk_write_bytes: last_disk,
        peak_packets_per_sec: peak_pps,
    };

    let json = serde_json::to_string_pretty(&report).expect("serialize watchdog report");
    if let Some(path) = args.report_out {
        fs::write(path, &json).expect("write watchdog report");
    } else {
        println!("{json}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgroup_v2_cpu_and_io_stats() {
        let cpu = "usage_usec 4512000\nuser_usec 3000000\nsystem_usec 1512000\n";
        assert_eq!(parse_cpu_stat(cpu), 4_512_000);

        let io = "8:0 rbytes=1024 wbytes=4096 rios=1 wios=2\n259:0 rbytes=0 wbytes=1000\n";
        assert_eq!(parse_io_write_bytes(io), 5096);
    }

    #[test]
    fn detects_each_safety_limit_breach() {
        let limits = SafetyLimits {
            max_wall_clock_s: 120,
            max_cpu_usec: 100_000,
            max_memory_bytes: 1024,
            max_disk_write_bytes: 2048,
            max_packets_per_sec: 500,
        };
        let ok = CgroupSample {
            elapsed_s: 10,
            cpu_usec: 50_000,
            memory_bytes: 512,
            disk_write_bytes: 1024,
            packets_per_sec: 100,
        };
        assert!(check_limits(&ok, &limits).is_none());

        let mut mem_breach = ok.clone();
        mem_breach.memory_bytes = 2048;
        assert_eq!(check_limits(&mem_breach, &limits).unwrap().0, LimitBreach::MemoryBytes);

        let mut pps_breach = ok.clone();
        pps_breach.packets_per_sec = 600;
        assert_eq!(check_limits(&pps_breach, &limits).unwrap().0, LimitBreach::PacketRate);
    }
}
