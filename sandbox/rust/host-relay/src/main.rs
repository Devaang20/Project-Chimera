use base64::Engine;
use ces_common::{
    read_frame, write_frame, CesEvent, EventType, SeqGapTracker, WireFrame, MAX_GUEST_FRAME_BYTES,
    MAX_HOST_FRAME_BYTES,
};
use clap::Parser;
use redis::Commands;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "chimera-host-relay",
    about = "CHIMERA Host Relay: bidirectional virtio-serial sample push + CES -> Redis Streams"
)]
struct Args {
    /// Analysis job ID; events with mismatched job_id are rejected.
    #[arg(long)]
    job_id: String,

    /// Redis connection URL (e.g. redis://127.0.0.1:6379/0).
    #[arg(long, default_value = "redis://127.0.0.1:6379/0")]
    redis_url: String,

    /// Path to QEMU virtio-serial Unix socket (Linux host).
    #[arg(long)]
    unix_socket: Option<PathBuf>,

    /// TCP address to connect to for QEMU virtio-serial TCP chardev (e.g. 127.0.0.1:9100).
    #[arg(long)]
    tcp_addr: Option<String>,

    /// TCP address to listen on for direct guest agent connections (e.g. 127.0.0.1:9100).
    #[arg(long)]
    tcp_listen: Option<String>,

    /// Optional sample file to push and execute over the same virtio-serial channel.
    #[arg(long)]
    push_sample: Option<PathBuf>,

    /// Seconds without any guest event/heartbeat before flagging agent_silent.
    #[arg(long, default_value_t = 15)]
    heartbeat_timeout_s: u64,

    /// Seconds to wait for the guest VM to boot and send its first agent.heartbeat before pushing sample.
    #[arg(long, default_value_t = 60)]
    boot_timeout_s: u64,

    /// Optional file path to write the final relay summary JSON.
    #[arg(long)]
    summary_out: Option<PathBuf>,

    /// Optional flag file touched once guest heartbeat arrives and sample execution starts.
    #[arg(long)]
    started_flag: Option<PathBuf>,

    /// Maximum Redis Stream length (MAXLEN ~).
    #[arg(long, default_value_t = 100_000)]
    stream_maxlen: usize,
}

#[derive(Debug, Serialize)]
pub struct RelaySummary {
    pub job_id: String,
    pub events_total: u64,
    pub events_lost: u64,
    pub rejected_frames: u64,
    pub last_seq: u64,
    pub sample_exit_code: Option<i32>,
    pub sample_signal: Option<i32>,
    pub sample_elapsed_ms: Option<u64>,
    pub evasion_indicators: Vec<String>,
    pub agent_silent: bool,
}

pub trait EventSink {
    fn publish(&mut self, stream_key: &str, event: &CesEvent) -> Result<(), String>;
}

struct RedisStreamSink {
    conn: redis::Connection,
    maxlen: usize,
}

impl EventSink for RedisStreamSink {
    fn publish(&mut self, stream_key: &str, event: &CesEvent) -> Result<(), String> {
        let payload = serde_json::to_string(event).map_err(|e| e.to_string())?;
        let ev_type = serde_json::to_string(&event.event_type)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string();
        let _: String = self
            .conn
            .xadd_maxlen(
                stream_key,
                redis::streams::StreamMaxlen::Approx(self.maxlen),
                "*",
                &[
                    ("event_id", event.event_id.as_str()),
                    ("seq", &event.seq.to_string()),
                    ("type", ev_type.as_str()),
                    ("payload", payload.as_str()),
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Push a sample over the single virtio-serial channel (SHA-256 verified) and trigger execution.
pub fn push_and_exec_sample<W: Write>(
    writer: &mut W,
    job_id: &str,
    sample_path: &Path,
) -> Result<(), String> {
    let bytes = fs::read(sample_path).map_err(|e| format!("read sample failed: {e}"))?;
    let filename = sample_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid sample filename".to_string())?
        .to_string();
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let content_b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);

    write_frame(
        writer,
        &WireFrame::SamplePush {
            job_id: job_id.to_string(),
            filename,
            sha256,
            content_b64,
        },
        MAX_HOST_FRAME_BYTES,
    )
    .map_err(|e| format!("send sample.push failed: {e}"))?;

    write_frame(
        writer,
        &WireFrame::SampleExec {
            job_id: job_id.to_string(),
            args: Vec::new(),
        },
        MAX_HOST_FRAME_BYTES,
    )
    .map_err(|e| format!("send sample.exec failed: {e}"))?;

    Ok(())
}

/// Inspect a CES event for sandbox evasion indicators (PDF Stage 5 & Section 6.4).
pub fn detect_evasion_indicator(event: &CesEvent) -> Option<&'static str> {
    let exe = event.details.get("exe").and_then(|v| v.as_str()).unwrap_or("");
    if exe == "/usr/bin/systemd-detect-virt"
        || exe.starts_with("/usr/lib/systemd/")
        || event.process_name.starts_with("systemd-")
    {
        return None;
    }

    let details_lower = event.details.to_string().to_lowercase();

    // Linux DMI / hypervisor fingerprint checks
    if details_lower.contains("/sys/class/dmi/id/")
        || details_lower.contains("/sys/devices/virtual/dmi")
        || details_lower.contains("/proc/scsi/scsi")
        || details_lower.contains("chimera_evasion")
    {
        return Some("dmi_vm_check");
    }

    // Windows VM BIOS/driver registry checks
    if details_lower.contains("hardware\\description\\system\\bios")
        || details_lower.contains("systemproductname")
        || details_lower.contains("vboxguest")
        || details_lower.contains("vmware")
        || details_lower.contains("qemu")
    {
        return Some("registry_vm_check");
    }

    // Long sleep syscalls (x86_64 nanosleep=35, clock_nanosleep=230)
    if event.event_type == EventType::Syscall {
        if let Some(sc) = event.details.get("syscall").and_then(|v| v.as_str()) {
            if sc == "35" || sc == "230" {
                return Some("long_sleep_syscall");
            }
        }
    }

    None
}

/// Core untrusted-input relay loop, decoupled from transport and Redis for unit testing.
pub fn relay_stream<R: Read, S: EventSink>(
    mut reader: R,
    sink: &mut S,
    expected_job_id: &str,
    heartbeat_timeout: Duration,
) -> RelaySummary {
    let stream_key = format!("chimera:events:{expected_job_id}");
    let mut gaps = SeqGapTracker::new();
    let mut rejected_frames = 0u64;
    let mut sample_exit_code = None;
    let mut sample_signal = None;
    let mut sample_elapsed_ms = None;
    let mut evasion_set: BTreeSet<String> = BTreeSet::new();
    let mut last_activity = Instant::now();
    let mut exited_at: Option<Instant> = None;
    let mut agent_silent = false;

    loop {
        if exited_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(1500)) {
            info!(job_id = expected_job_id, "sample exit drain complete; closing relay");
            break;
        }
        match read_frame(&mut reader, MAX_GUEST_FRAME_BYTES) {
            Ok(None) => {
                info!(job_id = expected_job_id, "virtio-serial stream closed");
                break;
            }
            Ok(Some(WireFrame::CesEvent { event })) => {
                last_activity = Instant::now();
                if event.job_id != expected_job_id {
                    warn!(
                        expected = expected_job_id,
                        actual = event.job_id,
                        "rejecting guest event with mismatched job_id"
                    );
                    rejected_frames += 1;
                    continue;
                }
                if let Some(indicator) = detect_evasion_indicator(&event) {
                    evasion_set.insert(indicator.to_string());
                }
                let newly_lost = gaps.observe(event.seq);
                if newly_lost > 0 {
                    warn!(
                        job_id = expected_job_id,
                        seq = event.seq,
                        newly_lost,
                        total_lost = gaps.lost_events(),
                        "sequence gap detected in guest CES stream"
                    );
                }
                if let Err(err) = sink.publish(&stream_key, &event) {
                    error!(job_id = expected_job_id, %err, "failed to XADD event to Redis");
                }
            }
            Ok(Some(WireFrame::AgentHeartbeat {
                job_id,
                seq_last,
                buffered_events,
                ..
            })) => {
                last_activity = Instant::now();
                if job_id == expected_job_id {
                    info!(job_id, seq_last, buffered_events, "agent heartbeat received");
                }
            }
            Ok(Some(WireFrame::SampleExited {
                job_id,
                exit_code,
                signal,
                elapsed_ms,
                ..
            })) => {
                last_activity = Instant::now();
                if job_id == expected_job_id {
                    info!(job_id, ?exit_code, ?signal, elapsed_ms, "sample exited");
                    sample_exit_code = exit_code;
                    sample_signal = signal;
                    sample_elapsed_ms = Some(elapsed_ms);
                    exited_at = Some(Instant::now());
                }
            }
            Ok(Some(_)) => {
                warn!(
                    job_id = expected_job_id,
                    "ignoring host-only frame received from guest"
                );
                rejected_frames += 1;
            }
            Err(ces_common::CesError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if exited_at.is_some_and(|t| t.elapsed() >= Duration::from_millis(1500)) {
                    info!(job_id = expected_job_id, "sample exit drain complete; closing relay");
                    break;
                }
                if last_activity.elapsed() >= heartbeat_timeout {
                    warn!(
                        job_id = expected_job_id,
                        "guest agent silent beyond heartbeat timeout"
                    );
                    agent_silent = true;
                    break;
                }
            }
            Err(ces_common::CesError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
                ) =>
            {
                info!(job_id = expected_job_id, "virtio-serial peer disconnected cleanly");
                break;
            }
            Err(err) => {
                warn!(job_id = expected_job_id, %err, "rejected malformed/oversized guest frame");
                rejected_frames += 1;
                break;
            }
        }
    }

    RelaySummary {
        job_id: expected_job_id.to_string(),
        events_total: gaps.total_events(),
        events_lost: gaps.lost_events(),
        rejected_frames,
        last_seq: gaps.last_seq(),
        sample_exit_code,
        sample_signal,
        sample_elapsed_ms,
        evasion_indicators: evasion_set.into_iter().collect(),
        agent_silent,
    }
}

fn wait_for_guest_ready<R: Read>(reader: &mut R, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match read_frame(reader, MAX_GUEST_FRAME_BYTES) {
            Ok(Some(WireFrame::AgentHeartbeat { .. })) => return Ok(()),
            Ok(Some(_)) => continue,
            Ok(None) => return Err("virtio-serial closed while waiting for guest heartbeat".into()),
            Err(ces_common::CesError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(err) => return Err(format!("error waiting for guest heartbeat: {err}")),
        }
    }
    Err("timed out waiting for guest agent.heartbeat".into())
}

fn run_on_stream<S: Read + Write, E: EventSink>(
    mut stream: S,
    sink: &mut E,
    args: &Args,
) -> RelaySummary {
    if let Some(ref sample) = args.push_sample {
        info!(job_id = %args.job_id, boot_timeout_s = args.boot_timeout_s, "waiting for guest agent heartbeat...");
        if let Err(err) = wait_for_guest_ready(&mut stream, Duration::from_secs(args.boot_timeout_s))
        {
            warn!(job_id = %args.job_id, %err, "guest did not become ready before channel closed");
            return RelaySummary {
                job_id: args.job_id.clone(),
                events_total: 0,
                events_lost: 0,
                rejected_frames: 0,
                last_seq: 0,
                sample_exit_code: None,
                sample_signal: None,
                sample_elapsed_ms: None,
                evasion_indicators: Vec::new(),
                agent_silent: true,
            };
        }
        push_and_exec_sample(&mut stream, &args.job_id, sample)
            .expect("push and execute sample over virtio-serial");
        if let Some(ref flag) = args.started_flag {
            let _ = fs::write(flag, b"started\n");
        }
        info!(job_id = %args.job_id, ?sample, "pushed and executed sample over virtio-serial");
    }
    relay_stream(
        stream,
        sink,
        &args.job_id,
        Duration::from_secs(args.heartbeat_timeout_s),
    )
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let client = redis::Client::open(args.redis_url.as_str()).expect("valid Redis URL");
    let conn = client.get_connection().expect("connect to Redis");
    let mut sink = RedisStreamSink {
        conn,
        maxlen: args.stream_maxlen,
    };

    let summary = if let Some(ref listen_addr) = args.tcp_listen {
        let listener = TcpListener::bind(listen_addr).expect("bind TCP listener for host-relay");
        info!(%listen_addr, job_id = %args.job_id, "host-relay listening for agent connection");
        let (stream, peer) = listener.accept().expect("accept guest agent connection");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        info!(%peer, job_id = %args.job_id, "guest agent connected");
        run_on_stream(stream, &mut sink, &args)
    } else if let Some(ref addr) = args.tcp_addr {
        let stream = TcpStream::connect(addr).expect("connect to TCP virtio relay");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        run_on_stream(stream, &mut sink, &args)
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixStream;
            let sock = args
                .unix_socket
                .as_ref()
                .expect("one of --unix-socket, --tcp-addr, or --tcp-listen must be provided");
            let stream = UnixStream::connect(sock).expect("connect to virtio-serial Unix socket");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            run_on_stream(stream, &mut sink, &args)
        }
        #[cfg(not(unix))]
        {
            panic!("On Windows, pass --tcp-listen or --tcp-addr (Unix sockets are used with KVM/libvirt on Linux)");
        }
    };

    let json = serde_json::to_string_pretty(&summary).expect("serialize summary");
    if let Some(out) = args.summary_out {
        fs::write(out, &json).expect("write relay summary");
    } else {
        println!("{json}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ces_common::Platform;
    use serde_json::json;
    use std::io::Cursor;

    struct VecSink(Vec<(String, CesEvent)>);
    impl EventSink for VecSink {
        fn publish(&mut self, stream_key: &str, event: &CesEvent) -> Result<(), String> {
            self.0.push((stream_key.to_string(), event.clone()));
            Ok(())
        }
    }

    #[test]
    fn relays_valid_events_tracks_gaps_evasion_and_rejects_mismatched_job() {
        let mut buf = Vec::new();
        let e1 = CesEvent::new(
            "j_42",
            Platform::Linux,
            EventType::ProcessCreate,
            1,
            100,
            1,
            "evasive_sleeper",
            Some(10),
            json!({"path": "/sys/class/dmi/id/product_name"}),
        );
        let e_wrong = CesEvent::new(
            "j_other",
            Platform::Linux,
            EventType::FileWrite,
            2,
            100,
            1,
            "dropper",
            Some(10),
            json!({}),
        );
        let e4 = CesEvent::new(
            "j_42",
            Platform::Linux,
            EventType::NetConnect,
            4,
            100,
            1,
            "dropper",
            Some(10),
            json!({"dst": "10.13.37.1:4444"}),
        );

        write_frame(&mut buf, &WireFrame::CesEvent { event: e1 }, MAX_GUEST_FRAME_BYTES).unwrap();
        write_frame(&mut buf, &WireFrame::CesEvent { event: e_wrong }, MAX_GUEST_FRAME_BYTES).unwrap();
        write_frame(&mut buf, &WireFrame::CesEvent { event: e4 }, MAX_GUEST_FRAME_BYTES).unwrap();
        write_frame(
            &mut buf,
            &WireFrame::SampleExited {
                job_id: "j_42".into(),
                pid: 100,
                exit_code: Some(0),
                signal: None,
                elapsed_ms: 12000,
            },
            MAX_GUEST_FRAME_BYTES,
        )
        .unwrap();

        let mut sink = VecSink(Vec::new());
        let summary = relay_stream(Cursor::new(buf), &mut sink, "j_42", Duration::from_secs(10));

        assert_eq!(sink.0.len(), 2);
        assert_eq!(sink.0[0].0, "chimera:events:j_42");
        assert_eq!(summary.events_total, 2);
        assert_eq!(summary.events_lost, 2); // seq 2 and 3 missed
        assert_eq!(summary.rejected_frames, 1);
        assert_eq!(summary.sample_exit_code, Some(0));
        assert_eq!(summary.evasion_indicators, vec!["dmi_vm_check".to_string()]);
        assert!(!summary.agent_silent);
    }

    #[test]
    fn push_and_exec_sample_emits_verified_frames() {
        let tmp = std::env::temp_dir().join("chimera_test_sample.bin");
        fs::write(&tmp, b"hello-chimera").unwrap();

        let mut wire = Vec::new();
        push_and_exec_sample(&mut wire, "j_push", &tmp).unwrap();
        let _ = fs::remove_file(&tmp);

        let mut cursor = Cursor::new(wire);
        let f1 = read_frame(&mut cursor, MAX_HOST_FRAME_BYTES).unwrap().unwrap();
        let f2 = read_frame(&mut cursor, MAX_HOST_FRAME_BYTES).unwrap().unwrap();
        assert!(matches!(f1, WireFrame::SamplePush { ref job_id, .. } if job_id == "j_push"));
        assert!(matches!(f2, WireFrame::SampleExec { ref job_id, .. } if job_id == "j_push"));
    }
}
