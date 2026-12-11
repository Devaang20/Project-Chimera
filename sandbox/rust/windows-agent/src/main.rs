use base64::Engine;
use ces_common::{
    read_frame, write_frame, CesEvent, EventType, Platform, SeqCounter, WireFrame,
    MAX_GUEST_FRAME_BYTES, MAX_HOST_FRAME_BYTES,
};
use chrono::Utc;
use clap::Parser;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(
    name = "chimera-windows-agent",
    about = "CHIMERA Windows Guest Agent: ETW (ferrisetw) + virtio/TCP sample runner -> CES JSON"
)]
struct Args {
    /// Analysis job ID.
    #[arg(long)]
    job_id: String,

    /// TCP endpoint for host-relay (or virtio-serial bridge on KVM Windows VM).
    #[arg(long, default_value = "127.0.0.1:9100")]
    tcp_addr: String,

    /// Trace session name.
    #[arg(long, default_value = "ChimeraEtwSession")]
    session_name: String,

    /// Working directory inside the Windows sandbox VM for pushed samples.
    #[arg(long, default_value = r"C:\Chimera\work")]
    work_dir: PathBuf,

    /// Enable host-driven sample.push / sample.exec commands over the relay channel (inside VM).
    #[arg(long, default_value_t = false)]
    enable_exec: bool,

    /// Optional duration in seconds before cleanly stopping the ETW trace session.
    #[arg(long)]
    duration_secs: Option<u64>,
}

/// Verify SHA-256 and write a pushed sample into the isolated guest work directory.
pub fn write_verified_sample(
    work_dir: &Path,
    filename: &str,
    expected_sha256: &str,
    content_b64: &str,
) -> Result<PathBuf, String> {
    if filename.is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.contains("..")
    {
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
    Ok(target)
}

/// Normalize a Windows manifest ETW event into the canonical CHIMERA Common Event Schema (CES).
pub fn normalize_etw_event(
    job_id: &str,
    seq: &SeqCounter,
    provider: &str,
    event_id: u16,
    pid: u32,
    ppid: u32,
    process_name: &str,
    details: serde_json::Value,
) -> Option<CesEvent> {
    let event_type = match (provider, event_id) {
        ("Microsoft-Windows-Kernel-Process", 1) => EventType::ProcessCreate,
        ("Microsoft-Windows-Kernel-Process", 2) => EventType::ProcessExit,
        ("Microsoft-Windows-Kernel-Process", 5) => EventType::ModuleLoad,
        ("Microsoft-Windows-Kernel-File", 10 | 12) => EventType::FileCreate,
        ("Microsoft-Windows-Kernel-File", 16) => EventType::FileWrite,
        ("Microsoft-Windows-Kernel-File", 11 | 26) => EventType::FileDelete,
        ("Microsoft-Windows-Kernel-File", 19 | 27) => EventType::FileRename,
        ("Microsoft-Windows-Kernel-Registry", 1 | 5) => EventType::RegistrySet,
        ("Microsoft-Windows-Kernel-Registry", 3 | 6) => EventType::RegistryDelete,
        ("Microsoft-Windows-Kernel-Network", 12 | 15) => EventType::NetConnect,
        ("Microsoft-Windows-Kernel-Network", 10) => EventType::NetListen,
        ("Microsoft-Windows-DNS-Client", 3006 | 3008 | 3010 | 3020) => EventType::NetDns,
        _ => return None,
    };

    Some(CesEvent::new(
        job_id,
        Platform::Windows,
        event_type,
        seq.next(),
        pid,
        ppid,
        process_name,
        None,
        details,
    ))
}

#[cfg(target_os = "windows")]
fn run_etw_session(args: Args) {
    use ferrisetw::parser::Parser as EtwParser;
    use ferrisetw::provider::Provider;
    use ferrisetw::schema_locator::SchemaLocator;
    use ferrisetw::trace::{TraceTrait, UserTrace};

    let stream = TcpStream::connect(&args.tcp_addr).expect("connect to host-relay");
    let reader_stream = stream.try_clone().expect("clone TCP stream for host commands");
    let _ = reader_stream.set_read_timeout(Some(Duration::from_millis(250)));

    let writer = Arc::new(Mutex::new(stream));
    let seq = Arc::new(SeqCounter::new());
    let running = Arc::new(AtomicBool::new(true));

    // Periodic heartbeat thread so host-relay detects agent silence vs live health
    {
        let hb_writer = Arc::clone(&writer);
        let hb_seq = Arc::clone(&seq);
        let hb_running = Arc::clone(&running);
        let hb_job = args.job_id.clone();
        std::thread::spawn(move || {
            while hb_running.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(2));
                if !hb_running.load(Ordering::Relaxed) {
                    break;
                }
                if let Ok(mut w) = hb_writer.lock() {
                    let _ = write_frame(
                        &mut *w,
                        &WireFrame::AgentHeartbeat {
                            job_id: hb_job.clone(),
                            seq_last: hb_seq.current(),
                            ts: Utc::now(),
                            buffered_events: 0,
                        },
                        MAX_GUEST_FRAME_BYTES,
                    );
                }
            }
        });
    }

    // Optional host command receiver (sample.push / sample.exec inside Windows VM)
    if args.enable_exec {
        let cmd_writer = Arc::clone(&writer);
        let cmd_running = Arc::clone(&running);
        let cmd_job = args.job_id.clone();
        let work_dir = args.work_dir.clone();
        std::thread::spawn(move || {
            let mut r = reader_stream;
            let mut sample_path: Option<PathBuf> = None;
            while cmd_running.load(Ordering::Relaxed) {
                match read_frame(&mut r, MAX_HOST_FRAME_BYTES) {
                    Ok(Some(WireFrame::SamplePush {
                        filename,
                        sha256,
                        content_b64,
                        ..
                    })) => match write_verified_sample(&work_dir, &filename, &sha256, &content_b64)
                    {
                        Ok(path) => {
                            info!(?path, "sample received and verified");
                            sample_path = Some(path);
                        }
                        Err(err) => error!(%err, "failed to store pushed sample"),
                    },
                    Ok(Some(WireFrame::SampleExec { args: exec_args, .. })) => {
                        if let Some(ref path) = sample_path {
                            let started = Instant::now();
                            match Command::new(path).args(&exec_args).spawn() {
                                Ok(mut child) => {
                                    let pid = child.id();
                                    if let Ok(status) = child.wait() {
                                        if let Ok(mut w) = cmd_writer.lock() {
                                            let _ = write_frame(
                                                &mut *w,
                                                &WireFrame::SampleExited {
                                                    job_id: cmd_job.clone(),
                                                    pid,
                                                    exit_code: status.code(),
                                                    signal: None,
                                                    elapsed_ms: started.elapsed().as_millis()
                                                        as u64,
                                                },
                                                MAX_GUEST_FRAME_BYTES,
                                            );
                                        }
                                    }
                                }
                                Err(err) => error!(%err, "failed to spawn Windows sample"),
                            }
                        }
                    }
                    Ok(None) => break,
                    Ok(Some(_)) => {}
                    Err(_) => {}
                }
            }
        });
    }

    // Kernel-Process, Kernel-File, Kernel-Registry, Kernel-Network, DNS-Client GUIDs
    let providers = [
        ("Microsoft-Windows-Kernel-Process", "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"),
        ("Microsoft-Windows-Kernel-File", "edd08927-9cc4-4e65-b970-c2560fb5c289"),
        ("Microsoft-Windows-Kernel-Registry", "70eb4f03-c1de-4f73-a051-33d13d5413bd"),
        ("Microsoft-Windows-Kernel-Network", "7dd42a49-5329-4832-8dfd-43d979153a88"),
        ("Microsoft-Windows-DNS-Client", "1c95126e-7eea-49a9-a3fe-a378b03ddb4d"),
    ];

    let mut trace_builder = UserTrace::new().named(args.session_name.clone());

    for (prov_name, guid) in providers {
        let job_id = args.job_id.clone();
        let seq_ref = Arc::clone(&seq);
        let writer_ref = Arc::clone(&writer);
        let provider_label = prov_name.to_string();

        let provider = Provider::by_guid(guid)
            .add_callback(move |record, schema_locator: &SchemaLocator| {
                let pid = record.process_id();
                let ev_id = record.event_id();
                let mut ppid = 0u32;
                let mut proc_name = String::new();
                let mut details = serde_json::Map::new();
                details.insert("provider".into(), json!(provider_label));
                details.insert("event_id".into(), json!(ev_id));

                if let Ok(schema) = schema_locator.event_schema(record) {
                    let parser = EtwParser::create(record, &schema);
                    if let Ok(parent) = parser.try_parse::<u32>("ParentProcessID") {
                        ppid = parent;
                    }
                    if let Ok(name) = parser.try_parse::<String>("ImageName") {
                        proc_name = name
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or("")
                            .to_string();
                        details.insert("exe".into(), json!(name));
                    }
                    if let Ok(file) = parser.try_parse::<String>("FileName") {
                        details.insert("path".into(), json!(file));
                    }
                    if let Ok(key) = parser.try_parse::<String>("RelativeName") {
                        details.insert("key".into(), json!(key));
                    }
                    if let Ok(query) = parser.try_parse::<String>("QueryName") {
                        details.insert("domain".into(), json!(query));
                    }
                }

                if let Some(ev) = normalize_etw_event(
                    &job_id,
                    &seq_ref,
                    &provider_label,
                    ev_id,
                    pid,
                    ppid,
                    &proc_name,
                    serde_json::Value::Object(details),
                ) {
                    if let Ok(mut w) = writer_ref.lock() {
                        if let Err(err) = write_frame(
                            &mut *w,
                            &WireFrame::CesEvent { event: ev },
                            MAX_GUEST_FRAME_BYTES,
                        ) {
                            warn!(%err, "failed to write ETW CES frame to host-relay");
                        }
                    }
                }
            })
            .build();
        trace_builder = trace_builder.enable(provider);
    }

    println!(
        "[windows-agent] starting ETW session '{}' for job '{}' -> {}",
        args.session_name, args.job_id, args.tcp_addr
    );
    info!(session = %args.session_name, job_id = %args.job_id, "starting Windows ETW trace session");

    let (trace, handle) = trace_builder
        .start()
        .expect("start ETW trace (run PowerShell as Administrator)");

    let proc_thread = std::thread::spawn(move || {
        let _ = UserTrace::process_from_handle(handle);
    });

    if let Some(secs) = args.duration_secs {
        println!("[windows-agent] capturing live ETW events for {secs}s...");
        std::thread::sleep(Duration::from_secs(secs));
        running.store(false, Ordering::Relaxed);
        let _ = trace.stop();
        let _ = proc_thread.join();
        println!(
            "[windows-agent] stopped cleanly; emitted {} CES events",
            seq.current()
        );
    } else {
        println!("[windows-agent] capturing live ETW events (press Ctrl+C to stop)...");
        let _ = proc_thread.join();
        running.store(false, Ordering::Relaxed);
        let _ = trace.stop();
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    #[cfg(target_os = "windows")]
    run_etw_session(args);

    #[cfg(not(target_os = "windows"))]
    {
        let _ = args;
        eprintln!("chimera-windows-agent requires Windows (ETW).");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_windows_etw_providers_to_ces() {
        let seq = SeqCounter::new();
        let proc_ev = normalize_etw_event(
            "j_win",
            &seq,
            "Microsoft-Windows-Kernel-Process",
            1,
            2048,
            1024,
            "dropper.exe",
            json!({"exe": "C:\\Users\\analyst\\AppData\\Local\\Temp\\dropper.exe"}),
        )
        .expect("process.create");
        assert_eq!(proc_ev.platform, Platform::Windows);
        assert_eq!(proc_ev.event_type, EventType::ProcessCreate);
        proc_ev.validate().unwrap();

        let reg_ev = normalize_etw_event(
            "j_win",
            &seq,
            "Microsoft-Windows-Kernel-Registry",
            1,
            2048,
            1024,
            "dropper.exe",
            json!({"key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"}),
        )
        .expect("registry.set");
        assert_eq!(reg_ev.event_type, EventType::RegistrySet);
        assert_eq!(reg_ev.seq, 2);
        reg_ev.validate().unwrap();
    }

    #[test]
    fn verifies_pushed_sample_sha256_and_blocks_traversal() {
        let payload = b"MZ-test-pe";
        let sha = hex::encode(Sha256::digest(payload));
        let b64 = base64::engine::general_purpose::STANDARD.encode(payload);
        let dir = std::env::temp_dir().join("chimera_win_agent_test");

        let ok = write_verified_sample(&dir, "sample.exe", &sha, &b64).expect("valid sample");
        assert_eq!(fs::read(&ok).unwrap(), payload);
        let _ = fs::remove_dir_all(&dir);

        assert!(write_verified_sample(&dir, "..\\evil.exe", &sha, &b64).is_err());
        assert!(write_verified_sample(&dir, "sample.exe", "0000", &b64).is_err());
    }
}
