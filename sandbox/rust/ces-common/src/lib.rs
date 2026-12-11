use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use ulid::Ulid;

/// Maximum allowed frame size from the guest over virtio-serial (64 KiB).
/// Host treats all VM data as untrusted input and rejects oversized frames.
pub const MAX_GUEST_FRAME_BYTES: usize = 64 * 1024;

/// Maximum allowed frame size from the host to the guest (32 MiB, for sample push).
pub const MAX_HOST_FRAME_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum CesError {
    #[error("frame size {0} exceeds maximum allowed {1} bytes")]
    FrameTooLarge(usize, usize),
    #[error("invalid field '{0}': {1}")]
    Validation(String, String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventType {
    #[serde(rename = "process.create")]
    ProcessCreate,
    #[serde(rename = "process.exit")]
    ProcessExit,
    #[serde(rename = "file.create")]
    FileCreate,
    #[serde(rename = "file.write")]
    FileWrite,
    #[serde(rename = "file.delete")]
    FileDelete,
    #[serde(rename = "file.rename")]
    FileRename,
    #[serde(rename = "registry.set")]
    RegistrySet,
    #[serde(rename = "registry.delete")]
    RegistryDelete,
    #[serde(rename = "net.connect")]
    NetConnect,
    #[serde(rename = "net.dns")]
    NetDns,
    #[serde(rename = "net.listen")]
    NetListen,
    #[serde(rename = "syscall")]
    Syscall,
    #[serde(rename = "module.load")]
    ModuleLoad,
    #[serde(rename = "resource.sample")]
    ResourceSample,
    #[serde(rename = "memory.protect")]
    MemoryProtect,
}

/// Canonical CHIMERA Common Event Schema (CES) v1 record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CesEvent {
    pub event_id: String,
    pub job_id: String,
    pub platform: Platform,
    #[serde(rename = "type")]
    pub event_type: EventType,
    pub ts: DateTime<Utc>,
    pub seq: u64,
    pub pid: u32,
    pub ppid: u32,
    pub process_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_start_time: Option<u64>,
    pub details: Value,
}

impl CesEvent {
    pub fn new(
        job_id: impl Into<String>,
        platform: Platform,
        event_type: EventType,
        seq: u64,
        pid: u32,
        ppid: u32,
        process_name: impl Into<String>,
        process_start_time: Option<u64>,
        details: Value,
    ) -> Self {
        Self {
            event_id: Ulid::new().to_string(),
            job_id: job_id.into(),
            platform,
            event_type,
            ts: Utc::now(),
            seq,
            pid,
            ppid,
            process_name: process_name.into(),
            process_start_time,
            details,
        }
    }

    /// Strictly validate untrusted CES event fields.
    pub fn validate(&self) -> Result<(), CesError> {
        if self.event_id.len() != 26 || Ulid::from_string(&self.event_id).is_err() {
            return Err(CesError::Validation(
                "event_id".into(),
                "must be a valid 26-char ULID".into(),
            ));
        }
        if self.job_id.is_empty() || self.job_id.len() > 128 {
            return Err(CesError::Validation(
                "job_id".into(),
                "length must be between 1 and 128".into(),
            ));
        }
        if self.seq == 0 {
            return Err(CesError::Validation("seq".into(), "must be >= 1".into()));
        }
        if self.process_name.len() > 260 {
            return Err(CesError::Validation(
                "process_name".into(),
                "exceeds 260 chars".into(),
            ));
        }
        if !self.details.is_object() {
            return Err(CesError::Validation(
                "details".into(),
                "must be a JSON object".into(),
            ));
        }
        if self.platform == Platform::Linux
            && matches!(
                self.event_type,
                EventType::RegistrySet | EventType::RegistryDelete
            )
        {
            return Err(CesError::Validation(
                "type".into(),
                "registry events are Windows-only".into(),
            ));
        }
        Ok(())
    }
}

/// Wire frames exchanged over virtio-serial between host and guest agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum WireFrame {
    #[serde(rename = "sample.push")]
    SamplePush {
        job_id: String,
        filename: String,
        sha256: String,
        content_b64: String,
    },
    #[serde(rename = "sample.exec")]
    SampleExec {
        job_id: String,
        args: Vec<String>,
    },
    #[serde(rename = "ces.event")]
    CesEvent {
        event: CesEvent,
    },
    #[serde(rename = "agent.heartbeat")]
    AgentHeartbeat {
        job_id: String,
        seq_last: u64,
        ts: DateTime<Utc>,
        buffered_events: usize,
    },
    #[serde(rename = "sample.exited")]
    SampleExited {
        job_id: String,
        pid: u32,
        exit_code: Option<i32>,
        signal: Option<i32>,
        elapsed_ms: u64,
    },
}

/// VM-monotonic per-job sequence counter starting at 1.
#[derive(Debug, Default)]
pub struct SeqCounter(AtomicU64);

impl SeqCounter {
    pub fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    pub fn reset(&self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

/// Tracks sequence gaps on the host relay to detect dropped or tampered events.
#[derive(Debug, Default, Clone)]
pub struct SeqGapTracker {
    last_seq: u64,
    total_events: u64,
    lost_events: u64,
}

impl SeqGapTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an observed sequence number. Returns the number of newly detected missing events.
    pub fn observe(&mut self, seq: u64) -> u64 {
        self.total_events += 1;
        let gap = if self.last_seq == 0 {
            seq.saturating_sub(1)
        } else if seq > self.last_seq + 1 {
            seq - self.last_seq - 1
        } else {
            0
        };
        self.lost_events += gap;
        if seq > self.last_seq {
            self.last_seq = seq;
        }
        gap
    }

    pub fn total_events(&self) -> u64 {
        self.total_events
    }

    pub fn lost_events(&self) -> u64 {
        self.lost_events
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }
}

/// Write a length-prefixed (4-byte big-endian) JSON frame.
pub fn write_frame<W: Write>(
    writer: &mut W,
    frame: &WireFrame,
    max_bytes: usize,
) -> Result<(), CesError> {
    let payload = serde_json::to_vec(frame)?;
    if payload.len() > max_bytes {
        return Err(CesError::FrameTooLarge(payload.len(), max_bytes));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_be)?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Read a length-prefixed (4-byte big-endian) JSON frame with strict size bounds.
pub fn read_frame<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Option<WireFrame>, CesError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(CesError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(CesError::FrameTooLarge(len, max_bytes));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    let frame: WireFrame = serde_json::from_slice(&payload)?;
    if let WireFrame::CesEvent { ref event } = frame {
        event.validate()?;
    }
    Ok(Some(frame))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    #[test]
    fn ces_event_roundtrip_and_validation() {
        let counter = SeqCounter::new();
        let ev = CesEvent::new(
            "j_123",
            Platform::Linux,
            EventType::ProcessCreate,
            counter.next(),
            4312,
            4300,
            "dropper",
            Some(123456),
            json!({"cmdline": "/tmp/x -d", "exe": "/tmp/x", "uid": 1000}),
        );
        ev.validate().expect("valid CES event");

        let frame = WireFrame::CesEvent { event: ev.clone() };
        let mut buf = Vec::new();
        write_frame(&mut buf, &frame, MAX_GUEST_FRAME_BYTES).unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded = read_frame(&mut cursor, MAX_GUEST_FRAME_BYTES)
            .unwrap()
            .expect("frame present");
        match decoded {
            WireFrame::CesEvent { event } => {
                assert_eq!(event.job_id, "j_123");
                assert_eq!(event.seq, 1);
                assert_eq!(event.event_type, EventType::ProcessCreate);
            }
            _ => panic!("unexpected frame variant"),
        }
    }

    #[test]
    fn rejects_oversized_untrusted_frame() {
        let mut fake = Vec::new();
        fake.extend_from_slice(&((MAX_GUEST_FRAME_BYTES + 1) as u32).to_be_bytes());
        let mut cursor = Cursor::new(fake);
        let err = read_frame(&mut cursor, MAX_GUEST_FRAME_BYTES).unwrap_err();
        assert!(matches!(err, CesError::FrameTooLarge(_, _)));
    }

    #[test]
    fn rejects_windows_registry_event_on_linux() {
        let ev = CesEvent::new(
            "j_1",
            Platform::Linux,
            EventType::RegistrySet,
            1,
            10,
            1,
            "test",
            None,
            json!({"key": "HKLM\\Test"}),
        );
        assert!(ev.validate().is_err());
    }

    #[test]
    fn seq_gap_tracker_counts_dropped_events() {
        let mut tracker = SeqGapTracker::new();
        assert_eq!(tracker.observe(1), 0);
        assert_eq!(tracker.observe(2), 0);
        assert_eq!(tracker.observe(6), 3); // 3, 4, 5 lost
        assert_eq!(tracker.lost_events(), 3);
        assert_eq!(tracker.total_events(), 3);
    }
}
