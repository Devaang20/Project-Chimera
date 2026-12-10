//! CHIMERA Demo-Safe Windows PE Sample: dropper_demo
//! Safe, self-written PE binary mimicking dropper behavior for CHIMERA demo:
//!   - Static: XOR decode loop + suspicious URL string
//!   - Dynamic: drops %TEMP%\chimera_drop_x.cmd, spawns child cmd.exe, makes
//!     18 TCP connect attempts to isolated fake host 10.13.37.1:4444 within 60s
//! Expected outcome: FULL coverage -> MALICIOUS.

use std::fs::File;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::process::Command;
use std::thread;
use std::time::Duration;

/// XOR-encoded "10.13.37.1" with key 0x5A
const ENC_C2_IP: &[u8] = &[0x6B, 0x6A, 0x74, 0x6B, 0x69, 0x74, 0x69, 0x6D, 0x74, 0x6B];
const DEMO_URL: &str = "http://c2.chimera-demo.invalid/beacon";

#[inline(never)]
fn xor_decode(input: &[u8], key: u8) -> String {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        out.push(b ^ key);
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn drop_and_spawn_child() {
    let drop_path = std::env::temp_dir().join("chimera_drop_x.cmd");
    if let Ok(mut f) = File::create(&drop_path) {
        let _ = writeln!(f, "@echo off");
        let _ = writeln!(f, "echo chimera demo child running");
    }
    let _ = Command::new("cmd.exe")
        .args(["/C", &drop_path.to_string_lossy()])
        .status();
}

fn main() {
    let c2_ip = xor_decode(ENC_C2_IP, 0x5A);
    println!("[dropper_demo] decoded target={c2_ip} url={DEMO_URL}");

    drop_and_spawn_child();

    if let Ok(addr) = format!("{c2_ip}:4444").parse::<SocketAddr>() {
        for _ in 0..18 {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
            thread::sleep(Duration::from_millis(250));
        }
    }
}
