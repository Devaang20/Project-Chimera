//! CHIMERA Demo-Safe Windows PE Sample: evasive_sleeper
//! Contrast case from Section 8 Demo Script:
//!   - Queries common VM registry artifacts (QEMU/VBox/VMware)
//!   - Sleeps and exits without payload
//! Expected outcome: EVASION_SUSPECTED (0.3) -> INCONCLUSIVE (never LIKELY_BENIGN).

use std::process::Command;
use std::thread;
use std::time::Duration;

fn check_vm_registry() -> bool {
    let out = Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
            "/v",
            "SystemProductName",
        ])
        .output();
    if let Ok(res) = out {
        let text = String::from_utf8_lossy(&res.stdout).to_uppercase();
        return text.contains("QEMU")
            || text.contains("KVM")
            || text.contains("VIRTUALBOX")
            || text.contains("VMWARE");
    }
    false
}

fn main() {
    if check_vm_registry() {
        thread::sleep(Duration::from_secs(2));
        return;
    }
    thread::sleep(Duration::from_secs(3));
}
