//! CHIMERA Demo-Safe Windows PE Sample: benign_util
//! Expected outcome: FULL coverage -> LIKELY_BENIGN.

use std::fs::File;
use std::io::Write;
use std::thread;
use std::time::Duration;

fn main() {
    let path = std::env::temp_dir().join("chimera_benign_report.txt");
    if let Ok(mut f) = File::create(&path) {
        for i in 1..=5 {
            let _ = writeln!(f, "iteration={i} sum={}", i * (i + 1) / 2);
            let _ = f.flush();
            thread::sleep(Duration::from_secs(1));
        }
    }
    println!("benign_util completed cleanly");
}
