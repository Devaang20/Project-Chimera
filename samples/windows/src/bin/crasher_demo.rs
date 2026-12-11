//! CHIMERA Demo-Safe Windows PE Sample: crasher_demo
//! Deliberately aborts after 1s to verify CRASHED (0.5) coverage classification.

use std::thread;
use std::time::Duration;

fn main() {
    thread::sleep(Duration::from_secs(1));
    std::process::abort();
}
