//! Integration: four independent processes complete research-phase voting.
//! This is a research fixture; it is NOT a test of ledger finality.
use std::process::Command;

#[test]
fn four_processes_complete_three_phase_signed_research_round_and_recover() {
    let result = Command::new("python3")
        .arg("tools/bft_full_round_process.py")
        .arg(env!("CARGO_BIN_EXE_spider-node"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("Python 3 required by CI research harness");
    assert!(
        result.success(),
        "full-round four-process research harness failed"
    );
}
