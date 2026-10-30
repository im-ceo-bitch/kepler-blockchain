//! Native four-process acceptance of one fixed research height.
//! This does NOT certify production consensus, view change or Byzantine safety.
use std::process::Command;

#[test]
fn four_independent_rust_peers_certify_one_height_but_two_cannot() {
    let binary = env!("CARGO_BIN_EXE_spider-bft-phase2-peer");
    let status = Command::new("python3")
        .arg("research/phase2_native_process_test.py")
        .arg(binary)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("Python 3 is required for the SpiderBFT native process gate");
    assert!(
        status.success(),
        "SpiderBFT native four-process gate failed"
    );
}
