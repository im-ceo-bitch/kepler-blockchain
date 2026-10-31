//! Native process gate for multiple consecutive finalized research heights.
//! Not a view-change, adversarial network, or production-consensus certification.
use std::process::Command;

#[test]
fn four_rust_processes_certify_multiple_heights_and_replay() {
    let binary = env!("CARGO_BIN_EXE_spider-bft-phase2-peer");
    let status = Command::new("python3")
        .arg("research/phase2_multiheight_process_test.py")
        .arg(binary)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("Python3 is required for native multiheight gate");
    assert!(
        status.success(),
        "native multiheight process acceptance failed"
    );
}
