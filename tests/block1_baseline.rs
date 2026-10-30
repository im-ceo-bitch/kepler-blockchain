//! Block 1 baseline: independent Python golden vectors and fail-closed devnet flags.
//! Not a Rust compiler substitute, full consensus proof, or security audit.
use std::process::Command;

#[test]
fn block1_independent_protocol_and_devnet_guardrails() {
    let status = Command::new("python3")
        .arg("tools/block1_core_gate.py")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("Python 3 is required for the Spider Block 1 gate");
    assert!(status.success(), "Spider Block 1 baseline gate failed");
}
