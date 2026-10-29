//! Fail the Rust test suite if the independent, bounded SpiderBFT model fails.
//! Abstract model checking is NOT a proof that the deployed Rust protocol is safe.
use std::process::Command;

#[test]
fn spider_bft_liveness_and_quorum_design_gate() {
    let result = Command::new("python3")
        .arg("tools/bft_liveness_gate_v051.py")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("Python 3 is required for the SpiderBFT design gate");
    assert!(
        result.success(),
        "SpiderBFT abstract safety/liveness gate failed"
    );
}
