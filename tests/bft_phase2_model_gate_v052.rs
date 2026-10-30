//! Independent Python design-model CI gate; Rust integration tests are separate.
use std::process::Command;

#[test]
fn phase2_bounded_model_gate() {
    let result = Command::new("python3")
        .arg("tools/bft_phase2_model_v052.py")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("Python 3 is required for SpiderBFT model validation");
    assert!(result.success(), "SpiderBFT Phase-2 design model failed");
}
