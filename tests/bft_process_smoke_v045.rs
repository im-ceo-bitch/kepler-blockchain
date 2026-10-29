//! Runs a real process-isolation smoke check with four independent loopback
//! research receivers. DOES NOT test live BFT finality or production consensus.
use std::process::Command;

#[test]
fn four_independent_receivers_collect_the_same_research_quorum() {
    let status = Command::new("python3")
        .arg("tools/four_receivers_smoke.py")
        .arg(env!("CARGO_BIN_EXE_spider-node"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("GitHub Ubuntu runner must have Python 3");
    assert!(status.success(), "four-process research smoke check failed");
}

#[test]
fn exhaustive_weighted_quorum_safety_model_is_consistent() {
    let status = Command::new("python3")
        .arg("tools/bft_quorum_model.py")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .status()
        .expect("GitHub Ubuntu runner must have Python 3");
    assert!(
        status.success(),
        "bounded quorum model found a safety violation"
    );
}
