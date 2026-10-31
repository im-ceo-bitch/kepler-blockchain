//! Certified-ledger import and audit CLI. A consensus certificate is mandatory
//! for block import; the command never accepts bare blocks for finalization.
use spider_chain::{
    consensus::ValidatorSet, finality_gate::certified_node::CertifiedNode,
    finality_gate::FinalityEvidence, ledger::Genesis,
};
use std::{error::Error, fs, path::Path};

fn load<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, Box<dyn Error>> {
    let p = Path::new(path);
    if !p.is_file() || p.metadata()?.len() > 4 * 1024 * 1024 {
        return Err("input must be a regular file no larger than 4 MiB".into());
    }
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 4 && args.len() != 5 {
        return Err("usage: spider-certified-node <status|import> <journal-dir> <genesis.json> <validators.json> [evidence.json]".into());
    }
    let operation = args[0].as_str();
    if !(operation == "status" && args.len() == 4 || operation == "import" && args.len() == 5) {
        return Err("invalid operation or number of arguments".into());
    }
    let genesis: Genesis = load(&args[2])?;
    let validators: ValidatorSet = load(&args[3])?;
    let mut node = CertifiedNode::open(&args[1], genesis, validators)?;
    if operation == "import" {
        let evidence: FinalityEvidence = load(&args[4])?;
        node.import_evidence(evidence)?;
    }
    println!(
        "CERTIFIED_LEDGER height={} state_root={} (local offline certificate verification)",
        node.height(),
        node.journal.ledger.state_root()
    );
    Ok(())
}
