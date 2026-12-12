#!/usr/bin/env bash
# Strict single-host Rust + Python testnet gate. No secrets in the source tree.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m pip install -r gateway/requirements-ci.txt
python3 tools/block1_release_gate.py
python3 tools/bft_quorum_model.py
python3 tools/bft_phase2_model_v052.py
python3 tools/bft_reactor_model.py
python3 -m unittest discover -s testnet/tests -p 'test_*.py' -v
python3 -m unittest discover -s gateway/tests -p 'test*.py' -v
python3 -m unittest discover -s research/tests -p 'test*.py' -v
cargo fmt --all -- --check
cargo check --locked --all-targets
RUST_TEST_THREADS=1 cargo test --locked --all-targets -- --test-threads=1
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release --bin spider-validator --bin spider-wallet-gateway --bin spider-identity-gateway --bin spider-mtls-relay --bin spider-ops --bin spider-issuance-check
python3 testnet/private_spd_gate.py target/release/spider-issuance-check
mkdir -p node-data
base_port="${SPIDER_GATE_PORT:-28600}"
run_dir="node-data/acceptance-$(date +%s)-$$"
python3 testnet/acceptance.py --directory "$run_dir" --base-port "$base_port" --timeout 150
echo 'PASS LOCAL RESEARCH TESTNET GATES — NOT PUBLIC TESTNET/MAINNET READY'
