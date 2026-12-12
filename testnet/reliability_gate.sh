#!/usr/bin/env bash
# Run only in an isolated checkout / CI host. All keys and assets are disposable.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || { echo 'NO GO: Rust toolchain missing'; exit 1; }
python3 -c 'import cryptography'
python3 tools/block1_release_gate.py
python3 -m unittest discover -s testnet/tests -p test_reliability.py -v
cargo build --locked --release --bin spider-validator --bin spider-wallet-gateway --bin spider-ops
mkdir -p node-data
python3 testnet/reliability.py --directory "node-data/reliability-$(date +%s)-$$" \
  --base-port "${SPIDER_RELIABILITY_PORT:-31600}" --timeout "${SPIDER_RELIABILITY_TIMEOUT:-150}" \
  --soak-seconds "${SPIDER_SOAK_SECONDS:-300}"
