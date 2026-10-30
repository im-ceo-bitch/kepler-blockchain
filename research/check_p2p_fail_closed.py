#!/usr/bin/env python3
"""Static regression check of a narrowly scoped forbidden P2P path (not a security audit)."""
from pathlib import Path
root = Path(__file__).resolve().parent.parent
source = (root / "src/p2p.rs").read_text()
assert 'Message::Submit { transaction: _ } =>' in source
assert 'P2P transaction submission disabled: no BFT commit path' in source
assert 'match node.submit(transaction)' not in source
assert 'node.produce_block()' not in source
print('PASS: P2P Submit cannot create a block in src/p2p.rs')
