# Architecture Decisions / Decision Log

## Accepted goals

- Spider is its **own independent Layer 1**, not a token on Ethereum/Solana/TON.
- Build chain core, networking, BFT protocol, asset accounting and VM as Spider-owned code; do not use Cosmos SDK or CometBFT.
- Reuse standard cryptography (Ed25519, SHA-256), Bech32m and systems libraries instead of inventing risky cryptographic primitives.
- Prioritize trustworthy international payments and a Phantom-style multi-chain *wallet* as a separate project.
- Users should transfer the entire value of a payment asset; fee is charged separately in SPD.
- Target normal future transaction fee around $0.50–$1 USD-equivalent, **not yet guaranteed**.
- Keep `kepler-spider` (iOS wallet) separate from `spider-chain` (Rust network protocol).

## Provisional implementation choices

- Rust 2021 edition; `u64` integer atomic units. Suitable for current 1-billion-SPD hypothesis at 9 decimals, but future asset bounds need checking.
- Account model, nonce and Ed25519.
- Local transfer gas = 21,000, illustrative 1 atomic SPD/gas in demo. No fiat-pegged fee mechanism yet.
- Bech32m HRP `spider` with first 20 bytes of SHA-256(pubkey), provisional address format.
- BTreeMap canonical state commitment, which must eventually be upgraded to a proof-capable structure before production.

## Explicitly NOT decided / NOT built

- One-billion-SPD cap and token allocation: **not approved for mainnet**.
- Validator security budget, reward distribution, inflation/deflation, founder vesting.
- The exact BFT design, quorums, staking/delegation/slashing rules.
- Independent RPC API, durable storage / P2P / sync.
- Spider VM bytecode and smart-contract semantics.
- USD reference-rate oracle and risk controls.
- Native USDT on Spider: contingent on legitimate issuer support / verified bridging.
- Source-code licensing: `UNLICENSED` placeholder; keep private, choose a license separately.

## Source ownership

All Spider protocol-specific implementation is authored for this new repository. Standard cryptographic algorithms and third-party crates are not Spider-invented components. Underlying crates retain their respective licenses. No claim is made that Spider is secure or decentralized today.
