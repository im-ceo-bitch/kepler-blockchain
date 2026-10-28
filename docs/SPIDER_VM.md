# Spider VM — Design Requirements (NOT IMPLEMENTED)

**Status: future Spider-owned deterministic smart-contract engine.**

Spider VM will be an independently implemented execution environment rather than reusing Ethereum EVM, Cosmos VM or external contract engines. Standard crypto primitives and memory-safe runtime libraries can still be used.

## Intended properties

- Deterministic execution independent of operating system, CPU architecture and wall clock.
- Versioned bytecode with strict decode/validation; no floating-point consensus math.
- Memory, stack depth, call depth, storage, I/O and computation metered under a gas schedule.
- No direct access to internet, host filesystem, environment variables, local clocks or host randomness.
- Contract-level state changes are applied atomically; failures revert writes while charging specified execution fees.
- Explicit rules for reentrancy, nested calls, asset custody, authorization, storage rent, and exception handling.
- VM opcodes and gas schedule versioned to protect historical replay.
- Compiler/tooling and deterministic cross-architecture test vectors.

## Prioritized contracts

1. Native asset creation and registry metadata with tightly constrained issuer permissions.
2. Escrow contract with explicit settlement/refund conditions.
3. Multisignature treasury and governance timelocks.

## Not yet defined

Bytecode instruction set, memory model, compiler language, persistent Merkle storage, ABI, precompiles, deployment fees, and upgradeability. None are shipped in Stage 1.
