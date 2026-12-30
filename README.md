# MULTIPROVER

**A Type-1-exact, stateless Ethereum execution engine written from scratch in `no_std` Rust — built to be a diverse state-transition function for Ethereum's multiproof strategy.**

[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

| | |
|---|---|
| **EEST conformance** | **65,045 / 65,045** `state_test` + **83,181 / 83,181** `blockchain_test`, Paris to Amsterdam, `ethereum/execution-specs` `tests@v21.0.3` |
| **Differential vs `revm` 43.0.3** | **517** cases in 25 sets, **0 divergences** |
| **Precompiles** | `0x01..=0x11` and `P256VERIFY` at `0x100`, pure Rust |
| **Transaction types** | Legacy, 2930, 1559, 4844, 7702 |
| **`unsafe`** | None in the engine crates. Two declared exceptions outside them: the guest's allocator and entry point, and the calls to OpenVM's accelerators |
| **Proving** | SP1, OpenVM, ZisK and Pico prove an Amsterdam test block; SP1 and ZisK prove two mainnet blocks. [Limits](#what-has-been-proved) |

---

## Why this exists

Ethereum is moving toward a zkEVM-secured L1. The Ethereum Foundation's own security analysis is explicit about what that requires:

> *"Diversity among implementations of zkEVMs will be a critical component of security. This diversity should be diversity of both of zkVM provers **and of STF implementations**."*
> — [zkEVM Security Overview](https://zkevm.ethereum.foundation/blog/zkevm-security-overview), 2026-01-14

That diversity does not exist yet. Across the provers listed on [ethproofs.org](https://ethproofs.org/), there are **four** distinct state-transition function implementations, and the majority run the same one.

A monoculture of STFs means a single semantic bug is provable, proven, and wrong on every backend simultaneously. Proof diversity without implementation diversity buys much less than it appears to.

**MULTIPROVER is an independent STF.** Not a fork, not a wrapper — a second opinion, written from scratch, whose entire purpose is to disagree with the incumbent implementation when the incumbent is wrong.

## Design goals

Correctness is not asserted, it is *established* against oracles, in this priority order:

**correctness → determinism → consensus safety → simplicity → performance**

Three properties follow from that ordering, and they are enforced mechanically:

- **Type-1-exact.** Bit-identical to `revm` and to the Ethereum Foundation's test suite. Not "compatible" — identical. A divergence is a bug by definition, never a design choice.
- **Stateless.** The engine never touches disk. It consumes a witness and emits a state diff, which is what makes it provable inside a zkVM.
- **Built to be formally verifiable.** `no_std`, no `unsafe`, no floating point, no hash-map iteration order, no ambient I/O, explicit checked arithmetic everywhere. These are not style preferences: non-determinism does not compile to RISC-V, and what does not compile does not prove.

## Architecture

```
crates/
  common/       # no_std primitives and shared types
  interpreter/  # the stack machine: opcodes, memory, gas
  evm/          # Vm/State seams, journal, frame stack, precompiles
  witness/      # stateless recorder
  prover/       # Prover seam + zkVM backends
  block/        # headers, bodies, roots and block validation
  guest/        # the program that runs inside the zkVM
  guest-*/      # one entry crate per backend, plus the EF stateless format
cmd/
  conformance/  # EF test runner, EEST harness, revm differential — the gate
  zkvm/         # driver that runs and proves the guest
```

Four seams carry the design:

- **`Vm`** — the engine behind an interface, so it can be swapped and compared against another implementation.
- **`State`** — the world as data. The engine reads a witness and emits a diff; it never performs I/O. Statelessness comes from *wrapping* `State` with a recorder, not from contaminating the engine.
- **`Prover`** — the zkVM as an interchangeable backend. We do not build a prover: the engine is written in `no_std` Rust, compiled to `riscv64`, and proved by general-purpose zkVMs. Multiproof means supporting several backends rather than marrying one.
- **`Crypto`** — the cryptographic primitives behind one interface, so a zkVM's accelerated version can replace the reference one. Which one a build uses is declared and checked.

Inside the engine, the interpreter is a plain `match` dispatch over opcodes — legibility and verifiability over raw throughput. The `Journal` owns balances, nonces, storage and the code overlay, with an explicit checkpoint stack so a reverted sub-call unwinds exactly what it touched. Nested calls do **not** recurse in Rust: the interpreter returns an `InterpreterAction` and suspends with its stack, memory, program counter and gas intact, and an executor with an explicit frame stack resumes it. A chain of 1024 calls cannot blow the native stack — a hard requirement for a RISC-V guest.

## How correctness is established

Passing tests is not evidence. These are the oracles, in increasing order of strength:

**1. Adversarial unit tests per opcode.** Every opcode and precompile that consumes external input has negative tests — malformed input, overflow, stack/gas/memory limits, EIP edge cases — not just a happy path.

**2. Byte-for-byte differential against `revm`.** The same transaction runs in both engines and these are compared: status, gas used, refunds, logs, return data and post-state. The reason of a halt is not: both sides report only that it halted. On divergence, the harness prints the **first diverging execution step** on both sides (EIP-3155 traces) — never a bare "the root differs".

**3. Mutation testing on the differential suite.** A test suite that has never failed is not known to work. Deliberate bugs are injected into the engine and the suite must catch them, with the *expected signal* recorded. Over 100 deliberate mutations have been run to date. Several found real coverage holes; one found a bug in the fixture generator that both engines agreed on — which is exactly the failure mode differential testing is blind to.

**4. Post-state audit.** `[SAME]` is not evidence until the post-state is read. In one case, 33 of 33 fixtures passed while 6 of them tested nothing at all — the caller died of out-of-gas before ever reaching the code under test.

**5. The full Ethereum Foundation test suite.** `ethereum/execution-specs` `tests@v21.0.3`, pinned and `sha256`-verified, with a real recomputed MPT state root. The counts are pinned per fork and exactly: the harness exits non-zero if any of them moves, in either direction.

The differential oracle has repeatedly corrected our own reading of the specification rather than the other way around — for example, that a high `s` value in `ECRECOVER` is *not* rejected, that the EIP-7702 authorization refund survives both revert and halt, and that one `InvalidTransaction` variant in `revm` is unreachable dead code.

## What has been proved

The engine runs as a zkVM guest on four backends. These runs are of 2026-12-29, one each. A time means the backend proved the block.

**None of these runs used a guest pinned today.** They used the guests pinned by `bf572a6`; the engine changed later, and the current guests have been executed but not proved ([summary of those runs](evidence/execution/README.md)). [What changed](evidence/proof/README.md#what-these-runs-show)

| Block | Gas | Hardware | SP1 | ZisK | OpenVM | Pico | Log |
|---|---:|---|---|---|---|---|---|
| Mainnet 26 235 156 | 5.44 M | GPU | 126.3 s | 148.1 s | not run | not run | [log](evidence/proof/multiproof-0xa953374498688824-gpu.txt) |
| Mainnet 26 235 168 | 29.1 M | GPU | 609.9 s | 401.7 s | not run | not run | [log](evidence/proof/multiproof-0x07cddb3b33def263-gpu.txt) |
| Mainnet 26 235 168 | 29.1 M | CPU | executed | executed | executed | executed | [log](evidence/proof/multiproof-0x07cddb3b33def263-execute.txt) |
| Amsterdam test, 1 tx | 0.13 M | CPU | 107.9 s | 760.4 s | 5 137.2 s | 294.1 s | [log](evidence/proof/multiproof-0x774719ff2206a369.txt) |
| Amsterdam test, 5 txs | 0.52 M | GPU | 5.9 s | 87.7 s | not run | not run | [log](evidence/proof/multiproof-0xcbbf46f8e7e22145-gpu.txt) |
| Amsterdam test, 5 txs | 0.52 M | CPU | 128.3 s (2) | 824.6 s (2) | not run | **refused to prove** | [log](evidence/proof/multiproof-0xcbbf46f8e7e22145-pico-refused.txt) |
| Amsterdam test, 8 txs | 120.0 M | GPU | 50.6 s | 110.9 s | not run | not run | [log](evidence/proof/multiproof-0x28878d4c8626267d-gpu.txt) |
| Amsterdam test, 20 txs | 212.4 M | GPU | 1 666.9 s (2) | **out of memory at 75 GiB** | not run | not run | [log](evidence/proof/multiproof-0x8478160a9dc1ba67-gpu-zisk-oom.txt) |
| Amsterdam test, 20 txs | 212.4 M | CPU | executed | executed | executed | not run | [log](evidence/proof/multiproof-0x8478160a9dc1ba67-execute.txt) |

GPU is one NVIDIA A100 40 GB with 83 GiB of RAM. CPU is a machine with 32 vCPU and 251 GiB of RAM.

(2) Verified inside the run only, with no separate verification, because another backend failed in it.

In every run without a failure, the backends publish the same journal as the native execution, and a proof with an altered journal is rejected.

The Amsterdam blocks come from the official test suite. Mainnet does not accept them: they are block 1 of a test chain. These numbers show that the backends agree, not that this engine is cheap to prove. [`evidence/proof`](evidence/proof/README.md) has the logs, the memory figures and the limits of each claim.

## What is not done yet

Stated plainly, because credibility is worth more than a good-looking table:

- **Passing the official tests is not a proof of correctness.** The counts above cover Paris to Amsterdam, the blob-parameter forks and the transitions mainnet crosses. Forks before Paris are out of scope.
- **Amsterdam is not live on mainnet.** It activates on 2027-01-26. Until then there is no mainnet block of that fork to test against.
- **Some edges are known and not covered by any official test.** During a system call, `GASPRICE` returns 0, as in `revm`, while the executable spec returns the base fee; and a contract created and destroyed there disappears, while the spec keeps it. A test lists both and fails if either changes. Gas prices from 2^128 up are rejected when the transaction is decoded. A blob base fee that does not fit in 128 bits stops with an internal error.
- **`revm` is not the judge everywhere.** In five rules it departs from the specification, and this engine follows the specification. The differential prints them with every verdict.
- **"Formally verifiable" is mostly a design constraint.** Nine Kani proofs cover the gas and memory-expansion arithmetic of the interpreter. They do not run in CI, and nothing else is formally verified.
- **The mainnet schedule expires on purpose.** It was reviewed up to 2027-01-27 00:00 UTC, nine hours after Amsterdam activates, because another execution fork has a tentative date around then. After that the consumer policy refuses every block until someone reviews it again.
- **Proving is demonstrated on a handful of blocks, not in production.** See [What has been proved](#what-has-been-proved) for what failed and what was never run.

## Building

Requires the pinned toolchain in `rust-toolchain.toml`.

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build -p repo-b-common -p repo-b-evm -p repo-b-interpreter \
    --target riscv64imac-unknown-none-elf     # no_std / bare-metal RISC-V gate

cargo run -p conformance                       # vendored EF fixtures
for d in cmd/conformance/fixtures/diff/*/; do  # differential vs revm, set by set
    cargo run -p conformance --features diff-revm -- --diff "$d" || break
done
bash scripts/fetch-eest.sh                     # pinned, sha256-verified (~945 MB)
cargo run -p conformance --release -- --eest              # state tests
cargo run -p conformance --release -- --eest-blockchain   # blockchain tests, several minutes
bash scripts/check-proof-evidence.sh           # the proof evidence
```

Supply chain is gated with `cargo deny` and `cargo audit` in CI.

## How this was built

This engine was written in collaboration with **Claude** (Anthropic), used as an implementation and review partner throughout.

That collaboration is not a substitute for the oracle, and the project is structured so that it cannot be. "Done" is never a judgment call: it is an exit code against `revm` and against the Ethereum Foundation's test suite. Every consensus rule in this repository was verified against the reference implementation's source rather than recalled from memory; every differential suite was mutation-tested before being trusted; and the conformance counts are pinned, so the harness fails if one of them moves. Where our own notes and the oracle disagreed, the oracle won and the notes were corrected. Where `revm` departs from the Ethereum specification, the specification wins.

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
