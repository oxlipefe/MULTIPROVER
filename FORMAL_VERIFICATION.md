# Formal verification

MULTIPROVER's correctness oracle is, and stays, **`revm` plus the official
Ethereum test fixtures**: a divergence from either is a bug. Formal
verification is a second, independent line: it proves that specific pieces of
consensus arithmetic match a written property for **every** input, not only
for the inputs some test happened to exercise.

## Tool

[Kani](https://github.com/model-checking/kani) **0.69.0** (CBMC 6.11.0), a
bounded model checker for Rust that works on the compiler's MIR. The engine
code is not annotated or rewritten: the proofs live next to it under
`#[cfg(kani)]`, so they never reach the normal build, the dependency graph or
the RISC-V guest.

```sh
cargo install --locked kani-verifier --version 0.69.0 && cargo kani setup
bash scripts/verify-kani.sh
```

The script refuses to run with any other Kani version, runs one harness per
invocation with a timeout, and exits non-zero if any proof fails.

Every proof below was checked against at least one deliberate mutation of the
engine code (for example, the memory divisor `512 → 511`, the EIP-150 divisor
`64 → 63`, charging gas after resizing memory) and fails under it. A proof
that no mutation can break proves nothing.

## What is proven

Interpreter crate, `crates/interpreter/src/{memory,gas}.rs`.

| Property | Statement | Scope |
|---|---|---|
| Memory cost is exact | If the memory cost for `w` words is representable, it equals `3·w + ⌊w²/512⌋` computed in 128-bit arithmetic. | All `u64` word counts. |
| Unrepresentable memory cost | The cost is unrepresentable exactly when `w ≥ 2³²`, and then the true cost is at least `2⁵⁵ + 3·2³²`. | All `u64` word counts. |
| Representable costs are prefix-closed | `w₁ ≤ w₂` and a representable `cost(w₂)` imply a representable `cost(w₁)`. | All pairs of `u64` word counts. |
| Memory cost is monotone | `w₁ ≤ w₂` with both costs representable implies `cost(w₁) ≤ cost(w₂)`. | **Bounded:** `w₂ < 2¹⁸`, which covers every memory affordable with less than 135,004,160 gas. See below. |
| `Memory::expand` charges the exact delta | A growing expansion charges exactly `cost(new) − cost(current)`; a non-growing one charges nothing; on error neither gas nor memory size changes; a zero-length range touches nothing. | **Bounded:** gas limit ≤ 12, so any successful expansion ends at ≤ 4 words; the current size is any 0–4 words. Offset and length are any `u64`. |
| `Gas::consume` is atomic | On error, remaining gas is unchanged; on success it decreases by exactly the amount, and success happens iff the amount fits. | All `u64` states and amounts. |
| `remaining ≤ limit` | Holds after every step of any sequence of `consume`, `consume_all` and `restore`. | **Bounded:** sequences of up to 8 operations, operands any `u64`. |
| EIP-150 forwarding | `max_forwardable(r) ≤ r` and `r − max_forwardable(r) = ⌊r/64⌋`. | All `u64`. |

### Monotonicity beyond the bound

Comparing two symbolic 64-bit squares is a hard instance for a bit-level
solver: the unbounded monotonicity harness ran for 38 minutes on CaDiCaL and
28 minutes on Z3 without a verdict, and the bounded one grows from 2 s
(`2¹²`) to 63 s (`2¹⁶`) to 7 min (`2¹⁸`). Beyond `2¹⁸` words, monotonicity
follows from the exactness proof (unbounded) plus the fact that
`3·w + ⌊w²/512⌋` is monotone over the integers — a one-line argument about the
formula, not about the code, and not machine-checked here.

### A limit the proofs make explicit

The memory-cost function reports "unrepresentable" (and the engine halts with
out-of-gas) from `w = 2³²` words on, where the true cost is
`2⁵⁵ + 3·2³²` gas — far below `u64::MAX`. So "unrepresentable ⇒ unaffordable"
holds only while no frame can hold that much gas. From Osaka on, EIP-7825
caps a transaction at `2²⁴` gas, and system calls run with 30 M, so the
assumption holds there. For earlier forks the engine does not bound a
transaction's gas below the block gas limit (a `u64`); the regime needs
`> 3.6·10¹⁶` gas and a 128 GiB memory, so it is unreachable on any real chain,
but it is an assumption, not a proven fact. `revm` saturates the cost instead of
rejecting it, so in that regime the two engines would disagree. A dedicated harness pins the
counterexample to the stronger claim.

## What this does not guarantee

- **Bounded where stated.** Proofs without a stated bound cover every input. The
  `expand`, monotonicity and gas-sequence proofs are bounded as listed above.
- **Trusted base.** CBMC, Kani's compiler and the Rust toolchain it ships are
  trusted. So is `ruint`'s 256-bit arithmetic, which none of these proofs
  touches.
- **The property is our reading of the specification.** The proofs show the
  code matches the property; they do not show the property matches Ethereum.
  That is still decided by `revm` and the official fixtures.
- **Not the RISC-V binary.** The proofs are about the Rust source as compiled
  for the host model, not about the guest ELF a zkVM executes.
- **Forks and tool versions.** Each fork can change a constant or a formula,
  and each Kani upgrade can break a proof; both mean re-running the script.

## Roadmap

In priority order:

1. **EIP-3529 refunds** — the SSTORE refund deltas and the `gas_used / 5`
   refund cap at the end of a transaction.
2. **`SIGNEXTEND`** — bit-exact behaviour for every byte index, including
   indices ≥ 31.
3. **`EXP` gas** — `10 + 50 · bytes(exponent)` for every exponent.
4. Then: the remaining memory-touching opcodes (copy costs, `KECCAK256` word
   cost), call-gas arithmetic around the stipend, initcode word cost, and the
   intrinsic gas of each transaction type.

Longer term, properties that are not bounded (or equivalence against an
executable specification) may need a proof assistant rather than a model
checker. That is not adopted today.
