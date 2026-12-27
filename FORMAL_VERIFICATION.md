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

The script refuses to run with any other Kani version, refuses to run if its
harness list and the `#[kani::proof]` functions in the code differ, runs one
harness per invocation with a timeout, and exits non-zero if any proof fails
or if any `kani::cover!` is not satisfied. The covers make non-vacuity
mechanical: each one names a case (an expansion that grows and charges, one
that spends exactly all the gas, one that fails) that the solver must show
is reachable under the proof's assumptions.

Every proof below was checked against at least one deliberate mutation of the
engine code (for example, the memory divisor `512 → 511`, the EIP-150 divisor
`64 → 63`, charging gas after resizing memory, failing with out-of-gas when
the gas is exactly enough) and fails under it. A proof
that no mutation can break proves nothing.

## What is proven

Interpreter crate, `crates/interpreter/src/{memory,gas}.rs`.

| Property | Statement | Scope |
|---|---|---|
| Memory cost is exact | If the memory cost for `w` words is representable, it equals `3·w + ⌊w²/512⌋` computed in 128-bit arithmetic. | All `u64` word counts. |
| Unrepresentable memory cost | The cost is unrepresentable exactly when `w ≥ 2³²`, and then the true cost is at least `2⁵⁵ + 3·2³²`. | All `u64` word counts. |
| Representable costs are prefix-closed | `w₁ ≤ w₂` and a representable `cost(w₂)` imply a representable `cost(w₁)`. | All pairs of `u64` word counts. |
| Memory cost is monotone | `w₁ ≤ w₂` with both costs representable implies `cost(w₁) ≤ cost(w₂)`. | **Bounded:** `w₂ < 2¹⁸`, which covers every memory affordable with less than 135,004,160 gas. See below. |
| `Memory::expand` matches its specification | It succeeds exactly when the specification (written independently, in 128-bit arithmetic) says so. On success it charges exactly `cost(new) − cost(current)` (nothing when the memory does not grow or the range is empty) and leaves exactly the needed size. It fails exactly when `offset + len` overflows, the cost is unrepresentable, or the delta exceeds the gas available before the call — and then neither gas nor memory size changes. | **Bounded:** gas limit ≤ 12, so any successful expansion ends at ≤ 4 words; the current size is any 0–4 words. Offset and length are any `u64`. At this size `⌊w²/512⌋ = 0`: this proof checks the linear term and the accounting, and the quadratic term is covered only by the exactness proof above (raising the bound to 23 words, the first with a non-zero quadratic term, ran 15 minutes and 8 GB without a verdict). |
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
caps a transaction at `2²⁴` gas, and system calls run with 30 M, so the case
is unreachable there. For earlier forks the engine has no such cap in code: a
transaction's gas is bounded only by the block gas limit (a `u64`).

What the other engines do at that boundary:

- **go-ethereum** cuts at the same place:
  [`memoryGasCost`](https://github.com/ethereum/go-ethereum/blob/7d452b5f542cfa4a874a0126dfae6d3bdf3fc94e/core/vm/gas_table.go#L29-L56)
  returns `ErrGasUintOverflow` once the size exceeds `0xFFFFFFFF` words, and
  the frame fails, as it does here.
- **`revm`** saturates the cost to a finite value (about `2⁵⁵`), and with
  enough gas would then try to allocate about 128 GiB of memory.

So no engine completes such an execution, it needs more than `3.6·10¹⁶` gas,
and we know of no official fixture that exercises it. It stays a documented limit, not a
proven fact. The harness `total_cost_none_does_not_imply_cost_above_u64_max`
pins the counterexample to the stronger claim with positive statements (a
concrete witness plus a satisfied cover), not with an expected panic, so an
unrelated panic cannot make it pass.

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
