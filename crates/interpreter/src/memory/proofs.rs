//! Kani proofs for the memory-expansion cost and for `Memory::expand`.
//!
//! Compiled only under `cfg(kani)`: nothing here reaches the normal build or
//! the guest. The reference formula is written with the Yellow Paper values
//! (`G_memory = 3`, divisor `512`), not with the constants under test, and is
//! evaluated in `u128`, where it cannot overflow for any `u64` word count.

use super::{Memory, WORD_SIZE_U64, total_cost};
use crate::gas::Gas;

/// Yellow Paper `G_memory`.
const YP_G_MEMORY: u128 = 3;
/// Yellow Paper quadratic divisor of the memory cost.
const YP_QUAD_DIVISOR: u128 = 512;

/// Smallest word count whose square does not fit in a `u64`. Every word count
/// below it has a representable total cost; see `total_cost_none_iff_unrepresentable`.
const FIRST_UNREPRESENTABLE_WORDS: u64 = 1 << 32;

/// Word-count bound of `total_cost_is_monotone_bounded`, as a power of two.
const MONOTONE_PROOF_WORD_BITS: u32 = 18;

/// Largest memory, in words, that `expand_charges_exact_delta` can reach. At
/// this size the quadratic term `floor(w²/512)` is still zero, so that proof
/// checks the linear term and the accounting only; the quadratic term is
/// covered by `total_cost_is_exact` (unbounded). Raising the bound to 23
/// words, the first with a non-zero quadratic term, ran for over 15 minutes
/// and 8 GB without a verdict.
const EXPAND_MAX_WORDS: u64 = 4;
/// Gas bound of `expand_charges_exact_delta`: `exact_cost(EXPAND_MAX_WORDS)`.
/// With at most this much gas no successful expansion passes
/// `EXPAND_MAX_WORDS`, which keeps the byte buffer small enough for the model
/// checker. Offset, length, the current size (up to `EXPAND_MAX_WORDS`) and the
/// gas below this bound are fully symbolic.
const EXPAND_GAS_BOUND: u64 = 3 * EXPAND_MAX_WORDS + EXPAND_MAX_WORDS * EXPAND_MAX_WORDS / 512;

/// `3·w + floor(w² / 512)` in `u128`.
fn exact_cost(words: u64) -> u128 {
    let w = u128::from(words);
    let linear = YP_G_MEMORY.wrapping_mul(w);
    let quadratic = w.wrapping_mul(w) / YP_QUAD_DIVISOR;
    linear.wrapping_add(quadratic)
}

/// Exactness: if `total_cost(w) = Some(c)` then `c = 3·w + floor(w²/512)`
/// computed in `u128`.
#[kani::proof]
#[kani::solver(cadical)]
fn total_cost_is_exact() {
    let words: u64 = kani::any();
    if let Some(cost) = total_cost(words) {
        assert_eq!(u128::from(cost), exact_cost(words));
    }
}

/// Fail-closed: `total_cost(w) = None` exactly when `w >= 2^32`, and
/// then the exact cost is at least `exact_cost(2^32) = 2^55 + 3·2^32`. So
/// `None` (which `expand` turns into out-of-gas) only ever rejects an
/// expansion that costs more than any gas counter below that value can pay.
///
/// Whether a gas counter can reach that value is not decided in this crate
/// (`Gas` holds any `u64`). The engine caps a transaction at `2^24` gas from
/// Osaka on and runs system calls with 30M; for earlier forks only the block
/// gas limit bounds it, so there the bound is an assumption, not a fact.
#[kani::proof]
#[kani::solver(cadical)]
fn total_cost_none_iff_unrepresentable() {
    let words: u64 = kani::any();
    let is_none = total_cost(words).is_none();
    assert_eq!(is_none, words >= FIRST_UNREPRESENTABLE_WORDS);
    if is_none {
        assert!(exact_cost(words) >= exact_cost(FIRST_UNREPRESENTABLE_WORDS));
    }
}

/// The stronger reading of the previous proof, "`None` means the exact cost
/// exceeds `u64::MAX`", is false. This harness pins the counterexample with
/// positive statements instead of an expected failure, so an unrelated panic
/// cannot make it pass: `w = 2^32` is unrepresentable yet costs
/// `2^55 + 3·2^32 <= u64::MAX`, and the cover shows the solver can reach such
/// a word count from a fully symbolic input.
#[kani::proof]
#[kani::solver(cadical)]
fn total_cost_none_does_not_imply_cost_above_u64_max() {
    assert!(total_cost(FIRST_UNREPRESENTABLE_WORDS).is_none());
    assert!(exact_cost(FIRST_UNREPRESENTABLE_WORDS) <= u128::from(u64::MAX));
    let words: u64 = kani::any();
    kani::cover!(
        total_cost(words).is_none() && exact_cost(words) <= u128::from(u64::MAX),
        "an unrepresentable cost that still fits in a u64"
    );
}

/// Monotonicity, first half (prefix-closed): `w1 <= w2` and a representable cost at
/// `w2` imply a representable cost at `w1`. Unbounded.
#[kani::proof]
#[kani::solver(cadical)]
fn representable_costs_are_prefix_closed() {
    let w1: u64 = kani::any();
    let w2: u64 = kani::any();
    kani::assume(w1 <= w2);
    if total_cost(w2).is_some() {
        assert!(total_cost(w1).is_some());
    }
}

/// Monotonicity, second half (order): `w1 <= w2` with both costs representable implies
/// `c1 <= c2`. **Bounded** to `w2 < 2^MONOTONE_PROOF_WORD_BITS`: comparing two
/// symbolic 64-bit products does not finish by bit-blasting (the unbounded
/// harness ran for over half an hour on CaDiCaL and on Z3 without a verdict).
/// The bound covers every memory affordable with less than
/// `exact_cost(2^18) = 135_004_160` gas. Beyond it, monotonicity follows from
/// `total_cost_is_exact` and the monotonicity of `3·w + floor(w²/512)` over
/// the integers, which is not machine-checked here.
#[kani::proof]
#[kani::solver(cadical)]
fn total_cost_is_monotone_bounded() {
    let w1: u64 = kani::any();
    let w2: u64 = kani::any();
    kani::assume(w1 <= w2);
    kani::assume(w2 < 1u64 << MONOTONE_PROOF_WORD_BITS);
    if let (Some(c1), Some(c2)) = (total_cost(w1), total_cost(w2)) {
        assert!(c1 <= c2);
    }
}

/// What `expand(offset, len)` must do, derived only from the specification
/// and computed in `u128`: `None` means it must fail; `Some((charge, words))`
/// means it must succeed, charging `charge` and leaving `words` words.
fn expected_expansion(
    current_words: u64,
    limit: u64,
    offset: u64,
    len: u64,
) -> Option<(u128, u128)> {
    let current = u128::from(current_words);
    if len == 0 {
        return Some((0, current));
    }
    let end = u128::from(offset).wrapping_add(u128::from(len));
    if end > u128::from(u64::MAX) {
        return None; // `offset + len` overflows the u64 address space.
    }
    let needed = end.div_ceil(u128::from(WORD_SIZE_U64));
    if needed <= current {
        return Some((0, current));
    }
    let needed = u64::try_from(needed).ok()?;
    if needed >= FIRST_UNREPRESENTABLE_WORDS {
        return None; // The cost is unrepresentable.
    }
    let delta = exact_cost(needed).wrapping_sub(exact_cost(current_words));
    if delta > u128::from(limit) {
        return None; // Not enough gas before the call.
    }
    Some((delta, u128::from(needed)))
}

/// `expand` succeeds exactly when the specification says it must, and then
/// charges exactly `exact_cost(new) - exact_cost(current)` (nothing when the
/// memory does not grow, nothing for `len == 0`) and leaves exactly the needed
/// size; it fails exactly when `offset + len` overflows, the cost is
/// unrepresentable, or the delta exceeds the gas available before the call,
/// and then neither the gas nor the memory size changes. Bounded by
/// `EXPAND_GAS_BOUND` (see there); offset and length are any `u64`.
#[kani::proof]
#[kani::unwind(130)]
#[kani::solver(cadical)]
fn expand_charges_exact_delta() {
    let current_words: u64 = kani::any();
    kani::assume(current_words <= EXPAND_MAX_WORDS);
    let current_bytes = current_words.wrapping_mul(WORD_SIZE_U64);
    let Ok(current_len) = usize::try_from(current_bytes) else {
        return;
    };
    let mut memory = Memory {
        data: alloc::vec![0u8; current_len],
    };
    let limit: u64 = kani::any();
    kani::assume(limit <= EXPAND_GAS_BOUND);
    let mut gas = Gas::new(limit);
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let expected = expected_expansion(current_words, limit, offset, len);

    let result = memory.expand(offset, len, &mut gas);
    let failed = result.is_err();

    let charged = u128::from(gas.used());
    let new_len = u128::try_from(memory.len()).ok();
    let word = u128::from(WORD_SIZE_U64);
    // `expand` and the specification agree on whether it succeeds.
    assert!(result.is_ok() == expected.is_some());
    match (result, expected) {
        (Ok(()), Some((charge, words))) => {
            assert_eq!(charged, charge);
            assert_eq!(new_len, Some(words.wrapping_mul(word)));
        }
        (Err(_), None) => {
            assert!(len > 0);
            assert_eq!(charged, 0);
            assert_eq!(memory.len(), current_len);
        }
        // Ruled out by the assertion above.
        (Ok(()), None) | (Err(_), Some(_)) => {}
    }

    kani::cover!(charged > 0, "an expansion that grows and charges");
    kani::cover!(
        charged > 0 && gas.remaining() == 0,
        "an expansion that spends exactly all the gas"
    );
    kani::cover!(failed && len > 0, "an expansion that fails");
}
