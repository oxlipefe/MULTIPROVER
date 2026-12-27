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

/// Gas bound of `expand_charges_exact_delta`. The proof is bounded by it:
/// with at most this much gas, any successful expansion has at most
/// `EXPAND_MAX_WORDS` words, which keeps the byte buffer small enough for the
/// model checker. Offsets, lengths, the current size and the gas below this
/// bound are fully symbolic.
const EXPAND_GAS_BOUND: u64 = 3 * EXPAND_MAX_WORDS;
/// Largest memory, in words, that `expand_charges_exact_delta` can reach.
const EXPAND_MAX_WORDS: u64 = 4;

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

/// The stronger reading of the previous proof, "`None` means the exact cost exceeds
/// `u64::MAX`", is false: at `w = 2^32` the cost is `2^55 + 3·2^32`. This
/// harness is expected to fail and pins that counterexample.
#[kani::proof]
#[kani::should_panic]
#[kani::solver(cadical)]
fn total_cost_none_does_not_imply_cost_above_u64_max() {
    let words: u64 = kani::any();
    if total_cost(words).is_none() {
        assert!(exact_cost(words) > u128::from(u64::MAX));
    }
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

/// `expand` charges exactly `exact_cost(new) - exact_cost(current)`
/// when the memory grows and nothing when it does not; on error neither the
/// gas nor the memory size changes; `len == 0` touches nothing. Bounded by
/// `EXPAND_GAS_BOUND` (see there); offset and length are fully symbolic `u64`.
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

    let result = memory.expand(offset, len, &mut gas);

    let charged = u128::from(gas.used());
    let new_len = memory.len();
    match result {
        Err(_) => {
            assert_eq!(charged, 0);
            assert_eq!(new_len, current_len);
        }
        Ok(()) if len == 0 => {
            assert_eq!(charged, 0);
            assert_eq!(new_len, current_len);
        }
        Ok(()) => {
            // `offset + len` did not overflow, or `expand` would have failed.
            let end = u128::from(offset).wrapping_add(u128::from(len));
            let word = u128::from(WORD_SIZE_U64);
            let needed_words = end.div_ceil(word);
            let current = u128::from(current_words);
            if needed_words <= current {
                assert_eq!(charged, 0);
                assert_eq!(new_len, current_len);
            } else {
                let Ok(needed) = u64::try_from(needed_words) else {
                    panic!("a successful expansion needs a u64 word count");
                };
                let delta = exact_cost(needed).wrapping_sub(exact_cost(current_words));
                assert_eq!(charged, delta);
                assert_eq!(
                    u128::try_from(new_len).ok(),
                    Some(needed_words.wrapping_mul(word))
                );
            }
        }
    }
}
