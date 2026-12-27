//! Kani proofs for the gas counter and the EIP-150 forwarding rule.
//!
//! Compiled only under `cfg(kani)`: nothing here reaches the normal build or
//! the guest. The reference values (`64`) are written from the EIP, not taken
//! from the constants under test, so a wrong constant fails the proof.

use super::{Gas, max_forwardable};

/// EIP-150: the caller keeps `floor(remaining / 64)`.
const EIP150_RETENTION_DIVISOR: u64 = 64;

/// Length of the symbolic operation sequence in `remaining_never_exceeds_limit`.
/// That proof is bounded by this number of operations (each operand is fully
/// symbolic).
const GAS_SEQUENCE_LEN: usize = 8;

/// `Gas` with an arbitrary `remaining <= limit`, reached through the public
/// API (`new` + `consume`), so no state outside the type invariant is built.
fn any_gas() -> Gas {
    let limit: u64 = kani::any();
    let spent: u64 = kani::any();
    kani::assume(spent <= limit);
    let mut gas = Gas::new(limit);
    let consumed = gas.consume(spent);
    kani::assume(consumed.is_ok());
    gas
}

/// Atomic `consume`: on `Err`, `remaining` does not change; on `Ok`,
/// it decreases by exactly `amount`, and `Ok` happens iff `amount <= remaining`.
#[kani::proof]
#[kani::solver(cadical)]
fn consume_is_atomic() {
    let mut gas = any_gas();
    let before = gas.remaining();
    let limit = gas.limit();
    let amount: u64 = kani::any();
    match gas.consume(amount) {
        Ok(()) => {
            assert!(amount <= before);
            assert_eq!(before.checked_sub(gas.remaining()), Some(amount));
        }
        Err(_) => {
            assert!(amount > before);
            assert_eq!(gas.remaining(), before);
        }
    }
    assert_eq!(gas.limit(), limit);
}

/// Invariant: `remaining <= limit` and `used == limit - remaining`
/// after every step of any sequence of up to `GAS_SEQUENCE_LEN` operations
/// among `consume`, `consume_all` and `restore`, with symbolic operands.
#[kani::proof]
// One more than `GAS_SEQUENCE_LEN` (the attribute takes a literal).
#[kani::unwind(9)]
#[kani::solver(cadical)]
fn remaining_never_exceeds_limit() {
    let limit: u64 = kani::any();
    let mut gas = Gas::new(limit);
    let steps: usize = kani::any();
    kani::assume(steps <= GAS_SEQUENCE_LEN);
    for _ in 0..steps {
        let op: u8 = kani::any();
        let amount: u64 = kani::any();
        match op % 3 {
            0 => {
                let _ = gas.consume(amount);
            }
            1 => gas.consume_all(),
            _ => gas.restore(amount),
        }
        assert!(gas.remaining() <= gas.limit());
        assert_eq!(gas.limit(), limit);
        assert_eq!(gas.limit().checked_sub(gas.remaining()), Some(gas.used()));
    }
}

/// EIP-150: `max_forwardable(r) <= r` and
/// `r - max_forwardable(r) == floor(r / 64)` for every `r`.
#[kani::proof]
#[kani::solver(cadical)]
fn max_forwardable_retains_one_64th() {
    let remaining: u64 = kani::any();
    let forwardable = max_forwardable(remaining);
    assert!(forwardable <= remaining);
    assert_eq!(
        remaining.checked_sub(forwardable),
        Some(remaining / EIP150_RETENTION_DIVISOR)
    );
}
