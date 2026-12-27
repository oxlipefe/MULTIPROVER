//! DUPN, SWAPN y EXCHANGE (EIP-8024) contra revm en Amsterdam: los 256
//! inmediatos, en el borde de underflow, con el stack lleno y truncados.
//!
//! No se compara el `gas_used` de la tx: incluye el gas intrínseco, que es otra
//! regla. Se compara lo que cada motor cobra **por encima de su propia** tx
//! vacía, que es el gas de ejecución.

use repo_b_common::primitives::Bytes;
use repo_b_evm::types::Spec;

use super::{ours_summary, revm_summary};
use crate::fixture::{PostCase, StateTest};
use crate::fuzz::generate::{TARGET, generate_case};
use crate::oracle::{Status, Summary};

const DUPN: u8 = 0xE6;
const OPS: [u8; 3] = [DUPN, 0xE7, 0xE8];
const STACK_LIMIT: usize = 1024;
const TX_GAS: u64 = 1_000_000;
/// Tope de palabras que el epílogo devuelve, desde el tope del stack.
const MAX_RETURNED_WORDS: usize = 24;
/// Más hondo que cualquier inmediato: SWAPN llega a 236.
const DEEPEST: usize = 240;

fn case(code: Vec<u8>) -> (StateTest, PostCase) {
    let mut case = generate_case(0x8024, 1);
    case.spec = Spec::Amsterdam;
    case.accounts.clear();
    case.to = Some(TARGET);
    case.calldata.clear();
    case.value = repo_b_common::primitives::U256::ZERO;
    case.gas_limit = TX_GAS;
    let mut test = case.to_state_test();
    test.env.slot_number = Some(1);
    test.pre.insert(
        TARGET,
        crate::fixture::FixtureAccount {
            balance: repo_b_common::primitives::U256::ZERO,
            nonce: 1,
            code: Bytes::from(code),
            storage: std::collections::BTreeMap::new(),
        },
    );
    let post = case.post_case();
    (test, post)
}

fn run_both(code: Vec<u8>) -> (Summary, Summary) {
    let (test, post) = case(code);
    let Ok(ours) = ours_summary(&test, &post, Spec::Amsterdam) else {
        panic!("la tx es válida para nuestro motor")
    };
    match revm_summary(&test, &post, Spec::Amsterdam) {
        Ok(revm) => (ours, revm),
        Err(e) => panic!("la tx es válida para revm: {e}"),
    }
}

/// `height` elementos distintos, el opcode, y un epílogo que devuelve los de
/// arriba de todo.
fn program(op: u8, immediate: Option<u8>, height: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for item in 1..=height {
        let [hi, lo] = u16::try_from(item).unwrap_or(u16::MAX).to_be_bytes();
        code.extend([0x61, hi, lo]);
    }
    code.push(op);
    let Some(immediate) = immediate else {
        return code;
    };
    code.push(immediate);
    let mut left = height.saturating_add(usize::from(op == DUPN));
    // En un stack lleno no hay lugar para el offset: se descarta el tope.
    if left >= STACK_LIMIT {
        code.push(0x50);
        left = left.saturating_sub(1);
    }
    // El epílogo nunca pide más de lo que hay: un underflow suyo taparía el
    // resultado del opcode.
    let words = u16::try_from(left.min(MAX_RETURNED_WORDS)).unwrap_or(0);
    for word in 0..words {
        let [hi, lo] = word.saturating_mul(32).to_be_bytes();
        code.extend([0x61, hi, lo, 0x52]);
    }
    let [hi, lo] = words.saturating_mul(32).to_be_bytes();
    code.extend([0x61, hi, lo, 0x5F, 0xF3]);
    code
}

/// Lo que un par de corridas tiene que compartir. Devuelve el status.
#[track_caller]
fn assert_agree(label: &str, code: Vec<u8>, empty: &(Summary, Summary)) -> Status {
    let (ours, revm) = run_both(code);
    assert_eq!(ours.status, revm.status, "{label}");
    assert_eq!(ours.output, revm.output, "{label}");
    // En un halt los dos consumen el gas entero: no hay intrínseco que restar.
    if ours.status == Status::Halt {
        assert_eq!(ours.gas_used, revm.gas_used, "{label}");
    } else {
        assert_eq!(
            ours.gas_used.checked_sub(empty.0.gas_used),
            revm.gas_used.checked_sub(empty.1.gas_used),
            "{label}"
        );
    }
    ours.status
}

/// La menor altura en la que NUESTRO motor no haltea, o `None`. El juicio es que
/// revm cambie en la misma.
fn needed_height(op: u8, immediate: u8) -> Option<usize> {
    let halts =
        |height: usize| run_both(program(op, Some(immediate), height)).0.status == Status::Halt;
    let (mut low, mut high) = (0usize, DEEPEST);
    if halts(high) {
        return None;
    }
    while high.saturating_sub(low) > 1 {
        let middle = low.midpoint(high);
        if halts(middle) {
            low = middle;
        } else {
            high = middle;
        }
    }
    Some(high)
}

/// El inmediato que falta al final del código es cero en los dos motores.
#[test]
fn a_truncated_immediate_agrees_with_revm() {
    let empty = run_both(vec![0x00]);
    for (op, needed) in [(DUPN, 145), (0xE7, 146), (0xE8, 17)] {
        for (height, status) in [
            (needed - 1, Status::Halt),
            (needed, Status::Success),
            (needed + 1, Status::Success),
        ] {
            let label = format!("{op:#04x} truncado sobre {height}");
            assert_eq!(
                assert_agree(&label, program(op, None, height), &empty),
                status,
                "{label}"
            );
        }
    }
}

/// Saltar al inmediato: vale solo si es `0x5B`, en los dos.
#[test]
fn jumping_into_the_immediate_agrees_with_revm() {
    let empty = run_both(vec![0x00]);
    for op in OPS {
        for immediate in 0..=u8::MAX {
            let label = format!("salto a {op:#04x} {immediate:#04x}");
            let code = vec![0x60, 4, 0x56, op, immediate, 0x00];
            let expected = if immediate == 0x5B {
                Status::Success
            } else {
                Status::Halt
            };
            assert_eq!(assert_agree(&label, code, &empty), expected, "{label}");
            // Al byte de después: un PUSH en el inmediato lo tapa.
            let code = vec![0x60, 5, 0x56, op, immediate, 0x5B, 0x00];
            let hidden = (0x60..=0x7F).contains(&immediate);
            let expected = if hidden {
                Status::Halt
            } else {
                Status::Success
            };
            assert_eq!(assert_agree(&label, code, &empty), expected, "{label}");
        }
    }
}

#[test]
fn every_immediate_agrees_with_revm_at_every_boundary() {
    let empty = run_both(vec![0x00]);
    let (mut succeeded, mut halted) = (0u32, 0u32);
    for op in OPS {
        for immediate in 0..=u8::MAX {
            let heights = match needed_height(op, immediate) {
                Some(needed) => vec![needed.saturating_sub(1), needed, 300, 1023, 1024],
                None => vec![300, 1024],
            };
            for height in heights {
                let label = format!("{op:#04x} {immediate:#04x} sobre {height}");
                match assert_agree(&label, program(op, Some(immediate), height), &empty) {
                    Status::Success => succeeded += 1,
                    _ => halted += 1,
                }
            }
        }
    }
    // 648 inmediatos válidos, 219 de DUPN: el halt de más en 1024 es el overflow.
    assert_eq!((succeeded, halted), (648 * 3 + 429, 648 + 219 + 120 * 2));
}
