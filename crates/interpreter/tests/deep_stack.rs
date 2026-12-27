//! EIP-8024 — DUPN (`0xE6`), SWAPN (`0xE7`) y EXCHANGE (`0xE8`) desde Amsterdam.
//!
//! La tabla de inmediatos se recorre entera, y lo esperado sale del CODIFICADOR
//! del EIP (profundidad → byte), no del decodificador del intérprete.

use std::collections::BTreeMap;

use repo_b_common::primitives::{Bytes, U256};
use repo_b_common::spec::Spec;
use repo_b_interpreter::opcode::{
    DUP1, DUPN, EXCHANGE, JUMP, JUMPDEST, MSTORE, PC, POP, PUSH0, PUSH1, RETURN, STOP, SWAPN,
};
use repo_b_interpreter::{Halt, Interpreter, InterpreterOutcome, STACK_LIMIT};

mod support;
use support::{NoopHost, run_frame};

const PUSH2: u8 = 0x61;
const GAS: u64 = 1_000_000;
const VERYLOW: u64 = 3;
const DEEP_STACK_OPS: [u8; 3] = [DUPN, SWAPN, EXCHANGE];

fn run_with(code: &[u8], gas: u64, spec: Spec) -> InterpreterOutcome {
    run_frame(
        Interpreter::for_code(Bytes::copy_from_slice(code), gas, spec),
        &mut NoopHost,
    )
}

fn run(code: &[u8]) -> InterpreterOutcome {
    run_with(code, GAS, Spec::Amsterdam)
}

fn halt(reason: Halt) -> InterpreterOutcome {
    InterpreterOutcome::Halt {
        reason,
        gas_used: GAS,
    }
}

#[track_caller]
fn narrow(value: usize) -> u8 {
    match u8::try_from(value) {
        Ok(byte) => byte,
        Err(e) => panic!("{value} no entra en un byte: {e}"),
    }
}

/// Los dos bytes de un `PUSH2`.
#[track_caller]
fn be_bytes(value: usize) -> [u8; 2] {
    [narrow(value >> 8), narrow(value & 0xFF)]
}

/// `encode_single` del EIP: 17..=235 → byte.
fn encode_single(n: usize) -> u8 {
    let byte = if n <= 144 { n + 111 } else { n - 145 };
    narrow(byte)
}

/// `encode_pair` del EIP: `1 <= n < m`, `n + m <= 30` → byte.
fn encode_pair(n: usize, m: usize) -> u8 {
    let (q, r) = if m <= 16 {
        (n - 1, m - 1)
    } else {
        (29 - m, n - 1)
    };
    narrow(16 * q + r) ^ 143
}

fn singles() -> BTreeMap<u8, usize> {
    (17..=235).map(|n| (encode_single(n), n)).collect()
}

fn pairs() -> BTreeMap<u8, (usize, usize)> {
    (1..=14usize)
        .flat_map(|n| (n + 1..=30 - n).map(move |m| (n, m)))
        .map(|(n, m)| (encode_pair(n, m), (n, m)))
        .collect()
}

/// Apila `1, 2, …, height`: el tope vale `height`.
fn push_ascending(height: usize) -> Vec<u8> {
    (1..=height)
        .flat_map(|i| {
            let [hi, lo] = be_bytes(i);
            [PUSH2, hi, lo]
        })
        .collect()
}

/// El stack esperado de `push_ascending`, con el tope PRIMERO.
fn ascending_from_top(height: usize) -> Vec<usize> {
    (1..=height).rev().collect()
}

/// Corre `op imm` sobre `height` elementos y devuelve el stack entero, tope
/// primero: el epílogo lo vuelca a memoria palabra por palabra.
#[track_caller]
fn stack_after(op: u8, immediate: u8, height: usize, height_after: usize) -> Vec<usize> {
    let mut code = push_ascending(height);
    code.extend([op, immediate]);
    let offset = |word: usize| be_bytes(word * 32);
    for word in 0..height_after {
        let [hi, lo] = offset(word);
        code.extend([PUSH2, hi, lo, MSTORE]);
    }
    let [hi, lo] = offset(height_after);
    code.extend([PUSH2, hi, lo, PUSH0, RETURN]);
    match run(&code) {
        InterpreterOutcome::Success { output, .. } => output
            .chunks(32)
            .map(|word| U256::from_be_slice(word).to::<usize>())
            .collect(),
        other => panic!("{op:#04x} {immediate:#04x} sobre {height}: {other:?}"),
    }
}

/// Elementos que `op` necesita para el inmediato `immediate`; `None` si el byte
/// es inválido.
fn required_height(op: u8, immediate: u8) -> Option<usize> {
    match op {
        DUPN => singles().get(&immediate).copied(),
        SWAPN => singles().get(&immediate).map(|n| n + 1),
        _ => pairs().get(&immediate).map(|(_, m)| m + 1),
    }
}

#[test]
fn dupn_copies_the_nth_item_for_every_valid_immediate() {
    let singles = singles();
    assert_eq!(singles.len(), 219);
    for (immediate, n) in singles {
        let mut expected = ascending_from_top(n);
        expected.insert(0, expected[n - 1]);
        assert_eq!(stack_after(DUPN, immediate, n, n + 1), expected, "n={n}");
    }
}

#[test]
fn swapn_exchanges_the_top_with_item_n_plus_one_for_every_valid_immediate() {
    for (immediate, n) in singles() {
        let mut expected = ascending_from_top(n + 1);
        expected.swap(0, n);
        assert_eq!(
            stack_after(SWAPN, immediate, n + 1, n + 1),
            expected,
            "n={n}"
        );
    }
}

/// Un elemento de más debajo del más hondo: nada fuera del par se mueve.
#[test]
fn exchange_swaps_exactly_its_pair_for_every_valid_immediate() {
    let pairs = pairs();
    assert_eq!(pairs.len(), 210);
    for (immediate, (n, m)) in pairs {
        let height = m + 2;
        let mut expected = ascending_from_top(height);
        expected.swap(n, m);
        assert_eq!(
            stack_after(EXCHANGE, immediate, height, height),
            expected,
            "n={n} m={m}"
        );
    }
}

/// Vectores escritos en el EIP, sin pasar por ningún codificador.
#[test]
fn the_immediates_decode_as_the_eip_vectors() {
    let singles = singles();
    assert_eq!(singles.get(&0x00), Some(&145));
    assert_eq!(singles.get(&0x5A), Some(&235));
    assert_eq!(singles.get(&0x80), Some(&17));
    assert_eq!(singles.get(&0xFF), Some(&144));
    let pairs = pairs();
    assert_eq!(pairs.get(&0x9D), Some(&(2, 3)));
    assert_eq!(pairs.get(&0x2F), Some(&(1, 19)));
    assert_eq!(pairs.get(&0x50), Some(&(14, 16)));
    assert_eq!(pairs.get(&0x51), Some(&(14, 15)));
    assert_eq!(pairs.get(&0x00), Some(&(9, 16)));
}

/// Los rangos prohibidos difieren: `0x52..=0x5A` vale en DUPN/SWAPN y no en
/// EXCHANGE. Con el stack lleno de sobra el único halt posible es el inmediato.
#[test]
fn every_other_immediate_halts_and_consumes_all_gas() {
    for op in DEEP_STACK_OPS {
        let first_invalid = if op == EXCHANGE { 0x52 } else { 0x5B };
        for immediate in 0..=u8::MAX {
            let mut code = push_ascending(300);
            code.extend([op, immediate, STOP]);
            let outcome = run(&code);
            if (first_invalid..0x80).contains(&immediate) {
                assert_eq!(
                    outcome,
                    halt(Halt::InvalidImmediateEncoding),
                    "{op:#04x} {immediate:#04x}"
                );
            } else {
                assert!(outcome.is_success(), "{op:#04x} {immediate:#04x}");
            }
        }
    }
}

#[test]
fn one_item_short_underflows_at_every_depth() {
    for op in DEEP_STACK_OPS {
        for immediate in 0..=u8::MAX {
            let Some(height) = required_height(op, immediate) else {
                continue;
            };
            for (items, enough) in [(height - 1, false), (height, true)] {
                let mut code = push_ascending(items);
                code.extend([op, immediate, STOP]);
                let outcome = run(&code);
                if enough {
                    assert!(outcome.is_success(), "{op:#04x} {immediate:#04x} {items}");
                } else {
                    assert_eq!(
                        outcome,
                        halt(Halt::StackUnderflow),
                        "{op:#04x} {immediate:#04x} {items}"
                    );
                }
            }
        }
    }
}

/// DUPN agrega un elemento: en 1023 entra justo, en 1024 desborda. SWAPN y
/// EXCHANGE no agregan ninguno y corren con el stack lleno.
#[test]
fn only_dupn_overflows_a_full_stack() {
    let at = |op: u8, height: usize| {
        let mut code = push_ascending(height);
        code.extend([op, 0x80, STOP]);
        run(&code)
    };
    assert!(at(DUPN, STACK_LIMIT - 1).is_success());
    assert_eq!(at(DUPN, STACK_LIMIT), halt(Halt::StackOverflow));
    assert!(at(SWAPN, STACK_LIMIT).is_success());
    assert!(at(EXCHANGE, STACK_LIMIT).is_success());
}

#[test]
fn each_one_costs_exactly_three_gas() {
    for op in DEEP_STACK_OPS {
        // 0x8E: n = 31 en DUPN/SWAPN, (1, 2) en EXCHANGE.
        let mut code = push_ascending(32);
        code.extend([op, 0x8E, STOP]);
        let pushes = 32 * VERYLOW;
        let exact = pushes + VERYLOW;
        assert_eq!(
            run_with(&code, exact, Spec::Amsterdam),
            InterpreterOutcome::Success {
                output: Bytes::new(),
                gas_used: exact
            }
        );
        assert_eq!(
            run_with(&code, exact - 1, Spec::Amsterdam),
            InterpreterOutcome::Halt {
                reason: Halt::OutOfGas,
                gas_used: exact - 1
            }
        );
    }
}

/// El gas se cobra primero; el inmediato se decodifica antes de mirar el stack.
#[test]
fn gas_comes_before_the_immediate_and_the_immediate_before_the_stack() {
    for op in DEEP_STACK_OPS {
        assert_eq!(
            run_with(&[op, 0x5B], VERYLOW - 1, Spec::Amsterdam),
            InterpreterOutcome::Halt {
                reason: Halt::OutOfGas,
                gas_used: VERYLOW - 1
            }
        );
        assert_eq!(run(&[op, 0x5B]), halt(Halt::InvalidImmediateEncoding));
        assert_eq!(run(&[op, 0x80]), halt(Halt::StackUnderflow));
    }
}

/// Fuera del código el inmediato es cero, que es válido: 145 en DUPN/SWAPN y
/// (9, 16) en EXCHANGE. Después el frame termina como si hubiera un STOP.
#[test]
fn an_immediate_past_the_end_of_the_code_reads_as_zero() {
    for (op, height) in [(DUPN, 145), (SWAPN, 146), (EXCHANGE, 17)] {
        let mut code = push_ascending(height);
        code.push(op);
        assert!(run(&code).is_success(), "{op:#04x}");
        let mut code = push_ascending(height - 1);
        code.push(op);
        assert_eq!(run(&code), halt(Halt::StackUnderflow), "{op:#04x}");
    }
}

#[test]
fn the_program_counter_skips_the_immediate() {
    for op in DEEP_STACK_OPS {
        let mut code = push_ascending(32);
        code.extend([op, 0x80, PC, PUSH0, MSTORE, PUSH1, 0x20, PUSH0, RETURN]);
        match run(&code) {
            InterpreterOutcome::Success { output, .. } => {
                assert_eq!(U256::from_be_slice(&output), U256::from(32 * 3 + 2));
            }
            other => panic!("{op:#04x}: {other:?}"),
        }
    }
}

/// El análisis de JUMPDEST no salta el inmediato: un `0x5B` ahí ES un destino.
#[test]
fn a_jump_to_an_immediate_0x5b_is_valid() {
    for op in DEEP_STACK_OPS {
        // PUSH1 4 JUMP op 0x5B STOP
        assert!(run(&[PUSH1, 4, JUMP, op, JUMPDEST, STOP]).is_success());
        // Llegar por el opcode en vez de por el salto es un inmediato inválido.
        assert_eq!(
            run(&[op, JUMPDEST, STOP]),
            halt(Halt::InvalidImmediateEncoding)
        );
    }
}

#[test]
fn a_jump_to_any_other_immediate_is_invalid() {
    for op in DEEP_STACK_OPS {
        assert_eq!(
            run(&[PUSH1, 4, JUMP, op, 0x80, STOP]),
            halt(Halt::InvalidJump)
        );
        // Un PUSH1 en el lugar del inmediato sí tapa el byte que le sigue.
        assert_eq!(
            run(&[PUSH1, 5, JUMP, op, PUSH1, JUMPDEST, STOP]),
            halt(Halt::InvalidJump)
        );
        // El JUMPDEST que sigue a un inmediato válido es un destino.
        assert!(run(&[PUSH1, 5, JUMP, op, 0x80, JUMPDEST, STOP]).is_success());
    }
}

/// Antes de Amsterdam no existen, y el código de contratos viejos que los lleva
/// en un JUMPDEST sigue saltando igual.
#[test]
fn before_amsterdam_they_are_unknown_opcodes() {
    for spec in [Spec::Paris, Spec::Prague, Spec::Osaka, Spec::Bpo2] {
        for op in DEEP_STACK_OPS {
            let mut code = push_ascending(300);
            code.extend([op, 0x80, STOP]);
            assert_eq!(
                run_with(&code, GAS, spec),
                halt(Halt::OpcodeNotFound),
                "{op:#04x} en {spec:?}"
            );
            assert!(run_with(&[PUSH1, 4, JUMP, op, JUMPDEST, STOP], GAS, spec).is_success());
        }
    }
}

/// DUP y SWAP de un byte siguen midiendo un byte al lado de los nuevos.
#[test]
fn they_compose_with_the_one_byte_stack_opcodes() {
    let mut code = push_ascending(17);
    // DUPN 17 trae el 1; DUP1 lo repite; EXCHANGE (1, 2) cambia el segundo por
    // el tercero, así que debajo del tope queda el 17.
    code.extend([DUPN, 0x80, DUP1, EXCHANGE, 0x8E, POP]);
    code.extend([PUSH0, MSTORE, PUSH1, 0x20, PUSH0, RETURN]);
    match run(&code) {
        InterpreterOutcome::Success { output, .. } => {
            assert_eq!(U256::from_be_slice(&output), U256::from(17));
        }
        other => panic!("{other:?}"),
    }
}
