//! El gas de estado de Amsterdam (EIP-8037) visto desde la tx: cuánto se cobra,
//! de qué bolsa sale y qué vuelve cuando el estado no llega a existir.
//!
//! Los totales están sumados a mano desde la spec del fork; ninguno se deriva de
//! las constantes del motor.

mod support;

use repo_b_common::authorization::{Authorization, delegation_designator};
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::result::{ExecutionOutcome, ExecutionResult};
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const BALANCE: u64 = 1_000_000_000_000;
/// Una cuenta que ningún estado de estos tests contiene.
const FRESH: Address = Address::new([0x77; 20]);
/// Una EOA que ya existe.
const EXISTING: Address = Address::new([0x88; 20]);
const CAP: u64 = 16_777_216;
/// 120 bytes de estado a 1530.
const NEW_ACCOUNT: u64 = 183_600;
/// 23 bytes de estado a 1530.
const NEW_DELEGATION: u64 = 35_190;

const STOP: &[u8] = &[0x00];
const INVALID: u8 = 0xFE;

fn state(code: &[u8], balance: u64) -> MemState {
    MemState::new()
        .with_eoa(SENDER, BALANCE, 0)
        .with_eoa(EXISTING, 1, 0)
        .with_contract(CONTRACT, code, balance)
}

fn big_block(spec: Spec) -> BlockEnv {
    BlockEnv {
        gas_limit: u64::from(u32::MAX) * 2,
        ..env(spec)
    }
}

fn tx(to: Option<Address>, value: u64, gas_limit: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to,
        value: U256::from(value),
        input: Bytes::new(),
        gas_limit,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

/// `(authority, delegada, nonce)` por tupla.
fn set_code_tx(
    to: Address,
    value: u64,
    gas: u64,
    auths: &[(Address, Address, u64)],
) -> Transaction {
    Transaction {
        tx_type: TxType::Eip7702,
        gas_price: None,
        max_fee_per_gas: Some(u128::from(BASE_FEE)),
        max_priority_fee_per_gas: Some(0),
        authorization_list: auths
            .iter()
            .map(|(authority, address, nonce)| Authorization {
                chain_id: U256::ZERO,
                address: *address,
                nonce: *nonce,
                authority: Some(*authority),
            })
            .collect(),
        ..tx(Some(to), value, gas)
    }
}

#[track_caller]
fn run(spec: Spec, tx: &Transaction, state: &MemState) -> ExecutionOutcome {
    match OwnVm::new().execute_tx(tx, &big_block(spec), state) {
        Ok(outcome) => outcome,
        Err(err) => panic!("la tx tenía que ser válida: {err}"),
    }
}

fn is_halt(outcome: &ExecutionOutcome) -> bool {
    matches!(outcome.result, ExecutionResult::Halt { .. })
}

/// Pinea el costo EXACTO: alcanza con `cost`, y con uno menos la tx haltea.
#[track_caller]
fn assert_exact_cost(name: &str, tx: &Transaction, state: &MemState, cost: u64) {
    let with_gas = |gas_limit| Transaction {
        gas_limit,
        ..tx.clone()
    };
    let enough = run(Spec::Amsterdam, &with_gas(cost), state);
    assert!(enough.result.is_success(), "{name}: {:?}", enough.result);
    assert_eq!(enough.result.gas_used(), cost, "{name}");
    let short = run(Spec::Amsterdam, &with_gas(cost - 1), state);
    assert!(is_halt(&short), "{name}: con uno menos debía haltear");
    assert_eq!(
        short.result.gas_used(),
        cost - 1,
        "{name}: haltea cobrando todo"
    );
}

fn touched(outcome: &ExecutionOutcome, addr: Address) -> bool {
    outcome.state_changes.iter().any(|u| u.address == addr)
}

#[test]
fn sending_value_to_a_fresh_account_pays_for_its_state() {
    let state = state(STOP, 0);
    let send = tx(Some(FRESH), 1, 0);
    assert_exact_cost("cuenta nueva", &send, &state, 21_000 + NEW_ACCOUNT);
    // Una cuenta que ya existe, o una tx sin value, no crean nada. Tampoco se
    // cobra antes de Amsterdam.
    for (spec, to, value, cost) in [
        (Spec::Amsterdam, EXISTING, 1, 21_000),
        (Spec::Amsterdam, FRESH, 0, 15_000),
        (Spec::Osaka, FRESH, 1, 21_000),
    ] {
        let outcome = run(spec, &tx(Some(to), value, 1_000_000), &state);
        assert_eq!(outcome.result.gas_used(), cost, "{spec:?} {to} {value}");
    }
}

#[test]
fn a_tx_that_cannot_pay_its_first_charges_moves_nothing_but_the_nonce_and_the_fee() {
    let outcome = run(
        Spec::Amsterdam,
        &tx(Some(FRESH), 1, 21_000 + NEW_ACCOUNT - 1),
        &state(STOP, 0),
    );
    assert!(is_halt(&outcome));
    assert!(!touched(&outcome, FRESH));
    let sender = outcome.state_changes.iter().find(|u| u.address == SENDER);
    assert_eq!(sender.and_then(|u| u.nonce), Some(1));

    let create = run(
        Spec::Amsterdam,
        &tx(None, 0, 24_000 + NEW_ACCOUNT - 1),
        &state(STOP, 0),
    );
    assert!(is_halt(&create));
    let sender = create.state_changes.iter().find(|u| u.address == SENDER);
    assert_eq!(sender.and_then(|u| u.nonce), Some(1));
    assert_eq!(create.state_changes.len(), 1);
}

#[test]
fn a_creation_pays_for_its_account_and_its_code() {
    let state = state(STOP, 0);
    assert_exact_cost("vacía", &tx(None, 0, 0), &state, 24_000 + NEW_ACCOUNT);
    // PUSH1 1 PUSH1 0 RETURN: despliega un byte. Intrínseco 24000 + 2 + 17·4;
    // ejecución 9; depósito: 6 de hash y 1530 de estado.
    let deploy = Transaction {
        input: Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0xF3]),
        ..tx(None, 0, 0)
    };
    assert_exact_cost(
        "un byte",
        &deploy,
        &state,
        24_070 + 9 + 6 + 1_530 + NEW_ACCOUNT,
    );
    // Hasta Osaka el depósito son 200 por byte y nada más.
    let gas_limit = 1_000_000;
    let osaka = run(
        Spec::Osaka,
        &Transaction {
            gas_limit,
            ..deploy
        },
        &state,
    );
    assert_eq!(osaka.result.gas_used(), 53_070 + 9 + 200);
    // 33 bytes son dos palabras de hash y dos de memoria.
    let deploy = Transaction {
        input: Bytes::from_static(&[0x60, 0x21, 0x60, 0x00, 0xF3]),
        ..tx(None, 0, 0)
    };
    let cost = 24_070 + 12 + 12 + 33 * 1_530 + NEW_ACCOUNT;
    assert_exact_cost("dos palabras", &deploy, &state, cost);
}

#[test]
fn a_collision_forfeits_execution_gas_but_not_the_reservoir() {
    let target = SENDER.create(0);
    let state = MemState::new()
        .with_eoa(SENDER, BALANCE, 0)
        .with_contract(target, STOP, 0);
    let outcome = run(Spec::Amsterdam, &tx(None, 0, CAP + 500_000), &state);
    assert!(is_halt(&outcome));
    assert_eq!(outcome.result.gas_used(), CAP);
}

#[test]
fn authorizations_pay_for_what_they_find() {
    let delegated = MemState::new()
        .with_eoa(SENDER, BALANCE, 0)
        .with_eoa(EXISTING, 1, 0)
        .with_eoa(CONTRACT, 1, 0)
        .with_contract(FRESH, &delegation_designator(CONTRACT), 0);
    let clean = state(STOP, 0);
    let zero = Address::ZERO;
    // Base de una tx con una tupla: 12000 + 3000 + 7816.
    const ONE: u64 = 22_816;
    let cases: Vec<(&str, &MemState, Transaction, u64)> = vec![
        (
            "cuenta existente: escribirla y delegarla",
            &clean,
            set_code_tx(CONTRACT, 0, 0, &[(EXISTING, CONTRACT, 0)]),
            ONE + 9_000 + NEW_DELEGATION,
        ),
        (
            "cuenta inexistente: además, crearla",
            &clean,
            set_code_tx(CONTRACT, 0, 0, &[(FRESH, CONTRACT, 0)]),
            ONE + 9_000 + NEW_DELEGATION + NEW_ACCOUNT,
        ),
        (
            "el sender ya pagó su escritura",
            &clean,
            set_code_tx(CONTRACT, 0, 0, &[(SENDER, CONTRACT, 1)]),
            ONE + NEW_DELEGATION,
        ),
        (
            "con value, el destinatario también; su delegada fría cuesta 3000",
            &clean,
            set_code_tx(EXISTING, 1, 0, &[(EXISTING, CONTRACT, 0)]),
            ONE + 6_000 + NEW_DELEGATION + 3_000,
        ),
        (
            "sin value, el destinatario paga la escritura",
            &clean,
            set_code_tx(EXISTING, 0, 0, &[(EXISTING, CONTRACT, 0)]),
            ONE + 9_000 + NEW_DELEGATION + 3_000,
        ),
        (
            "una delegada ya caliente cuesta 100",
            &clean,
            set_code_tx(EXISTING, 0, 0, &[(EXISTING, SENDER, 0)]),
            ONE + 9_000 + NEW_DELEGATION + 100,
        ),
        (
            "la misma cuenta dos veces paga una sola",
            &clean,
            set_code_tx(
                CONTRACT,
                0,
                0,
                &[(EXISTING, CONTRACT, 0), (EXISTING, SENDER, 1)],
            ),
            ONE + 7_816 + 9_000 + NEW_DELEGATION,
        ),
        (
            "limpiar no escribe un designator",
            &clean,
            set_code_tx(CONTRACT, 0, 0, &[(EXISTING, zero, 0)]),
            ONE + 9_000,
        ),
        (
            "limpiar y después delegar sí lo paga",
            &clean,
            set_code_tx(
                CONTRACT,
                0,
                0,
                &[(EXISTING, zero, 0), (EXISTING, CONTRACT, 1)],
            ),
            ONE + 7_816 + 9_000 + NEW_DELEGATION,
        ),
        (
            "re-delegar una cuenta que ya lo estaba no crea estado",
            &delegated,
            set_code_tx(CONTRACT, 0, 0, &[(FRESH, EXISTING, 1)]),
            ONE + 9_000,
        ),
        (
            "una tupla que se saltea solo paga su base",
            &clean,
            set_code_tx(CONTRACT, 0, 0, &[(EXISTING, CONTRACT, 5)]),
            ONE,
        ),
    ];
    for (name, state, tx, cost) in cases {
        if cost == ONE {
            let gas_limit = ONE;
            let outcome = run(Spec::Amsterdam, &Transaction { gas_limit, ..tx }, state);
            assert!(outcome.result.is_success(), "{name}");
            continue;
        }
        assert_exact_cost(name, &tx, state, cost);
    }
}

#[test]
fn an_authorization_survives_a_failing_call_but_not_a_failed_preparation() {
    let failing = state(&[INVALID], 0);
    let tx = |gas_limit| set_code_tx(CONTRACT, 0, gas_limit, &[(EXISTING, CONTRACT, 0)]);
    // El código haltea: la delegación queda y su estado se cobra, aun viniendo
    // del reservorio.
    let halted = run(Spec::Amsterdam, &tx(CAP + 100_000), &failing);
    assert!(is_halt(&halted));
    assert!(touched(&halted, EXISTING));
    assert_eq!(halted.result.gas_used(), CAP + NEW_DELEGATION);

    // Alcanza para la primera autorización y no para la segunda: la tx no
    // arranca y la que ya se había aplicado tampoco queda.
    let two = [(EXISTING, CONTRACT, 0), (FRESH, CONTRACT, 0)];
    let gas_limit = 22_816 + 7_816 + 9_000 + NEW_DELEGATION + 100_000;
    let aborted = run(
        Spec::Amsterdam,
        &set_code_tx(CONTRACT, 0, gas_limit, &two),
        &failing,
    );
    assert_eq!(aborted.result.gas_used(), gas_limit);
    assert!(is_halt(&aborted));
    assert!(!touched(&aborted, EXISTING));
}

#[test]
fn a_halt_burns_the_execution_grant_and_returns_the_reservoir() {
    let state = state(&[INVALID], 0);
    for (gas_limit, burnt) in [(CAP - 1, CAP - 1), (CAP, CAP), (CAP + 1_000_000, CAP)] {
        let outcome = run(Spec::Amsterdam, &tx(Some(CONTRACT), 0, gas_limit), &state);
        assert!(is_halt(&outcome));
        assert_eq!(outcome.result.gas_used(), burnt, "gas_limit {gas_limit}");
    }
}

#[test]
fn a_precompile_runs_on_what_the_preparation_left() {
    // IDENTITY sin datos cuesta 15; con value, la cuenta de la precompile nace.
    let identity = Address::with_last_byte(4);
    let state = state(STOP, 0);
    assert_exact_cost("sin value", &tx(Some(identity), 0, 0), &state, 15_015);
    let cost = 21_015 + NEW_ACCOUNT;
    assert_exact_cost("con value", &tx(Some(identity), 1, 0), &state, cost);
    // Falla por gas con reservorio: el estado no nació y no se cobra. BLAKE2F
    // sin datos es inválida.
    let blake2f = Address::with_last_byte(9);
    let failed = run(
        Spec::Amsterdam,
        &tx(Some(blake2f), 1, CAP + 400_000),
        &state,
    );
    assert!(is_halt(&failed));
    assert_eq!(failed.result.gas_used(), CAP);
}

/// `CREATE(value, 0, len)` y termina.
fn create_code(value: u8, init_code: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    for (offset, byte) in init_code.iter().enumerate() {
        code.extend([0x60, *byte, 0x60, offset as u8, 0x53]); // MSTORE8
    }
    code.extend([0x60, init_code.len() as u8, 0x5F, 0x60, value, 0xF0, 0x00]);
    code
}

#[test]
fn the_create_opcode_pays_for_the_account_only_if_it_is_born() {
    // PUSH1 PUSH0 PUSH1 = 8, más 12000 de CREATE.
    let base = 15_000 + 8 + 12_000;
    let empty = tx(Some(CONTRACT), 0, 1_000_000);
    let gas = |tx: &Transaction, code: &[u8], balance| {
        let outcome = run(Spec::Amsterdam, tx, &state(code, balance));
        assert!(outcome.result.is_success());
        outcome.result.gas_used()
    };
    assert_eq!(gas(&empty, &create_code(0, &[]), 0), base + NEW_ACCOUNT);
    // Sin fondos la creación no se intenta: ni cuenta ni gas del hijo.
    assert_eq!(gas(&empty, &create_code(5, &[]), 4), base);
    assert_eq!(gas(&empty, &create_code(5, &[]), 5), base + NEW_ACCOUNT);
    // El initcode revierte (5F5FFD): 3·(3+3+3) de MSTORE8, 3 de memoria, 2 de
    // palabra de initcode y 4 del hijo. La cuenta se devuelve.
    let reverting = create_code(0, &[0x5F, 0x5F, 0xFD]);
    assert_eq!(gas(&empty, &reverting, 0), base + 27 + 3 + 2 + 4);
    // El initcode haltea: se pierde su gas, no el reservorio que recibió.
    let halting = create_code(0, &[INVALID]);
    let rich = tx(Some(CONTRACT), 0, CAP + 1_000_000);
    assert!(gas(&rich, &halting, 0) < CAP);
}

#[test]
fn the_new_account_is_paid_before_the_gas_of_the_child_is_split() {
    // El hijo se queda con 63/64 de lo que hay DESPUÉS de pagar la cuenta. Con
    // un initcode que quema todo, al padre le queda un 64avo: con la cuenta
    // pagada del gas de ejecución y devuelta tras el fallo.
    let gas_limit = 1_000_000;
    let outcome = run(
        Spec::Amsterdam,
        &tx(Some(CONTRACT), 0, gas_limit),
        &state(&create_code(0, &[INVALID]), 0),
    );
    // 15000 + 8 + 12000 + (9 de MSTORE8 + 3 de memoria + 2 de initcode).
    let before_split = gas_limit - 27_022 - NEW_ACCOUNT;
    let left = before_split / 64 + NEW_ACCOUNT;
    assert_eq!(outcome.result.gas_used(), gas_limit - left);
}

#[test]
fn a_failed_parent_gives_back_the_state_of_its_successful_children() {
    // Crea una cuenta y después haltea: el reservorio vuelve entero.
    let mut code = create_code(0, &[]);
    code.pop();
    code.push(INVALID);
    let outcome = run(
        Spec::Amsterdam,
        &tx(Some(CONTRACT), 0, CAP + 1_000_000),
        &state(&code, 0),
    );
    assert!(is_halt(&outcome));
    assert_eq!(outcome.result.gas_used(), CAP);

    // Revierte sin reservorio: la cuenta salió del gas de ejecución y vuelve.
    code.pop();
    code.extend([0x5F, 0x5F, 0xFD]);
    let outcome = run(
        Spec::Amsterdam,
        &tx(Some(CONTRACT), 0, 1_000_000),
        &state(&code, 0),
    );
    assert!(matches!(outcome.result, ExecutionResult::Revert { .. }));
    assert_eq!(outcome.result.gas_used(), 15_000 + 8 + 12_000 + 4);
}

#[test]
fn the_gas_limit_may_exceed_the_execution_cap_only_since_amsterdam() {
    let state = MemState::new()
        .with_eoa(SENDER, u64::MAX, 0)
        .with_eoa(EXISTING, 1, 0);
    let accepts = |spec, gas_limit| {
        OwnVm::new()
            .execute_tx(&tx(Some(EXISTING), 0, gas_limit), &big_block(spec), &state)
            .is_ok()
    };
    assert!(accepts(Spec::Osaka, CAP));
    assert!(!accepts(Spec::Osaka, CAP + 1));
    assert!(accepts(Spec::Amsterdam, CAP + 1));
    assert!(accepts(Spec::Amsterdam, 4_294_967_295));
    assert!(!accepts(Spec::Amsterdam, 4_294_967_296));
}

#[test]
fn neither_the_intrinsic_gas_nor_the_floor_may_exceed_the_execution_cap() {
    let state = state(STOP, 0);
    let accepts = |tx: &Transaction| {
        OwnVm::new()
            .execute_tx(tx, &big_block(Spec::Amsterdam), &state)
            .is_ok()
    };
    // Floor: 15000 + 64·n cruza 2^24 entre estos dos tamaños.
    let with_data = |len| Transaction {
        input: Bytes::from(vec![0; len]),
        ..tx(Some(EXISTING), 0, 100_000_000)
    };
    assert!(accepts(&with_data(261_909)));
    assert!(!accepts(&with_data(261_910)));
    // Intrínseco: 15000 + 7816·n, sin un byte de calldata.
    let with_auths = |count| set_code_tx(EXISTING, 0, 100_000_000, &vec![(FRESH, FRESH, 9); count]);
    assert!(accepts(&with_auths(2_144)));
    assert!(!accepts(&with_auths(2_145)));
}

#[test]
fn a_system_call_starts_with_its_own_addresses_warm_since_amsterdam() {
    // ADDRESS BALANCE POP CALLER BALANCE POP COINBASE BALANCE POP.
    let code = [0x30, 0x31, 0x50, 0x33, 0x31, 0x50, 0x41, 0x31, 0x50];
    let state = state(&code, 0).with_contract(FRESH, &delegation_designator(CONTRACT), 0);
    let gas = |spec, to| {
        let mut vm = OwnVm::new();
        assert!(vm.begin_block(&env(spec), &state).is_ok());
        match vm.system_call_in_block(to, Bytes::new()) {
            Ok(outcome) => outcome.result.gas_used(),
            Err(err) => panic!("la system call falló: {err}"),
        }
    };
    // Tres veces 2 + acceso + 2.
    assert_eq!(gas(Spec::Osaka, CONTRACT), 12 + 3 * 2_600);
    assert_eq!(gas(Spec::Amsterdam, CONTRACT), 12 + 3 * 100);
    // Resolver una delegación fría se paga, y solo desde Amsterdam.
    assert_eq!(gas(Spec::Osaka, FRESH), 12 + 3 * 2_600);
    assert_eq!(gas(Spec::Amsterdam, FRESH), 12 + 3 * 100 + 3_000);
}

#[test]
fn a_system_call_writes_sixteen_new_slots_without_spending_execution_gas_on_them() {
    // PUSH1 1 PUSH1 k SSTORE: 6 + 2100 + 10000 de ejecución por slot.
    let gas = |slots: u8| {
        let code: Vec<u8> = (0..slots).flat_map(|k| [0x60, 1, 0x60, k, 0x55]).collect();
        let mut vm = OwnVm::new();
        let state = state(&code, 0);
        assert!(vm.begin_block(&env(Spec::Amsterdam), &state).is_ok());
        match vm.system_call_in_block(CONTRACT, Bytes::new()) {
            Ok(outcome) => outcome.result.gas_used(),
            Err(err) => panic!("la system call falló: {err}"),
        }
    };
    assert_eq!(gas(16), 16 * 12_106);
    // El que sigue ya sale del gas de ejecución: 64 bytes a 1530.
    assert_eq!(gas(17), 17 * 12_106 + 97_920);
}

#[test]
fn a_creation_that_cannot_run_does_not_need_gas_for_its_account() {
    // Sin fondos, o con el nonce agotado, la creación no se intenta: alcanza con
    // un gas que jamás pagaría la cuenta nueva.
    let run = |state: &MemState| run(Spec::Amsterdam, &tx(Some(CONTRACT), 0, 100_000), state);
    let broke = state(&create_code(5, &[]), 4);
    assert_eq!(run(&broke).result.gas_used(), 15_000 + 8 + 12_000);
    let exhausted = state(&create_code(0, &[]), 0).with_nonce(CONTRACT, u64::MAX);
    assert_eq!(run(&exhausted).result.gas_used(), 15_000 + 8 + 12_000);
}

#[test]
fn a_collision_inside_a_frame_returns_the_reservoir_too() {
    let target = CONTRACT.create(1);
    let state = state(&create_code(0, &[]), 0).with_contract(target, STOP, 0);
    let outcome = run(
        Spec::Amsterdam,
        &tx(Some(CONTRACT), 0, CAP + 500_000),
        &state,
    );
    assert!(outcome.result.is_success());
    // Se pierde el gas del hijo; al padre le queda su 64avo y el reservorio.
    let before_split = CAP - 15_000 - 8 - 12_000;
    assert_eq!(outcome.result.gas_used(), CAP - before_split / 64);
}
