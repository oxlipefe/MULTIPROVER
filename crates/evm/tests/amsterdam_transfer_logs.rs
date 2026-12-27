//! EIP-7708: desde Amsterdam, todo ETH que cambia de cuenta por ejecución deja
//! un log `Transfer(from, to, amount)` emitido por la dirección de sistema.

mod support;

use repo_b_common::primitives::{Address, B256, Bytes, U256, keccak256};
use repo_b_common::receipt::Log;
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::result::ExecutionResult;
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

/// Una EOA que ya existe.
const RECIPIENT: Address = Address::new([0x88; 20]);
/// Un segundo contrato, para los casos anidados.
const CALLEE: Address = Address::new([0x99; 20]);
const IDENTITY: Address = Address::with_last_byte(4);
const GAS: u64 = 1_000_000;

const POP: u8 = 0x50;
const LOG0: u8 = 0xA0;
const CREATE: u8 = 0xF0;
const CALL: u8 = 0xF1;
const CALLCODE: u8 = 0xF2;
const DELEGATECALL: u8 = 0xF4;
const REVERT: u8 = 0xFD;
const INVALID: u8 = 0xFE;
const SELFDESTRUCT: u8 = 0xFF;

/// Emite un `LOG0` vacío: marca un punto en el orden de los logs.
const MARK: [u8; 5] = [0x60, 0, 0x60, 0, LOG0];

/// `op(gas, to, value, 0, 0, 0, 0)`, con el resultado descartado.
fn call(op: u8, gas: u16, to: Address, value: u8) -> Vec<u8> {
    let mut code = [0x60, 0].repeat(4);
    if op != DELEGATECALL {
        code.extend([0x60, value]);
    }
    code.push(0x73);
    code.extend(to.as_slice());
    code.push(0x61);
    code.extend(gas.to_be_bytes());
    code.extend([op, POP]);
    code
}

fn selfdestruct(beneficiary: Address) -> Vec<u8> {
    let mut code = vec![0x73];
    code.extend(beneficiary.as_slice());
    code.push(SELFDESTRUCT);
    code
}

/// Copia `init` (hasta 32 bytes) a memoria y lo crea con `value`.
fn create(value: u8, init: &[u8]) -> Vec<u8> {
    let len = u8::try_from(init.len()).unwrap_or_else(|_| panic!("init largo"));
    assert!((1..=32).contains(&len));
    let mut code = vec![0x5F + len];
    code.extend(init);
    // MSTORE alinea a la derecha: el init empieza en 32 - len.
    code.extend([0x60, 0, 0x52, 0x60, len, 0x60, 32 - len, 0x60, value]);
    code.extend([CREATE, POP]);
    code
}

fn tx(to: Option<Address>, value: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to,
        value: U256::from(value),
        input: Bytes::new(),
        gas_limit: GAS,
        gas_price: Some(u128::from(BASE_FEE) + 1),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

fn state(code: &[u8], callee: &[u8]) -> MemState {
    MemState::new()
        .with_eoa(SENDER, 1_000_000_000_000, 0)
        .with_eoa(RECIPIENT, 1, 0)
        .with_contract(CONTRACT, code, 100)
        .with_contract(CALLEE, callee, 100)
}

#[track_caller]
fn result(spec: Spec, tx: &Transaction, state: &MemState) -> ExecutionResult {
    let env = BlockEnv {
        gas_limit: 60_000_000,
        ..env(spec)
    };
    match OwnVm::new().execute_tx(tx, &env, state) {
        Ok(outcome) => outcome.result,
        Err(err) => panic!("la tx tenía que ser válida: {err}"),
    }
}

/// Los logs de una tx que tiene que terminar bien.
#[track_caller]
fn logs(spec: Spec, tx: &Transaction, state: &MemState) -> Vec<Log> {
    match result(spec, tx, state) {
        ExecutionResult::Success { logs, .. } => logs,
        other => panic!("la tx tenía que terminar bien: {other:?}"),
    }
}

fn transfer(from: Address, to: Address, amount: u64) -> Log {
    Log {
        address: "0xfffffffffffffffffffffffffffffffffffffffe"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
        topics: vec![
            keccak256(b"Transfer(address,address,uint256)"),
            B256::left_padding_from(from.as_slice()),
            B256::left_padding_from(to.as_slice()),
        ],
        data: Bytes::copy_from_slice(&U256::from(amount).to_be_bytes::<32>()),
    }
}

fn mark(address: Address) -> Log {
    Log {
        address,
        topics: Vec::new(),
        data: Bytes::new(),
    }
}

/// Corre `code` en `CONTRACT`, llamado sin value, y pinea sus logs: los
/// esperados desde Amsterdam, y los mismos sin los de transferencia en Osaka.
#[track_caller]
fn assert_logs(name: &str, code: &[u8], callee: &[u8], expected: &[Log]) {
    let state = state(code, callee);
    let run = tx(Some(CONTRACT), 0);
    assert_eq!(logs(Spec::Amsterdam, &run, &state), expected, "{name}");
    let plain: Vec<Log> = expected
        .iter()
        .filter(|log| log.topics.is_empty())
        .cloned()
        .collect();
    assert_eq!(logs(Spec::Osaka, &run, &state), plain, "{name} en Osaka");
}

#[test]
fn the_value_of_the_tx_is_logged_once_and_only_from_amsterdam() {
    let state = state(&[0x00], &[0x00]);
    let send = tx(Some(RECIPIENT), 7);
    assert_eq!(
        logs(Spec::Amsterdam, &send, &state),
        [transfer(SENDER, RECIPIENT, 7)],
        "ni el fee ni el tip dejan log"
    );
    assert!(logs(Spec::Bpo2, &send, &state).is_empty());
    assert!(logs(Spec::Osaka, &send, &state).is_empty());
}

#[test]
fn moving_nothing_or_moving_to_oneself_is_not_a_transfer() {
    let state = state(&[0x00], &[0x00]);
    for (name, to, value) in [("sin value", RECIPIENT, 0), ("a sí mismo", SENDER, 7)] {
        assert!(
            logs(Spec::Amsterdam, &tx(Some(to), value), &state).is_empty(),
            "{name}"
        );
    }
}

#[test]
fn a_creation_tx_logs_its_value_before_the_initcode_runs() {
    let state = state(&[0x00], &[0x00]);
    let deploy = Transaction {
        input: Bytes::copy_from_slice(&MARK),
        ..tx(None, 7)
    };
    let created = SENDER.create(0);
    assert_eq!(
        logs(Spec::Amsterdam, &deploy, &state),
        [transfer(SENDER, created, 7), mark(created)]
    );
    assert_eq!(logs(Spec::Osaka, &deploy, &state), [mark(created)]);
}

#[test]
fn every_opcode_that_moves_value_logs_it_before_the_callee_runs() {
    assert_logs(
        "CALL",
        &call(CALL, 50_000, CALLEE, 3),
        &MARK,
        &[transfer(CONTRACT, CALLEE, 3), mark(CALLEE)],
    );
    let created = CONTRACT.create(1);
    assert_logs(
        "CREATE",
        &create(3, &MARK),
        &[0x00],
        &[transfer(CONTRACT, created, 3), mark(created)],
    );
    assert_logs(
        "precompile",
        &call(CALL, 50_000, IDENTITY, 3),
        &[0x00],
        &[transfer(CONTRACT, IDENTITY, 3)],
    );
    assert_logs(
        "SELFDESTRUCT",
        &selfdestruct(RECIPIENT),
        &[0x00],
        &[transfer(CONTRACT, RECIPIENT, 100)],
    );
}

#[test]
fn an_opcode_that_moves_nothing_logs_nothing() {
    for (name, code, expected) in [
        (
            "CALL sin value",
            call(CALL, 50_000, CALLEE, 0),
            mark(CALLEE),
        ),
        // El código corre sobre la cuenta propia: el value no sale de ella.
        (
            "CALLCODE",
            call(CALLCODE, 50_000, CALLEE, 3),
            mark(CONTRACT),
        ),
        (
            "DELEGATECALL",
            call(DELEGATECALL, 50_000, CALLEE, 0),
            mark(CONTRACT),
        ),
    ] {
        assert_logs(name, &code, &MARK, &[expected]);
    }
    // Sin fondos la llamada no ocurre.
    assert_logs("sin fondos", &call(CALL, 50_000, CALLEE, 101), &MARK, &[]);
    assert_logs("CREATE sin value", &create(0, &[0x00]), &[0x00], &[]);
    assert_logs("a sí mismo", &selfdestruct(CONTRACT), &[0x00], &[]);
    let mut twice = call(CALL, 50_000, CALLEE, 0);
    twice.extend(call(CALL, 50_000, CALLEE, 0));
    // El segundo SELFDESTRUCT ya no tiene saldo que mover.
    assert_logs(
        "sin saldo",
        &twice,
        &selfdestruct(RECIPIENT),
        &[transfer(CALLEE, RECIPIENT, 100)],
    );
}

#[test]
fn a_failed_frame_takes_its_transfer_logs_with_it() {
    let with_mark = |mut code: Vec<u8>| {
        code.extend(MARK);
        code
    };
    let revert = [0x60, 0, 0x60, 0, REVERT];
    let kept = [mark(CONTRACT)];
    let to_callee = with_mark(call(CALL, 50_000, CALLEE, 3));
    assert_logs("revert", &to_callee, &revert, &kept);
    assert_logs("halt", &to_callee, &[INVALID], &kept);
    // El nieto cobra bien, pero el hijo revierte: se van los dos.
    let mut nested = call(CALL, 5_000, RECIPIENT, 1);
    nested.extend(revert);
    assert_logs("nieto", &to_callee, &nested, &kept);
    assert_logs("CREATE", &with_mark(create(3, &revert)), &[0x00], &kept);
    // BLAKE2F haltea con cualquier input que no mida 213 bytes.
    assert_logs(
        "precompile",
        &with_mark(call(CALL, 50_000, Address::with_last_byte(9), 3)),
        &[0x00],
        &kept,
    );
}
