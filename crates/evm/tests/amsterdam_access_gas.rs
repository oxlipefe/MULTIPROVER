//! Los precios de tocar y escribir estado en Amsterdam (EIP-8038), opcode por
//! opcode. Totales a mano desde la spec del fork, contra los de Osaka.

mod support;

use repo_b_common::authorization::delegation_designator;
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::result::ExecutionResult;
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

/// Una cuenta con código (`STOP`), fría al empezar.
const COLD: Address = Address::new([0x81; 20]);
/// Delegada a `COLD`.
const DELEGATED: Address = Address::new([0x82; 20]);
const FRESH: Address = Address::new([0x83; 20]);
const NEW_ACCOUNT: u64 = 183_600;
const NEW_SLOT: u64 = 97_920;

/// `(gas cobrado antes del refund, refund)` de correr `code` en `CONTRACT`, sin
/// contar el intrínseco.
#[track_caller]
fn measure(spec: Spec, code: &[u8], balance: u64, slot: u64) -> (u64, u64) {
    match execute(spec, code, balance, slot, 1_000_000) {
        ExecutionResult::Success {
            gas_used,
            gas_refunded,
            ..
        } => {
            let intrinsic = if spec == Spec::Amsterdam {
                15_000
            } else {
                21_000
            };
            (gas_used + gas_refunded - intrinsic, gas_refunded)
        }
        other => panic!("debía terminar bien: {other:?}"),
    }
}

#[track_caller]
fn execute(spec: Spec, code: &[u8], balance: u64, slot: u64, gas_limit: u64) -> ExecutionResult {
    let state = MemState::new()
        .with_eoa(SENDER, 1_000_000_000, 0)
        .with_contract(CONTRACT, code, balance)
        .with_slot(CONTRACT, 0, slot)
        .with_contract(COLD, &[0x00], 0)
        .with_contract(DELEGATED, &delegation_designator(COLD), 0);
    let tx = Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to: Some(CONTRACT),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    };
    match OwnVm::new().execute_tx(&tx, &env(spec), &state) {
        Ok(outcome) => outcome.result,
        Err(err) => panic!("la tx tenía que ser válida: {err}"),
    }
}

/// `count` PUSH0 (2 de gas cada uno), PUSH20 `addr` (3) y `op`.
fn on_account(addr: Address, zeros_below: usize, op: u8) -> Vec<u8> {
    let mut code = vec![0x5F; zeros_below];
    code.push(0x73);
    code.extend(addr.as_slice());
    code.push(op);
    code
}

const BALANCE: u8 = 0x31;
const EXTCODESIZE: u8 = 0x3B;
const EXTCODECOPY: u8 = 0x3C;
const EXTCODEHASH: u8 = 0x3F;
const SELFDESTRUCT: u8 = 0xFF;

#[test]
fn reading_an_account_and_reading_its_code_have_their_own_price() {
    // (opcode, ceros debajo, frío Osaka, frío Amsterdam, caliente Amsterdam)
    for (op, zeros, osaka, cold, warm) in [
        (BALANCE, 0, 2_600, 3_000, 100),
        (EXTCODEHASH, 0, 2_600, 3_000, 100),
        (EXTCODESIZE, 0, 2_600, 3_100, 200),
        (EXTCODECOPY, 3, 2_600, 3_100, 200),
    ] {
        let pushes = 3 + 2 * zeros as u64;
        let gas = |spec, addr| measure(spec, &on_account(addr, zeros, op), 0, 0).0 - pushes;
        assert_eq!(gas(Spec::Osaka, COLD), osaka, "0x{op:02x} Osaka");
        assert_eq!(gas(Spec::Amsterdam, COLD), cold, "0x{op:02x} frío");
        assert_eq!(gas(Spec::Amsterdam, SENDER), warm, "0x{op:02x} caliente");
    }
    // SLOAD no cambió: frío y después caliente, 2 + 2100 + 2 + 100.
    let twice = [0x5F, 0x54, 0x5F, 0x54];
    assert_eq!(measure(Spec::Amsterdam, &twice, 0, 0).0, 2_204);
}

#[test]
fn a_storage_write_is_paid_when_the_slot_leaves_its_original_value() {
    const WRITE: u64 = 12_100; // 2100 del acceso frío + 10000
    const CLEAR: u64 = 11_616; // 12100 · 4800 / 5000
    // Estrenar otro slot al final: el tope de un quinto del gas no debe morder.
    const PADDING: [u8; 5] = [0x60, 1, 0x60, 1, 0x55];
    const PADDING_GAS: u64 = 6 + WRITE + NEW_SLOT;
    // (valor inicial, escrituras, ejecución, estado, refund)
    #[rustfmt::skip]
    let cases: [(u64, &[u8], u64, u64, u64); 14] = [
        (0, &[0], 2_100, 0, 0),
        (0, &[1], WRITE, NEW_SLOT, 0),
        (0, &[1, 2], WRITE + 100, NEW_SLOT, 0),
        (0, &[1, 0], WRITE + 100, 0, 10_000),
        (
            0,
            &[1, 0, 1],
            WRITE + 100 + 10_100,
            NEW_SLOT,
            10_000,
        ),
        // El refund de restaurar es uno solo; el crédito de estado también.
        (0, &[1, 2, 0], WRITE + 200, 0, 10_000),
        (5, &[5], 2_100, 0, 0),
        (5, &[6], WRITE, 0, 0),
        (5, &[6, 7], WRITE + 100, 0, 0),
        (5, &[6, 5], WRITE + 100, 0, 10_000),
        (5, &[0], WRITE, 0, CLEAR),
        // Vaciarlo ya sucio también se premia, sin volver a pagar la escritura.
        (5, &[6, 0], WRITE + 100, 0, CLEAR),
        // Y volver a llenarlo quita ese premio: no es el valor original.
        (5, &[0, 6], WRITE + 100, 0, 0),
        (5, &[0, 5], WRITE + 100, 0, 10_000),
    ];
    for (initial, writes, execution, new_state, refund) in cases {
        let code: Vec<u8> = writes
            .iter()
            .flat_map(|value| [0x60, *value, 0x5F, 0x55])
            .chain(PADDING)
            .collect();
        let name = format!("{initial} -> {writes:?}");
        let (gas, refunded) = measure(Spec::Amsterdam, &code, 0, initial);
        let expected = 5 * writes.len() as u64 + execution + new_state + PADDING_GAS;
        assert_eq!(gas, expected, "{name}");
        assert_eq!(refunded, refund, "{name}");
    }
}

#[test]
fn a_storage_write_still_refuses_to_run_on_the_call_stipend() {
    // PUSH1 5, PUSH0, SSTORE sin cambio: cuesta 2100, pero exige más de 2300.
    let code = [0x60, 5, 0x5F, 0x55];
    let run = |gas: u64| execute(Spec::Amsterdam, &code, 0, 5, 15_000 + 5 + gas);
    assert!(matches!(run(2_300), ExecutionResult::Halt { .. }));
    assert!(run(2_301).is_success());
}

/// Los siete argumentos de CALL/CALLCODE con ventanas vacías: 4·2 + 3 + 3 + 2.
fn call(op: u8, to: Address, value: u8) -> Vec<u8> {
    let mut code = vec![0x5F, 0x5F, 0x5F, 0x5F, 0x60, value, 0x73];
    code.extend(to.as_slice());
    code.extend([0x5F, op]);
    code
}

#[test]
fn calls_pay_the_new_access_and_value_prices() {
    const ARGS: u64 = 16;
    // El stipend de 2300 vuelve entero: el destino no gasta nada.
    const VALUE: u64 = 11_300 - 2_300;
    let gas = |code: &[u8], balance| measure(Spec::Amsterdam, code, balance, 0).0 - ARGS;
    const CALL: u8 = 0xF1;
    const CALLCODE: u8 = 0xF2;
    assert_eq!(gas(&call(CALL, COLD, 0), 0), 3_000);
    assert_eq!(gas(&call(CALL, SENDER, 0), 0), 100);
    assert_eq!(gas(&call(CALL, COLD, 1), 1), 3_000 + VALUE);
    assert_eq!(gas(&call(CALLCODE, COLD, 1), 1), 3_000 + VALUE);
    assert_eq!(gas(&call(CALL, FRESH, 1), 1), 3_000 + VALUE + NEW_ACCOUNT);
    // CALLCODE se transfiere a sí mismo: no crea a nadie.
    assert_eq!(gas(&call(CALLCODE, FRESH, 1), 1), 3_000 + VALUE);
    // Sin fondos la cuenta no nace y su estado se devuelve.
    assert_eq!(gas(&call(CALL, FRESH, 1), 0), 3_000 + VALUE);
    // Una delegación es un segundo acceso.
    assert_eq!(gas(&call(CALL, DELEGATED, 0), 0), 6_000);

    let osaka = measure(Spec::Osaka, &call(CALL, FRESH, 1), 1, 0).0 - ARGS;
    assert_eq!(osaka, 2_600 + 9_000 - 2_300 + 25_000);
    let osaka = measure(Spec::Osaka, &call(CALL, DELEGATED, 0), 0, 0).0 - ARGS;
    assert_eq!(osaka, 5_200);
}

#[test]
fn a_selfdestruct_pays_for_the_beneficiary_it_writes() {
    let gas = |spec, to, balance| {
        let code = on_account(to, 0, SELFDESTRUCT);
        measure(spec, &code, balance, 0).0 - 3
    };
    assert_eq!(gas(Spec::Amsterdam, SENDER, 1), 5_000);
    assert_eq!(gas(Spec::Amsterdam, COLD, 1), 8_000);
    assert_eq!(gas(Spec::Amsterdam, FRESH, 0), 8_000);
    assert_eq!(gas(Spec::Amsterdam, FRESH, 1), 17_000 + NEW_ACCOUNT);
    assert_eq!(gas(Spec::Osaka, FRESH, 1), 7_600 + 25_000);
}

#[test]
fn a_child_clearing_the_slot_of_its_parent_returns_the_state_to_whoever_paid() {
    // El raíz estrena el slot 0 y se llama a sí mismo; el hijo —que ve
    // CALLER == ADDRESS— lo vuelve a cero. El estado neto es cero.
    let mut code = vec![
        0x33, 0x30, 0x14, // CALLER ADDRESS EQ
        0x60, 0x15, 0x57, // PUSH1 21 JUMPI
        0x60, 0x01, 0x5F, 0x55, // SSTORE(0, 1)
        0x5F, 0x5F, 0x5F, 0x5F, 0x5F, 0x30, 0x5A, 0xF1, // CALL(GAS, ADDRESS, 0, …)
        0x50, 0x00, 0x00, // POP STOP
    ];
    code.extend([0x5B, 0x5F, 0x5F, 0x55]); // JUMPDEST SSTORE(0, 0)
    let (gas, refund) = measure(Spec::Amsterdam, &code, 0, 0);
    let checks = 2 + 2 + 3 + 3 + 10;
    let parent = checks + 5 + 12_100 + 5 * 2 + 2 + 2 + 100 + 2;
    let child = checks + 1 + 4 + 100;
    assert_eq!(gas, parent + child);
    assert_eq!(refund, (15_000 + gas) / 5);
}
