//! `SLOTNUM` (EIP-7843) por `OwnVm`: el slot sale del `BlockEnv`, llega a todo
//! frame y a las system calls, y no se inventa cuando falta.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::error::{InternalError, VmError};
use repo_b_evm::result::ExecutionResult;
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, SLOT_NUMBER, env};

const GAS_LIMIT: u64 = 100_000;
const SENDER_BALANCE: u64 = 100_000_000;
const CALLEE: Address = Address::new([0xDD; 20]);

/// `SLOTNUM PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN`.
const RETURN_SLOT: [u8; 9] = [0x4B, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xF3];

fn tx() -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to: Some(CONTRACT),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit: GAS_LIMIT,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

fn state(code: &[u8]) -> MemState {
    MemState::new()
        .with_eoa(SENDER, SENDER_BALANCE, 0)
        .with_contract(CONTRACT, code, 0)
        .with_contract(CALLEE, &RETURN_SLOT, 0)
}

#[track_caller]
fn output(result: &ExecutionResult) -> U256 {
    match result {
        ExecutionResult::Success { output, .. } => U256::from_be_slice(output.as_ref()),
        other => panic!("se esperaba Success, hubo {other:?}"),
    }
}

#[track_caller]
fn run(code: &[u8], spec: Spec) -> ExecutionResult {
    match OwnVm::new().execute_tx(&tx(), &env(spec), &state(code)) {
        Ok(outcome) => outcome.result,
        Err(e) => panic!("la tx ejecuta: {e}"),
    }
}

#[test]
fn slotnum_reads_the_slot_of_the_block_env() {
    assert_eq!(
        output(&run(&RETURN_SLOT, Spec::Amsterdam)),
        U256::from(SLOT_NUMBER)
    );
}

/// En un sub-frame es el mismo slot: es del bloque, no del frame.
#[test]
fn slotnum_is_the_same_in_a_sub_frame() {
    // STATICCALL(0xffff, CALLEE, 0, 0, 0, 32) y devolver la palabra.
    let mut code = vec![0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x73];
    code.extend_from_slice(CALLEE.as_slice());
    code.extend_from_slice(&[0x61, 0xFF, 0xFF, 0xFA, 0x50]);
    code.extend_from_slice(&[0x60, 0x20, 0x60, 0x00, 0xF3]);
    assert_eq!(
        output(&run(&code, Spec::Amsterdam)),
        U256::from(SLOT_NUMBER)
    );
}

/// Antes de Amsterdam `0x4B` no es un opcode: halt, y consume todo el gas.
#[test]
fn before_amsterdam_slotnum_is_an_invalid_opcode() {
    for spec in [Spec::Paris, Spec::Prague, Spec::Osaka, Spec::Bpo2] {
        match run(&RETURN_SLOT, spec) {
            ExecutionResult::Halt { gas_used, .. } => assert_eq!(gas_used, GAS_LIMIT, "{spec:?}"),
            other => panic!("{spec:?}: se esperaba Halt, hubo {other:?}"),
        }
    }
}

/// Un `env` de Amsterdam sin slot es un error de quien lo armó. Correr con cero
/// sería inventar un dato que el contrato no puede distinguir del slot cero. El
/// slot cero, en cambio, es un valor.
#[test]
fn an_amsterdam_env_without_a_slot_is_an_error_and_zero_is_a_value() {
    let mut sin_slot = env(Spec::Amsterdam);
    sin_slot.slot_number = None;
    match OwnVm::new().execute_tx(&tx(), &sin_slot, &state(&RETURN_SLOT)) {
        Err(VmError::Internal(InternalError::EvmInternal(message))) => {
            assert!(message.contains("slot_number"), "{message}");
        }
        other => panic!("se esperaba un error interno, hubo {other:?}"),
    }
    let mut cero = env(Spec::Amsterdam);
    cero.slot_number = Some(0);
    match OwnVm::new().execute_tx(&tx(), &cero, &state(&RETURN_SLOT)) {
        Ok(outcome) => assert_eq!(output(&outcome.result), U256::ZERO),
        Err(e) => panic!("el slot cero ejecuta: {e}"),
    }
}

/// Una system call también ve el slot del bloque.
#[test]
fn a_system_call_sees_the_slot_of_the_block() {
    match OwnVm::new().execute_system_call(
        CALLEE,
        Bytes::new(),
        &env(Spec::Amsterdam),
        &state(&RETURN_SLOT),
    ) {
        Ok(outcome) => assert_eq!(output(&outcome.result), U256::from(SLOT_NUMBER)),
        Err(e) => panic!("la system call ejecuta: {e}"),
    }
}
