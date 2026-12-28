//! El código que el bloque escribió en una dirección que se destruye, se vuelve a crear
//! o cuya creación revierte, exista o no la cuenta antes del bloque.

mod support;

use repo_b_common::primitives::{Address, B256, Bytes, U256, keccak256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::error::{InternalError, VmError};
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const EXTERNAL: Address = Address::new([0xEE; 20]);

/// `CALLER SELFDESTRUCT`.
const SUICIDAL: [u8; 2] = [0x33, 0xff];
/// Initcode que devuelve [`SUICIDAL`].
const INITCODE: [u8; 11] = [0x61, 0x33, 0xff, 0x60, 0, 0x52, 0x60, 2, 0x60, 30, 0xf3];

/// Lo que hace la factory en una tx, según cuántos bytes de calldata recibe.
const CREATE: &[u8] = &[];
const CREATE_AND_DESTROY: &[u8] = &[1];
const REVERTED: &[u8] = &[1, 1];

/// `JUMPI` hacia lo que sigue si la condición ya apilada se cumple; si no, `STOP`.
fn stop_unless(code: &mut Vec<u8>) {
    let target = u8::try_from(code.len() + 4).unwrap_or_else(|_| panic!("código muy largo"));
    code.extend([0x60, target, 0x57, 0x00, 0x5b]);
}

/// CREATE2 con sal 0: la dirección es siempre la misma.
fn factory() -> Vec<u8> {
    let mut code = vec![0x6a];
    code.extend(INITCODE);
    code.extend([
        0x60, 0, 0x52, 0x60, 0, 0x60, 11, 0x60, 21, 0x60, 0, 0xf5, 0x36,
    ]);
    stop_unless(&mut code);
    // CALL(gas, creado, 0, 0, 0, 0, 0), y falla si hay más de un byte de calldata.
    code.extend([
        0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x85, 0x5a, 0xf1, 0x60, 1, 0x36, 0x11,
    ]);
    stop_unless(&mut code);
    code.push(0xfe);
    code
}

fn created() -> Address {
    let preimage = [
        &[0xff],
        CONTRACT.as_slice(),
        B256::ZERO.as_slice(),
        keccak256(INITCODE).as_slice(),
    ]
    .concat();
    Address::from_slice(&keccak256(preimage)[12..])
}

fn tx(nonce: u64, to: Address, input: &[u8]) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        nonce,
        gas_limit: 2_000_000,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        to: Some(to),
        value: U256::ZERO,
        input: Bytes::copy_from_slice(input),
        access_list: Vec::new(),
        authorization_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        sender: SENDER,
    }
}

/// Después de esas txs, otra cuenta con el mismo código se llama sin que el estado lo
/// tenga: `served` dice si el bloque lo sirve, y `alive` si la dirección quedó con él.
#[track_caller]
fn check(spec: Spec, existed: bool, runs: &[&[u8]], served: bool, alive: bool) {
    let case = format!("{spec:?}, existía: {existed}, txs: {runs:?}");
    let mut state = MemState::new()
        .with_eoa(SENDER, 1_000_000_000, 0)
        .with_contract(CONTRACT, &factory(), 0)
        .with_contract(EXTERNAL, &SUICIDAL, 0)
        .with_unknown_code(EXTERNAL);
    if existed {
        state = state.with_eoa(created(), 5, 0).with_slot(created(), 1, 9);
    }
    let mut vm = OwnVm::new();
    vm.begin_block(&env(spec), &state)
        .unwrap_or_else(|e| panic!("{case}: {e}"));
    let mut nonce = 0;
    for input in runs {
        vm.transact_in_block(&tx(nonce, CONTRACT, input), SENDER)
            .unwrap_or_else(|e| panic!("{case}: {e}"));
        nonce += 1;
    }
    match vm.transact_in_block(&tx(nonce, EXTERNAL, &[]), SENDER) {
        Ok(outcome) => assert!(served && outcome.result.is_success(), "{case}"),
        Err(VmError::Internal(InternalError::StateAccess(_))) => {
            assert!(!served, "{case}: el código tenía que servirse");
            return;
        }
        Err(e) => panic!("{case}: {e}"),
    }
    let changes = vm.finish_block().unwrap_or_else(|e| panic!("{case}: {e}"));
    let code = changes
        .iter()
        .rfind(|update| update.address == created())
        .and_then(|update| update.code.as_ref());
    assert_eq!(
        code.is_some_and(|code| code[..] == SUICIDAL),
        alive,
        "{case}"
    );
}

#[test]
fn a_code_outlives_its_account_but_not_the_revert_of_its_creation() {
    for spec in [Spec::Osaka, Spec::Amsterdam] {
        for existed in [false, true] {
            check(spec, existed, &[CREATE_AND_DESTROY, CREATE], true, true);
            check(spec, existed, &[CREATE_AND_DESTROY; 2], true, false);
            check(spec, existed, &[REVERTED], false, false);
            check(spec, existed, &[REVERTED, CREATE], true, true);
            check(spec, existed, &[CREATE_AND_DESTROY, REVERTED], true, false);
        }
    }
}
