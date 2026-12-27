//! EIP-7997: el contrato fábrica determinista es un contrato común.
//!
//! La regla para el motor es **no hacer nada**: ni instalarlo, ni comprobar que
//! esté, ni leerlo al activarse el fork. Un cliente que lo reinstala le pisa el
//! nonce a uno ya usado, y uno que lo instala donde falta inventa una cuenta.

mod support;

use repo_b_common::account::AccountUpdate;
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, StateChanges, Vm};

use support::{BASE_FEE, MemState, SENDER, env};

const RECIPIENT: Address = Address::new([0x88; 20]);
const FACTORY: Address = Address::new([
    0x4e, 0x59, 0xb4, 0x48, 0x47, 0xb3, 0x79, 0x57, 0x85, 0x88, 0x92, 0x0c, 0xa7, 0x8f, 0xbf, 0x26,
    0xc0, 0xb4, 0x95, 0x6c,
]);
/// El runtime canónico: `CREATE2(callvalue, calldata[32..], salt = calldata[..32])`.
const FACTORY_CODE: &[u8] = &[
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xe0, 0x36, 0x01, 0x60, 0x00, 0x81, 0x60, 0x20, 0x82, 0x37, 0x80, 0x35, 0x82, 0x82, 0x34, 0xf5,
    0x80, 0x15, 0x15, 0x60, 0x39, 0x57, 0x81, 0x82, 0xfd, 0x5b, 0x80, 0x82, 0x52, 0x50, 0x50, 0x50,
    0x60, 0x14, 0x60, 0x0c, 0xf3,
];

fn tx(to: Address, input: &[u8]) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to: Some(to),
        value: U256::ZERO,
        input: Bytes::copy_from_slice(input),
        gas_limit: 1_000_000,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

/// Un bloque entero con una sola tx.
#[track_caller]
fn block(env: &BlockEnv, state: &MemState, tx: &Transaction) -> StateChanges {
    let mut vm = OwnVm::new();
    let run = vm
        .begin_block(env, state)
        .and_then(|()| vm.transact_in_block(tx, SENDER))
        .and_then(|_| vm.finish_block());
    match run {
        Ok(changes) => changes,
        Err(err) => panic!("el bloque es válido: {err}"),
    }
}

fn change(changes: &StateChanges, addr: Address) -> Option<&AccountUpdate> {
    changes.iter().find(|update| update.address == addr)
}

#[test]
fn a_block_neither_installs_nor_reads_the_factory() {
    let state = || MemState::new().with_eoa(SENDER, 1_000_000_000, 0);
    let missing = state();
    let foreign = state()
        .with_contract(FACTORY, &[0x00], 1)
        .with_nonce(FACTORY, 7);
    // Que la lectura falle demuestra que nadie la pide.
    let unreadable = state().failing_account_on(FACTORY);
    for (name, state) in [
        ("ausente", missing),
        ("con código ajeno", foreign),
        ("ilegible", unreadable),
    ] {
        let changes = block(&env(Spec::Amsterdam), &state, &tx(RECIPIENT, &[]));
        assert_eq!(change(&changes, FACTORY), None, "{name}");
    }
}

#[test]
fn a_used_factory_keeps_its_nonce_and_deploys_the_same_address_in_both_forks() {
    let salt = [0x5A; 32];
    // RETURN(0, 1): despliega un byte.
    let init = [0x60, 1, 0x60, 0, 0xF3];
    let input = [salt.as_slice(), &init].concat();
    let state = MemState::new()
        .with_eoa(SENDER, 1_000_000_000, 0)
        .with_contract(FACTORY, FACTORY_CODE, 1)
        .with_nonce(FACTORY, 32);
    for spec in [Spec::Osaka, Spec::Amsterdam] {
        let changes = block(&env(spec), &state, &tx(FACTORY, &input));
        let factory = change(&changes, FACTORY);
        assert_eq!(
            factory.and_then(|update| update.nonce),
            Some(33),
            "{spec:?}"
        );
        assert_eq!(factory.and_then(|update| update.code.clone()), None);
        let created = change(&changes, FACTORY.create2_from_code(salt, init));
        assert_eq!(
            created.and_then(|update| update.code.clone()),
            Some(Bytes::from_static(&[0x00])),
            "{spec:?}"
        );
    }
}
