//! El gas de la transacción en Amsterdam: intrínseco por recurso (EIP-2780),
//! floor de calldata (EIP-7976) y datos de la access list (EIP-7981).
//!
//! Los números están calculados a mano desde la spec del fork, no derivados de
//! las constantes del motor: una constante mal copiada tiene que caer acá.

mod support;

use repo_b_common::access_list::AccessListItem;
use repo_b_common::authorization::Authorization;
use repo_b_common::primitives::{Address, B256, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::error::{ConsensusError, VmError};
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const BALANCE: u64 = 10_000_000_000;

fn state() -> MemState {
    MemState::new()
        .with_eoa(SENDER, BALANCE, 0)
        .with_eoa(CONTRACT, 1, 0)
}

fn tx(to: Option<Address>, value: u64, input: &[u8]) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to,
        value: U256::from(value),
        input: Bytes::copy_from_slice(input),
        gas_limit: 0,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

fn with_access_list(keys_per_address: &[usize], input: &[u8]) -> Transaction {
    Transaction {
        tx_type: TxType::Eip2930,
        access_list: keys_per_address
            .iter()
            .map(|keys| AccessListItem {
                address: CONTRACT,
                storage_keys: vec![B256::ZERO; *keys],
            })
            .collect(),
        ..tx(Some(CONTRACT), 0, input)
    }
}

fn with_authorizations(count: usize) -> Transaction {
    Transaction {
        tx_type: TxType::Eip7702,
        gas_price: None,
        max_fee_per_gas: Some(u128::from(BASE_FEE)),
        max_priority_fee_per_gas: Some(0),
        authorization_list: vec![
            Authorization {
                chain_id: U256::ZERO,
                address: CONTRACT,
                nonce: 0,
                authority: None,
            };
            count
        ],
        ..tx(Some(CONTRACT), 0, &[])
    }
}

/// El mínimo de gas que el motor le exige a la tx, leído del rechazo.
#[track_caller]
fn required(spec: Spec, tx: &Transaction) -> u64 {
    let short = Transaction {
        gas_limit: 0,
        ..tx.clone()
    };
    match OwnVm::new().execute_tx(&short, &env(spec), &state()) {
        Err(VmError::Consensus(ConsensusError::IntrinsicGasTooLow { required, .. })) => required,
        other => panic!("se esperaba IntrinsicGasTooLow, hubo {other:?}"),
    }
}

fn is_accepted(spec: Spec, tx: &Transaction, gas_limit: u64) -> bool {
    let tx = Transaction {
        gas_limit,
        ..tx.clone()
    };
    OwnVm::new().execute_tx(&tx, &env(spec), &state()).is_ok()
}

/// `(caso, tx, mínimo en Osaka, mínimo en Amsterdam)`.
fn cases() -> Vec<(&'static str, Transaction, u64, u64)> {
    vec![
        // 12000 + 3000 por tocar al destinatario.
        ("sin value", tx(Some(CONTRACT), 0, &[]), 21_000, 15_000),
        // … + 6000 por moverle value.
        ("con value", tx(Some(CONTRACT), 1, &[]), 21_000, 21_000),
        // Mandarse a uno mismo no toca otra cuenta: solo la base.
        ("a sí mismo", tx(Some(SENDER), 1, &[]), 21_000, 12_000),
        // 12000 + 12000 de creación; el value no suma nada.
        ("creación vacía", tx(None, 1, &[]), 53_000, 24_000),
        // Regular 24000 + 2·2 + 33·16 = 24532; floor 24000 + 33·4·16 = 26112.
        ("creación con floor", tx(None, 0, &[1; 33]), 53_532, 26_112),
        // Regular 15004; floor 15000 + 4·16: un byte CERO pesa cuatro tokens.
        ("un byte cero", tx(Some(CONTRACT), 0, &[0]), 21_010, 15_064),
        (
            "un byte no cero",
            tx(Some(CONTRACT), 0, &[1]),
            21_040,
            15_064,
        ),
        // El floor se apoya en la base de la tx, value incluido.
        (
            "floor con value",
            tx(Some(CONTRACT), 1, &[0]),
            21_010,
            21_064,
        ),
        (
            "floor a sí mismo",
            tx(Some(SENDER), 1, &[0]),
            21_010,
            12_064,
        ),
        // 15000 + 2900 + 2·2000 + (80 + 2·128)·16.
        ("access list", with_access_list(&[2], &[]), 27_200, 27_276),
        // Sin dedup: cada entrada declarada paga. 15000 + 2·2900 + 2·80·16.
        (
            "access list repetida",
            with_access_list(&[0, 0], &[]),
            25_800,
            23_360,
        ),
        // Los datos de la lista cuentan también en el floor:
        // 15000 + 200·4·16 + 5376 = 33176, contra 28076 de regular.
        (
            "access list y calldata",
            with_access_list(&[2], &[0; 200]),
            28_000,
            33_176,
        ),
        // 15000 + 101·16 + 3000 + 3000 + 2·100, por tupla.
        ("una autorización", with_authorizations(1), 46_000, 22_816),
        (
            "tres autorizaciones",
            with_authorizations(3),
            96_000,
            38_448,
        ),
    ]
}

#[test]
fn the_minimum_gas_of_a_tx_matches_the_spec_in_both_forks() {
    for (name, tx, osaka, amsterdam) in cases() {
        assert_eq!(required(Spec::Osaka, &tx), osaka, "{name} en Osaka");
        assert_eq!(
            required(Spec::Amsterdam, &tx),
            amsterdam,
            "{name} en Amsterdam"
        );
    }
}

#[test]
fn the_minimum_gas_is_accepted_and_one_less_is_rejected() {
    for (name, tx, _, minimum) in cases() {
        assert!(
            is_accepted(Spec::Amsterdam, &tx, minimum),
            "{name}: justo en el límite"
        );
        assert!(
            !is_accepted(Spec::Amsterdam, &tx, minimum - 1),
            "{name}: uno menos"
        );
    }
}

#[test]
fn the_charged_gas_is_the_floor_when_execution_costs_less() {
    let tx = Transaction {
        gas_limit: 100_000,
        ..tx(Some(CONTRACT), 0, &[0; 10])
    };
    match OwnVm::new().execute_tx(&tx, &env(Spec::Amsterdam), &state()) {
        // 15000 + 10·4·16.
        Ok(outcome) => assert_eq!(outcome.result.gas_used(), 15_640),
        Err(err) => panic!("debía ejecutar: {err}"),
    }
}

#[test]
fn an_applied_authorization_earns_no_refund() {
    // Una autorización sobre una cuenta existente: antes de Amsterdam devolvía
    // 12500 (capado a un quinto); ahora el intrínseco ya es el mínimo.
    let mut tx = with_authorizations(1);
    tx.gas_limit = 1_000_000;
    if let Some(auth) = tx.authorization_list.first_mut() {
        auth.authority = Some(CONTRACT);
    }
    for (spec, refunds) in [(Spec::Osaka, true), (Spec::Amsterdam, false)] {
        match OwnVm::new().execute_tx(&tx, &env(spec), &state()) {
            Ok(outcome) => assert_eq!(outcome.result.gas_refunded() > 0, refunds, "{spec:?}"),
            Err(err) => panic!("debía ejecutar en {spec:?}: {err}"),
        }
    }
}
