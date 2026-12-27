//! La contabilidad de gas del bloque en Amsterdam (EIP-7778 y EIP-8037): lo que
//! paga cada sender va a los receipts, y lo que consume el bloque se mide sin
//! refunds, por dimensión, y vale la mayor de las dos.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::error::VmError;
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const EXISTING: Address = Address::new([0x88; 20]);
const NEW_ACCOUNT: u64 = 183_600;
const CAP: u64 = 16_777_216;

/// `CONTRACT` vacía su slot 0: PUSH0 PUSH0 SSTORE.
fn state() -> MemState {
    MemState::new()
        .with_eoa(SENDER, 1_000_000_000_000, 0)
        .with_eoa(EXISTING, 1, 0)
        .with_contract(CONTRACT, &[0x5F, 0x5F, 0x55], 0)
        .with_slot(CONTRACT, 0, 5)
}

fn tx(nonce: u64, to: Address, value: u64, input: usize, gas_limit: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce,
        to: Some(to),
        value: U256::from(value),
        input: Bytes::from(vec![0; input]),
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

fn block(spec: Spec, gas_limit: u64) -> OwnVm {
    let mut vm = OwnVm::new();
    let env = BlockEnv {
        gas_limit,
        ..env(spec)
    };
    assert!(vm.begin_block(&env, &state()).is_ok());
    vm
}

fn send(vm: &mut OwnVm, tx: &Transaction) -> Result<(), VmError> {
    vm.transact_in_block(tx, SENDER).map(|_| ())
}

/// `(gas del bloque, acumulado de los receipts)` tras correr `txs`.
#[track_caller]
fn totals(spec: Spec, txs: &[Transaction]) -> (u64, u64) {
    let mut vm = block(spec, 60_000_000);
    for tx in txs {
        if let Err(err) = send(&mut vm, tx) {
            panic!("la tx tenía que entrar: {err}");
        }
    }
    let open = vm.block_gas_used();
    assert!(vm.finish_block().is_ok());
    assert_eq!(vm.block_gas_used(), open, "cerrar el bloque no lo cambia");
    let paid = vm.receipts().last().map_or(0, |r| r.cumulative_gas_used);
    (open, paid)
}

#[test]
fn a_refund_lowers_the_receipt_but_not_the_block() {
    let clear = tx(0, CONTRACT, 0, 0, 100_000);
    // 15000 + 4 + 12100; el refund de 11616 se corta en un quinto.
    let spent = 27_104;
    assert_eq!(
        totals(Spec::Amsterdam, std::slice::from_ref(&clear)),
        (spent, spent - spent / 5)
    );
    // 21000 + 4 + 5000 − 4800.
    assert_eq!(totals(Spec::Osaka, &[clear]), (21_204, 21_204));
}

#[test]
fn the_block_is_charged_for_its_fullest_dimension() {
    let fresh = |nonce| Address::with_last_byte(0x90 + nonce as u8);
    let create = |nonce| tx(nonce, fresh(nonce), 1, 0, 1_000_000);
    let plain = |nonce| tx(nonce, EXISTING, 1, 0, 100_000);
    // Domina el estado: 183600 contra 21000 + 21000.
    assert_eq!(
        totals(Spec::Amsterdam, &[create(0), plain(1)]),
        (NEW_ACCOUNT, NEW_ACCOUNT + 42_000)
    );
    // Domina la ejecución: diez transferencias contra ninguna cuenta nueva.
    let plains: Vec<_> = (0..10).map(plain).collect();
    assert_eq!(totals(Spec::Amsterdam, &plains), (210_000, 210_000));
    // La mayor SUMA, no la suma de las mayores de cada tx.
    let mut mixed = plains;
    mixed.push(create(10));
    assert_eq!(
        totals(Spec::Amsterdam, &mixed),
        (231_000, 231_000 + NEW_ACCOUNT)
    );
    assert_eq!(totals(Spec::Osaka, &mixed), (231_000, 231_000));
}

#[test]
fn the_calldata_floor_counts_in_the_execution_dimension() {
    // Ejecución 15000 + 10·4; floor 15000 + 10·64.
    let data = tx(0, EXISTING, 0, 10, 100_000);
    assert_eq!(totals(Spec::Amsterdam, &[data]), (15_640, 15_640));
    // Con estado de por medio, el sender paga la suma y el floor sigue siendo
    // de la ejecución sola: 2000 bytes, 21000 + 128000 contra 21000 + 8000.
    let both = tx(0, Address::with_last_byte(0x91), 1, 2_000, 1_000_000);
    let mut vm = block(Spec::Amsterdam, 60_000_000);
    assert!(send(&mut vm, &both).is_ok());
    let paid = vm.receipts().last().map(|r| r.cumulative_gas_used);
    assert_eq!(paid, Some(29_000 + NEW_ACCOUNT));
    // El floor (149000) sigue por debajo del estado.
    assert_eq!(vm.block_gas_used(), NEW_ACCOUNT);
    assert!(send(&mut vm, &tx(1, EXISTING, 0, 1_000, 100_000)).is_ok());
    // 149000 del floor de la primera más 79000 de la segunda.
    assert_eq!(vm.block_gas_used(), 228_000);
}

#[test]
fn a_tx_must_fit_in_what_each_dimension_has_left() {
    // La primera deja 21000 de ejecución y 183600 de estado consumidos.
    let first = tx(0, Address::with_last_byte(0x91), 1, 0, 300_000);
    let second_fits = |block_limit, gas_limit| {
        let mut vm = block(Spec::Amsterdam, block_limit);
        assert!(send(&mut vm, &first).is_ok());
        send(&mut vm, &tx(1, EXISTING, 0, 0, gas_limit)).is_ok()
    };
    // Estado: el límite declarado entero tiene que caber en lo que queda.
    let limit = 10_000_000;
    assert!(second_fits(limit, limit - NEW_ACCOUNT));
    assert!(!second_fits(limit, limit - NEW_ACCOUNT + 1));
    // Ejecución: una tx no puede consumir más que su tope, así que solo ese tope
    // tiene que caber, aunque el límite declarado sea mayor.
    let limit = CAP + 21_000 + NEW_ACCOUNT;
    assert!(second_fits(limit, CAP + 21_000));
    assert!(!second_fits(limit, CAP + 21_001));

    // Una sola dimensión llena alcanza para rechazar: sin estado consumido, el
    // tope ya no entra con un gas menos.
    let after_transfer = |block_limit| {
        let mut vm = block(Spec::Amsterdam, block_limit);
        assert!(send(&mut vm, &tx(0, EXISTING, 1, 0, 100_000)).is_ok());
        // Declara más que su tope de ejecución: el resto solo puede ser estado.
        send(&mut vm, &tx(1, EXISTING, 0, 0, block_limit)).is_ok()
    };
    assert!(after_transfer(CAP + 21_000));
    assert!(!after_transfer(CAP + 20_999));
}

#[test]
fn refunds_do_not_make_room_in_the_block() {
    // Tras vaciar el slot quedan `limit − 27104`, no `limit − 21684`.
    let limit = 1_000_000;
    let fits = |gas_limit| {
        let mut vm = block(Spec::Amsterdam, limit);
        assert!(send(&mut vm, &tx(0, CONTRACT, 0, 0, 100_000)).is_ok());
        send(&mut vm, &tx(1, EXISTING, 0, 0, gas_limit)).is_ok()
    };
    assert!(fits(limit - 27_104));
    assert!(!fits(limit - 27_103));
}

#[test]
fn a_halted_tx_fills_the_block_with_its_execution_grant_only() {
    let mut vm = OwnVm::new();
    let state = state().with_contract(EXISTING, &[0xFE], 0);
    assert!(vm.begin_block(&env(Spec::Amsterdam), &state).is_ok());
    assert!(send(&mut vm, &tx(0, EXISTING, 0, 0, CAP + 1_000_000)).is_ok());
    assert_eq!(vm.block_gas_used(), CAP);
}
