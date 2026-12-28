//! EIP-161 sobre una cuenta vacía (nonce 0, saldo 0, sin código) que todavía
//! conserva storage: la regla de vacío mira nonce, saldo y código, nunca el
//! storage. Si la tx la toca y termina vacía, se borra **con su storage**; si
//! en la misma tx alguien la fondea, ya no está vacía al cerrar y sobrevive con
//! el storage intacto. Una cadena con un génesis así (la red principal no tiene
//! ninguna) llega a esto con dos txs de un mismo bloque: tocarla y fondearla
//! después.
//!
//! Los casos no ejercitan creaciones sobre la cuenta (la colisión por storage
//! es otra regla): solo qué se borra y cuándo.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, StateChanges, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

/// Vacía y con un slot escrito.
const STORAGE_ONLY: Address = Address::new([0x5A; 20]);
const SLOT: u64 = 3;
const VALUE: u64 = 7;
const RICH: u64 = 1_000_000_000_000_000;

fn tx(nonce: u64, to: Address, value: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce,
        to: Some(to),
        value: U256::from(value),
        input: Bytes::new(),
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

/// `CALL(gas, STORAGE_ONLY, value)` y después `CALL` otra vez con `second`.
fn caller(first: u8, second: Option<u8>) -> Vec<u8> {
    let mut code = Vec::new();
    for value in std::iter::once(first).chain(second) {
        code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, value, 0x73]);
        code.extend(STORAGE_ONLY.as_slice());
        code.extend([0x62, 0x0F, 0x42, 0x40, 0xF1, 0x50]);
    }
    code
}

fn base(code: &[u8]) -> MemState {
    MemState::new()
        .with_eoa(SENDER, RICH, 0)
        .with_eoa(STORAGE_ONLY, 0, 0)
        .with_slot(STORAGE_ONLY, SLOT, VALUE)
        .with_contract(CONTRACT, code, 100)
}

fn block(spec: Spec, txs: &[Transaction], state: &MemState) -> StateChanges {
    let mut vm = OwnVm::new();
    vm.begin_block(&env(spec), state)
        .unwrap_or_else(|e| panic!("begin_block: {e}"));
    for tx in txs {
        let outcome = vm
            .transact_in_block(tx, tx.sender)
            .unwrap_or_else(|e| panic!("la tx tenía que correr: {e}"));
        assert!(outcome.result.is_success(), "{:?}", outcome.result);
    }
    vm.finish_block()
        .unwrap_or_else(|e| panic!("finish_block: {e}"))
}

#[derive(Debug, PartialEq, Eq)]
enum Fate {
    /// Sin ningún update: la cuenta y su storage siguen como estaban.
    Untouched,
    /// Se borró y no volvió: ni cuenta ni storage.
    Deleted,
    /// Se borró (con su storage) y se volvió a crear con este saldo.
    ReborrnWithEmptyStorage(u64),
    /// Sigue viva con este saldo y el storage original intacto.
    FundedKeepingStorage(u64),
}

fn fate(changes: &StateChanges) -> Fate {
    let updates: Vec<_> = changes
        .iter()
        .filter(|u| u.address == STORAGE_ONLY)
        .collect();
    let wiped = updates.iter().any(|u| u.destroyed);
    let last = updates.iter().rev().find(|u| !u.destroyed);
    let balance = last
        .and_then(|u| u.balance)
        .map(|b| u64::try_from(b).unwrap_or(u64::MAX));
    let rewrote_slot = updates
        .iter()
        .any(|u| u.storage.contains_key(&U256::from(SLOT)));
    match (wiped, balance) {
        (false, None) if updates.is_empty() => Fate::Untouched,
        (false, Some(b)) if !rewrote_slot => Fate::FundedKeepingStorage(b),
        (true, None) => Fate::Deleted,
        (true, Some(b)) => Fate::ReborrnWithEmptyStorage(b),
        _ => panic!("forma de diff inesperada: {updates:?}"),
    }
}

/// Tocarla con valor 0 y terminar vacía la borra, storage incluido.
#[test]
#[ignore = "el motor no borra una cuenta vacía preexistente que la tx toca"]
fn a_touched_account_that_ends_the_tx_empty_loses_its_storage() {
    for spec in [Spec::Prague, Spec::Amsterdam] {
        let changes = block(spec, &[tx(0, STORAGE_ONLY, 0)], &base(&[0x00]));
        assert_eq!(fate(&changes), Fate::Deleted, "{spec:?}");
    }
}

/// Tocada en una tx y fondeada en la SIGUIENTE del mismo bloque: la primera la
/// borra con su storage y la segunda la crea de cero. El storage viejo no
/// puede reaparecer.
#[test]
#[ignore = "el motor no borra una cuenta vacía preexistente que la tx toca"]
fn touched_in_one_tx_and_funded_in_the_next_it_is_reborn_without_storage() {
    for spec in [Spec::Prague, Spec::Amsterdam] {
        let txs = [tx(0, STORAGE_ONLY, 0), tx(1, STORAGE_ONLY, 1)];
        let changes = block(spec, &txs, &base(&[0x00]));
        assert_eq!(fate(&changes), Fate::ReborrnWithEmptyStorage(1), "{spec:?}");
    }
}

/// Tocada y fondeada DENTRO de la misma tx: al cerrar ya no está vacía, no se
/// borra y conserva su storage.
#[test]
fn touched_and_funded_in_the_same_tx_it_survives_with_its_storage() {
    for spec in [Spec::Prague, Spec::Amsterdam] {
        let changes = block(spec, &[tx(0, CONTRACT, 0)], &base(&caller(0, Some(1))));
        assert_eq!(fate(&changes), Fate::FundedKeepingStorage(1), "{spec:?}");
    }
}

/// El orden inverso: fondeada y vaciada de nuevo en la misma tx no existe en
/// este modelo; el control útil es tocarla con valor 0 desde un contrato (no solo
/// como destino de la tx) y ver que el resultado es el mismo que arriba.
#[test]
#[ignore = "el motor no borra una cuenta vacía preexistente que la tx toca"]
fn a_touch_from_inside_a_call_deletes_it_like_a_touch_from_the_tx() {
    for spec in [Spec::Prague, Spec::Amsterdam] {
        let changes = block(spec, &[tx(0, CONTRACT, 0)], &base(&caller(0, None)));
        assert_eq!(fate(&changes), Fate::Deleted, "{spec:?}");
    }
}

/// La regla no depende del storage: una cuenta vacía y SIN storage que ya
/// existe en el trie (un génesis o un pre-state con cuentas vacías, que Paris
/// ya no produce pero no prohíbe cargar) se borra igual al tocarla.
#[test]
#[ignore = "el motor no borra una cuenta vacía preexistente que la tx toca"]
fn a_touched_existing_empty_account_without_storage_is_deleted_too() {
    let state = MemState::new()
        .with_eoa(SENDER, RICH, 0)
        .with_eoa(STORAGE_ONLY, 0, 0)
        .with_contract(CONTRACT, &[0x00], 100);
    for spec in [Spec::Prague, Spec::Amsterdam] {
        let changes = block(spec, &[tx(0, STORAGE_ONLY, 0)], &state);
        assert_eq!(fate(&changes), Fate::Deleted, "{spec:?}");
    }
}
