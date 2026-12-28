//! EIP-8246: desde Amsterdam SELFDESTRUCT no quema ETH. Una cuenta creada en la
//! misma tx pierde código, nonce y storage, pero conserva el saldo que tenga al
//! terminar la tx. Hasta Osaka ese saldo desaparecía.

mod support;

use repo_b_common::account::AccountUpdate;
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const RECIPIENT: Address = Address::new([0x88; 20]);
const GAS: u64 = 1_000_000;

const CALL: u8 = 0xF1;
const POP: u8 = 0x50;
const SELFDESTRUCT: u8 = 0xFF;
/// `SSTORE(1, 1)`: deja una huella que la destrucción tiene que borrar.
const WRITE_SLOT: [u8; 5] = [0x60, 1, 0x60, 1, 0x55];
/// `ADDRESS SELFDESTRUCT`.
const TO_SELF: [u8; 2] = [0x30, SELFDESTRUCT];

fn to_self() -> Vec<u8> {
    [WRITE_SLOT.as_slice(), &TO_SELF].concat()
}

fn to(beneficiary: Address) -> Vec<u8> {
    let mut code = WRITE_SLOT.to_vec();
    code.push(0x73);
    code.extend(beneficiary.as_slice());
    code.push(SELFDESTRUCT);
    code
}

fn deploy(init: &[u8], value: u64) -> Transaction {
    Transaction {
        to: None,
        input: Bytes::copy_from_slice(init),
        ..tx(value)
    }
}

fn tx(value: u64) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to: Some(CONTRACT),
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

fn state() -> MemState {
    MemState::new().with_eoa(SENDER, 1_000_000_000_000, 0)
}

/// El cambio que la tx le hace a `addr`, si le hace alguno.
#[track_caller]
fn change(
    env: &BlockEnv,
    tx: &Transaction,
    state: &MemState,
    addr: Address,
) -> Option<AccountUpdate> {
    let mut changes = changes(env, tx, state, addr);
    assert!(changes.len() <= 1, "{changes:?}");
    changes.pop()
}

/// Todos los cambios de `addr`, en orden.
#[track_caller]
fn changes(
    env: &BlockEnv,
    tx: &Transaction,
    state: &MemState,
    addr: Address,
) -> Vec<AccountUpdate> {
    match OwnVm::new().execute_tx(tx, env, state) {
        Ok(outcome) => {
            assert!(outcome.result.is_success(), "{:?}", outcome.result);
            outcome
                .state_changes
                .into_iter()
                .filter(|update| update.address == addr)
                .collect()
        }
        Err(err) => panic!("la tx tenía que ser válida: {err}"),
    }
}

/// Una cuenta con `balance` y nada más.
fn only_balance(address: Address, balance: u64) -> AccountUpdate {
    AccountUpdate {
        address,
        balance: Some(U256::from(balance)),
        ..AccountUpdate::default()
    }
}

fn removed(address: Address) -> AccountUpdate {
    AccountUpdate {
        address,
        destroyed: true,
        ..AccountUpdate::default()
    }
}

#[test]
fn a_new_contract_that_destroys_itself_onto_itself_keeps_its_balance_and_nothing_else() {
    let created = SENDER.create(0);
    let run = |spec, value| change(&env(spec), &deploy(&to_self(), value), &state(), created);
    assert_eq!(run(Spec::Amsterdam, 7), Some(only_balance(created, 7)));
    for spec in [Spec::Osaka, Spec::Bpo2] {
        assert_eq!(run(spec, 7), Some(removed(created)), "{spec:?}");
    }
    // Sin saldo no queda ni la cuenta: una vacía no existe.
    assert_eq!(run(Spec::Amsterdam, 0), Some(removed(created)));
}

#[test]
fn sweeping_to_another_account_leaves_no_account_behind() {
    let created = SENDER.create(0);
    for spec in [Spec::Osaka, Spec::Amsterdam] {
        // También si la dirección ya tenía saldo antes de la creación.
        for prefunded in [0, 5] {
            let state = state().with_eoa(created, prefunded, 0);
            let run = |addr| change(&env(spec), &deploy(&to(RECIPIENT), 7), &state, addr);
            assert_eq!(run(created), Some(removed(created)), "{spec:?}");
            assert_eq!(run(RECIPIENT), Some(only_balance(RECIPIENT, 7 + prefunded)));
        }
    }
}

/// La dirección ya tenía saldo y storage: queda el saldo, y el storage se borra
/// aunque el saldo no cambie.
#[test]
fn a_prefunded_address_keeps_its_balance_and_loses_its_storage() {
    let created = SENDER.create(0);
    let state = state().with_eoa(created, 5, 0).with_slot(created, 9, 9);
    let run = |spec, value| changes(&env(spec), &deploy(&to_self(), value), &state, created);
    assert_eq!(
        run(Spec::Amsterdam, 7),
        [removed(created), only_balance(created, 12)]
    );
    assert_eq!(
        run(Spec::Amsterdam, 0),
        [removed(created), only_balance(created, 5)]
    );
    assert_eq!(run(Spec::Osaka, 7), [removed(created)]);
}

/// Lo que llega después del SELFDESTRUCT, en la misma tx, también se conserva.
#[test]
fn what_arrives_after_the_selfdestruct_is_kept() {
    let init = to(RECIPIENT);
    let len = u8::try_from(init.len()).unwrap_or_else(|_| panic!("init largo"));
    // Crea la cuenta con 3, que se los manda a RECIPIENT, y después le manda 2.
    let mut code = vec![0x5F + len];
    code.extend(&init);
    code.extend([0x60, 0, 0x52, 0x60, len, 0x60, 32 - len, 0x60, 3, 0xF0]);
    // CALL(gas, dirección creada, 2, 0, 0, 0, 0); la dirección ya está en el stack.
    code.extend([0x60, 0].repeat(4));
    code.extend([0x60, 2, 0x85, 0x5A, CALL, POP]);
    let state = state().with_contract(CONTRACT, &code, 100);
    let created = CONTRACT.create(1);
    let run = |spec| change(&env(spec), &tx(0), &state, created);
    assert_eq!(run(Spec::Amsterdam), Some(only_balance(created, 2)));
    assert_eq!(run(Spec::Osaka), Some(removed(created)));
}

/// El tip se acredita antes de limpiar la cuenta, así que sobrevive.
#[test]
fn a_destroyed_coinbase_keeps_the_tip() {
    let created = SENDER.create(0);
    let run = |spec| {
        let env = BlockEnv {
            coinbase: created,
            ..env(spec)
        };
        change(&env, &deploy(&to(RECIPIENT), 7), &state(), created)
    };
    let Some(kept) = run(Spec::Amsterdam) else {
        panic!("el coinbase tiene que quedar con el tip");
    };
    let tip = kept.balance.unwrap_or_default();
    assert!(!tip.is_zero());
    assert_eq!(
        kept,
        AccountUpdate {
            balance: Some(tip),
            ..only_balance(created, 0)
        }
    );
    assert_eq!(run(Spec::Osaka), Some(removed(created)));
}

/// Un contrato que ya existía no pierde nada (EIP-6780), ni antes ni después.
#[test]
fn an_older_contract_only_moves_its_balance() {
    for spec in [Spec::Osaka, Spec::Amsterdam] {
        let own = state().with_contract(CONTRACT, &TO_SELF, 100);
        assert_eq!(change(&env(spec), &tx(0), &own, CONTRACT), None, "{spec:?}");
        let mut sweep = vec![0x73];
        sweep.extend(RECIPIENT.as_slice());
        sweep.push(SELFDESTRUCT);
        let other = state().with_contract(CONTRACT, &sweep, 100);
        assert_eq!(
            change(&env(spec), &tx(0), &other, CONTRACT),
            Some(only_balance(CONTRACT, 0)),
            "{spec:?}"
        );
    }
}
