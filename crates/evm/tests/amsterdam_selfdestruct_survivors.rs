//! EIP-8246: una cuenta creada en la tx que se autodestruye conserva su saldo.
//! Al cerrar la tx pierde nonce, código y storage, y desaparece solo si el saldo
//! que le queda es cero (EIP-161).
//!
//! Lo que mira este archivo es lo que NO cubren los casos que arrancan con el
//! `SELFDESTRUCT` dentro del initcode: acá el contrato se despliega con código, y
//! como la destrucción solo MARCA la cuenta, ese código sigue corriendo si
//! alguien la llama de nuevo antes del cierre. Cada llamada posterior puede
//! recibir ETH, autodestruirse hacia otra cuenta (se lleva lo que tenga en ese
//! momento) o hacia sí misma (no mueve nada).
//!
//! Los saldos finales están contados a mano; el invariante común es que **no
//! se quema nada**: lo que tenía el creador se reparte entre él, la cuenta
//! destruida y el beneficiario.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, StateChanges, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const BENEFICIARY: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xAB,
]);
const FACTORY_BALANCE: u64 = 100;
const RICH: u64 = 1_000_000_000_000_000;

/// Código desplegado, 22 bytes. Elige por `CALLDATASIZE`:
/// 1 → `SELFDESTRUCT(BENEFICIARY)`, 2 → `SELFDESTRUCT(ADDRESS)`, otro → `STOP`
/// (recibe ETH sin hacer nada).
const RUNTIME: [u8; 22] = [
    0x36, 0x60, 0x01, 0x14, 0x60, 0x0F, 0x57, // size == 1 → 0x0F
    0x36, 0x60, 0x02, 0x14, 0x60, 0x13, 0x57, // size == 2 → 0x13
    0x00, // STOP
    0x5B, 0x60, 0xAB, 0xFF, // 0x0F: SELFDESTRUCT(0xAB)
    0x5B, 0x30, 0xFF, // 0x13: SELFDESTRUCT(ADDRESS)
];

const TO_OTHER: u8 = 1;
const TO_SELF: u8 = 2;
const RECEIVE: u8 = 0;

fn deploying_runtime() -> Vec<u8> {
    // PUSH22 RUNTIME PUSH1 0 MSTORE PUSH1 22 PUSH1 10 RETURN
    let mut init = vec![0x75];
    init.extend(RUNTIME);
    init.extend([0x60, 0x00, 0x52, 0x60, 0x16, 0x60, 0x0A, 0xF3]);
    init
}

fn child() -> Address {
    CONTRACT.create(1)
}

/// La fábrica: crea el hijo con `endowment` y después lo llama `(selector, value)`.
fn factory(endowment: u8, calls: &[(u8, u8)]) -> Vec<u8> {
    let init = deploying_runtime();
    assert_eq!(init.len(), 31);
    let mut code = vec![0x7E];
    code.extend(&init);
    code.extend([0x60, 0x00, 0x52]); // MSTORE(0, initcode alineado a la derecha)
    code.extend([0x60, 31, 0x60, 1, 0x60, endowment, 0xF0, 0x50]); // CREATE, POP
    for (selector, value) in calls {
        code.extend([
            0x60, 0, 0x60, 0, 0x60, *selector, 0x60, 0, 0x60, *value, 0x73,
        ]);
        code.extend(child().as_slice());
        code.extend([0x62, 0x0F, 0x42, 0x40, 0xF1, 0x50]); // CALL(1_000_000), POP
    }
    code
}

fn call_factory() -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to: Some(CONTRACT),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit: 3_000_000,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

/// Lo que queda de una cuenta tras aplicar, EN ORDEN, los updates del bloque.
/// `None` es una cuenta sin updates o destruida por el último. Una que queda viva
/// y vacía sale como `Some` a propósito: el motor tiene que borrarla (EIP-161), y
/// filtrarla acá taparía que no lo hizo.
#[derive(Debug, PartialEq, Eq)]
struct Account {
    balance: U256,
    nonce: u64,
    code_len: usize,
    live_slots: usize,
}

fn final_account(changes: &StateChanges, address: Address) -> Option<Account> {
    let mut account: Option<Account> = None;
    for update in changes.iter().filter(|u| u.address == address) {
        if update.destroyed {
            account = None;
            continue;
        }
        let entry = account.get_or_insert(Account {
            balance: U256::ZERO,
            nonce: 0,
            code_len: 0,
            live_slots: 0,
        });
        if let Some(balance) = update.balance {
            entry.balance = balance;
        }
        if let Some(nonce) = update.nonce {
            entry.nonce = nonce;
        }
        if let Some(code) = &update.code {
            entry.code_len = code.len();
        }
        entry.live_slots += update.storage.values().filter(|v| !v.is_zero()).count();
    }
    account
}

fn balance(changes: &StateChanges, address: Address) -> u64 {
    final_account(changes, address).map_or(0, |a| u64::try_from(a.balance).unwrap_or(u64::MAX))
}

fn run_block(code: &[u8]) -> StateChanges {
    let state =
        MemState::new()
            .with_eoa(SENDER, RICH, 0)
            .with_contract(CONTRACT, code, FACTORY_BALANCE);
    let mut vm = OwnVm::new();
    vm.begin_block(&env(Spec::Amsterdam), &state)
        .unwrap_or_else(|e| panic!("begin_block: {e}"));
    let tx = call_factory();
    let outcome = vm
        .transact_in_block(&tx, tx.sender)
        .unwrap_or_else(|e| panic!("la tx tenía que correr: {e}"));
    assert!(outcome.result.is_success(), "{:?}", outcome.result);
    vm.finish_block()
        .unwrap_or_else(|e| panic!("finish_block: {e}"))
}

#[test]
fn a_selfdestructed_account_keeps_what_it_holds_when_the_code_runs_again() {
    // (nombre, dotación, llamadas, saldo final del hijo, saldo del beneficiario)
    // `None` = el hijo no existe al cerrar.
    #[allow(clippy::type_complexity)]
    let cases: [(&str, u8, &[(u8, u8)], Option<u64>, u64); 9] = [
        (
            "a sí misma dos veces",
            10,
            &[(TO_SELF, 0), (TO_SELF, 0)],
            Some(10),
            0,
        ),
        (
            "a sí misma y luego a otra",
            10,
            &[(TO_SELF, 0), (TO_OTHER, 0)],
            None,
            10,
        ),
        (
            "a otra y luego a sí misma",
            10,
            &[(TO_OTHER, 0), (TO_SELF, 0)],
            None,
            10,
        ),
        (
            "a otra, recibe 3",
            10,
            &[(TO_OTHER, 0), (RECEIVE, 3)],
            Some(3),
            10,
        ),
        (
            "a otra, recibe 3, a otra",
            10,
            &[(TO_OTHER, 0), (RECEIVE, 3), (TO_OTHER, 0)],
            None,
            13,
        ),
        (
            "a otra, recibe 3, a sí misma",
            10,
            &[(TO_OTHER, 0), (RECEIVE, 3), (TO_SELF, 0)],
            Some(3),
            10,
        ),
        (
            "a sí misma, recibe 3 y 4",
            10,
            &[(TO_SELF, 0), (RECEIVE, 3), (RECEIVE, 4)],
            Some(17),
            0,
        ),
        (
            "a sí misma, recibe 3, a otra",
            10,
            &[(TO_SELF, 0), (RECEIVE, 3), (TO_OTHER, 0)],
            None,
            13,
        ),
        (
            "a sí misma, recibe 3, a sí misma",
            10,
            &[(TO_SELF, 0), (RECEIVE, 3), (TO_SELF, 0)],
            Some(13),
            0,
        ),
    ];
    for (name, endowment, calls, child_balance, other_balance) in cases {
        let changes = run_block(&factory(endowment, calls));
        let received: u64 = calls
            .iter()
            .filter(|(s, _)| *s == RECEIVE)
            .map(|(_, v)| u64::from(*v))
            .sum();
        match child_balance {
            Some(expected) => assert_eq!(
                final_account(&changes, child()),
                Some(Account {
                    balance: U256::from(expected),
                    nonce: 0,
                    code_len: 0,
                    live_slots: 0
                }),
                "{name}: cuenta de solo saldo, sin nonce, código ni storage"
            ),
            None => assert_eq!(
                final_account(&changes, child()),
                None,
                "{name}: vacía, se borra"
            ),
        }
        assert_eq!(balance(&changes, BENEFICIARY), other_balance, "{name}");
        // Nada se quema: lo que sale del creador está en el hijo o en el beneficiario.
        let factory_left = FACTORY_BALANCE - u64::from(endowment) - received;
        assert_eq!(balance(&changes, CONTRACT), factory_left, "{name}");
        assert_eq!(
            factory_left + balance(&changes, child()) + balance(&changes, BENEFICIARY),
            FACTORY_BALANCE,
            "{name}: conservación"
        );
    }
}
