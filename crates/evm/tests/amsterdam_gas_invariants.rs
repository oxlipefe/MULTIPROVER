//! Efectos del gas de estado (EIP-8037) y de los precios de acceso (EIP-8038)
//! que un contrato puede observar o provocar, con los números sumados a mano
//! desde el texto de cada EIP (ninguno sale de las constantes del motor):
//!
//! - crear un slot cuesta 12 100 de ejecución (2 100 de acceso en frío + 10 000
//!   de escritura) más 97 920 de gas de estado (64 bytes a 1 530);
//! - el gas de estado sale primero del reservorio, y lo que éste no cubre sale de
//!   `gas_left`; el reservorio solo existe si `tx.gas > 2^24`;
//! - si el slot vuelve al valor que tenía al empezar la tx, ese gas de estado se
//!   devuelve de inmediato: primero a `gas_left` del frame que lo gastó;
//! - una llamada que falla devuelve al reservorio lo que sacó de él.

mod support;

use repo_b_common::access_list::AccessListItem;
use repo_b_common::primitives::{Address, B256, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::result::{ExecutionOutcome, ExecutionResult};
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const BALANCE: u64 = 1_000_000_000_000_000;
const CHILD: Address = Address::new([0xB1; 20]);
/// `TX_MAX_GAS_LIMIT` (EIP-7825): 2^24.
const CAP: u64 = 16_777_216;
/// Lo que paga una tx sin value ni calldata a una cuenta que existe.
const INTRINSIC: u64 = 15_000;
/// Crear un slot: acceso en frío + escritura.
const NEW_SLOT_EXECUTION: u64 = 2_100 + 10_000;
/// Crear un slot: 64 bytes de estado a 1 530.
const NEW_SLOT_STATE: u64 = 64 * 1_530;
const PUSH_PAIR: u64 = 6;
const STORAGE_CLEAR_REFUND: u64 = 11_616;

fn big_block() -> BlockEnv {
    BlockEnv {
        gas_limit: u64::from(u32::MAX) * 2,
        ..env(Spec::Amsterdam)
    }
}

fn tx(gas_limit: u64, access_list: Vec<AccessListItem>) -> Transaction {
    Transaction {
        tx_type: if access_list.is_empty() {
            TxType::Legacy
        } else {
            TxType::Eip1559
        },
        sender: SENDER,
        nonce: 0,
        to: Some(CONTRACT),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit,
        gas_price: access_list.is_empty().then_some(u128::from(BASE_FEE)),
        max_fee_per_gas: (!access_list.is_empty()).then_some(u128::from(BASE_FEE)),
        max_priority_fee_per_gas: (!access_list.is_empty()).then_some(0),
        access_list,
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

fn state(code: &[u8]) -> MemState {
    MemState::new()
        .with_eoa(SENDER, BALANCE, 0)
        .with_contract(CONTRACT, code, 0)
        .with_contract(CHILD, &sstore_new(0), 0)
}

#[track_caller]
fn run(tx: &Transaction, state: &MemState) -> ExecutionOutcome {
    match OwnVm::new().execute_tx(tx, &big_block(), state) {
        Ok(outcome) => outcome,
        Err(err) => panic!("la tx tenía que ser válida: {err}"),
    }
}

fn is_halt(outcome: &ExecutionOutcome) -> bool {
    matches!(outcome.result, ExecutionResult::Halt { .. })
}

/// `PUSH1 1 PUSH1 slot SSTORE`.
fn sstore_new(slot: u8) -> Vec<u8> {
    vec![0x60, 1, 0x60, slot, 0x55]
}

/// `PUSH1 0 PUSH1 slot SSTORE`.
fn sstore_zero(slot: u8) -> Vec<u8> {
    vec![0x60, 0, 0x60, slot, 0x55]
}

/// `n` veces `PUSH1 0 POP`: 5 de gas cada una, en línea recta.
fn burn(pairs: usize) -> Vec<u8> {
    [0x60, 0, 0x50].repeat(pairs)
}

fn slot_of(outcome: &ExecutionOutcome, address: Address, key: u64) -> Option<U256> {
    outcome
        .state_changes
        .iter()
        .find(|u| u.address == address)
        .and_then(|u| u.storage.get(&U256::from(key)).copied())
}

// ------------------------------------------------ gasleft() que sube

/// Un slot que se crea y se borra devuelve su gas de estado a `gas_left` en el
/// acto, y el código que sigue —sin saltos, en el mismo bloque básico— lo
/// gasta. Con reservorio vacío, el total EXACTO es:
///
/// crear (12 106 + 97 920) + borrar (6 + 100 de acceso, sin escritura nueva, y
/// +97 920 de vuelta) + 2 000 pares de 5 + crear otro slot (12 106 + 97 920)
/// = 132 238. Un cliente que sumara el costo del bloque básico por adelantado,
/// suponiendo que `gas_left` nunca sube, pediría 97 920 de más y rechazaría el
/// gas justo.
#[test]
fn gas_refilled_by_a_clear_is_spendable_later_in_the_same_basic_block() {
    let mut code = sstore_new(0);
    code.extend(sstore_zero(0));
    code.extend(burn(2_000));
    code.extend(sstore_new(1));
    let exact = INTRINSIC + (PUSH_PAIR + NEW_SLOT_EXECUTION + NEW_SLOT_STATE) + (PUSH_PAIR + 100)
        - NEW_SLOT_STATE
        + 2_000 * 5
        + (PUSH_PAIR + NEW_SLOT_EXECUTION + NEW_SLOT_STATE);
    assert_eq!(exact, 15_000 + 110_026 + 106 - 97_920 + 10_000 + 110_026);
    let state = state(&code);

    let enough = run(&tx(exact, Vec::new()), &state);
    assert!(enough.result.is_success(), "{:?}", enough.result);
    assert_eq!(slot_of(&enough, CONTRACT, 1), Some(U256::from(1u8)));
    // El slot 0 se creó y se borró: no queda escrito.
    assert_eq!(
        slot_of(&enough, CONTRACT, 0).unwrap_or(U256::ZERO),
        U256::ZERO
    );

    let short = run(&tx(exact - 1, Vec::new()), &state);
    assert!(
        is_halt(&short),
        "con un gas menos la última escritura no entra"
    );
}

/// El control: sin el borrado no hay devolución, y el mismo gas ya no alcanza.
/// Lo que fondea la última escritura ES el reembolso, no la holgura del caso.
#[test]
fn without_the_clear_the_same_gas_does_not_reach_the_last_write() {
    let mut code = sstore_new(0);
    // Mismo costo que el borrado (6 + 100), pero deja el valor en 1.
    code.extend(sstore_new(0));
    code.extend(burn(2_000));
    code.extend(sstore_new(1));
    let exact_with_refill = INTRINSIC + 110_026 + 106 - 97_920 + 10_000 + 110_026;
    let outcome = run(&tx(exact_with_refill, Vec::new()), &state(&code));
    assert!(is_halt(&outcome), "{:?}", outcome.result);
}

// ------------------------------------------------ el hijo sin gas de estado

fn parent_calling_child_with(child_gas: u16) -> Vec<u8> {
    let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
    code.extend(CHILD.as_slice());
    code.extend([0x61, (child_gas >> 8) as u8, (child_gas & 0xFF) as u8, 0xF1]);
    // status + 1 al slot 0 del padre: 1 = el hijo falló, 2 = andó.
    code.extend([0x60, 1, 0x01, 0x60, 0, 0x55]);
    code
}

/// El padre llama a un hijo con exactamente el gas de ejecución de crear un
/// slot (12 106) y escribe después su propio slot. El reservorio es
/// `tx.gas − 2^24`; el hijo, sin gas de sobra, solo puede pagar los 97 920 de
/// estado si el reservorio los cubre enteros. Un byte menos y le falta 1 de
/// `gas_left`: el hijo se queda sin gas y el padre sigue, escribe y la tx
/// termina bien.
#[test]
fn a_child_short_of_state_gas_fails_and_the_parent_writes_on() {
    let state = state(&parent_calling_child_with(12_106));
    let cases: [(u64, bool); 7] = [
        (CAP - 1, false),
        (CAP, false),
        (CAP + 1, false),
        (CAP + NEW_SLOT_STATE - 1, false),
        (CAP + NEW_SLOT_STATE, true),
        (CAP + NEW_SLOT_STATE + 1, true),
        (CAP + 10 * NEW_SLOT_STATE, true),
    ];
    for (gas_limit, child_succeeds) in cases {
        let outcome = run(&tx(gas_limit, Vec::new()), &state);
        assert!(
            outcome.result.is_success(),
            "{gas_limit}: {:?}",
            outcome.result
        );
        let expected = U256::from(if child_succeeds { 2u8 } else { 1u8 });
        assert_eq!(
            slot_of(&outcome, CONTRACT, 0),
            Some(expected),
            "{gas_limit}"
        );
        assert_eq!(
            slot_of(&outcome, CHILD, 0),
            child_succeeds.then_some(U256::from(1u8)),
            "{gas_limit}: la escritura del hijo sobrevive solo si el hijo anduvo"
        );
    }
    // Lo que el hijo habría gastado en estado vuelve al reservorio al fallar, y
    // el padre lo usa para su propia escritura: la diferencia de gas cobrado
    // entre los dos bordes es el slot del hijo, ni más ni menos.
    let ok = run(&tx(CAP + NEW_SLOT_STATE, Vec::new()), &state);
    let ko = run(&tx(CAP + NEW_SLOT_STATE - 1, Vec::new()), &state);
    assert_eq!(ok.result.gas_used() - ko.result.gas_used(), NEW_SLOT_STATE);
}

// ------------------------------------------------ EIP-8038: borrar un slot caliente

/// Borrar un slot existente cuesta acceso + 10 000 de escritura, y reembolsa
/// 11 616; el acceso es 100 si el slot ya estaba caliente —por un `SLOAD` o
/// por la access list— y 2 100 si no. Se llena con 40 000 de gas para que el
/// tope del 20 % no recorte el reembolso.
#[test]
fn clearing_a_slot_warmed_by_sload_or_by_the_access_list_pays_the_warm_access() {
    let padding = 8_000;
    let clear_cold = {
        let mut code = sstore_zero(0);
        code.extend(burn(padding));
        code
    };
    let clear_after_sload = {
        let mut code = vec![0x60, 0, 0x54, 0x50]; // PUSH1 0 SLOAD POP
        code.extend(sstore_zero(0));
        code.extend(burn(padding));
        code
    };
    let pad = 5 * padding as u64;
    let pre = |code: &[u8]| state(code).with_slot(CONTRACT, 0, 5);
    // Los tres terminan con el slot en cero y con el reembolso entero.
    let spent = |outcome: &ExecutionOutcome| {
        assert!(outcome.result.is_success(), "{:?}", outcome.result);
        assert_eq!(slot_of(outcome, CONTRACT, 0), Some(U256::ZERO));
        outcome.result.gas_used()
    };

    let cold = run(&tx(1_000_000, Vec::new()), &pre(&clear_cold));
    assert_eq!(
        spent(&cold),
        INTRINSIC + PUSH_PAIR + 2_100 + 10_000 + pad - STORAGE_CLEAR_REFUND
    );
    assert_eq!(cold.result.gas_refunded(), STORAGE_CLEAR_REFUND);

    let sload = run(&tx(1_000_000, Vec::new()), &pre(&clear_after_sload));
    // PUSH1 0 SLOAD(2 100 en frío) POP, y el borrado ya con acceso de 100.
    assert_eq!(
        spent(&sload),
        INTRINSIC + (3 + 2_100 + 2) + PUSH_PAIR + 100 + 10_000 + pad - STORAGE_CLEAR_REFUND
    );
    assert_eq!(sload.result.gas_refunded(), STORAGE_CLEAR_REFUND);

    // Por access list: la clave se paga por adelantado en el intrínseco, así que
    // se mide por diferencia contra la misma tx sin escribir nada.
    let listed = vec![AccessListItem {
        address: CONTRACT,
        storage_keys: vec![B256::ZERO],
    }];
    let baseline = run(&tx(1_000_000, listed.clone()), &pre(&burn(padding)));
    let clear = run(
        &tx(1_000_000, listed),
        &pre(&{
            let mut code = sstore_zero(0);
            code.extend(burn(padding));
            code
        }),
    );
    assert_eq!(slot_of(&clear, CONTRACT, 0), Some(U256::ZERO));
    assert_eq!(clear.result.gas_refunded(), STORAGE_CLEAR_REFUND);
    assert_eq!(
        clear.result.gas_used() + STORAGE_CLEAR_REFUND - baseline.result.gas_used(),
        PUSH_PAIR + 100 + 10_000,
        "con el slot ya caliente por la lista, borrar paga acceso 100 + escritura 10 000"
    );
}

/// El gas que vuelve por borrar un slot es gas de ejecución común, no crédito
/// atado a futuras escrituras de estado: lo gasta cualquier cosa. Crear (12 106 +
/// 97 920) y borrar (106, y 97 920 de vuelta) deja 12 212 netos; 30 000 pares
/// de 5 suman 162 212 de ejecución en total. Si el reembolso fuera al reservorio
/// en vez de a `gas_left`, la tx necesitaría 97 920 más.
///
/// Los 30 000 pares no son arbitrarios: `SSTORE` exige más de 2 300 de
/// `gas_left` antes de ejecutarse, y ese piso, medido sobre `gas_left`, hace que
/// el borrado solo se alcance con 112 333 de ejecución. Con menos relleno el
/// total exacto no sería el que se afirma acá.
#[test]
fn gas_refilled_by_a_clear_pays_for_ordinary_execution() {
    let mut code = sstore_new(0);
    code.extend(sstore_zero(0));
    code.extend(burn(30_000));
    let exact = INTRINSIC + 12_106 + 97_920 + 106 - 97_920 + 30_000 * 5;
    assert_eq!(exact, 15_000 + 162_212);
    let state = state(&code);
    assert!(run(&tx(exact, Vec::new()), &state).result.is_success());
    assert!(is_halt(&run(&tx(exact - 1, Vec::new()), &state)));
}
