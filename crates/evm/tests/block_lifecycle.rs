//! El orden interno del cierre de bloque en Prague: las withdrawals se
//! acreditan ANTES de las system calls de EIP-7002/7251, que todavía forman
//! parte del bloque porque su output es la fuente de dos de los tres tipos de
//! request.
//!
//! **Lo que se prueba acá es lo que el corpus NO puede medir.** Medido: mover
//! las withdrawals al otro lado de esas dos llamadas no cambia un solo caso de
//! los 42 017 — las dos operaciones tocan estado disjunto (una acredita
//! balances arbitrarios, la otra lee y escribe el storage de su propio
//! predeploy) y por construcción ningún fixture puede separarlas. Se respeta
//! igual el orden del protocolo, y esta es la única evidencia disponible de que
//! el mecanismo que lo permite —acreditar temprano sin cerrar el bloque— no
//! acredita de más ni de menos.

mod support;

use repo_b_common::account::AccountUpdate;
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_common::withdrawal::{GWEI_TO_WEI, Withdrawal};
use repo_b_evm::types::Spec;
use repo_b_evm::vm::Vm;
use repo_b_evm::{OwnVm, StateChanges};
use support::{BASE_FEE, MemState, SENDER, env};

const BENEFICIARY: Address = Address::new([0xD1; 20]);
const AMOUNT_GWEI: u64 = 32;

fn withdrawal() -> Withdrawal {
    Withdrawal {
        index: 0,
        validator_index: 7,
        address: BENEFICIARY,
        amount: AMOUNT_GWEI,
    }
}

#[track_caller]
fn balance_of(changes: &StateChanges, addr: Address) -> Option<U256> {
    changes
        .iter()
        .find(|update| update.address == addr)
        .and_then(|update| update.balance)
}

/// Un bloque con una withdrawal, cerrado de las dos maneras: acreditando
/// temprano (el camino de Prague) y dejando que lo haga `finish_block` (el
/// camino de todo fork anterior). **El diff tiene que ser el mismo.**
///
/// Es la aserción de que el mecanismo no abre una ventana:
/// olvidarse de acreditar temprano produce el MISMO bloque, no uno sin
/// withdrawals.
#[test]
fn settling_early_and_letting_finish_block_do_it_produce_the_same_diff() {
    let state = MemState::new().with_eoa(BENEFICIARY, 0, 0);
    let block = env(Spec::Prague);

    let mut early = OwnVm::new();
    early
        .begin_block_with_withdrawals(&block, &state, vec![withdrawal()])
        .unwrap_or_else(|e| panic!("begin_block falló: {e}"));
    early
        .settle_withdrawals_in_block()
        .unwrap_or_else(|e| panic!("acreditar temprano falló: {e}"));
    let early = early
        .finish_block()
        .unwrap_or_else(|e| panic!("finish_block falló: {e}"));

    let mut late = OwnVm::new();
    late.begin_block_with_withdrawals(&block, &state, vec![withdrawal()])
        .unwrap_or_else(|e| panic!("begin_block falló: {e}"));
    let late = late
        .finish_block()
        .unwrap_or_else(|e| panic!("finish_block falló: {e}"));

    let expected = U256::from(AMOUNT_GWEI) * U256::from(GWEI_TO_WEI);
    assert_eq!(
        balance_of(&early, BENEFICIARY),
        Some(expected),
        "acreditar temprano tiene que dejar el crédito completo"
    );
    assert_eq!(
        balance_of(&late, BENEFICIARY),
        balance_of(&early, BENEFICIARY),
        "el crédito no puede depender de QUIÉN lo acreditó"
    );
    assert_eq!(
        early.len(),
        late.len(),
        "los dos diffs tienen el mismo largo"
    );
}

/// Acreditar dos veces sería duplicar el crédito, o sea una divergencia de
/// `stateRoot`. Fail-closed y ruidoso, nunca un no-op silencioso: un no-op
/// dejaría pasar al llamador que llama de más creyendo que acreditó.
#[test]
fn settling_the_withdrawals_twice_is_fail_closed() {
    let state = MemState::new().with_eoa(BENEFICIARY, 0, 0);
    let block = env(Spec::Prague);
    let mut vm = OwnVm::new();
    vm.begin_block_with_withdrawals(&block, &state, vec![withdrawal()])
        .unwrap_or_else(|e| panic!("begin_block falló: {e}"));

    assert!(vm.settle_withdrawals_in_block().is_ok());
    assert!(
        vm.settle_withdrawals_in_block().is_err(),
        "la segunda acreditación tiene que fallar en vez de duplicar el crédito"
    );
}

/// Sin bloque abierto no hay withdrawals que acreditar. Mismo criterio que el
/// resto del lifecycle: se dice en voz alta, no se ignora.
#[test]
fn settling_without_an_open_block_is_fail_closed() {
    assert!(OwnVm::new().settle_withdrawals_in_block().is_err());
}

/// Crear sobre una dirección con storage lo borra para el resto del bloque: la tx
/// siguiente lee cero donde antes había un valor, y el diff del bloque lleva el
/// borrado y después la cuenta nueva.
#[test]
fn a_creation_over_leftover_storage_erases_it_for_the_rest_of_the_block() {
    let created = SENDER.create(0);
    // Despliega `PUSH0 SLOAD PUSH1 1 ADD PUSH1 1 SSTORE`: guarda en el slot 1 lo que
    // lee del 0, más uno.
    let runtime = [0x5f, 0x54, 0x60, 1, 0x01, 0x60, 1, 0x55];
    let mut init = vec![0x67];
    init.extend(runtime);
    init.extend([0x5f, 0x52, 0x60, 8, 0x60, 24, 0xf3]);
    let tx = |nonce, to, input: &[u8]| Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce,
        to,
        value: U256::ZERO,
        input: Bytes::copy_from_slice(input),
        gas_limit: 2_000_000,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    };
    let state = MemState::new()
        .with_eoa(SENDER, 1_000_000_000_000, 0)
        .with_eoa(created, 5, 0)
        .with_slot(created, 0, 41)
        .with_slot(created, 9, 9);
    let mut vm = OwnVm::new();
    vm.begin_block(&env(Spec::Prague), &state)
        .unwrap_or_else(|e| panic!("begin_block falló: {e}"));
    for tx in [tx(0, None, &init), tx(1, Some(created), &[])] {
        let receipt = vm
            .transact_in_block(&tx, SENDER)
            .unwrap_or_else(|e| panic!("la tx tenía que correr: {e}"));
        assert!(receipt.result.is_success(), "{:?}", receipt.result);
    }
    let changes: Vec<AccountUpdate> = vm
        .finish_block()
        .unwrap_or_else(|e| panic!("finish_block falló: {e}"))
        .into_iter()
        .filter(|update| update.address == created)
        .collect();
    let erased = AccountUpdate {
        address: created,
        destroyed: true,
        ..AccountUpdate::default()
    };
    let kept = AccountUpdate {
        address: created,
        balance: Some(U256::from(5)),
        nonce: Some(1),
        code: Some(Bytes::copy_from_slice(&runtime)),
        storage: [(U256::from(1), U256::from(1))].into(),
        destroyed: false,
    };
    assert_eq!(changes, [erased, kept]);
}

/// Una dirección que se destruye y se vuelve a crear con otro código, dentro del
/// mismo bloque y después de que el primero ya corrió: el segundo salta con SUS
/// destinos, y no hereda nada del storage.
///
/// En Shanghai porque ahí SELFDESTRUCT borra un contrato de una tx anterior, así
/// que el primer código alcanza a leerse del estado del bloque.
#[test]
fn a_recreated_address_runs_its_new_code_and_not_the_one_already_analyzed() {
    const FACTORY: Address = Address::new([0xFA; 20]);
    /// `CREATE2(0, calldata, salt = 0)`.
    const FACTORY_CODE: [u8; 10] = [0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x36, 0x5f, 0x5f, 0xf5, 0x00];
    /// El byte 3 del código desplegado es el precio del gas de la tx: con `TLOAD`
    /// el `JUMPDEST` que sigue es un destino; con `PUSH1` es su inmediato.
    const JUMPS: u8 = 0x5c;
    const DOES_NOT_JUMP: u8 = 0x60;
    // `PUSH1 4 JUMP <byte> JUMPDEST`, `SSTORE(0, 1)`, `SELFDESTRUCT(0)`.
    let runtime = |byte| [0x60, 4, 0x56, byte, 0x5b, 0x60, 1, 0x5f, 0x55, 0x5f, 0xff];
    let mut init = vec![0x6a];
    init.extend(runtime(0));
    init.extend([0x5f, 0x52, 0x3a, 0x60, 24, 0x53, 0x60, 11, 0x60, 21, 0xf3]);
    let created = FACTORY.create2_from_code([0u8; 32], &init);
    let tx = |nonce, to, input: &[u8], gas_price: u8| Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce,
        to: Some(to),
        value: U256::ZERO,
        input: Bytes::copy_from_slice(input),
        gas_limit: 1_000_000,
        gas_price: Some(u128::from(gas_price)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    };
    let state = MemState::new()
        .with_eoa(SENDER, 1_000_000_000_000, 0)
        .with_contract(FACTORY, &FACTORY_CODE, 0)
        .with_eoa(created, 5, 0)
        .with_slot(created, 7, 7);
    let mut vm = OwnVm::new();
    vm.begin_block(&env(Spec::Shanghai), &state)
        .unwrap_or_else(|e| panic!("begin_block falló: {e}"));
    let results: Vec<bool> = [
        tx(0, FACTORY, &init, JUMPS),
        tx(1, created, &[], JUMPS),
        tx(2, FACTORY, &init, DOES_NOT_JUMP),
        tx(3, created, &[], JUMPS),
    ]
    .iter()
    .map(|tx| {
        vm.transact_in_block(tx, SENDER)
            .unwrap_or_else(|e| panic!("la tx tenía que correr: {e}"))
            .result
            .is_success()
    })
    .collect();
    assert_eq!(results, [true, true, true, false]);
    let changes: Vec<AccountUpdate> = vm
        .finish_block()
        .unwrap_or_else(|e| panic!("finish_block falló: {e}"))
        .into_iter()
        .filter(|update| update.address == created)
        .collect();
    let erased = AccountUpdate {
        address: created,
        destroyed: true,
        ..AccountUpdate::default()
    };
    // El saldo se fue con el SELFDESTRUCT: sobre lo borrado no hay cambio que decir.
    let kept = AccountUpdate {
        address: created,
        nonce: Some(1),
        code: Some(Bytes::copy_from_slice(&runtime(DOES_NOT_JUMP))),
        ..AccountUpdate::default()
    };
    assert_eq!(changes, [erased, kept]);
}
