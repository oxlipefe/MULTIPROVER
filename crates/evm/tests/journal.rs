//! Unit + adversariales del `Journal`.
//!
//! Los números y la semántica salen de las EIPs (2929 warm/cold, 2200/3529
//! original-vs-current y refunds, 1153 transient), NO del código: testear el
//! código contra sí mismo no prueba nada de consenso.

mod support;

use repo_b_common::access_list::{AccessList, AccessListItem};
use repo_b_common::account::AccountUpdate;
use repo_b_common::primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use repo_b_common::receipt::Log;
use repo_b_evm::error::StateError;
use repo_b_evm::journal::Journal;
use repo_b_evm::state::State;
use repo_b_evm::types::{AccountInfo, CodeMetadata, Spec};
use repo_b_interpreter::host::Host;

use support::{COINBASE, CONTRACT, MemState, SENDER, env};

const EXTERNAL: Address = Address::new([0xEE; 20]);

const SLOT: u64 = 7;
const OTHER_SLOT: u64 = 9;

fn key(k: u64) -> U256 {
    U256::from(k)
}

fn val(v: u64) -> U256 {
    U256::from(v)
}

// --------------------------------------------------------------- original vs current

#[test]
fn original_is_the_pre_tx_value_and_current_follows_writes() {
    // Arrange: el slot vale 3 al empezar la tx.
    let state = MemState::new().with_slot(CONTRACT, SLOT, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);

    // Act: dos escrituras dentro de la MISMA tx.
    let first = journal.sstore(CONTRACT, key(SLOT), val(5));
    let second = journal.sstore(CONTRACT, key(SLOT), val(8));

    // Assert: `original` NUNCA cambia dentro de la tx (EIP-2200); `current` sí.
    assert_eq!(first.data.original, val(3));
    assert_eq!(first.data.current, val(3));
    assert_eq!(first.data.new, val(5));
    assert_eq!(second.data.original, val(3));
    assert_eq!(second.data.current, val(5));
    assert_eq!(second.data.new, val(8));
}

#[test]
fn sload_reads_through_the_state_and_then_the_overlay() {
    let state = MemState::new().with_slot(CONTRACT, SLOT, 42);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, val(42));
    journal.sstore(CONTRACT, key(SLOT), val(1));
    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, val(1));
    // Un slot nunca escrito lee 0 (el State devuelve 0 por defecto).
    assert_eq!(journal.sload(CONTRACT, key(OTHER_SLOT)).data, U256::ZERO);
}

#[test]
fn storage_changes_only_lists_slots_that_really_changed() {
    let state = MemState::new().with_slot(CONTRACT, SLOT, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);

    // Se toca y se vuelve al valor original ⇒ NO es un cambio de estado.
    journal.sstore(CONTRACT, key(SLOT), val(5));
    journal.sstore(CONTRACT, key(SLOT), val(3));
    // Una lectura pura tampoco es un cambio.
    journal.sload(CONTRACT, key(OTHER_SLOT));
    assert!(journal.storage_changes().is_empty());

    journal.sstore(CONTRACT, key(OTHER_SLOT), val(11));
    let changes = journal.storage_changes();
    let contract = changes
        .get(&CONTRACT)
        .unwrap_or_else(|| panic!("cambios del contrato"));
    assert_eq!(contract.len(), 1);
    assert_eq!(contract.get(&key(OTHER_SLOT)), Some(&val(11)));
}

// ------------------------------------------------------------------ warm / cold

#[test]
fn first_slot_access_is_cold_and_the_second_is_warm() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.sload(CONTRACT, key(SLOT)).is_cold);
    assert!(!journal.sload(CONTRACT, key(SLOT)).is_cold);
    // El warm es por (address, slot): otro slot sigue frío.
    assert!(journal.sload(CONTRACT, key(OTHER_SLOT)).is_cold);
}

#[test]
fn sstore_also_warms_the_slot_eip2929() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.sstore(CONTRACT, key(SLOT), val(1)).is_cold);
    assert!(!journal.sstore(CONTRACT, key(SLOT), val(2)).is_cold);
    assert!(!journal.sload(CONTRACT, key(SLOT)).is_cold);
}

#[test]
fn tx_prewarming_marks_sender_to_and_coinbase_eip2929_eip3651() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.prewarm_tx(
        SENDER,
        Some(CONTRACT),
        &AccessList::new(),
        &env(Spec::Prague),
    );

    assert!(journal.is_address_warm(SENDER));
    assert!(journal.is_address_warm(CONTRACT));
    // EIP-3651 (Shanghai+): el coinbase entra warm.
    assert!(journal.is_address_warm(COINBASE));
    assert!(!journal.is_address_warm(Address::new([0x01; 20])));
}

#[test]
fn coinbase_is_cold_before_eip3651() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.prewarm_tx(
        SENDER,
        Some(CONTRACT),
        &AccessList::new(),
        &env(Spec::Paris),
    );

    assert!(journal.is_address_warm(SENDER));
    assert!(!journal.is_address_warm(COINBASE));
}

#[test]
fn tx_prewarming_warms_the_access_list_addresses_and_storage_keys_eip2930() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    let access_list: AccessList = vec![AccessListItem {
        address: EXTERNAL,
        storage_keys: vec![B256::new(key(SLOT).to_be_bytes())],
    }];
    journal.prewarm_tx(SENDER, Some(CONTRACT), &access_list, &env(Spec::Prague));

    assert!(journal.is_address_warm(EXTERNAL));
    // El SLOAD sobre la key declarada ya no debe cobrar el costo cold.
    assert!(!journal.sload(EXTERNAL, key(SLOT)).is_cold);
    // Una key NO declarada en la misma dirección sigue fría.
    assert!(journal.sload(EXTERNAL, key(OTHER_SLOT)).is_cold);
}

// ------------------------------------------------------------- checkpoint / revert

#[test]
fn revert_to_checkpoint_restores_storage_refund_and_logs() {
    let state = MemState::new().with_slot(CONTRACT, SLOT, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.sstore(CONTRACT, key(SLOT), val(5));
    journal.refund(1000);

    let checkpoint = journal.checkpoint();
    journal.sstore(CONTRACT, key(SLOT), val(9));
    journal.sstore(CONTRACT, key(OTHER_SLOT), val(4));
    journal.refund(4800);
    journal.push_log(Log {
        address: CONTRACT,
        topics: Vec::new(),
        data: Bytes::new(),
    });
    journal.revert_to(checkpoint);

    // Lo posterior al checkpoint se deshace; lo anterior sobrevive.
    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, val(5));
    assert_eq!(journal.sload(CONTRACT, key(OTHER_SLOT)).data, U256::ZERO);
    assert_eq!(journal.refund_total(), 1000);
    assert!(journal.logs().is_empty());
}

#[test]
fn revert_marks_slots_warmed_after_the_checkpoint_as_cold_again() {
    // La sutileza que caza el diff: revm/EELS revierten los accessed sets
    // junto con el resto del frame (en EELS los sets del hijo solo se
    // mergean al padre si el hijo tiene éxito). Sin sub-calls esto no
    // es observable todavía, pero la semántica se fija ACÁ y con test.
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.sload(CONTRACT, key(SLOT)); // warm antes del checkpoint

    let checkpoint = journal.checkpoint();
    assert!(journal.sload(CONTRACT, key(OTHER_SLOT)).is_cold);
    journal.revert_to(checkpoint);

    assert!(journal.sload(CONTRACT, key(OTHER_SLOT)).is_cold);
    // El warm previo al checkpoint NO se toca.
    assert!(!journal.sload(CONTRACT, key(SLOT)).is_cold);
}

#[test]
fn commit_keeps_everything_written_after_the_checkpoint() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    let checkpoint = journal.checkpoint();
    journal.sstore(CONTRACT, key(SLOT), val(7));
    journal.refund(4800);
    journal.commit(checkpoint);

    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, val(7));
    assert_eq!(journal.refund_total(), 4800);
}

#[test]
fn nested_checkpoints_revert_independently() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    let outer = journal.checkpoint();
    journal.sstore(CONTRACT, key(SLOT), val(1));
    let inner = journal.checkpoint();
    journal.sstore(CONTRACT, key(SLOT), val(2));
    journal.revert_to(inner);
    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, val(1));

    journal.revert_to(outer);
    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, U256::ZERO);
    assert!(journal.storage_changes().is_empty());
}

// ---------------------------------------------------------------------- refunds

#[test]
fn refund_accumulates_signed_deltas_eip3529() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    journal.refund(4800);
    journal.refund(-4800);
    journal.refund(19900);
    assert_eq!(journal.refund_total(), 19900);
}

#[test]
fn refund_counter_can_go_negative_and_saturates_at_zero_when_settled() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    journal.refund(-4800);
    assert_eq!(journal.refund_total(), -4800);
    // La liquidación (EIP-3529: `min(refund, gas_used/5)` con piso 0) NO la
    // hace el journal; expone el contador crudo y satura al liquidar.
    assert_eq!(journal.settled_refund(1_000_000), 0);
}

#[test]
fn settled_refund_is_capped_at_a_fifth_of_the_gas_used_eip3529() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.refund(19900);

    // gas_used = 50_000 ⇒ tope = 10_000 < 19_900.
    assert_eq!(journal.settled_refund(50_000), 10_000);
    // gas_used = 200_000 ⇒ tope = 40_000 > 19_900 ⇒ manda el contador.
    assert_eq!(journal.settled_refund(200_000), 19_900);
}

// ------------------------------------------------------------ transient (EIP-1153)

#[test]
fn transient_storage_roundtrips_and_is_isolated_from_persistent_storage() {
    let state = MemState::new().with_slot(CONTRACT, SLOT, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert_eq!(journal.tload(CONTRACT, key(SLOT)), U256::ZERO);
    journal.tstore(CONTRACT, key(SLOT), val(99));
    assert_eq!(journal.tload(CONTRACT, key(SLOT)), val(99));
    // No contamina el storage persistente ni el diff.
    assert_eq!(journal.sload(CONTRACT, key(SLOT)).data, val(3));
    assert!(journal.storage_changes().is_empty());
}

#[test]
fn transient_storage_reverts_with_the_checkpoint() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.tstore(CONTRACT, key(SLOT), val(1));

    let checkpoint = journal.checkpoint();
    journal.tstore(CONTRACT, key(SLOT), val(2));
    journal.revert_to(checkpoint);

    assert_eq!(journal.tload(CONTRACT, key(SLOT)), val(1));
}

#[test]
fn transient_storage_starts_empty_in_every_journal_a_journal_is_one_tx() {
    let state = MemState::new();
    let mut first = Journal::new(&state, Spec::Osaka);
    first.tstore(CONTRACT, key(SLOT), val(5));

    // EIP-1153: el transient storage se descarta al terminar la tx. El
    // journal VIVE una tx, así que la limpieza es por construcción.
    let mut second = Journal::new(&state, Spec::Osaka);
    assert_eq!(second.tload(CONTRACT, key(SLOT)), U256::ZERO);
}

// ------------------------------------------------------------------- fail-closed

#[test]
fn a_state_error_is_captured_and_never_silently_turned_into_zero() {
    // `Host` no puede devolver Result (el intérprete no maneja errores de IO):
    // el journal registra el error y el caller lo convierte en `VmError`.
    let state = MemState::new().failing_on(CONTRACT);
    let mut journal = Journal::new(&state, Spec::Osaka);

    let _ = journal.sload(CONTRACT, key(SLOT));
    assert!(journal.take_error().is_some());
    // Se consume una sola vez.
    assert!(journal.take_error().is_none());
}

// -------------------------------------------------- account access

#[test]
fn load_account_reads_through_the_state_for_an_untouched_address() {
    let state = MemState::new().with_eoa(EXTERNAL, 500, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);

    let load = journal.load_account(EXTERNAL);

    assert_eq!(load.data.balance, val(500));
    assert_eq!(load.data.code_hash, KECCAK256_EMPTY);
    assert!(!load.data.is_empty);
}

#[test]
fn load_account_is_cold_then_warm_on_repeated_access() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.load_account(EXTERNAL).is_cold);
    assert!(!journal.load_account(EXTERNAL).is_cold);
}

#[test]
fn load_account_warms_the_address_accessed_set() {
    // El accessed-set de cuentas (BALANCE/EXTCODE*) es el MISMO que usa el
    // pre-warming de tx (`is_address_warm`), distinto del de `(addr, slot)`.
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    journal.load_account(EXTERNAL);

    assert!(journal.is_address_warm(EXTERNAL));
}

#[test]
fn load_account_sees_the_live_balance_not_the_frozen_state() {
    // El overlay vivo (gas prepagado, value de la tx, transfers de sub-calls)
    // manda sobre el balance "congelado" del `State`: de los balances es
    // dueño el propio journal.
    let state = MemState::new().with_eoa(SENDER, 1000, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert_eq!(journal.debit(SENDER, val(958)), Ok(()));

    assert_eq!(journal.load_account(SENDER).data.balance, val(42));
}

#[test]
fn load_account_of_a_nonexistent_address_is_zero_and_empty() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    let load = journal.load_account(EXTERNAL);

    assert_eq!(load.data.balance, U256::ZERO);
    assert_eq!(load.data.code_hash, KECCAK256_EMPTY);
    assert!(load.data.is_empty);
}

#[test]
fn load_account_of_a_touched_but_empty_eip161_account_is_empty() {
    let state = MemState::new().with_eoa(EXTERNAL, 0, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.load_account(EXTERNAL).data.is_empty);
}

#[test]
fn load_account_with_nonzero_nonce_is_not_empty_despite_zero_balance() {
    let state = MemState::new().with_eoa(EXTERNAL, 0, 1);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(!journal.load_account(EXTERNAL).data.is_empty);
}

#[test]
fn load_account_of_a_contract_is_not_empty_and_carries_its_code_hash() {
    let state = MemState::new().with_contract(EXTERNAL, &[0x00], 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    let load = journal.load_account(EXTERNAL);

    assert!(!load.data.is_empty);
    assert_ne!(load.data.code_hash, KECCAK256_EMPTY);
}

#[test]
fn code_by_address_reads_the_bytecode_of_the_account() {
    let code = [0x60, 0x00, 0x60, 0x00];
    let state = MemState::new().with_contract(EXTERNAL, &code, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    let load = journal.code_by_address(EXTERNAL);

    assert_eq!(load.data.as_ref(), &code);
    assert!(load.is_cold);
}

#[test]
fn code_by_address_of_an_eoa_is_empty_bytes() {
    let state = MemState::new().with_eoa(EXTERNAL, 1, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert_eq!(journal.code_by_address(EXTERNAL).data, Bytes::new());
}

#[test]
fn code_by_address_shares_the_address_warm_set_with_load_account() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    journal.code_by_address(EXTERNAL);

    assert!(!journal.load_account(EXTERNAL).is_cold);
}

#[test]
fn logs_are_appended_in_order() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.push_log(Log {
        address: CONTRACT,
        topics: Vec::new(),
        data: Bytes::from_static(b"a"),
    });
    journal.push_log(Log {
        address: SENDER,
        topics: Vec::new(),
        data: Bytes::from_static(b"b"),
    });

    assert_eq!(journal.logs().len(), 2);
    assert_eq!(journal.logs().first().map(|l| l.address), Some(CONTRACT));
    assert_eq!(journal.logs().get(1).map(|l| l.address), Some(SENDER));
}

// ---------------------------------------------- delegación EIP-7702

/// El overlay de `code` es el MISMO que usa CREATE: `set_delegation` escribe el
/// designator de 23 bytes y bumpea el nonce del `authority` (EIP-7702 §paso 8-9).
#[test]
fn set_delegation_writes_the_designator_and_bumps_the_nonce() {
    let state = MemState::new().with_eoa(EXTERNAL, 100, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.set_delegation(EXTERNAL, CONTRACT).is_ok());

    assert_eq!(
        journal.code_of(EXTERNAL),
        repo_b_common::authorization::delegation_designator(CONTRACT)
    );
    assert_eq!(journal.nonce(EXTERNAL), 4);
    assert_eq!(journal.delegation_of(EXTERNAL), Some(CONTRACT));
}

/// `Address::ZERO` **limpia** la delegación (no escribe un designator hacia la
/// dirección cero) — y el nonce se bumpea igual.
#[test]
fn delegating_to_the_zero_address_clears_the_code() {
    let state = MemState::new().with_eoa(EXTERNAL, 100, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.set_delegation(EXTERNAL, CONTRACT).is_ok());
    assert!(journal.set_delegation(EXTERNAL, Address::ZERO).is_ok());

    assert!(journal.code_of(EXTERNAL).is_empty());
    assert_eq!(journal.delegation_of(EXTERNAL), None);
    assert_eq!(journal.nonce(EXTERNAL), 2);
}

/// **Un solo hop** (EIP-7702, prohibido recursar): si el delegado TAMBIÉN está
/// delegado, lo que se ejecuta son sus 23 bytes de designator — que haltean por
/// EIP-3541 —, NO el código del final de la cadena.
#[test]
fn code_to_execute_resolves_exactly_one_hop() {
    let hop = Address::new([0xF2; 20]);
    let state = MemState::new().with_contract(CONTRACT, &[0x60, 0x01], 0);
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.set_code(
        hop,
        repo_b_common::authorization::delegation_designator(CONTRACT),
    );
    journal.set_code(
        EXTERNAL,
        repo_b_common::authorization::delegation_designator(hop),
    );

    // EXTERNAL → HOP: se ejecuta el designator de HOP, tal cual.
    assert_eq!(
        *journal.code_to_execute(EXTERNAL).bytes(),
        repo_b_common::authorization::delegation_designator(CONTRACT)
    );
    // HOP → CONTRACT: un hop desde HOP sí llega al código real.
    assert_eq!(
        *journal.code_to_execute(hop).bytes(),
        Bytes::from(vec![0x60, 0x01])
    );
    // Sin delegación, el código propio.
    assert_eq!(
        *journal.code_to_execute(CONTRACT).bytes(),
        Bytes::from(vec![0x60, 0x01])
    );
}

/// Antes de Prague esos 23 bytes son código: se ejecutan tal cual, y al delegado ni
/// se lo calienta ni se lo lee. Leerlo no cambiaría el resultado, pero sí lo que un
/// witness tiene que traer.
#[test]
fn before_prague_the_designator_is_plain_code_and_its_target_is_never_read() {
    let designator = repo_b_common::authorization::delegation_designator(CONTRACT);
    let state = MemState::new()
        .with_contract(EXTERNAL, &designator, 0)
        .failing_account_on(CONTRACT);
    for spec in [Spec::Paris, Spec::Shanghai, Spec::Cancun] {
        let mut journal = Journal::new(&state, spec);
        assert!(
            journal.load_delegated_account(EXTERNAL).is_none(),
            "{spec:?}"
        );
        assert_eq!(*journal.code_to_execute(EXTERNAL).bytes(), designator);
        assert!(journal.is_account_cold(CONTRACT), "{spec:?}");
        assert!(journal.state_changes().is_ok(), "{spec:?}");
    }
    // El mismo `State` desde Prague: el delegado se lee, y su falla aborta.
    let mut journal = Journal::new(&state, Spec::Prague);
    assert!(journal.load_delegated_account(EXTERNAL).is_some());
    journal.code_to_execute(EXTERNAL);
    assert!(journal.state_changes().is_err());
}

/// EIP-7702 §paso 7: el refund se da salvo que la cuenta sea vacía **y** no
/// exista en el trie. Existir alcanza, aunque esté vacía.
#[test]
fn the_authorization_refund_needs_the_account_to_exist_or_be_non_empty() {
    let ghost = Address::new([0xD1; 20]);
    let missing = Address::new([0xE0; 20]);
    let state = MemState::new()
        .with_eoa(EXTERNAL, 100, 0)
        .with_eoa(ghost, 0, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(
        journal.authorization_refunds(EXTERNAL),
        "existe y no está vacía"
    );
    assert!(journal.authorization_refunds(ghost), "existe aunque vacía");
    assert!(
        !journal.authorization_refunds(missing),
        "vacía y ni siquiera existe en el trie ⇒ sin refund"
    );
}

// -------------------------------------------- EIP-6780 gateado por fork

/// La regla de EIP-6780 —"solo se destruye si se creó en ESTA tx"— **empieza en
/// Cancun**. Antes, SELFDESTRUCT borra la cuenta entera, se haya creado en esta
/// tx o exista desde hace años.
///
/// Oráculo (`revm::journal::inner::selfdestruct`):
/// `if acc.is_created_locally() || !is_cancun_enabled { ...destruir... }`.
fn destroyed_in(spec: Spec, created_in_tx: bool) -> bool {
    let state = MemState::new()
        .with_contract(CONTRACT, &[0x00], 1_000)
        .with_slot(CONTRACT, SLOT, 42);
    let mut journal = Journal::new(&state, spec);
    if created_in_tx {
        journal.mark_created(CONTRACT);
    }

    journal.selfdestruct(CONTRACT, EXTERNAL);

    let Ok(changes) = journal.state_changes() else {
        panic!("el journal registró un error de State que este test no provoca")
    };
    changes
        .iter()
        .any(|update| update.address == CONTRACT && update.destroyed)
}

#[test]
fn a_pre_existing_contract_is_destroyed_before_cancun() {
    assert!(destroyed_in(Spec::Paris, false), "Paris destruye siempre");
    assert!(
        destroyed_in(Spec::Shanghai, false),
        "Shanghai destruye siempre"
    );
}

#[test]
fn a_pre_existing_contract_survives_from_cancun() {
    // EIP-6780: sobrevive con su código y su storage; solo se movió el balance.
    assert!(!destroyed_in(Spec::Cancun, false));
    assert!(!destroyed_in(Spec::Prague, false));
}

/// El control que prueba que el gate no se fue de rango: una cuenta creada en
/// la tx se destruye en TODOS los forks. Si este test cae junto con el de
/// arriba, el cambio borró el gate en vez de condicionarlo — y eso, medido,
/// cuesta 533 casos de Cancun+.
#[test]
fn a_contract_created_in_this_tx_is_destroyed_in_every_spec() {
    for spec in [Spec::Paris, Spec::Shanghai, Spec::Cancun, Spec::Prague] {
        assert!(destroyed_in(spec, true), "{spec:?} debe destruir lo creado");
    }
}

/// Con `beneficiary == addr` no hay a dónde mover el saldo: se **quema**. Hoy
/// esa rama solo se alcanza para cuentas creadas en la tx; pre-Cancun tiene que
/// alcanzarse también para una pre-existente.
#[test]
fn selfdestructing_to_itself_burns_the_balance_before_cancun() {
    let state = MemState::new().with_contract(CONTRACT, &[0x00], 1_000);
    let mut journal = Journal::new(&state, Spec::Shanghai);

    journal.selfdestruct(CONTRACT, CONTRACT);

    assert_eq!(journal.balance(CONTRACT), U256::ZERO, "el saldo se quema");
}

// ------------------------- crear sobre una dirección que ya tenía algo

/// Sin nonce ni código, con saldo y dos slots vivos.
const LEFTOVER: Address = Address::new([0x77; 20]);

fn leftover_state() -> MemState {
    MemState::new()
        .with_eoa(LEFTOVER, 5, 0)
        .with_slot(LEFTOVER, SLOT, 3)
        .with_slot(LEFTOVER, OTHER_SLOT, 4)
}

/// Lo que hace la apertura de un frame de creación con la cuenta destino.
fn create_over(journal: &mut Journal<'_>, addr: Address) {
    assert!(!journal.is_create_collision(addr));
    journal.set_nonce(addr, 1);
    journal.mark_created(addr);
}

#[track_caller]
fn changes_of(journal: &Journal<'_>, addr: Address) -> Vec<AccountUpdate> {
    match journal.state_changes() {
        Ok(changes) => changes.into_iter().filter(|u| u.address == addr).collect(),
        Err(err) => panic!("el diff tenía que salir: {err}"),
    }
}

fn wipe(address: Address) -> AccountUpdate {
    AccountUpdate {
        address,
        destroyed: true,
        ..AccountUpdate::default()
    }
}

#[test]
fn a_virgin_address_does_not_collide() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(!journal.is_create_collision(LEFTOVER));
}

#[test]
fn a_nonzero_nonce_collides() {
    let state = MemState::new().with_eoa(LEFTOVER, 0, 1);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.is_create_collision(LEFTOVER));
}

#[test]
fn non_empty_code_collides() {
    let state = MemState::new()
        .with_contract(LEFTOVER, &[0x00], 0)
        .with_nonce(LEFTOVER, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);

    assert!(journal.is_create_collision(LEFTOVER));
}

/// Ni el saldo ni el storage cuentan: la dirección se ocupa con un nonce o con
/// código, en todos los forks.
#[test]
fn neither_balance_nor_storage_collides() {
    let state = leftover_state();
    for spec in [
        Spec::Paris,
        Spec::Shanghai,
        Spec::Cancun,
        Spec::Prague,
        Spec::Osaka,
        Spec::Amsterdam,
    ] {
        let mut journal = Journal::new(&state, spec);
        assert!(!journal.is_create_collision(LEFTOVER), "{spec:?}");
    }
}

/// La creación arranca con el storage vacío: lo que había no se lee, y tampoco
/// es el `original` que paga el gas de `SSTORE`.
#[test]
fn a_created_account_does_not_see_the_storage_that_was_there() {
    let state = leftover_state();
    let mut journal = Journal::new(&state, Spec::Osaka);
    create_over(&mut journal, LEFTOVER);

    assert_eq!(journal.sload(LEFTOVER, key(SLOT)).data, U256::ZERO);
    let write = journal.sstore(LEFTOVER, key(OTHER_SLOT), val(4)).data;
    assert_eq!((write.original, write.current), (U256::ZERO, U256::ZERO));
}

/// Y el diff lo borra entero, incluidos los slots que nadie tocó. Lo que queda
/// de la cuenta va completo: el borrado también se llevó el saldo.
#[test]
fn the_diff_of_a_creation_erases_the_storage_that_was_there() {
    let state = leftover_state();
    let mut journal = Journal::new(&state, Spec::Osaka);
    create_over(&mut journal, LEFTOVER);
    // El mismo valor que había: tiene que estar en el diff igual.
    journal.sstore(LEFTOVER, key(OTHER_SLOT), val(4));

    assert_eq!(
        changes_of(&journal, LEFTOVER),
        [
            wipe(LEFTOVER),
            AccountUpdate {
                address: LEFTOVER,
                balance: Some(val(5)),
                nonce: Some(1),
                storage: [(key(OTHER_SLOT), val(4))].into(),
                ..AccountUpdate::default()
            }
        ]
    );
}

/// Una cuenta que no existía no tiene nada que borrar.
#[test]
fn creating_a_new_account_erases_nothing() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    create_over(&mut journal, LEFTOVER);

    assert_eq!(
        changes_of(&journal, LEFTOVER),
        [AccountUpdate {
            address: LEFTOVER,
            nonce: Some(1),
            ..AccountUpdate::default()
        }]
    );
}

#[test]
fn a_reverted_creation_leaves_the_storage_where_it_was() {
    let state = leftover_state();
    let mut journal = Journal::new(&state, Spec::Osaka);
    let checkpoint = journal.checkpoint();
    create_over(&mut journal, LEFTOVER);
    journal.sstore(LEFTOVER, key(SLOT), val(8));
    journal.revert_to(checkpoint);

    assert_eq!(changes_of(&journal, LEFTOVER), []);
}

/// **Sin diff con un error pendiente.** Una lectura que falla registra el error
/// y devuelve un valor neutro; si nadie lo drenó, el diff no puede calcularse
/// sobre ese valor como si fuera el estado.
#[test]
fn state_changes_refuses_while_a_read_error_is_pending() {
    let state = MemState::new()
        .with_contract(CONTRACT, &[0x00], 0)
        .with_unknown_code(CONTRACT);
    let mut journal = Journal::new(&state, Spec::Osaka);
    assert!(journal.code_of(CONTRACT).is_empty());
    assert!(
        journal.state_changes().is_err(),
        "un error de lectura pendiente tiene que impedir el diff"
    );
    assert!(journal.take_error().is_some());
    assert!(
        journal.state_changes().is_ok(),
        "drenado el error, el diff vuelve a ser responsabilidad del caller"
    );
}

// ------------------------------------------- de quién son los destinos de salto

/// STOP JUMPDEST: en `pc = 1` se puede saltar.
const JUMPDEST_AT_1: [u8; 2] = [0x00, 0x5B];
/// PUSH1 0x5B: el mismo byte en `pc = 1`, pero es un inmediato.
const DATA_AT_1: [u8; 2] = [0x60, 0x5B];

/// Un frame de creación revertido se lleva su código **y** sus destinos: si la
/// misma dirección recibe después otro código, salta con los del nuevo.
#[test]
fn a_reverted_creation_takes_its_jumpdests_with_it() {
    let state = MemState::new();
    let mut journal = Journal::new(&state, Spec::Osaka);
    let checkpoint = journal.checkpoint();
    journal.set_code(CONTRACT, Bytes::copy_from_slice(&JUMPDEST_AT_1));
    assert!(journal.code_to_execute(CONTRACT).is_valid_jumpdest(1));

    journal.revert_to(checkpoint);
    assert!(journal.code_to_execute(CONTRACT).is_empty());
    assert!(!journal.code_to_execute(CONTRACT).is_valid_jumpdest(1));

    journal.set_code(CONTRACT, Bytes::copy_from_slice(&DATA_AT_1));
    let recreated = journal.code_to_execute(CONTRACT);
    assert_eq!(recreated.code(), DATA_AT_1);
    assert!(!recreated.is_valid_jumpdest(1));
}

/// EIP-7702: los destinos son los del código delegado, y cambiar la delegación
/// en la misma tx los cambia.
#[test]
fn a_new_delegation_brings_the_jumpdests_of_its_target() {
    let first = Address::new([0xF1; 20]);
    let second = Address::new([0xF2; 20]);
    let state = MemState::new()
        .with_contract(first, &JUMPDEST_AT_1, 0)
        .with_contract(second, &DATA_AT_1, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);
    for (target, can_jump) in [(first, true), (second, false), (first, true)] {
        journal
            .set_delegation(EXTERNAL, target)
            .unwrap_or_else(|e| panic!("delegar falló: {e:?}"));
        assert_eq!(
            journal.code_to_execute(EXTERNAL).is_valid_jumpdest(1),
            can_jump
        );
    }
}

/// El código creado en la tx tapa al del `State` en esa dirección, aunque el del
/// `State` ya se haya ejecutado; deshacer la creación lo destapa.
#[test]
fn the_code_written_in_the_tx_shadows_the_analyzed_one() {
    let state = MemState::new().with_contract(CONTRACT, &JUMPDEST_AT_1, 0);
    let mut journal = Journal::new(&state, Spec::Osaka);
    assert!(journal.code_to_execute(CONTRACT).is_valid_jumpdest(1));
    let checkpoint = journal.checkpoint();
    journal.set_code(CONTRACT, Bytes::copy_from_slice(&DATA_AT_1));
    assert!(!journal.code_to_execute(CONTRACT).is_valid_jumpdest(1));
    journal.revert_to(checkpoint);
    assert!(journal.code_to_execute(CONTRACT).is_valid_jumpdest(1));
}

// ------------------------------------------------- cuántas veces se lee el estado

/// `State` que cuenta las lecturas de cuenta y falla las primeras `failures`.
#[derive(Debug, Clone)]
struct CountingState {
    inner: MemState,
    reads: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    failures: usize,
}

impl CountingState {
    fn new(inner: MemState, failures: usize) -> Self {
        Self {
            inner,
            reads: std::sync::Arc::default(),
            failures,
        }
    }

    fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl State for CountingState {
    fn account(&self, addr: Address) -> Result<Option<AccountInfo>, StateError> {
        let previous = self
            .reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if previous < self.failures {
            return Err(StateError::Database("cuenta indisponible (test)".into()));
        }
        self.inner.account(addr)
    }
    fn storage(&self, addr: Address, key: U256) -> Result<U256, StateError> {
        self.inner.storage(addr, key)
    }
    fn code(&self, code_hash: B256) -> Result<Bytes, StateError> {
        self.inner.code(code_hash)
    }
    fn code_metadata(&self, code_hash: B256) -> Result<CodeMetadata, StateError> {
        self.inner.code_metadata(code_hash)
    }
    fn block_hash(&self, number: u64) -> Result<B256, StateError> {
        self.inner.block_hash(number)
    }
}

/// Lo que hace una llamada a una dirección caliente, repetido: una lectura por
/// cuenta, exista o no. Contra un witness cada una recorre el trie.
#[test]
fn a_tx_reads_each_account_once() {
    let absent = Address::new([0xF9; 20]);
    let state = CountingState::new(
        MemState::new().with_contract(CONTRACT, &JUMPDEST_AT_1, 7),
        0,
    );
    let mut journal = Journal::new(&state, Spec::Amsterdam);
    for _ in 0..10 {
        for addr in [CONTRACT, absent] {
            journal.load_account(addr);
            journal.load_delegated_account(addr);
            journal.code_to_execute(addr);
            journal.authorization_refunds(addr);
        }
    }
    assert_eq!(state.reads(), 2);
    // El diff compara contra las mismas lecturas.
    assert!(matches!(journal.state_changes(), Ok(changes) if changes.is_empty()));
    assert_eq!(state.reads(), 2);
    assert_eq!(
        journal.load_account(CONTRACT).data.balance,
        U256::from(7u64)
    );
    assert!(journal.load_account(absent).data.is_empty);
}

/// Una lectura fallida no se recuerda como "la cuenta no existe".
#[test]
fn a_failed_account_read_is_not_remembered() {
    let state = CountingState::new(
        MemState::new().with_contract(CONTRACT, &JUMPDEST_AT_1, 0),
        1,
    );
    let mut journal = Journal::new(&state, Spec::Osaka);
    assert!(journal.code_of(CONTRACT).is_empty());
    assert!(journal.take_error().is_some());
    assert_eq!(journal.code_of(CONTRACT).as_ref(), JUMPDEST_AT_1);
    assert!(journal.take_error().is_none());
}

/// Lo recordado es la lectura del `State`, nunca lo que la tx escribió encima.
#[test]
fn remembered_accounts_do_not_hide_what_the_tx_wrote() {
    let state = MemState::new().with_eoa(EXTERNAL, 10, 3);
    let mut journal = Journal::new(&state, Spec::Osaka);
    journal.load_account(EXTERNAL);
    let checkpoint = journal.checkpoint();
    assert!(journal.credit(EXTERNAL, U256::from(5u64)).is_ok());
    assert!(journal.bump_nonce(EXTERNAL).is_ok());
    assert_eq!(
        journal.load_account(EXTERNAL).data.balance,
        U256::from(15u64)
    );
    let changes = journal
        .state_changes()
        .unwrap_or_else(|e| panic!("diff: {e:?}"));
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].balance, Some(U256::from(15u64)));
    assert_eq!(changes[0].nonce, Some(4));
    journal.revert_to(checkpoint);
    assert!(matches!(journal.state_changes(), Ok(changes) if changes.is_empty()));
}

// ----------------------------------------------- códigos escritos en la tx

/// Una cuenta del `State` cuyo código no está en el `State`, y ese código: lo que ve
/// un witness cuando el bloque ya escribió los mismos bytes en otra parte.
fn holder_of_an_unserved_code() -> (MemState, Bytes) {
    let code = Bytes::from_static(&[0x60, 0x01, 0x00]);
    let state = MemState::new()
        .with_contract(EXTERNAL, &code, 0)
        .with_unknown_code(EXTERNAL);
    (state, code)
}

#[test]
fn a_code_written_in_the_tx_serves_every_account_with_its_hash() {
    let (state, code) = holder_of_an_unserved_code();
    let mut journal = Journal::new(&state, Spec::Amsterdam);
    journal.set_code(CONTRACT, code.clone());
    assert_eq!(journal.code_of(EXTERNAL), code);
    // Sigue escrito aunque quien lo estrenó ya tenga otro.
    journal.set_code(CONTRACT, Bytes::new());
    assert_eq!(journal.code_of(EXTERNAL), code);
    assert!(journal.code_of(CONTRACT).is_empty());
    assert!(journal.take_error().is_none());
}

/// Otro código escrito no alcanza: se busca por hash.
#[test]
fn a_code_with_another_hash_is_not_served() {
    let (state, _) = holder_of_an_unserved_code();
    let mut journal = Journal::new(&state, Spec::Amsterdam);
    journal.set_code(CONTRACT, Bytes::from_static(&[0x60, 0x02, 0x00]));
    assert!(journal.code_of(EXTERNAL).is_empty());
    assert!(journal.take_error().is_some());
}

/// Un revert se lleva el código que se escribió adentro, y solo ése.
#[test]
fn a_reverted_code_is_not_served() {
    let (state, code) = holder_of_an_unserved_code();
    let mut journal = Journal::new(&state, Spec::Amsterdam);
    let outer = journal.checkpoint();
    journal.set_code(CONTRACT, code.clone());
    // El mismo código otra vez, adentro de un frame que revierte: el de afuera queda.
    let inner = journal.checkpoint();
    journal.set_code(SENDER, code.clone());
    journal.revert_to(inner);
    assert_eq!(journal.code_of(EXTERNAL), code);
    assert!(journal.take_error().is_none());

    journal.revert_to(outer);
    assert!(journal.code_of(EXTERNAL).is_empty());
    assert!(journal.take_error().is_some());
}

/// La cuenta recordada es la de antes de la tx, y crear encima borra su storage
/// igual: el borrado sale de haber creado, no de volver a mirar la cuenta. Armar
/// el diff tampoco la lee otra vez.
#[test]
fn a_remembered_account_does_not_hide_the_erasure_of_its_storage() {
    for destroyed in [false, true] {
        let state = CountingState::new(leftover_state(), 0);
        let mut journal = Journal::new(&state, Spec::Amsterdam);
        assert_eq!(
            journal.load_account(LEFTOVER).data.balance,
            U256::from(5u64)
        );
        assert!(!journal.is_create_collision(LEFTOVER));
        create_over(&mut journal, LEFTOVER);
        assert_eq!(journal.sload(LEFTOVER, key(SLOT)).data, U256::ZERO);
        if destroyed {
            journal.selfdestruct(LEFTOVER, LEFTOVER);
        }
        let changes = changes_of(&journal, LEFTOVER);
        assert_eq!(changes.first(), Some(&wipe(LEFTOVER)));
        assert_eq!(
            changes.get(1).map(|kept| (kept.balance, kept.nonce)),
            Some((Some(U256::from(5u64)), (!destroyed).then_some(1)))
        );
        assert_eq!(changes.len(), 2);
        assert_eq!(state.reads(), 1, "destroyed = {destroyed}");
    }
}

/// EIP-7702: dos autorizaciones de la misma cuenta en una tx. EXTCODEHASH es el
/// de la última aunque se haya leído el de la primera, y deshacerlas vuelve al
/// código que la cuenta tenía en el estado.
#[test]
fn delegating_twice_replaces_the_code_hash_already_read() {
    let state = MemState::new().with_eoa(SENDER, 1, 0);
    let mut journal = Journal::new(&state, Spec::Prague);
    let hash = |journal: &mut Journal<'_>| journal.load_account(SENDER).data.code_hash;
    let designator = |target: Address| keccak256([&[0xEF, 0x01, 0x00], target.as_slice()].concat());
    let before = journal.checkpoint();
    assert_eq!(hash(&mut journal), KECCAK256_EMPTY);

    for target in [CONTRACT, EXTERNAL] {
        assert!(journal.set_delegation(SENDER, target).is_ok());
        assert_eq!(hash(&mut journal), designator(target));
        assert_eq!(hash(&mut journal), designator(target));
    }
    assert!(journal.set_delegation(SENDER, Address::ZERO).is_ok());
    assert_eq!(hash(&mut journal), KECCAK256_EMPTY);

    journal.revert_to(before);
    assert_eq!(hash(&mut journal), KECCAK256_EMPTY);
    assert_eq!(journal.nonce(SENDER), 0);
}
