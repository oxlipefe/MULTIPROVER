//! Una system call que falla dentro de un bloque: su estado se descarta, pero
//! lo que leyó queda en la lista de accesos (EIP-7928: «los cambios de la
//! llamada revertida se descartan, pero todas las direcciones accedidas DEBEN
//! incluirse»).
//!
//! Se prueba con un contrato de sistema modificado que escribe un slot y
//! revierte. El diff del bloque no puede traer la escritura, y el contrato y
//! el slot tienen que estar en la lista como lectura.

mod support;

use repo_b_common::block_access_list::{AccountChanges, BlockAccessList};
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, StateChanges, Vm};

use support::{CONTRACT, MemState, env};

/// `SSTORE(1, 1); REVERT(0, 0)`.
const WRITE_THEN_REVERT: [u8; 10] = [0x60, 0x01, 0x60, 0x01, 0x55, 0x60, 0x00, 0x60, 0x00, 0xFD];

fn run() -> (StateChanges, BlockAccessList) {
    let state = MemState::new().with_contract(CONTRACT, &WRITE_THEN_REVERT, 0);
    let mut vm = OwnVm::new();
    vm.begin_block(&env(Spec::Amsterdam), &state)
        .unwrap_or_else(|e| panic!("begin_block: {e}"));
    let outcome = vm
        .system_call_in_block(CONTRACT, Bytes::new())
        .unwrap_or_else(|e| panic!("la system call tenía que correr: {e}"));
    assert!(
        !outcome.result.is_success(),
        "el contrato revierte: {:?}",
        outcome.result
    );
    let changes = vm
        .finish_block()
        .unwrap_or_else(|e| panic!("finish_block: {e}"));
    let Some(list) = vm.block_access_list().cloned() else {
        panic!("el bloque de Amsterdam tiene que traer su lista de accesos");
    };
    (changes, list)
}

fn entry(list: &BlockAccessList, address: Address) -> Option<&AccountChanges> {
    list.0.iter().find(|account| account.address == address)
}

#[test]
fn a_failed_system_call_leaves_no_write_but_its_target_stays_in_the_list() {
    let (changes, list) = run();
    let wrote = changes
        .iter()
        .filter(|u| u.address == CONTRACT)
        .any(|u| u.storage.contains_key(&U256::from(1u8)));
    assert!(!wrote, "la escritura revertida no puede salir en el diff");

    let target =
        entry(&list, CONTRACT).unwrap_or_else(|| panic!("el contrato falta en la lista: {list:?}"));
    assert!(target.storage_changes.is_empty());
    assert!(target.balance_changes.is_empty());
    assert!(target.nonce_changes.is_empty());
    assert!(target.code_changes.is_empty());
    // El slot que intentó escribir cuenta como leído.
    assert_eq!(target.storage_reads, [U256::from(1u8)]);
}
