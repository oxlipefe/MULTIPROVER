//! `GASPRICE` dentro de una system call.
//!
//! La transacción de sistema de la especificación se arma con
//! `effective_gas_price = base_fee_per_gas` del bloque, así que un contrato de
//! sistema que lea `GASPRICE` ve el base fee, no cero. Ningún contrato de
//! sistema canónico lo lee, y los otros clientes de ejecución devuelven cero
//! (revm incluido, que por eso no sirve de oráculo acá): la regla solo se
//! observa con un contrato de sistema modificado, que es como la ejercita este
//! caso.

mod support;

use repo_b_common::primitives::{Bytes, U256};
use repo_b_evm::types::Spec;
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, env};

/// `GASPRICE PUSH1 0 SSTORE STOP`.
const STORE_GASPRICE: [u8; 5] = [0x3A, 0x60, 0x00, 0x55, 0x00];

#[test]
#[ignore = "el motor deja GASPRICE en cero dentro de una system call; la especificación usa el base fee"]
fn gasprice_inside_a_system_call_is_the_block_base_fee() {
    let state = MemState::new().with_contract(CONTRACT, &STORE_GASPRICE, 0);
    for spec in [Spec::Prague, Spec::Osaka, Spec::Amsterdam] {
        let mut vm = OwnVm::new();
        vm.begin_block(&env(spec), &state)
            .unwrap_or_else(|e| panic!("begin_block: {e}"));
        let outcome = vm
            .system_call_in_block(CONTRACT, Bytes::new())
            .unwrap_or_else(|e| panic!("la system call tenía que correr: {e}"));
        let stored = outcome
            .state_changes
            .iter()
            .find(|u| u.address == CONTRACT)
            .and_then(|u| u.storage.get(&U256::ZERO).copied());
        assert_eq!(stored, Some(U256::from(BASE_FEE)), "{spec:?}");
    }
}
