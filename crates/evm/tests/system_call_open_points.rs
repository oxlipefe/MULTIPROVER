//! Lo que ve el código de una system call donde los EIPs no dicen nada: el precio del
//! gas, el originante, la temperatura de las precompiles y el destino de un contrato
//! que nace y se destruye adentro.
//!
//! Ningún contrato de sistema canónico lo ejercita: su código no tiene `GASPRICE`,
//! `ORIGIN`, `BALANCE`, calls, creaciones ni `SELFDESTRUCT`. Solo una red que ponga
//! otro código en esas direcciones podría notarlo. Acá queda escrito qué hace este
//! motor, y un cambio —para seguir a la spec cuando se decida— tiene que tocar estos
//! tests. En dos puntos no hace lo que la spec ejecutable: las preguntas están abiertas
//! en `ethereum/execution-specs`, issues 4096 y 4273.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_evm::types::{SYSTEM_ADDRESS, Spec};
use repo_b_evm::{ExecutionOutcome, OwnVm, Vm};

use support::{CONTRACT, MemState, env};

const FORKS: [Spec; 3] = [Spec::Prague, Spec::Osaka, Spec::Amsterdam];

fn system_call(spec: Spec, code: &[u8]) -> ExecutionOutcome {
    let state = MemState::new().with_contract(CONTRACT, code, 0);
    match OwnVm::new().execute_system_call(CONTRACT, Bytes::new(), &env(spec), &state) {
        Ok(outcome) if outcome.result.is_success() => outcome,
        other => panic!("{spec:?}: la system call tenía que andar: {other:?}"),
    }
}

/// Lo que quedó en el slot 1 del contrato.
fn stored(outcome: &ExecutionOutcome) -> Option<U256> {
    outcome
        .state_changes
        .iter()
        .find(|update| update.address == CONTRACT)
        .and_then(|update| update.storage.get(&U256::from(1)).copied())
}

/// `GASPRICE` es 0: nadie paga este gas. **La spec
/// ejecutable da el base fee del bloque** (acá sería 11 y no 1).
#[test]
fn gasprice_is_zero_where_the_spec_gives_the_base_fee() {
    // GASPRICE PUSH1 1 ADD PUSH1 1 SSTORE
    let code = [0x3A, 0x60, 1, 0x01, 0x60, 1, 0x55];
    for spec in FORKS {
        assert_eq!(stored(&system_call(spec, &code)), Some(U256::from(1)));
    }
}

/// `ORIGIN` es `SYSTEM_ADDRESS`, igual que en la spec.
#[test]
fn origin_is_the_system_address() {
    let code = [0x32, 0x60, 1, 0x55]; // ORIGIN PUSH1 1 SSTORE
    let expected = U256::from_be_slice(SYSTEM_ADDRESS.as_slice());
    for spec in FORKS {
        assert_eq!(stored(&system_call(spec, &code)), Some(expected));
    }
}

/// `BALANCE(0x01)`: fría hasta Osaka, donde el mensaje de sistema arranca con el
/// accessed set vacío, y caliente desde Amsterdam, donde se arma como el de una tx. Es
/// lo que hace la spec en cada fork, y no cambia si antes corrió otra llamada.
#[test]
fn precompiles_are_cold_until_osaka_and_warm_since_amsterdam() {
    let code = [0x60, 1, 0x31, 0x50]; // PUSH1 1 BALANCE POP
    for (spec, access) in [
        (Spec::Cancun, 2_600),
        (Spec::Prague, 2_600),
        (Spec::Osaka, 2_600),
        (Spec::Amsterdam, 100),
    ] {
        let state = MemState::new().with_contract(CONTRACT, &code, 0);
        let mut vm = OwnVm::new();
        for turn in 0..2 {
            match vm.execute_system_call(CONTRACT, Bytes::new(), &env(spec), &state) {
                Ok(outcome) => {
                    assert_eq!(outcome.result.gas_used(), 5 + access, "{spec:?} {turn}");
                }
                Err(err) => panic!("{spec:?}: {err}"),
            }
        }
    }
}

/// Un contrato que nace y se destruye dentro de la llamada desaparece, como al final de
/// una tx (EIP-6780). **La spec ejecutable no aplica esas destrucciones a una system
/// call**: deja la cuenta con nonce 1.
#[test]
fn a_contract_born_and_destroyed_inside_does_not_survive_though_the_spec_keeps_it() {
    // PUSH3 6000ff PUSH0 MSTORE; CREATE(0, 29, 3) de `PUSH1 0 SELFDESTRUCT`; al slot 1.
    let code = [
        0x62, 0x60, 0x00, 0xFF, 0x5F, 0x52, 0x60, 3, 0x60, 29, 0x5F, 0xF0, 0x60, 1, 0x55,
    ];
    let child = CONTRACT.create(1);
    for spec in FORKS {
        let outcome = system_call(spec, &code);
        let created = U256::from_be_slice(child.as_slice());
        assert_eq!(stored(&outcome), Some(created), "{spec:?}: no nació");
        let survives = |address: Address| {
            outcome.state_changes.iter().any(|update| {
                update.address == address
                    && !update.destroyed
                    && (update.nonce.is_some_and(|nonce| nonce != 0) || update.code.is_some())
            })
        };
        assert!(!survives(child), "{spec:?}: {:?}", outcome.state_changes);
        assert!(survives(CONTRACT), "{spec:?}: el creador subió su nonce");
    }
}
