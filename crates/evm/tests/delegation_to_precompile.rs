//! Una cuenta delegada (EIP-7702) a una precompile corre código VACÍO, tenga lo
//! que tenga en el estado la cuenta de la precompile.
//!
//! El EIP lo dice de la precompile («el código recuperado se considera vacío») y la
//! spec ejecutable lo hace cumplir para cualquier estado: con la delegación resuelta
//! a una dirección de precompile no corre ni la precompile ni el código guardado ahí.
//! En una red real esa cuenta no tiene código; un estado inicial sí puede ponérselo.

mod support;

use repo_b_common::authorization::delegation_designator;
use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::result::{ExecutionOutcome, ExecutionResult};
use repo_b_evm::types::Spec;
use repo_b_evm::{InternalError, OwnVm, Vm, VmError};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

/// La cuenta delegada a la precompile.
const DELEGATED: Address = Address::new([0xDE; 20]);
/// Adonde apunta el designator que se guarda en la precompile.
const BEHIND: Address = Address::new([0xBE; 20]);
/// `PUSH1 1 PUSH0 SSTORE PUSH1 1 PUSH0 MSTORE PUSH1 32 PUSH0 RETURN`: si corre, se
/// ve en el storage, en el output y en el gas.
const OBSERVABLE: &[u8] = &[
    0x60, 1, 0x5F, 0x55, 0x60, 1, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3,
];
const CALL_OPCODES: [u8; 4] = [0xF1, 0xF2, 0xF4, 0xFA];
const FORKS: [Spec; 3] = [Spec::Prague, Spec::Osaka, Spec::Amsterdam];

fn precompile(id: u16) -> Address {
    let mut address = [0u8; 20];
    address[18..].copy_from_slice(&id.to_be_bytes());
    Address::new(address)
}

/// Lo que hay en la dirección delegada: nada, código, o un designator.
fn stored_codes() -> [Vec<u8>; 3] {
    [
        Vec::new(),
        OBSERVABLE.to_vec(),
        delegation_designator(BEHIND).to_vec(),
    ]
}

fn state(target: Address, stored: &[u8], main: &[u8]) -> MemState {
    let state = MemState::new()
        .with_eoa(SENDER, 1_000_000_000_000, 0)
        .with_contract(CONTRACT, main, 0)
        .with_contract(BEHIND, OBSERVABLE, 0)
        .with_contract(DELEGATED, &delegation_designator(target), 0);
    if stored.is_empty() {
        state
    } else {
        state.with_contract(target, stored, 0)
    }
}

/// Llama a la delegada; guarda `status + 1` en el slot 0 y `RETURNDATASIZE + 1` en
/// el 1.
fn caller(opcode: u8) -> Vec<u8> {
    let args = if matches!(opcode, 0xF1 | 0xF2) { 5 } else { 4 };
    let mut code = vec![0x5F; args];
    code.push(0x73);
    code.extend(DELEGATED.as_slice());
    code.extend([0x62, 0x03, 0x0D, 0x40, opcode]); // PUSH3 200000
    code.extend([0x60, 1, 0x01, 0x5F, 0x55]);
    code.extend([0x3D, 0x60, 1, 0x01, 0x60, 1, 0x55]);
    code
}

fn tx(to: Address) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to: Some(to),
        value: U256::ZERO,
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

#[track_caller]
fn run(spec: Spec, to: Address, state: &MemState) -> ExecutionOutcome {
    match OwnVm::new().execute_tx(&tx(to), &env(spec), state) {
        Ok(outcome) => outcome,
        Err(err) => panic!("la tx tenía que ser válida: {err}"),
    }
}

fn slot(outcome: &ExecutionOutcome, address: Address, key: u64) -> Option<U256> {
    outcome
        .state_changes
        .iter()
        .find(|update| update.address == address)
        .and_then(|update| update.storage.get(&U256::from(key)).copied())
}

fn ids(spec: Spec) -> Vec<u16> {
    let mut ids: Vec<u16> = (0x01..=0x11).collect();
    if spec.is_enabled(Spec::Osaka) {
        ids.push(0x0100);
    }
    ids
}

#[test]
fn a_call_to_an_account_delegated_to_a_precompile_runs_nothing() {
    for spec in FORKS {
        for id in ids(spec) {
            for opcode in CALL_OPCODES {
                let main = caller(opcode);
                let gas: Vec<u64> = stored_codes()
                    .iter()
                    .map(|stored| {
                        let label = format!("{spec:?} {id:#x} op {opcode:#x} {}", stored.len());
                        let outcome = run(spec, CONTRACT, &state(precompile(id), stored, &main));
                        assert!(outcome.result.is_success(), "{label}: {:?}", outcome.result);
                        // La call anduvo, sin output y sin escribir en nadie más.
                        assert_eq!(slot(&outcome, CONTRACT, 0), Some(U256::from(2)), "{label}");
                        assert_eq!(slot(&outcome, CONTRACT, 1), Some(U256::from(1)), "{label}");
                        assert_eq!(slot(&outcome, DELEGATED, 0), None, "{label}");
                        outcome.result.gas_used()
                    })
                    .collect();
                // Lo que haya guardado no se nota ni en el gas.
                assert!(gas.iter().all(|used| *used == gas[0]), "{gas:?}");
            }
        }
    }
}

#[test]
fn a_tx_to_an_account_delegated_to_a_precompile_runs_nothing() {
    for spec in FORKS {
        for id in ids(spec) {
            for stored in stored_codes() {
                let outcome = run(spec, DELEGATED, &state(precompile(id), &stored, &[0]));
                let label = format!("{spec:?} {id:#x} {}", stored.len());
                let ExecutionResult::Success { output, .. } = &outcome.result else {
                    panic!("{label}: {:?}", outcome.result);
                };
                assert!(output.is_empty(), "{label}");
                assert_eq!(slot(&outcome, DELEGATED, 0), None, "{label}");
            }
        }
    }
}

#[test]
fn a_system_call_to_an_account_delegated_to_a_precompile_runs_nothing() {
    for spec in FORKS {
        for stored in stored_codes() {
            let state = state(precompile(4), &stored, &[0]);
            let outcome =
                OwnVm::new().execute_system_call(DELEGATED, Bytes::new(), &env(spec), &state);
            let label = format!("{spec:?} {}", stored.len());
            match outcome.map(|outcome| (outcome.result, outcome.state_changes)) {
                Ok((ExecutionResult::Success { output, .. }, changes)) => {
                    assert!(output.is_empty() && changes.is_empty(), "{label}");
                }
                other => panic!("{label}: {other:?}"),
            }
        }
    }
}

/// La regla es de las precompiles del FORK. `0x0100` lo es desde Osaka: en Prague es
/// una cuenta común y su código corre.
#[test]
fn an_address_that_is_not_yet_a_precompile_runs_its_code() {
    let p256 = precompile(0x0100);
    let state = state(p256, OBSERVABLE, &[0]);
    let before = run(Spec::Prague, DELEGATED, &state);
    assert_eq!(slot(&before, DELEGATED, 0), Some(U256::from(1)));
    let after = run(Spec::Osaka, DELEGATED, &state);
    assert_eq!(slot(&after, DELEGATED, 0), None);
}

/// Sin delegación de por medio, la precompile corre aunque su cuenta tenga código.
#[test]
fn a_direct_call_still_runs_the_precompile() {
    let identity = precompile(4);
    let state = state(identity, OBSERVABLE, &[0]);
    let input = Bytes::from_static(b"eco");
    let tx = Transaction {
        input: input.clone(),
        ..tx(identity)
    };
    match OwnVm::new().execute_tx(&tx, &env(Spec::Amsterdam), &state) {
        Ok(outcome) => assert!(
            matches!(&outcome.result, ExecutionResult::Success { output, .. } if *output == input),
            "{:?}",
            outcome.result
        ),
        Err(err) => panic!("{err}"),
    }
}

/// EIP-7928: la precompile se leyó y va en la lista, sin cambios; la cuenta a la que
/// apunta el designator guardado en ella no se siguió, y no va.
#[test]
fn the_precompile_is_listed_as_read_and_what_it_points_to_is_not() {
    let target = precompile(4);
    let state = state(
        target,
        &delegation_designator(BEHIND),
        &caller(CALL_OPCODES[0]),
    );
    let mut vm = OwnVm::new();
    let ran = vm
        .begin_block(&env(Spec::Amsterdam), &state)
        .and_then(|()| vm.transact_in_block(&tx(CONTRACT), SENDER).map(|_| ()))
        .and_then(|()| vm.finish_block().map(|_| ()));
    assert!(ran.is_ok(), "{ran:?}");
    let Some(list) = vm.block_access_list() else {
        panic!("un bloque de Amsterdam trae su lista");
    };
    let entry = |address| list.0.iter().find(|account| account.address == address);
    let Some(listed) = entry(target) else {
        panic!("falta la precompile: {list:?}");
    };
    assert!(listed.storage_changes.is_empty() && listed.code_changes.is_empty());
    assert!(entry(BEHIND).is_none(), "se siguió el designator: {list:?}");
}

/// El código de la precompile no corre pero se lee: un estado que no puede servirlo
/// (un witness incompleto) falla cerrado en vez de darlo por vacío.
#[test]
fn a_state_that_cannot_serve_the_code_of_the_precompile_fails_closed() {
    let target = precompile(4);
    let state = state(target, OBSERVABLE, &caller(0xF1)).with_unknown_code(target);
    for to in [CONTRACT, DELEGATED] {
        let ran = OwnVm::new().execute_tx(&tx(to), &env(Spec::Amsterdam), &state);
        assert!(
            matches!(ran, Err(VmError::Internal(InternalError::StateAccess(_)))),
            "{to}: {ran:?}"
        );
    }
}
