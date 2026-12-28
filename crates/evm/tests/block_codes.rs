//! El código que un bloque ya escribió no se le vuelve a pedir al estado previo: el
//! witness de la especificación no lo trae. Y el que sí lee, aunque la call no abra su
//! frame, tiene que estar.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::error::{InternalError, VmError};
use repo_b_evm::types::Spec;
use repo_b_evm::{ExecutionOutcome, OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

const EXTERNAL: Address = Address::new([0xEE; 20]);
const DELEGATE: Address = Address::new([0xDE; 20]);

/// `CALLER SELFDESTRUCT`.
const SUICIDAL: [u8; 2] = [0x33, 0xff];
/// Initcode que devuelve [`SUICIDAL`].
const INITCODE: [u8; 11] = [0x61, 0x33, 0xff, 0x60, 0, 0x52, 0x60, 2, 0x60, 30, 0xf3];

/// Crea un contrato con código [`SUICIDAL`]; con `destroy`, lo llama enseguida, así
/// que se destruye en la misma tx. Con `fail`, revierte todo al final.
fn factory(destroy: bool, fail: bool) -> Vec<u8> {
    let mut code = vec![0x6a];
    code.extend(INITCODE);
    code.extend([0x60, 0, 0x52, 0x60, 11, 0x60, 21, 0x60, 0, 0xf0]);
    if destroy {
        // CALL(gas, creado, 0, 0, 0, 0, 0)
        code.extend([
            0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x85, 0x5a, 0xf1,
        ]);
    }
    if fail {
        code.push(0xfe);
    }
    code
}

/// CALL con un wei a [`EXTERNAL`], y guarda lo que devolvió en el slot 0.
fn pay_external() -> Vec<u8> {
    let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 1, 0x73];
    code.extend(EXTERNAL.as_slice());
    code.extend([0x5a, 0xf1, 0x60, 0, 0x55]);
    code
}

fn tx(nonce: u64, to: Address) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        nonce,
        gas_limit: 2_000_000,
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        to: Some(to),
        value: U256::ZERO,
        input: Bytes::new(),
        access_list: Vec::new(),
        authorization_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        sender: SENDER,
    }
}

/// Corre estas txs en un bloque; devuelve lo que pasó con la última.
#[track_caller]
fn last_of(spec: Spec, state: &MemState, targets: &[Address]) -> Result<ExecutionOutcome, VmError> {
    let mut vm = OwnVm::new();
    vm.begin_block(&env(spec), state)
        .unwrap_or_else(|e| panic!("begin_block falló: {e}"));
    let mut last = None;
    for (nonce, to) in (0u64..).zip(targets) {
        if let Some(Err(e)) = last.replace(vm.transact_in_block(&tx(nonce, *to), SENDER)) {
            panic!("una tx anterior falló: {e}");
        }
    }
    last.unwrap_or_else(|| panic!("sin txs"))
}

fn is_missing_state(outcome: &Result<ExecutionOutcome, VmError>) -> bool {
    matches!(
        outcome,
        Err(VmError::Internal(InternalError::StateAccess(_)))
    )
}

fn sender() -> MemState {
    MemState::new().with_eoa(SENDER, 1_000_000_000, 0)
}

/// La tx siguiente llama a otra cuenta con ese código. Da igual que el contrato que
/// lo estrenó ya no exista; si la tx que lo escribió falló, no lo escribió.
#[test]
fn a_code_written_earlier_in_the_block_is_not_asked_to_the_state() {
    for spec in [Spec::Osaka, Spec::Amsterdam] {
        for (destroy, fail, served) in [
            (false, false, true),
            (true, false, true),
            (false, true, false),
            (true, true, false),
        ] {
            let state = sender()
                .with_contract(CONTRACT, &factory(destroy, fail), 0)
                .with_contract(EXTERNAL, &SUICIDAL, 0)
                .with_unknown_code(EXTERNAL);
            let outcome = last_of(spec, &state, &[CONTRACT, EXTERNAL]);
            assert_eq!(
                !is_missing_state(&outcome),
                served,
                "{spec:?}, destruido: {destroy}, fallida: {fail}: {outcome:?}"
            );
            if served {
                assert!(outcome.is_ok_and(|outcome| outcome.result.is_success()));
            }
        }
    }
}

/// Una call sin fondos a una cuenta delegada lee igual el código del delegado: sin él
/// no se puede validar el bloque. Es regla de Amsterdam; antes no se pide.
#[test]
fn an_unfunded_call_to_a_delegated_account_needs_the_code_of_its_delegate() {
    let mut designator = vec![0xef, 0x01, 0x00];
    designator.extend(DELEGATE.as_slice());
    let state = |balance: u64| {
        sender()
            .with_contract(CONTRACT, &pay_external(), balance)
            .with_contract(EXTERNAL, &designator, 0)
            .with_contract(DELEGATE, &[0x00], 0)
    };
    let missing = |balance: u64| state(balance).with_unknown_code(DELEGATE);

    for spec in [Spec::Osaka, Spec::Amsterdam] {
        assert!(last_of(spec, &state(0), &[CONTRACT]).is_ok());
        assert!(is_missing_state(&last_of(spec, &missing(1), &[CONTRACT])));
    }
    assert!(is_missing_state(&last_of(
        Spec::Amsterdam,
        &missing(0),
        &[CONTRACT]
    )));
    assert!(last_of(Spec::Osaka, &missing(0), &[CONTRACT]).is_ok());
}
