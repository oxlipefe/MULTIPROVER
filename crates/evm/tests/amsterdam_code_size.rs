//! EIP-7954: Amsterdam sube el tope del código desplegado a 64 KiB y el del
//! initcode a 128 KiB. Cada borde se pinea en el byte exacto, de los dos lados
//! y en los dos forks.

mod support;

use repo_b_common::primitives::{Address, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::error::{ConsensusError, HaltReason, VmError};
use repo_b_evm::result::{ExecutionOutcome, ExecutionResult};
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::{OwnVm, Vm};

use support::{BASE_FEE, CONTRACT, MemState, SENDER, env};

/// `(fork, código, initcode)`, sumados a mano y no leídos del motor.
const LIMITS: [(Spec, u32, u32); 4] = [
    (Spec::Shanghai, 24_576, 49_152),
    (Spec::Osaka, 24_576, 49_152),
    (Spec::Bpo2, 24_576, 49_152),
    (Spec::Amsterdam, 65_536, 131_072),
];

fn tx(spec: Spec, to: Option<Address>, input: Vec<u8>) -> Transaction {
    Transaction {
        tx_type: TxType::Legacy,
        sender: SENDER,
        nonce: 0,
        to,
        value: U256::ZERO,
        input: Bytes::from(input),
        // Amsterdam cobra 1530 por byte desplegado; Osaka topea la tx en 2^24.
        gas_limit: if spec.is_enabled(Spec::Amsterdam) {
            200_000_000
        } else {
            16_000_000
        },
        gas_price: Some(u128::from(BASE_FEE)),
        max_fee_per_gas: None,
        max_priority_fee_per_gas: None,
        access_list: Vec::new(),
        max_fee_per_blob_gas: None,
        blob_versioned_hashes: Vec::new(),
        authorization_list: Vec::new(),
    }
}

fn run(spec: Spec, tx: &Transaction, code: &[u8]) -> Result<ExecutionOutcome, VmError> {
    let state = MemState::new()
        .with_eoa(SENDER, u64::MAX, 0)
        .with_contract(CONTRACT, code, 0);
    let env = BlockEnv {
        gas_limit: 1_000_000_000,
        ..env(spec)
    };
    OwnVm::new().execute_tx(tx, &env, &state)
}

fn push3(value: u32) -> [u8; 4] {
    let [_, a, b, c] = value.to_be_bytes();
    [0x62, a, b, c]
}

/// `RETURN(0, len)`: despliega `len` bytes en cero.
fn deploys(len: u32) -> Vec<u8> {
    [push3(len).as_slice(), &[0x60, 0, 0xF3]].concat()
}

#[test]
fn the_deployed_code_limit_is_exact_in_every_fork() {
    for (spec, limit, _) in LIMITS {
        let deploy = |len| match run(spec, &tx(spec, None, deploys(len)), &[0x00]) {
            Ok(outcome) => outcome.result,
            Err(err) => panic!("{spec:?}: {err}"),
        };
        match deploy(limit) {
            ExecutionResult::Success { output, .. } => {
                assert_eq!(output.len(), limit as usize, "{spec:?}");
            }
            other => panic!("{spec:?}: el tope exacto se despliega: {other:?}"),
        }
        let over = deploy(limit + 1);
        assert!(
            matches!(
                over,
                ExecutionResult::Halt {
                    reason: HaltReason::CreateContractSizeLimit,
                    ..
                }
            ),
            "{spec:?}: {over:?}"
        );
    }
}

#[test]
fn a_tx_with_initcode_over_the_limit_is_invalid() {
    for (spec, _, limit) in LIMITS {
        let deploy = |len| run(spec, &tx(spec, None, vec![0x00; len as usize]), &[0x00]);
        assert!(deploy(limit).is_ok(), "{spec:?}: el tope exacto entra");
        assert!(
            matches!(
                deploy(limit + 1),
                Err(VmError::Consensus(ConsensusError::InvalidTransaction(_)))
            ),
            "{spec:?}: un byte más invalida la tx"
        );
    }
    // Una tx con destinatario no lleva initcode: su calldata no tiene ese tope.
    let call = tx(Spec::Amsterdam, Some(CONTRACT), vec![0x00; 131_073]);
    assert!(run(Spec::Amsterdam, &call, &[0x00]).is_ok());
}

#[test]
fn an_opcode_with_initcode_over_the_limit_halts() {
    for (spec, _, limit) in LIMITS {
        for (op, salt) in [(0xF0, [].as_slice()), (0xF5, &[0x60, 0])] {
            let creates = |len| {
                let mut code = salt.to_vec();
                code.extend(push3(len));
                code.extend([0x60, 0, 0x60, 0, op]);
                match run(spec, &tx(spec, Some(CONTRACT), Vec::new()), &code) {
                    Ok(outcome) => outcome.result,
                    Err(err) => panic!("{spec:?}: {err}"),
                }
            };
            assert!(creates(limit).is_success(), "{spec:?} {op:#x}");
            let over = creates(limit + 1);
            assert!(
                matches!(
                    over,
                    ExecutionResult::Halt {
                        reason: HaltReason::CreateInitCodeSizeLimit,
                        ..
                    }
                ),
                "{spec:?} {op:#x}: {over:?}"
            );
        }
    }
}
