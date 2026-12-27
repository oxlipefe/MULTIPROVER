//! CREATE en Amsterdam (EIP-8037) visto desde el frame que crea: cuándo se cobra
//! la cuenta y qué gas de estado viaja con el hijo.

#[path = "support/mock.rs"]
mod mock;
mod support;

use repo_b_common::primitives::{Address, Bytes};
use repo_b_common::spec::Spec;
use repo_b_interpreter::call::{CreateInputs, CreateOutcome, InterpreterAction};
use repo_b_interpreter::gas::Gas;
use repo_b_interpreter::host::CreateTarget;
use repo_b_interpreter::{CallContext, Interpreter, InterpreterOutcome, StateGas};

use mock::MockHost;

const TARGET: Address = Address::new([0x42; 20]);
/// PUSH0 PUSH0 PUSH0 CREATE.
const CREATE: &[u8] = &[0x5F, 0x5F, 0x5F, 0xF0];
const NEW_ACCOUNT: u64 = 183_600;
const GAS: u64 = 1_000_000;
/// Lo que queda después de los pushes y de los 12000 de CREATE.
const AFTER_BASE: u64 = GAS - 12_006;

fn start(depth: usize, reservoir: u64) -> Interpreter {
    let context = CallContext {
        depth,
        ..CallContext::for_code(Bytes::from_static(CREATE))
    };
    Interpreter::with_meter(
        context,
        Gas::new(GAS),
        StateGas::new(reservoir),
        Spec::Amsterdam,
    )
}

fn host(is_empty: bool) -> MockHost {
    MockHost::new().with_create_target(CreateTarget {
        address: TARGET,
        is_empty,
    })
}

#[track_caller]
fn create_inputs(interpreter: &mut Interpreter, host: &mut MockHost) -> CreateInputs {
    match interpreter.run(host) {
        InterpreterAction::Create(inputs) => *inputs,
        other => panic!("se esperaba una creación, hubo {other:?}"),
    }
}

#[test]
fn a_creation_beyond_the_depth_limit_is_not_attempted() {
    let mut allowed = start(1023, 0);
    create_inputs(&mut allowed, &mut host(true));

    let mut refused = start(1024, 0);
    match refused.run(&mut host(true)) {
        InterpreterAction::Return(InterpreterOutcome::Success { gas_used, .. }) => {
            assert_eq!(gas_used, 12_006);
        }
        other => panic!("no debía abrir un frame: {other:?}"),
    }
}

#[test]
fn the_child_receives_the_whole_reservoir_left_after_the_account() {
    let mut paid = start(0, 200_000);
    let inputs = create_inputs(&mut paid, &mut host(true));
    assert_eq!(inputs.state_gas, 200_000 - NEW_ACCOUNT);
    assert_eq!(inputs.gas_limit, AFTER_BASE - AFTER_BASE / 64);
    assert_eq!(inputs.address, Some(TARGET));

    // Una cuenta que ya existe no se paga.
    let mut alive = start(0, 200_000);
    let inputs = create_inputs(&mut alive, &mut host(false));
    assert_eq!(inputs.state_gas, 200_000);
}

#[test]
fn a_failed_creation_returns_the_account_and_a_successful_one_keeps_it() {
    for (address, left) in [(None, 200_000), (Some(TARGET), 200_000 - NEW_ACCOUNT)] {
        let mut frame = start(0, 200_000);
        let mut host = host(true);
        let inputs = create_inputs(&mut frame, &mut host);
        frame.resume_create(CreateOutcome {
            address,
            output: Bytes::new(),
            gas_remaining: inputs.gas_limit,
            state_gas: StateGas::new(inputs.state_gas),
        });
        assert!(matches!(
            frame.run(&mut host),
            InterpreterAction::Return(InterpreterOutcome::Success {
                gas_used: 12_006,
                ..
            })
        ));
        assert_eq!(frame.state_gas().left(), left);
    }
}
