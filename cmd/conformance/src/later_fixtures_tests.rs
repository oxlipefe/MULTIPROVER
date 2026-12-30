//! Casos oficiales de Amsterdam posteriores al release que corre el gate
//! (`fixtures/amsterdam-after-v21.0.3`), generados con `fill` desde un commit fijo.
//!
//! Son una muestra, uno o dos por regla nueva. La lista de nombres está escrita acá
//! para que un archivo recortado no pase por verde.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::blockchain::{driver, fixture as block_fixture};
use crate::fixture;
use crate::runner::{self, CaseOutcome};

/// El commit de `ethereum/execution-specs` del que salieron.
const SOURCE: &str = "https://github.com/ethereum/execution-specs/blob/\
                      2ccb54390c175759e09c505dadf5d4c64ad0a43f/tests/";

/// Cuántos casos hay por test de la spec.
const STATE_TESTS: &[(&str, usize)] = &[
    ("test_call_value_new_account_charge_reduces_child_gas", 3),
    ("test_dupn_invalid_immediate_aborts", 1),
    ("test_set_code_to_precompile", 2),
    ("test_sstore_restoration_refill_funds_same_basic_block", 2),
    ("test_swapn_invalid_immediate_aborts", 1),
    ("test_transaction_to_account_delegating_to_precompile", 2),
];
const BLOCKCHAIN_TESTS: &[(&str, usize)] = &[
    ("test_bal_failed_create_factory_nonce", 2),
    ("test_set_code_to_precompile", 1),
    ("test_system_contract_delegated_to_empty_account", 1),
    ("test_trailing_tx_admission_uses_pre_refund_gas", 2),
];

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/amsterdam-after-v21.0.3")
}

/// El archivo, con el origen y el conteo de cada caso ya verificados.
fn load(name: &str, expected: &[(&str, usize)]) -> Value {
    let raw = match std::fs::read_to_string(dir().join(name)) {
        Ok(raw) => raw,
        Err(e) => panic!("{name}: {e}"),
    };
    let root = match fixture::parse_json(&raw) {
        Ok(root) => root,
        Err(e) => panic!("{name}: {e}"),
    };
    let Some(cases) = root.as_object() else {
        panic!("{name}: no es un objeto");
    };
    for (id, case) in cases {
        let url = case.pointer("/_info/url").and_then(Value::as_str);
        assert!(url.is_some_and(|url| url.starts_with(SOURCE)), "{id}");
    }
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for id in cases.keys() {
        let function = id.split("::").nth(1).and_then(|f| f.split('[').next());
        let count = counts.entry(function.unwrap_or_default()).or_default();
        *count = count.saturating_add(1);
    }
    assert_eq!(counts.into_iter().collect::<Vec<_>>(), expected, "{name}");
    root
}

#[test]
fn the_later_state_tests_pass() {
    let root = load("state_tests.json", STATE_TESTS);
    let tests = match fixture::parse_root(&root) {
        Ok(tests) => tests,
        Err(e) => panic!("{e}"),
    };
    let mut ran = 0usize;
    for test in &tests {
        for case in &test.posts {
            match runner::run_case(test, case) {
                CaseOutcome::Pass => ran = ran.saturating_add(1),
                CaseOutcome::SkippedFork(fork) => panic!("{}: {fork} no corrió", test.name),
                CaseOutcome::Fail(failure) => panic!("{}: {}", test.name, failure.message),
            }
        }
    }
    assert_eq!(
        ran,
        STATE_TESTS.iter().map(|(_, count)| count).sum::<usize>()
    );
}

/// Cada bloque corre dos veces: con el estado entero y solo desde su witness.
#[test]
fn the_later_blockchain_tests_pass() {
    let root = load("blockchain_tests.json", BLOCKCHAIN_TESTS);
    let tests = match block_fixture::parse_root(&root) {
        Ok(tests) => tests,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(
        tests.len(),
        BLOCKCHAIN_TESTS
            .iter()
            .map(|(_, count)| count)
            .sum::<usize>()
    );
    for test in &tests {
        match driver::run_case_with(test, true) {
            driver::CaseOutcome::Pass(passed) => {
                assert_eq!(passed.bal_unverified, 0, "{}", test.name);
            }
            driver::CaseOutcome::Fail(failure) => panic!("{}: {}", test.name, failure.message),
        }
    }
}
