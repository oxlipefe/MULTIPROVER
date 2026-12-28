//! Bridge diferencial **bit-idéntico vs `revm`**.
//!
//! Ejecuta la MISMA tx en `OwnVm` y en `revm` (versión pineada, in-process: un caso
//! son microsegundos, nunca subproceso) y compara byte a byte: status,
//! `gas_used`, refund, output y **post-state completo**. Cuando divergen,
//! imprime el PRIMER paso divergente (EIP-3155 de los dos lados vía
//! `trace_diff`) — nunca "el root difiere" a secas.
//!
//! El juez es revm, no el `hash` del fixture: ver `fixtures/diff/README.md`.

use std::collections::BTreeMap;
use std::path::Path;

use repo_b_common::primitives::{Address, B256, Bytes, U256};
use repo_b_common::receipt::Log;
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::OwnVm;
use repo_b_evm::VmError;
use repo_b_evm::result::ExecutionResult;
use repo_b_evm::types::{BlockEnv, Spec};
use repo_b_evm::vm::Vm;
use revm::context::TxEnv;
use revm::context::either::Either;
use revm::context::result::{EVMError, ExecutionResult as RevmExecutionResult, Output};
use revm::context::transaction::{
    Authorization as RevmAuthorization, RecoveredAuthority, RecoveredAuthorization,
};
use revm::database::{CacheDB, EmptyDB};
use revm::primitives::{TxKind, hardfork::SpecId};
use revm::state::{AccountInfo as RevmAccountInfo, Bytecode};
use revm::{Context, ExecuteEvm, MainBuilder, MainContext};

use crate::fixture::{FixtureAccount, PostCase, StateTest, parse_file, spec_for_fork};
use crate::fuzz::themes::delegation_target;
use crate::oracle::{
    LogRecord, PostState, Status, Summary, VERDICT_ORACLE_INTERNAL, VERDICT_OURS_INTERNAL,
    VERDICT_TX_VALIDITY, compare, normalize,
};
use crate::runner::{MemoryState, apply_updates};
use crate::trace_diff::first_divergence;

#[cfg(test)]
mod deep_stack_tests;
pub mod spec_export;
pub mod trace_source;
pub mod tx_signature;

#[derive(Debug, Default)]
pub struct Report {
    pub cases: u32,
    pub diverged: u32,
    pub skipped: u32,
}

/// El veredicto de UN caso. **Es el único veredicto que existe**: el modo
/// interactivo (`run_dir`) y cualquier generador que venga después consumen
/// esta misma función, así que el juez que gatea CI y el juez que va a
/// triazar un millón de casos son literalmente el mismo código.
///
/// `run_case` es **silencioso**: no imprime nada. A escala de fuzzing, un
/// `eprintln!` por caso es el cuello de botella y además ahoga la señal; el
/// reporte a stderr vive en `run_dir`, que es el modo humano.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseOutcome {
    /// Fork fuera del scope post-Merge: el caso no se corrió. **No es "pasó"**.
    SkippedFork,
    /// Los dos motores coinciden byte a byte, campos de `Summary` incluidos.
    Same,
    /// **Los dos** motores rechazan la tx por inválida. Es acuerdo, pero NO es
    /// `Same`: acá no se ejecutó un solo opcode, y contarlo junto a los casos
    /// que sí corrieron haría que "0 divergencias en N casos" dijera más de lo
    /// que dice. La razón del rechazo no se compara (punto ciego declarado en
    /// `oracle::ORACLE_BLIND_SPOTS`); el veredicto sí.
    BothRejectedTx { ours: String },
    /// Divergen. `differences` **nunca** está vacío: si lo estuviera, el caso
    /// sería `Same`. Un motor que no pudo ejecutar también cae acá — no poder
    /// correr lo que el otro corre ES una divergencia.
    Diverged { differences: Vec<String> },
}

/// Por qué un motor no produjo un `Summary`. La distinción es la MISMA
/// que ya rige para los bloques inválidos (`Rejection::{Protocol,
/// Internal}`) y sale de la taxonomía de `evm::error`, no de una lista de
/// strings: **rechazar una tx inválida es un veredicto del protocolo; un error
/// interno es un bug del motor y nunca cuenta como acuerdo.**
#[derive(Debug)]
enum EngineFailure {
    /// El motor juzgó la tx inválida (`VmError::Consensus`, o
    /// `EVMError::Transaction` en revm).
    Rejected(String),
    /// Cualquier otro error del motor, o un fallo del harness.
    Internal(String),
}

impl std::fmt::Display for EngineFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(e) => write!(f, "tx rechazada: {e}"),
            Self::Internal(e) => write!(f, "error interno: {e}"),
        }
    }
}

/// El caso, sin disco y sin ruido. Todo lo que hace falta para un generador:
/// `StateTest`/`PostCase` se construyen en memoria (sus campos son `pub`).
pub fn run_case(test: &StateTest, case: &PostCase) -> CaseOutcome {
    let Some(spec) = spec_for_fork(&case.fork) else {
        return CaseOutcome::SkippedFork;
    };
    verdict(
        ours_summary(test, case, spec),
        revm_summary(test, case, spec),
    )
}

/// ¿Lo ÚNICO que separa a los dos motores es que revm resuelve una delegación de
/// EIP-7702 en un fork que no la tiene?
///
/// No alcanza con que el caso tenga esa forma: otro bug en el mismo caso divergiría
/// igual. Se vuelve a correr revm con esos 23 bytes como código común, y solo si así
/// coincide con nosotros **en todo** la causa es esa.
pub(crate) fn only_an_early_delegation_differs(test: &StateTest, case: &PostCase) -> bool {
    let Some(spec) = spec_for_fork(&case.fork) else {
        return false;
    };
    let has_the_shape = |account: &FixtureAccount| delegation_target(&account.code).is_some();
    if spec.is_enabled(Spec::Prague) || !test.pre.values().any(has_the_shape) {
        return false;
    }
    matches!(
        verdict(
            ours_summary(test, case, spec),
            revm_summary_decoding(test, case, spec, Bytecode::new_legacy),
        ),
        CaseOutcome::Same | CaseOutcome::BothRejectedTx { .. }
    )
}

/// El veredicto, aislado de la ejecución: las cinco combinaciones posibles de
/// "cada motor produjo un `Summary` o no", en una función pura y testeable.
/// Inline adentro de `run_case`, la rama que importa —un error interno nunca
/// es acuerdo— solo se podría probar con un caso que la reprodujera, y un
/// motor correcto no produce ninguno.
fn verdict(
    ours: Result<Summary, EngineFailure>,
    oracle: Result<Summary, EngineFailure>,
) -> CaseOutcome {
    match (ours, oracle) {
        (Ok(ours), Ok(oracle)) => {
            let differences = compare(&ours, &oracle);
            if differences.is_empty() {
                CaseOutcome::Same
            } else {
                CaseOutcome::Diverged { differences }
            }
        }
        // Un error interno NUNCA es acuerdo, lo dé quien lo dé y haga lo que haga
        // el otro: el motor que falló no juzgó la tx. Con los dos rotos se
        // reportan los dos.
        (ours @ Err(EngineFailure::Internal(_)), oracle)
        | (ours, oracle @ Err(EngineFailure::Internal(_))) => {
            let internal = |prefix: &str, side: Result<Summary, EngineFailure>| match side {
                Err(EngineFailure::Internal(e)) => Some(format!("{prefix}: {e}")),
                _ => None,
            };
            CaseOutcome::Diverged {
                differences: internal(VERDICT_OURS_INTERNAL, ours)
                    .into_iter()
                    .chain(internal(VERDICT_ORACLE_INTERNAL, oracle))
                    .collect(),
            }
        }
        // **Los dos rechazan la tx ⇒ acuerdo.** No es una excusa: es el
        // veredicto correcto, y sin él toda tx inválida sería un falso
        // positivo — a escala de fuzzing, la forma más rápida de ahogar la
        // señal. La RAZÓN del rechazo no se compara, y eso es
        // un punto ciego declarado en `oracle::ORACLE_BLIND_SPOTS`.
        (Err(EngineFailure::Rejected(ours)), Err(EngineFailure::Rejected(_))) => {
            CaseOutcome::BothRejectedTx { ours }
        }
        (Err(EngineFailure::Rejected(ours)), Ok(_)) => CaseOutcome::Diverged {
            differences: vec![format!(
                "{VERDICT_TX_VALIDITY}: nuestro la RECHAZA ({ours}) y revm la ejecuta"
            )],
        },
        (Ok(_), Err(EngineFailure::Rejected(oracle))) => CaseOutcome::Diverged {
            differences: vec![format!(
                "{VERDICT_TX_VALIDITY}: nuestro la ejecuta y revm la RECHAZA ({oracle})"
            )],
        },
    }
}

/// Corre el set diferencial de un directorio. Exit del gate = `diverged == 0`
/// **y** al menos un caso corrido (un directorio vacío no es "verde").
pub fn run_dir(dir: &Path) -> Report {
    let mut report = Report::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            eprintln!("[FAIL] no se pudo leer {}: {e}", dir.display());
            report.diverged = report.diverged.saturating_add(1);
            return report;
        }
    };
    let mut paths: Vec<_> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    // Orden determinista: `read_dir` no lo garantiza.
    paths.sort();

    for path in paths {
        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) => {
                eprintln!("[FAIL] {}: no se pudo leer: {e}", path.display());
                report.diverged = report.diverged.saturating_add(1);
                continue;
            }
        };
        // El set de firma no es un `state_test`: compara el remitente que
        // deriva el guest contra el de alloy, sin ejecutar nada.
        if tx_signature::is_tx_signature_file(&raw) {
            let (ran, diverged) = tx_signature::run_file(&raw, &path.display().to_string());
            report.cases = report.cases.saturating_add(ran);
            report.diverged = report.diverged.saturating_add(diverged);
            continue;
        }
        let tests = match parse_file(&raw) {
            Ok(tests) => tests,
            Err(e) => {
                eprintln!("[FAIL] {}: {e}", path.display());
                report.diverged = report.diverged.saturating_add(1);
                continue;
            }
        };
        for test in &tests {
            for case in &test.posts {
                run_one(test, case, &mut report);
            }
        }
    }
    report
}

/// El modo interactivo: `run_case` + el reporte a stderr. **No re-implementa
/// la comparación** — si la re-implementara, el día que las dos deriven el
/// fuzzer estaría midiendo un juez distinto del que gatea CI.
fn run_one(test: &StateTest, case: &PostCase, report: &mut Report) {
    let label = format!("{} [{}]", test.name, case.fork);
    match run_case(test, case) {
        CaseOutcome::SkippedFork => {
            eprintln!("[SKIP] {label}: fork fuera de scope post-Merge");
            report.skipped = report.skipped.saturating_add(1);
        }
        CaseOutcome::Same => {
            report.cases = report.cases.saturating_add(1);
            eprintln!("[SAME] {label}");
        }
        CaseOutcome::BothRejectedTx { ours } => {
            report.cases = report.cases.saturating_add(1);
            eprintln!("[SAME] {label}: los dos motores rechazan la tx ({ours})");
        }
        CaseOutcome::Diverged { differences } => {
            report.cases = report.cases.saturating_add(1);
            report.diverged = report.diverged.saturating_add(1);
            eprintln!("[DIFF] {label}");
            for difference in &differences {
                eprintln!("        {difference}");
            }
            // Diagnóstico, no veredicto: el fork ya se resolvió adentro de
            // `run_case`, y sin él no hay traza que pedir.
            if let Some(spec) = spec_for_fork(&case.fork) {
                report_first_divergent_step(test, case, spec);
            }
        }
    }
}

// ------------------------------------------------------------------ lado propio

fn ours_summary(test: &StateTest, case: &PostCase, spec: Spec) -> Result<Summary, EngineFailure> {
    let (result, post) = ours_execution(test, case, spec)?;
    Ok(summarize(&result, normalize(post)))
}

/// Nuestra ejecución: el resultado y el post-state **sin normalizar**.
fn ours_execution(
    test: &StateTest,
    case: &PostCase,
    spec: Spec,
) -> Result<(ExecutionResult, PostState), EngineFailure> {
    let tx = test
        .transaction_for(case)
        .map_err(EngineFailure::Internal)?;
    let env = test.block_env(spec);
    let state = MemoryState::from_pre(&test.pre).with_block_hashes(test.env.block_hashes.clone());

    let outcome = OwnVm::new()
        .execute_tx(&tx, &env, &state)
        .map_err(|e| match e {
            VmError::Consensus(_) => EngineFailure::Rejected(format!("{e}")),
            VmError::Internal(_) => EngineFailure::Internal(format!("{e}")),
        })?;
    let post = apply_updates(&test.pre, &outcome.state_changes).map_err(EngineFailure::Internal)?;
    Ok((outcome.result, post))
}

/// `ExecutionResult` (nuestro) → la proyección comparable.
fn summarize(result: &ExecutionResult, post: PostState) -> Summary {
    // Los logs solo existen en `Success`: en Revert y en Halt el frame se
    // descarta con ellos adentro, y el tipo lo refleja (no llevan el campo).
    // La lista vacía de esas dos ramas no es un default de conveniencia — es
    // la única lista representable.
    let (status, gas_used, gas_refunded, output, logs) = match result {
        ExecutionResult::Success {
            gas_used,
            gas_refunded,
            output,
            logs,
        } => (
            Status::Success,
            *gas_used,
            *gas_refunded,
            output.clone(),
            our_logs(logs),
        ),
        // `gas_refunded` NO es cero por defecto en Revert/Halt: el refund de
        // EIP-7702 sobrevive a los dos (ver `evm::result`).
        ExecutionResult::Revert {
            gas_used,
            gas_refunded,
            output,
        } => (
            Status::Revert,
            *gas_used,
            *gas_refunded,
            output.clone(),
            Vec::new(),
        ),
        ExecutionResult::Halt {
            gas_used,
            gas_refunded,
            ..
        } => (
            Status::Halt,
            *gas_used,
            *gas_refunded,
            Bytes::new(),
            Vec::new(),
        ),
    };
    Summary {
        status,
        gas_used,
        gas_refunded,
        output,
        logs,
        post,
    }
}

/// Nuestro `Log` → la terna comparable.
fn our_logs(logs: &[Log]) -> Vec<LogRecord> {
    logs.iter()
        .map(|log| LogRecord {
            address: log.address,
            topics: log.topics.clone(),
            data: log.data.clone(),
        })
        .collect()
}

// ------------------------------------------------------------------ lado revm

/// `Spec` (nuestro) → `SpecId` (revm). Total, sin `_`.
fn spec_id(spec: Spec) -> SpecId {
    match spec {
        Spec::Paris => SpecId::MERGE,
        Spec::Shanghai => SpecId::SHANGHAI,
        Spec::Cancun => SpecId::CANCUN,
        Spec::Prague => SpecId::PRAGUE,
        // revm no tiene `SpecId` de BPO: un fork de solo parámetros de blob es
        // Osaka con otra fracción, y la fracción viaja aparte
        // (`apply_block_env`, `blob::update_fraction`).
        Spec::Osaka | Spec::Bpo1 | Spec::Bpo2 => SpecId::OSAKA,
        Spec::Amsterdam => SpecId::AMSTERDAM,
    }
}

/// Pre-state del fixture → `Database` de revm (adapter del harness).
/// `block_hashes` alimenta el `BLOCKHASH` de revm con la MISMA data que
/// `MemoryState` (extensión propia del fixture, no campo EF).
fn revm_db(
    pre: &BTreeMap<Address, FixtureAccount>,
    block_hashes: &BTreeMap<u64, B256>,
    decode: fn(Bytes) -> Bytecode,
) -> Result<CacheDB<EmptyDB>, String> {
    let mut db = CacheDB::new(EmptyDB::default());
    for (number, hash) in block_hashes {
        db.cache.block_hashes.insert(U256::from(*number), *hash);
    }
    for (address, account) in pre {
        let bytecode = decode(account.code.clone());
        db.insert_account_info(
            *address,
            RevmAccountInfo {
                balance: account.balance,
                nonce: account.nonce,
                code_hash: bytecode.hash_slow(),
                code: Some(bytecode),
                ..RevmAccountInfo::default()
            },
        );
        for (key, value) in &account.storage {
            db.insert_account_storage(*address, *key, *value)
                .map_err(|e| format!("storage de revm: {e:?}"))?;
        }
    }
    Ok(db)
}

/// Código del pre-state → `Bytecode` de revm, **sin paniquear**.
///
/// `Bytecode::new_raw` PANIQUEA con cualquier código que empiece con el magic
/// `0xef01` y no sea un designator de EIP-7702 válido (23 bytes, versión
/// `0x00`): su implementación es `new_raw_checked(..).expect(..)`. Un
/// pre-state con esa forma no puede existir en una cadena real —EIP-3541
/// prohíbe desplegar código que arranque con `0xEF`— pero SÍ puede escribirse
/// en un fixture, y el fuzzer lo produjo en su primera campaña real.
///
/// El fallback correcto es `new_legacy`, y no una elección de comodidad: es
/// **la misma regla que aplica nuestro motor**. `common::authorization::
/// delegation_target` devuelve `None` para todo lo que no mida exactamente 23
/// bytes con el prefijo exacto, y ese código se ejecuta literal. Tratarlo como
/// legacy de los dos lados mantiene la comparación honesta; dejar que el
/// bridge paniquee la habría cancelado.
fn revm_bytecode(code: Bytes) -> Bytecode {
    Bytecode::new_raw_checked(code.clone()).unwrap_or_else(|_| Bytecode::new_legacy(code))
}

/// `Transaction` (nuestra) → `TxEnv` de revm. Los precios se pasan tal cual:
/// que revm aplique SU regla de fees es justamente lo que queremos comparar.
fn revm_tx(tx: &Transaction, env: &BlockEnv) -> Result<TxEnv, String> {
    let kind = tx.to.map_or(TxKind::Create, TxKind::Call);
    let (tx_type, gas_price, priority_fee) = match tx.tx_type {
        TxType::Legacy => (0u8, tx.gas_price.ok_or("tx legacy sin gasPrice")?, None),
        TxType::Eip2930 => (1u8, tx.gas_price.ok_or("tx 2930 sin gasPrice")?, None),
        TxType::Eip1559 => (
            2u8,
            tx.max_fee_per_gas.ok_or("tx 1559 sin maxFeePerGas")?,
            Some(
                tx.max_priority_fee_per_gas
                    .ok_or("tx 1559 sin maxPriorityFeePerGas")?,
            ),
        ),
        TxType::Eip4844 => (
            3u8,
            tx.max_fee_per_gas.ok_or("tx 4844 sin maxFeePerGas")?,
            Some(
                tx.max_priority_fee_per_gas
                    .ok_or("tx 4844 sin maxPriorityFeePerGas")?,
            ),
        ),
        TxType::Eip7702 => (
            4u8,
            tx.max_fee_per_gas.ok_or("tx 7702 sin maxFeePerGas")?,
            Some(
                tx.max_priority_fee_per_gas
                    .ok_or("tx 7702 sin maxPriorityFeePerGas")?,
            ),
        ),
    };
    let access_list = revm::context::transaction::AccessList(
        tx.access_list
            .iter()
            .map(|item| revm::context::transaction::AccessListItem {
                address: item.address,
                storage_keys: item.storage_keys.clone(),
            })
            .collect(),
    );
    Ok(TxEnv {
        tx_type,
        caller: tx.sender,
        gas_limit: tx.gas_limit,
        gas_price,
        gas_priority_fee: priority_fee,
        kind,
        value: tx.value,
        data: tx.input.clone(),
        nonce: tx.nonce,
        chain_id: Some(env.chain_id),
        access_list,
        // EIP-4844: vacío/0 en toda tx no-4844 por el invariante
        // de construcción de `Transaction` — pasarlos siempre es inofensivo
        // para los demás tipos.
        blob_hashes: tx.blob_versioned_hashes.clone(),
        max_fee_per_blob_gas: tx.max_fee_per_blob_gas.unwrap_or(0),
        // EIP-7702: se le inyecta a revm el authority **ya
        // recuperado** (`RecoveredAuthorization`), igual que el `sender` de la
        // tx — el diferencial no hace ECDSA de ningún lado, así que ninguno de
        // los dos motores tiene ventaja. `RecoveredAuthority::Invalid` modela
        // la firma inválida (tupla salteada sin invalidar la tx).
        authorization_list: tx
            .authorization_list
            .iter()
            .map(|auth| {
                Either::Right(RecoveredAuthorization::new_unchecked(
                    RevmAuthorization {
                        chain_id: auth.chain_id,
                        address: auth.address,
                        nonce: auth.nonce,
                    },
                    match auth.authority {
                        Some(authority) => RecoveredAuthority::Valid(authority),
                        None => RecoveredAuthority::Invalid,
                    },
                ))
            })
            .collect(),
        // Sin `..TxEnv::default()`: los campos de arriba son TODOS los que
        // `TxEnv` tiene hoy, así que el rest-pattern no rellenaba nada y
        // encima ocultaba el día en que revm agregue un campo nuevo — que es
        // exactamente el día en que hay que decidir qué le pasamos al oráculo.
        // Sin él, ese día no compila. Mismo criterio que `apply_block_env`.
    })
}

/// Un error de revm: solo `Transaction` es un veredicto sobre la tx. Header, base
/// de datos y precompile fatal dicen que revm no pudo juzgarla.
fn revm_failure<DbError: std::fmt::Debug>(error: &EVMError<DbError>) -> EngineFailure {
    let text = format!("{error:?}");
    match error {
        EVMError::Transaction(_) => EngineFailure::Rejected(text),
        EVMError::Header(_)
        | EVMError::Database(_)
        | EVMError::Custom(_)
        | EVMError::CustomAny(_) => EngineFailure::Internal(text),
    }
}

fn revm_summary(test: &StateTest, case: &PostCase, spec: Spec) -> Result<Summary, EngineFailure> {
    revm_summary_decoding(test, case, spec, revm_bytecode)
}

fn revm_summary_decoding(
    test: &StateTest,
    case: &PostCase,
    spec: Spec,
    decode: fn(Bytes) -> Bytecode,
) -> Result<Summary, EngineFailure> {
    let tx = test
        .transaction_for(case)
        .map_err(EngineFailure::Internal)?;
    let env = test.block_env(spec);
    let db = revm_db(&test.pre, &test.env.block_hashes, decode).map_err(EngineFailure::Internal)?;
    let revm_tx = revm_tx(&tx, &env).map_err(EngineFailure::Internal)?;

    let mut evm = Context::mainnet()
        .with_db(db)
        .modify_cfg_chained(|cfg| {
            cfg.chain_id = env.chain_id;
            cfg.set_spec_and_mainnet_gas_params(spec_id(spec));
        })
        .modify_block_chained(|block| apply_block_env(block, &env))
        .build_mainnet();

    let outcome = evm.transact(revm_tx).map_err(|e| revm_failure(&e))?;

    // revm guarda el contador crudo: `total_gas_spent()` es pre-refund y
    // `refunded()`/`final_refunded()` ya vienen capados por su handler. El
    // número de protocolo —el que compara el gate— es `max(spent − refunded,
    // floor_gas)`, calculado acá explícitamente en vez de confiar en un
    // helper cuya semántica no vemos.
    //
    // CUIDADO: `gas`
    // acá es el `ResultGas` que `post_execution` arma ANTES de aplicar el
    // clamp de EIP-7623 (`eip7623_check_gas_floor` corre DESPUÉS, mutando el
    // `Gas` interno, no este `ResultGas`) — `total_gas_spent()` NUNCA refleja
    // el floor. `final_refunded()` sí lo sabe (0 si el floor muerde), pero
    // `total_gas_spent() − final_refunded()` SOLO da el número correcto
    // cuando el floor no muerde; si muerde, subestima el gas real (puede caer
    // por debajo de `floor_gas`). El getter correcto es `tx_gas_used()` =
    // `max(total_gas_spent() − refunded_crudo(), floor_gas)` — usarlo
    // directo, no reimplementar la resta a mano.
    let (status, gas, output) = match &outcome.result {
        RevmExecutionResult::Success { gas, output, .. } => {
            (Status::Success, gas, revm_output(output))
        }
        RevmExecutionResult::Revert { gas, output, .. } => (Status::Revert, gas, output.clone()),
        RevmExecutionResult::Halt { gas, .. } => (Status::Halt, gas, Bytes::new()),
    };
    let gas_refunded = gas.final_refunded();
    let gas_used = gas.tx_gas_used();
    // revm lleva `logs` en las TRES ramas (verificado en
    // `revm-context-interface` 17.0.1 `result.rs`: `Success`/`Revert`/`Halt`
    // tienen el campo, y `output()` los toma de `journal.take_logs()`). Se
    // leen sin distinguir la rama a propósito: si revm reportara logs en un
    // revert donde nosotros no podemos reportarlos, eso es exactamente la
    // divergencia que hay que ver, no una que haya que suprimir con un
    // `match` que devuelva vacío.
    let logs = revm_logs(outcome.result.logs());

    let mut post = test.pre.clone();
    for (address, account) in &outcome.state {
        if !account.is_touched() {
            continue;
        }
        if account.is_selfdestructed() {
            post.remove(address);
            continue;
        }
        let entry = post.entry(*address).or_insert_with(|| FixtureAccount {
            balance: U256::ZERO,
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        });
        // Una cuenta creada en la tx arranca sin storage. revm no enumera los
        // slots que borra: lo dice con esta marca, y quien aplica el estado los
        // vacía (`CacheDB::commit`).
        if account.is_created() {
            entry.storage.clear();
        }
        entry.balance = account.info.balance;
        entry.nonce = account.info.nonce;
        entry.code = account
            .info
            .code
            .as_ref()
            .map(Bytecode::original_bytes)
            .unwrap_or_default();
        for (key, slot) in &account.storage {
            entry.storage.insert(*key, slot.present_value);
        }
    }

    Ok(Summary {
        status,
        gas_used,
        gas_refunded,
        output,
        logs,
        post: normalize(post),
    })
}

/// `Log` de revm (`alloy_primitives::Log<LogData>`) → la MISMA terna.
fn revm_logs(logs: &[revm::primitives::Log]) -> Vec<LogRecord> {
    logs.iter()
        .map(|log| LogRecord {
            address: log.address,
            topics: log.topics().to_vec(),
            data: log.data.data.clone(),
        })
        .collect()
}

fn revm_output(output: &Output) -> Bytes {
    match output {
        Output::Call(data) | Output::Create(data, _) => data.clone(),
    }
}

// -------------------------------------------------- primer paso divergente

/// Traza los dos motores y reporta el primer paso donde se separan. Solo se
/// llama cuando ya hay divergencia: es diagnóstico, no veredicto.
fn report_first_divergent_step(test: &StateTest, case: &PostCase, spec: Spec) {
    let ours = match trace_source::ours(test, case, spec) {
        Ok(trace) => trace,
        Err(e) => {
            eprintln!("        (no se pudo trazar nuestro lado: {e})");
            return;
        }
    };
    let oracle = match trace_source::revm(test, case, spec) {
        Ok(trace) => trace,
        Err(e) => {
            eprintln!("        (no se pudo trazar revm: {e})");
            return;
        }
    };
    match first_divergence(&ours, &oracle) {
        Some(divergence) => eprintln!("        primer paso divergente → {divergence}"),
        // El trace de EIP-3155 lleva stack/memoria/gas por paso, NO los
        // logs emitidos: con `logs` adentro de `Summary`, "las trazas
        // coinciden" ya no implica que el intérprete esté limpio.
        None => eprintln!(
            "        las trazas de opcodes coinciden: la divergencia está fuera de lo \
             que el trace registra — liquidación de la tx (gas intrínseco / refund / \
             fees) o los logs emitidos, que EIP-3155 no lleva"
        ),
    }
}

/// Vuelca nuestro `BlockEnv` en el de revm. Aislado para que un cambio de
/// campos de revm rompa acá y en un solo lugar.
fn apply_block_env(block: &mut revm::context::BlockEnv, env: &BlockEnv) {
    block.number = U256::from(env.number);
    block.timestamp = U256::from(env.timestamp);
    block.beneficiary = env.coinbase;
    block.gas_limit = env.gas_limit;
    block.basefee = env.base_fee;
    block.difficulty = U256::ZERO;
    block.prevrandao = Some(env.prevrandao);
    // SLOTNUM (EIP-7843): cero antes de Amsterdam, donde el opcode no existe.
    block.slot_num = env.slot_number.unwrap_or_default();
    // BLOBBASEFEE: misma fracción de actualización (`repo_b_evm::blob`) que
    // usa `OwnVm`, para que revm derive el mismo precio de la MISMA regla —
    // no un número copiado a mano en los dos lados.
    if let Some(excess_blob_gas) = env.blob_excess_gas {
        block.set_blob_excess_gas_and_price(
            excess_blob_gas,
            repo_b_evm::blob::update_fraction(env.spec),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::generate::{SENDER, generate_case};
    use crate::oracle::ORACLE_BLIND_SPOTS;

    /// **La tabla `Spec` → `SpecId` completa, fork por fork.**
    ///
    /// El `match` es total y sin `_`, así que agregar un fork no compila hasta
    /// que alguien le elija destino — pero elegir **mal** compila perfecto. Un
    /// `Spec::Osaka => SpecId::PRAGUE` sería invisible para el diferencial:
    /// cuando nació este test no había un solo caso Osaka en `fixtures/diff/`,
    /// así que mapearlo a Prague dejaba el diferencial verde. Hoy ya
    /// existen casos Osaka, pero este test conserva el contrato estructural:
    /// agregar o remapear un fork debe fallar aun si cambia el corpus.
    ///
    /// Los destinos no son opinables: `Spec::Paris` va a `MERGE` porque revm
    /// llama así al mismo fork, y cada uno de los otros al homónimo. **La única
    /// excepción son los forks de solo parámetros de blob**, que revm modela
    /// como `OSAKA` más una fracción explícita; que esa fracción sí cambie lo
    /// fija `bpo_maps_to_osaka_with_its_own_blob_fraction`.
    #[test]
    fn every_spec_maps_to_its_own_revm_fork() {
        let pares = [
            (Spec::Paris, SpecId::MERGE),
            (Spec::Shanghai, SpecId::SHANGHAI),
            (Spec::Cancun, SpecId::CANCUN),
            (Spec::Prague, SpecId::PRAGUE),
            (Spec::Osaka, SpecId::OSAKA),
            (Spec::Amsterdam, SpecId::AMSTERDAM),
        ];
        for (spec, esperado) in pares {
            assert_eq!(spec_id(spec), esperado, "{spec:?} mapea al fork equivocado");
        }
        // Y ninguno comparte destino con otro: un fork nuevo que se "resuelva"
        // al anterior es exactamente el bug que este test existe para cazar.
        for (i, (_, a)) in pares.iter().enumerate() {
            for (_, b) in pares.iter().skip(i.saturating_add(1)) {
                assert_ne!(a, b, "dos `Spec` distintos mapean al mismo `SpecId`");
            }
        }
    }

    /// BPO1 y BPO2 van a `SpecId::OSAKA` a propósito, y lo único que los
    /// distingue de Osaka para revm es la fracción que `apply_block_env` le
    /// pasa. Si las tres fracciones coincidieran, el diferencial no podría
    /// distinguir los tres forks.
    #[test]
    fn bpo_maps_to_osaka_with_its_own_blob_fraction() {
        for spec in [Spec::Bpo1, Spec::Bpo2] {
            assert_eq!(spec_id(spec), SpecId::OSAKA, "{spec:?}");
        }
        let [osaka, bpo1, bpo2] =
            [Spec::Osaka, Spec::Bpo1, Spec::Bpo2].map(repo_b_evm::blob::update_fraction);
        assert!(osaka < bpo1 && bpo1 < bpo2, "{osaka} {bpo1} {bpo2}");

        let env = |spec| BlockEnv {
            spec,
            chain_id: 1,
            number: 1,
            coinbase: Address::ZERO,
            timestamp: 0,
            gas_limit: 30_000_000,
            base_fee: 7,
            prevrandao: B256::ZERO,
            blob_excess_gas: Some(100 * repo_b_evm::blob::GAS_PER_BLOB),
            blob_base_fee: None,
            blob_base_fee_update_fraction: None,
            slot_number: None,
        };
        let price = |spec| {
            use revm::context::Block as _;
            let mut block = revm::context::BlockEnv::default();
            apply_block_env(&mut block, &env(spec));
            block.blob_gasprice()
        };
        assert!(price(Spec::Osaka) > price(Spec::Bpo1));
        assert!(price(Spec::Bpo1) > price(Spec::Bpo2));
    }

    /// El slot que ve revm es el del `env`: sin esto, un caso de Amsterdam que
    /// lea `SLOTNUM` compararía nuestro slot contra un cero.
    #[test]
    fn the_oracle_sees_the_same_slot_number() {
        let mut env = generate_case(0x1234, 1)
            .to_state_test()
            .block_env(Spec::Amsterdam);
        env.slot_number = Some(0x00c0_ffee);
        let mut block = revm::context::BlockEnv::default();
        apply_block_env(&mut block, &env);
        assert_eq!(block.slot_num, 0x00c0_ffee);
    }

    /// revm cobra con la tabla de gas del MISMO fork: elegir el `SpecId` no la
    /// elige, y con la de Osaka esta tx costaría 21000 y no 204600 (EIP-2780 más
    /// la cuenta nueva de EIP-8037).
    #[test]
    fn the_oracle_prices_amsterdam_with_its_own_gas_table() {
        let mut case = generate_case(0x1234, 1);
        case.accounts.clear();
        case.to = Some(Address::new([0x77; 20]));
        let mut test = case.to_state_test();
        test.env.slot_number = Some(1);
        test.tx.value = vec![U256::from(1)];
        test.tx.data = vec![Bytes::new()];
        let mut post = case.post_case();
        post.fork = "Amsterdam".into();
        for summary in [
            revm_summary(&test, &post, Spec::Amsterdam),
            ours_summary(&test, &post, Spec::Amsterdam),
        ] {
            assert_eq!(summary.map(|s| s.gas_used).ok(), Some(204_600));
        }
    }

    /// Un fallo de revm no es un rechazo: exportado como tal, coincidiría con el
    /// nuestro sin que revm haya juzgado la tx.
    #[test]
    fn only_an_invalid_transaction_counts_as_a_revm_rejection() {
        use revm::context::result::{InvalidHeader, InvalidTransaction};
        type Error = EVMError<&'static str>;
        assert!(matches!(
            revm_failure(&Error::Transaction(
                InvalidTransaction::CreateInitCodeSizeLimit
            )),
            EngineFailure::Rejected(_)
        ));
        for error in [
            Error::Header(InvalidHeader::PrevrandaoNotSet),
            Error::Database("caída"),
            Error::Custom("precompile fatal".to_owned()),
        ] {
            assert!(
                matches!(revm_failure(&error), EngineFailure::Internal(_)),
                "{error:?}"
            );
        }
    }

    /// **Punto ciego 4 — la razón del rechazo de una tx inválida.**
    ///
    /// Demostración de comportamiento, no de prosa: una tx con nonce
    /// equivocado la rechazan LOS DOS motores, y `run_case` dictamina acuerdo
    /// **sin haber comparado el motivo**. El día que el motivo se compare,
    /// este test se pone rojo — que es el día en que la entrada del
    /// inventario deja de ser cierta.
    ///
    /// Que esto sea acuerdo y no divergencia no es una excusa: es el veredicto
    /// correcto. El comparador NO se debilitó — antes ni siquiera le
    /// preguntaba a revm, porque un error nuestro cortocircuitaba el caso.
    #[test]
    fn both_engines_rejecting_the_same_invalid_tx_is_agreement() {
        let mut case = generate_case(0x1234, 1);
        case.accounts.clear();
        case.to = Some(SENDER);
        let mut test = case.to_state_test();
        // Nonce del futuro: inválida para cualquier motor que siga el
        // protocolo, y por razones que cada uno nombra a su manera.
        test.tx.nonce = 99;
        let post = case.post_case();

        assert!(
            matches!(run_case(&test, &post), CaseOutcome::BothRejectedTx { .. }),
            "un rechazo mutuo no se distinguió de una corrida que coincide"
        );
        assert!(
            ORACLE_BLIND_SPOTS
                .iter()
                .any(|spot| spot.what.contains("tx INVÁLIDA")),
            "la ceguera al motivo del rechazo está demostrada pero no inventariada"
        );
    }

    /// Crear sobre una dirección con storage, contra el post-state escrito a mano y en
    /// los DOS motores: que coincidan no alcanza, porque revm no enumera los slots que
    /// borra y el puente podría dejarlos igual que nosotros.
    #[test]
    fn a_creation_over_leftover_storage_ends_with_only_what_it_wrote() {
        let raw = include_str!("../fixtures/diff/create-collision/leftover-storage.json");
        let tests = match parse_file(raw) {
            Ok(tests) => tests,
            Err(e) => panic!("el set no parsea: {e}"),
        };
        assert_eq!(tests.len(), 5);
        let slots = |pairs: &[(u64, u64)]| -> BTreeMap<U256, U256> {
            pairs
                .iter()
                .map(|(key, value)| (U256::from(*key), U256::from(*value)))
                .collect()
        };
        for test in &tests {
            let Some((target, before)) = test.pre.iter().find(|(_, a)| !a.storage.is_empty())
            else {
                panic!("{}: nadie tiene storage previo", test.name);
            };
            assert_eq!(test.posts.len(), 6, "{}", test.name);
            for case in &test.posts {
                let Some(spec) = spec_for_fork(&case.fork) else {
                    panic!("fork desconocido: {}", case.fork);
                };
                let expected = if test.name.contains("reverted") {
                    Some(before.clone())
                } else if test.name.contains("selfdestructs") {
                    (spec == Spec::Amsterdam).then(|| FixtureAccount {
                        storage: BTreeMap::new(),
                        ..before.clone()
                    })
                } else {
                    Some(FixtureAccount {
                        nonce: 1,
                        code: Bytes::from_static(&[0]),
                        storage: slots(&[(2, 0x2b), (10, 1)]),
                        ..before.clone()
                    })
                };
                let ours = ours_summary(test, case, spec);
                let Ok(ours) = ours else {
                    panic!("{} [{}]: nuestro motor falló", test.name, case.fork);
                };
                let revm = match revm_summary(test, case, spec) {
                    Ok(revm) => revm,
                    Err(e) => panic!("{} [{}]: revm falló: {e}", test.name, case.fork),
                };
                for (engine, summary) in [("nuestro", ours), ("revm", revm)] {
                    let label = format!("{} [{}] {engine}", test.name, case.fork);
                    assert_eq!(summary.status, Status::Success, "{label}");
                    assert_eq!(summary.post.get(target), expected.as_ref(), "{label}");
                }
            }
        }
    }

    fn empty_summary() -> Summary {
        Summary {
            status: Status::Success,
            gas_used: 21_000,
            gas_refunded: 0,
            output: Bytes::new(),
            logs: Vec::new(),
            post: BTreeMap::new(),
        }
    }

    /// Las cinco ramas del veredicto, una por una. **La que importa es la
    /// tercera**: un error interno nuestro no es acuerdo aunque revm también
    /// falle — es la misma regla que el driver de bloque fijó como TIPO (`Rejection::
    /// {Protocol, Internal}`) para los bloques inválidos. Probarla por un caso
    /// real es imposible por construcción: un motor correcto no produce
    /// ninguno, y una mutación acá quedaría muda contra cualquier corpus.
    #[test]
    fn the_five_verdict_branches_do_what_they_say() {
        // 1. Los dos ejecutan y coinciden.
        assert_eq!(
            verdict(Ok(empty_summary()), Ok(empty_summary())),
            CaseOutcome::Same
        );
        // 2. Los dos ejecutan y difieren.
        let other = Summary {
            gas_used: 21_001,
            ..empty_summary()
        };
        assert!(matches!(
            verdict(Ok(empty_summary()), Ok(other)),
            CaseOutcome::Diverged { .. }
        ));
        // 3. Error INTERNO nuestro + fallo de revm: divergencia, no acuerdo.
        match verdict(
            Err(EngineFailure::Internal("bug del motor".to_owned())),
            Err(EngineFailure::Rejected("nonce".to_owned())),
        ) {
            CaseOutcome::Diverged { differences } => assert!(
                differences.iter().any(|d| d.contains("error interno")),
                "{differences:?}"
            ),
            other => panic!("un error interno se contó como acuerdo: {other:?}"),
        }
        // 4. Los dos RECHAZAN la tx: acuerdo, pero en su propia categoría —
        //    no se ejecutó un opcode y el reporte no puede confundirlo con un
        //    caso que sí corrió.
        assert_eq!(
            verdict(
                Err(EngineFailure::Rejected("nonce".to_owned())),
                Err(EngineFailure::Rejected("nonce".to_owned()))
            ),
            CaseOutcome::BothRejectedTx {
                ours: "nonce".to_owned()
            }
        );
        // 5. Rechazo de UN SOLO lado, en las dos direcciones.
        for outcome in [
            verdict(
                Err(EngineFailure::Rejected("nonce".to_owned())),
                Ok(empty_summary()),
            ),
            verdict(
                Ok(empty_summary()),
                Err(EngineFailure::Rejected("nonce".to_owned())),
            ),
        ] {
            match outcome {
                CaseOutcome::Diverged { differences } => assert!(
                    differences.iter().any(|d| d.contains("validez de la tx")),
                    "{differences:?}"
                ),
                other => panic!("un rechazo unilateral pasó como acuerdo: {other:?}"),
            }
        }
    }

    /// **Un error interno de revm no es un rechazo.** Contra una tx que nosotros
    /// rechazamos daba acuerdo sin que revm la hubiera juzgado; contra una que
    /// ejecutamos se reportaba como diferencia de validez, que es otra cosa.
    #[test]
    fn an_internal_error_of_the_oracle_is_never_agreement() {
        let internal = |text: &str| Err(EngineFailure::Internal(text.to_owned()));
        let rejected = || Err(EngineFailure::Rejected("nonce".to_owned()));
        let only_oracle = CaseOutcome::Diverged {
            differences: vec![format!("{VERDICT_ORACLE_INTERNAL}: db")],
        };
        assert_eq!(verdict(rejected(), internal("db")), only_oracle);
        assert_eq!(verdict(Ok(empty_summary()), internal("db")), only_oracle);
        assert_eq!(
            verdict(internal("motor"), internal("db")),
            CaseOutcome::Diverged {
                differences: vec![
                    format!("{VERDICT_OURS_INTERNAL}: motor"),
                    format!("{VERDICT_ORACLE_INTERNAL}: db"),
                ],
            }
        );
    }

    /// Un `PUSH` truncado de EIP-7702 en el pre-state hacía **paniquear** el
    /// bridge (`Bytecode::new_raw` es `new_raw_checked(..).expect(..)`). Lo
    /// encontró el fuzzer en su primera campaña real.
    #[test]
    fn a_malformed_delegation_designator_does_not_panic_the_bridge() {
        // `0xef01` + longitud equivocada: no es un designator válido.
        let code = Bytes::from_static(&[0xef, 0x01, 0x00, 0xaa, 0xbb]);
        let bytecode = revm_bytecode(code.clone());
        assert_eq!(bytecode.original_bytes(), code);
    }
}
