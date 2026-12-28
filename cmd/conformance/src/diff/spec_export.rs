//! Exporta los casos del diferencial para que los juzgue la **spec ejecutable**
//! (`ethereum/execution-specs`), un oráculo independiente de revm.
//!
//! Una línea JSON por caso: la entrada en el formato de `t8n` más lo que dieron
//! nuestro motor y revm. Acá no se juzga nada: compara `scripts/spec-oracle.py`,
//! que corre afuera del build porque la spec es Python.
//!
//! **La identidad viaja en la firma.** Los casos nombran `sender` y `authority`
//! ya recuperados, sin clave que los firme; revm los recibe igual. Para `t8n` van
//! en `r`, con `s = 1` (y `s = 0` si la firma es inválida), y el script reemplaza
//! la recuperación ECDSA por leer ese campo. La recuperación de verdad la mide el
//! set `tx-signature`, que se exporta con el envelope crudo.

use std::io::Write;
use std::path::{Path, PathBuf};

use repo_b_common::primitives::{Address, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_evm::types::Spec;
use serde_json::{Map, Value, json};

use super::{EngineFailure, revm_execution, summarize, tx_signature};
use crate::fixture::{FixtureAccount, PostCase, StateTest, parse_file, spec_for_fork};
use crate::fuzz::regression::{
    HISTORICAL_DIFF_SETS, NON_ENGINE_DIFF_SETS, diff_root, directed_root,
};
use crate::fuzz::seeds::normalize_seed;
use crate::oracle::{PostState, Summary, normalize};
use crate::runner::compute_state_root;

/// El nombre con que se exporta el corpus dirigido del fuzzer.
const SEEDS_SET: &str = "fuzz-seeds";
/// `v` de una legacy EIP-155: `chainId·2 + 35 + paridad`.
const EIP155_V_OFFSET: u64 = 35;

/// Escribe todos los casos de `fixtures/diff/` y las semillas del fuzzer.
/// Con `as_fork`, cada caso del motor corre en ese fork en vez del suyo.
///
/// # Errors
/// Un archivo que no se lee o no parsea: exportar de menos sería medir de menos.
pub fn export(out: &Path, as_fork: Option<&str>) -> Result<usize, String> {
    if let Some(fork) = as_fork
        && spec_for_fork(fork).is_none()
    {
        return Err(format!("fork desconocido: {fork}"));
    }
    let mut lines = Vec::new();
    for set in HISTORICAL_DIFF_SETS {
        for raw in json_files(&diff_root().join(set))? {
            for test in &parse_file(&raw).map_err(|e| format!("{set}: {e}"))? {
                for post in &test.posts {
                    lines.push(engine_line(set, test, post, as_fork)?);
                }
            }
        }
    }
    for raw in json_files(&directed_root())? {
        for test in &parse_file(&raw).map_err(|e| format!("{SEEDS_SET}: {e}"))? {
            for post in &test.posts {
                let seed = normalize_seed(test, post);
                lines.push(engine_line(SEEDS_SET, &seed.test, &seed.post, as_fork)?);
            }
        }
    }
    // La firma no depende del fork del bloque: reexportarla sería contarla dos veces.
    if as_fork.is_none() {
        for set in NON_ENGINE_DIFF_SETS {
            for raw in json_files(&diff_root().join(set))? {
                lines.extend(tx_signature::export(&raw, set)?);
            }
        }
    }

    let mut file =
        std::fs::File::create(out).map_err(|e| format!("creando {}: {e}", out.display()))?;
    for line in &lines {
        writeln!(file, "{line}").map_err(|e| format!("escribiendo {}: {e}", out.display()))?;
    }
    Ok(lines.len())
}

/// El contenido de los `.json` de un directorio, en orden determinista.
fn json_files(dir: &Path) -> Result<Vec<String>, String> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("leyendo {}: {e}", dir.display()))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("leyendo {}: {e}", dir.display()))?;
    paths.retain(|path| path.extension().and_then(|e| e.to_str()) == Some("json"));
    paths.sort();
    paths
        .iter()
        .map(|path| std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display())))
        .collect()
}

fn engine_line(
    set: &str,
    test: &StateTest,
    post: &PostCase,
    as_fork: Option<&str>,
) -> Result<Value, String> {
    let mut test = test.clone();
    let mut post = post.clone();
    if let Some(fork) = as_fork {
        fork.clone_into(&mut post.fork);
        test.env.excess_blob_gas.get_or_insert(0);
    }
    let id = format!(
        "{}[{},{},{}]",
        test.name, post.data_index, post.gas_index, post.value_index
    );
    let spec = spec_for_fork(&post.fork).ok_or_else(|| format!("{id}: fork fuera de scope"))?;
    if spec == Spec::Amsterdam {
        // EIP-7843: el motor rechaza un bloque de Amsterdam sin slot.
        test.env.slot_number.get_or_insert(test.env.number);
    }
    let tx = test
        .transaction_for(&post)
        .map_err(|e| format!("{id}: {e}"))?;

    let ours = super::ours_execution(&test, &post, spec).map(|(result, state)| {
        // El root se toma ANTES de normalizar: es lo único que ve una cuenta
        // vacía que sobra o falta.
        let root = compute_state_root(&state);
        let mut value = summary_json(&summarize(&result, normalize(state)));
        value["stateRoot"] = json!(root);
        value
    });
    let revm = revm_execution(&test, &post, spec).map(|summary| summary_json(&summary));
    Ok(json!({
        "set": set,
        "id": id,
        "fork": post.fork,
        "chainId": test.chain_id,
        "input": {
            "alloc": accounts_json(&test.pre),
            "env": env_json(&test),
            "txs": [tx_json(&tx, test.chain_id)],
        },
        "ours": outcome_json(ours),
        "revm": outcome_json(revm),
    }))
}

/// El resultado de un motor. **Solo un rechazo de la tx es `rejected`**: un fallo
/// va como `internal`, que el juez cuenta como falla y nunca como acuerdo.
fn outcome_json(outcome: Result<Value, EngineFailure>) -> Value {
    match outcome {
        Ok(summary) => summary,
        Err(EngineFailure::Rejected(e)) => json!({ "rejected": e }),
        Err(EngineFailure::Internal(e)) => json!({ "internal": e }),
    }
}

fn quantity(value: impl std::fmt::LowerHex) -> Value {
    json!(format!("{value:#x}"))
}

fn summary_json(summary: &Summary) -> Value {
    json!({
        "status": format!("{:?}", summary.status),
        "gasUsed": summary.gas_used,
        "output": summary.output,
        "logs": summary.logs.iter().map(|log| json!({
            "address": log.address,
            "topics": log.topics,
            "data": log.data,
        })).collect::<Vec<_>>(),
        "post": accounts_json(&summary.post),
    })
}

fn accounts_json(accounts: &PostState) -> Value {
    let account = |account: &FixtureAccount| {
        let storage: Map<String, Value> = account
            .storage
            .iter()
            .map(|(key, value)| (format!("{key:#x}"), quantity(*value)))
            .collect();
        json!({
            "nonce": quantity(account.nonce),
            "balance": quantity(account.balance),
            "code": account.code,
            "storage": storage,
        })
    };
    accounts
        .iter()
        .map(|(address, value)| (format!("{address:#x}"), account(value)))
        .collect::<Map<_, _>>()
        .into()
}

fn env_json(test: &StateTest) -> Value {
    let env = &test.env;
    let mut out = json!({
        "currentCoinbase": env.coinbase,
        "currentNumber": quantity(env.number),
        "currentTimestamp": quantity(env.timestamp),
        "currentGasLimit": quantity(env.gas_limit),
        "blockHashes": env.block_hashes.iter()
            .map(|(number, hash)| (format!("{number:#x}"), json!(hash)))
            .collect::<Map<_, _>>(),
    });
    let optional = [
        ("currentBaseFee", env.base_fee.map(quantity)),
        ("currentRandom", env.prevrandao.map(|hash| json!(hash))),
        ("currentExcessBlobGas", env.excess_blob_gas.map(quantity)),
        ("slotNumber", env.slot_number.map(quantity)),
    ];
    for (name, value) in optional {
        if let Some(value) = value {
            out[name] = value;
        }
    }
    out
}

/// Una dirección como el `r` de una firma: ver el módulo.
fn identity(address: Address) -> Value {
    quantity(U256::from_be_slice(address.as_slice()))
}

fn tx_json(tx: &Transaction, chain_id: u64) -> Value {
    let (ty, v) = match tx.tx_type {
        TxType::Legacy => (
            0u8,
            U256::from(chain_id)
                .saturating_mul(U256::from(2u8))
                .saturating_add(U256::from(EIP155_V_OFFSET)),
        ),
        TxType::Eip2930 => (1, U256::ZERO),
        TxType::Eip1559 => (2, U256::ZERO),
        TxType::Eip4844 => (3, U256::ZERO),
        TxType::Eip7702 => (4, U256::ZERO),
    };
    let mut out = json!({
        "type": quantity(ty),
        "chainId": quantity(chain_id),
        "nonce": quantity(tx.nonce),
        "gas": quantity(tx.gas_limit),
        "to": tx.to,
        "value": quantity(tx.value),
        "input": tx.input,
        "v": quantity(v),
        "r": identity(tx.sender),
        "s": "0x1",
    });
    if tx.tx_type != TxType::Legacy {
        out["accessList"] = tx
            .access_list
            .iter()
            .map(|item| {
                json!({
                    "address": item.address,
                    "storageKeys": item.storage_keys,
                })
            })
            .collect();
    }
    if tx.tx_type == TxType::Eip4844 {
        out["blobVersionedHashes"] = json!(tx.blob_versioned_hashes);
    }
    if tx.tx_type == TxType::Eip7702 {
        out["authorizationList"] = tx
            .authorization_list
            .iter()
            .map(|auth| {
                json!({
                    "chainId": quantity(auth.chain_id),
                    "address": auth.address,
                    "nonce": quantity(auth.nonce),
                    "v": "0x0",
                    "r": auth.authority.map_or_else(|| json!("0x0"), identity),
                    "s": if auth.authority.is_some() { "0x1" } else { "0x0" },
                })
            })
            .collect();
    }
    let fees = [
        ("gasPrice", tx.gas_price),
        ("maxFeePerGas", tx.max_fee_per_gas),
        ("maxPriorityFeePerGas", tx.max_priority_fee_per_gas),
        ("maxFeePerBlobGas", tx.max_fee_per_blob_gas),
    ];
    for (name, fee) in fees {
        if let Some(fee) = fee {
            out[name] = quantity(fee);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::generate::{SENDER, generate_case};

    /// Lo que el script reemplaza por la recuperación ECDSA: si el remitente no
    /// viajara en `r`, la spec ejecutaría la tx de otra cuenta.
    #[test]
    fn the_sender_travels_in_r() {
        let case = generate_case(0x1234, 1);
        let Ok(line) = engine_line("t", &case.to_state_test(), &case.post_case(), None) else {
            panic!("el caso generado se exporta");
        };
        let tx = &line["input"]["txs"][0];
        assert_eq!(tx["r"], identity(SENDER));
        assert_eq!(tx["s"], "0x1");
    }

    #[test]
    fn an_engine_failure_is_not_exported_as_a_rejection() {
        let failure = outcome_json(Err(EngineFailure::Internal("db".to_owned())));
        assert_eq!(failure, json!({ "internal": "db" }));
        let rejection = outcome_json(Err(EngineFailure::Rejected("nonce".to_owned())));
        assert_eq!(rejection, json!({ "rejected": "nonce" }));
    }

    #[test]
    fn an_unknown_fork_exports_nothing() {
        let out = std::env::temp_dir().join("spec-export-unknown-fork");
        assert!(export(&out, Some("Atlantis")).is_err());
        assert!(!out.exists());
    }
}
