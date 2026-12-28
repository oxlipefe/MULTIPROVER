//! Modo `--eest-stateless`: el guest con el formato de la EF contra los bytes que
//! la EF publica.
//!
//! Cada bloque del release `tests-zkevm` trae `statelessInputBytes` y
//! `statelessOutputBytes`. El eje le da los primeros al guest y exige los segundos
//! **byte a byte**: el root del payload, el veredicto, el `chain_id` y el schema.
//! No interpreta la entrada ni completa nada: lo que el guest recibe es lo que
//! recibiría adentro de un zkVM.
//!
//! La unidad es el bloque, y se cuenta por **la salida que la EF espera**
//! ([`Expected`]): un total único dejaría que un rechazo de más tapara uno de menos.
//! Los bloques sin esos bytes no se miden y se pinean aparte.
//!
//! El release no se descarga solo: `fixtures_zkevm.tar.gz` (sha256 en el baseline) se
//! extrae en `$EEST_CACHE_DIR/tests-zkevm@v21.0.7/`. De ahí se leen
//! `fixtures/blockchain_tests` y `fixtures/.meta`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use repo_b_common::spec::SpecRevision;
use repo_b_guest::GuestError;
use repo_b_guest_stateless::{OUTPUT_LEN, Reject, SENTINEL, Verdict, judge};
use serde_json::Value;

use crate::ratchet::{self, ForkCounts, Kind, Measure};
use crate::revision::Observed;
use crate::runner::names_any;

/// El release pineado. Su sha256 está en el baseline.
const PINNED_TAG: &str = "tests-zkevm@v21.0.7";

/// De qué commit salieron los fixtures.
const REVISION: SpecRevision = SpecRevision {
    tag: PINNED_TAG,
    commit: "4721bbed3f58027479ff930ba09e8c2ef7fd669e",
    eips: &[],
};

/// La posición del veredicto en la salida: detrás del root de 32 bytes.
const VERDICT_BYTE: usize = 32;

/// La salida que el fixture espera.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Expected {
    /// `successful_validation = true`.
    Valid,
    /// `successful_validation = false`, con el root del payload.
    Rejected,
    /// La entrada no se puede decodificar: todo en cero.
    Sentinel,
}

impl Expected {
    /// `None` si los bytes no tienen la forma de una salida.
    fn of(output: &[u8]) -> Option<Self> {
        if output.len() != OUTPUT_LEN {
            return None;
        }
        if output == SENTINEL {
            return Some(Self::Sentinel);
        }
        match output.get(VERDICT_BYTE) {
            Some(1) => Some(Self::Valid),
            Some(0) => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Cómo se agrupa lo que rechazó por un witness al que le falta algo.
const SHORT_WITNESS: &str = "short witness";

/// Un bloque que el release no declara inválido y cuya entrada la EF igual rechaza:
/// lo alterado es el witness o los bytes, y el fixture no nombra la razón.
const UNDECLARED: &str = "-";

/// Qué clase de rechazo del guest es la regla que nombra cada `expectException`. La
/// clase es la de [`class`]. Lo que no esté acá no coincide, y se nombra en el
/// baseline con su causa.
const RULES: &[(&str, &[&str])] = &[
    ("BaseFee", &["INVALID_BASEFEE_PER_GAS"]),
    (
        "BlobGasAboveMax",
        &["TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED"],
    ),
    ("BlobGasUsed", &["INCORRECT_BLOB_GAS_USED"]),
    (
        "BlockAccessListHash",
        &["INVALID_BLOCK_ACCESS_LIST", "INVALID_BAL_HASH"],
    ),
    (
        "BlockAccessListTooLarge",
        &["BLOCK_ACCESS_LIST_GAS_LIMIT_EXCEEDED"],
    ),
    ("BlockHash", &["INVALID_BLOCK_HASH"]),
    ("BlockRlpTooLarge", &["RLP_BLOCK_LIMIT_EXCEEDED"]),
    ("ExcessBlobGas", &["INCORRECT_EXCESS_BLOB_GAS"]),
    ("GasLimitBelowMinimum", &["INVALID_GASLIMIT"]),
    ("GasUsed", &["INVALID_GAS_USED"]),
    ("RequestsHash", &["INVALID_REQUESTS"]),
    ("SystemCall", &["SYSTEM_CONTRACT_CALL_FAILED"]),
    ("SystemContractEmpty", &["SYSTEM_CONTRACT_EMPTY"]),
    ("Transaction", &["RLP_STRUCTURES_ENCODING"]),
    (
        "Signature: el chainId de la tx no es el del bloque",
        &["INVALID_CHAINID"],
    ),
    (
        "Signature: el chainId del v no es el del bloque",
        &["INVALID_CHAINID"],
    ),
    (
        "Signature: el chain_id del v de una tx legacy no entra en  bits",
        &["INVALID_SIGNATURE_VRS"],
    ),
    (
        "Signature: la firma no recupera un punto de la curva",
        &["INVALID_SIGNATURE_VRS"],
    ),
    (
        "Signature: s por encima de secpkn/ (EIP-)",
        &["INVALID_SIGNATURE_VRS"],
    ),
    (
        "Signature: v de una tx legacy fuera de {,} y < ",
        &["INVALID_SIGNATURE_VRS"],
    ),
    (
        "Signature: yParity fuera de {,}",
        &["INVALID_SIGNATURE_VRS"],
    ),
    (
        "consensus error: invalid transaction: gas limit de la tx excede el gas que le queda al bloque",
        &["GAS_ALLOWANCE_EXCEEDED"],
    ),
    (
        "consensus error: invalid transaction: gas limit de la tx excede el gas de estado que le queda al bloque",
        &["GAS_ALLOWANCE_EXCEEDED"],
    ),
    (
        "consensus error: invalid transaction: gas limit de la tx excede ^ -  (EIP-)",
        &["GAS_LIMIT_EXCEEDS_MAXIMUM"],
    ),
    (
        "consensus error: invalid transaction: initcode de la tx por encima del tope del fork (EIP-)",
        &["INITCODE_SIZE_EXCEEDED"],
    ),
    (
        "consensus error: invalid transaction: nonce en el máximo de u (EIP-)",
        &["NONCE_IS_MAX"],
    ),
    (
        "consensus error: invalid transaction: blob versioned hash con version distinta de KZG (#)",
        &["TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH"],
    ),
    (
        "consensus error: invalid transaction: tx tipo  con to = None (EIP- prohíbe set-code-create)",
        &["TYPE_4_TX_CONTRACT_CREATION"],
    ),
    (
        "consensus error: insufficient balance: required , available ",
        &["INSUFFICIENT_ACCOUNT_FUNDS"],
    ),
    (
        "consensus error: nonce invalid: expected , got ",
        &["NONCE_MISMATCH_TOO_HIGH", "NONCE_MISMATCH_TOO_LOW"],
    ),
];

/// Lo que pasó con un bloque.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Los 43 bytes coinciden. `class` es la del rechazo del guest, vacía si validó.
    Match { expected: Expected, class: String },
    /// El fixture no trae ni entrada ni salida.
    WithoutBytes,
    /// No coinciden, o el fixture no se entiende.
    Fail { kind: &'static str, detail: String },
}

/// Un bloque que falla.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Failure {
    network: String,
    case: String,
    kind: &'static str,
    detail: String,
}

/// `expectException` (o [`UNDECLARED`]) → clase del rechazo → bloques.
type Reasons = BTreeMap<String, BTreeMap<String, u64>>;

#[derive(Debug, Default)]
pub struct Report {
    files: u32,
    cases: ForkCounts,
    valid: ForkCounts,
    rejected: ForkCounts,
    sentinel: ForkCounts,
    without_bytes: ForkCounts,
    /// Bloques que la EF declara inválidos (`expectException`) y que el guest
    /// rechaza porque el witness no le alcanza. La salida coincide, y **no dice que
    /// el guest aplique la regla que el bloque viola**: la EF arma el witness con lo
    /// que leyó hasta rechazar, y el motor necesitó otra cosa antes. Esa regla la
    /// juzga el eje de bloques.
    short_witness: ForkCounts,
    /// Los bloques donde la EF y el guest rechazan, por lo que el fixture declara y
    /// la clase de rechazo del guest. La salida no dice la razón, así que sin esto un
    /// rechazo por la regla equivocada pasaría.
    reasons: Reasons,
    revision: Observed,
    failures: Vec<Failure>,
}

impl Report {
    fn record(&mut self, network: &str, case: String, exception: Option<&str>, outcome: Outcome) {
        match outcome {
            Outcome::Match { expected, class } => {
                let counts = match expected {
                    Expected::Valid => &mut self.valid,
                    Expected::Rejected => &mut self.rejected,
                    Expected::Sentinel => &mut self.sentinel,
                };
                ratchet::bump(counts, network, 1);
                if exception.is_some() && class == SHORT_WITNESS {
                    ratchet::bump(&mut self.short_witness, network, 1);
                }
                if expected != Expected::Valid {
                    let classes = self
                        .reasons
                        .entry(exception.unwrap_or(UNDECLARED).to_owned())
                        .or_default();
                    ratchet::bump(classes, &class, 1);
                }
            }
            Outcome::WithoutBytes => ratchet::bump(&mut self.without_bytes, network, 1),
            Outcome::Fail { kind, detail } => self.failures.push(Failure {
                network: network.to_owned(),
                case,
                kind,
                detail,
            }),
        }
    }

    pub const fn is_clean(&self) -> bool {
        self.failures.is_empty()
    }

    /// Una línea por bloque que falla (ver `eest::write_failures`).
    pub fn failure_lines(&self) -> Vec<String> {
        self.failures
            .iter()
            .map(|f| crate::eest::failure_line(&f.network, f.kind, "", &f.case, &f.detail))
            .collect()
    }
}
fn root() -> PathBuf {
    std::env::var("EEST_CACHE_DIR")
        .map_or_else(
            |_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.eest-cache"),
            PathBuf::from,
        )
        .join(PINNED_TAG)
        .join("fixtures")
}

/// Corre el release entero, o solo los archivos cuya ruta contiene `only`.
///
/// # Errors
/// Los fixtures no están, no se pueden leer, o la cantidad de casos no es la del
/// índice del release.
pub fn run(only: Option<&str>) -> Result<Report, String> {
    let root = root();
    let mut files = Vec::new();
    crate::eest::collect_json(&root.join("blockchain_tests"), &mut files)
        .map_err(|e| format!("no encuentro {PINNED_TAG} en {}: {e}", root.display()))?;
    files.retain(|path| only.is_none_or(|part| path.to_string_lossy().contains(part)));
    if files.is_empty() {
        return Err("0 fixtures encontrados (fail-closed)".to_owned());
    }
    let mut report = Report::default();
    for path in &files {
        run_file(&root, path, &mut report)?;
    }
    if only.is_none() {
        let expected = index_cases(&root)?;
        if expected != report.cases {
            return Err(format!(
                "el índice del release declara {expected:?} casos y la corrida vio {:?}",
                report.cases
            ));
        }
        eprintln!("[cross-check] índice y corrida ven los mismos casos.");
    }
    Ok(report)
}

/// Los `blockchain_test` del release por red, según `.meta/index.json`.
fn index_cases(root: &Path) -> Result<ForkCounts, String> {
    let index = read_json(&root.join(".meta/index.json"))?;
    let cases = index
        .get("test_cases")
        .and_then(Value::as_array)
        .ok_or("el índice no trae `test_cases`")?;
    let mut counts = ForkCounts::new();
    for case in cases {
        if case.get("format").and_then(Value::as_str) == Some("blockchain_test") {
            let fork = case.get("fork").and_then(Value::as_str);
            ratchet::bump(&mut counts, fork.unwrap_or("?"), 1);
        }
    }
    Ok(counts)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    crate::fixture::parse_json(&raw).map_err(|e| format!("{}: {e}", path.display()))
}

fn run_file(root: &Path, path: &Path, report: &mut Report) -> Result<(), String> {
    let label = path
        .strip_prefix(root.join("blockchain_tests"))
        .unwrap_or(path)
        .display()
        .to_string();
    let value = read_json(path)?;
    report.files = report.files.saturating_add(1);
    report.revision.file(&label, &value);
    let tests = value
        .as_object()
        .ok_or_else(|| format!("{label}: no es un objeto JSON"))?;
    for (name, test) in tests {
        let case = name.rsplit("::").next().unwrap_or(name);
        let network = test
            .get("network")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{label}::{case}: falta `network`"))?;
        let blocks = test
            .get("blocks")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{label}::{case}: falta `blocks`"))?;
        ratchet::bump(&mut report.cases, network, 1);
        for (i, block) in blocks.iter().enumerate() {
            report.record(
                network,
                format!("{label}::{case} #{i}"),
                block.get("expectException").and_then(Value::as_str),
                run_fixture_block(block),
            );
        }
    }
    Ok(())
}

fn run_fixture_block(block: &Value) -> Outcome {
    let malformed = |detail: String| Outcome::Fail {
        kind: "fixture",
        detail,
    };
    let bytes = |field: &str| match block.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .ok_or_else(|| format!("`{field}` no es texto"))
            .and_then(|text| {
                alloy_primitives::hex::decode(text).map_err(|e| format!("`{field}`: {e}"))
            })
            .map(Some),
    };
    match (bytes("statelessInputBytes"), bytes("statelessOutputBytes")) {
        (Ok(Some(input)), Ok(Some(output))) => compare(&input, &output),
        (Ok(None), Ok(None)) => Outcome::WithoutBytes,
        (Err(e), _) | (_, Err(e)) => malformed(e),
        _ => malformed("trae solo uno de los dos campos stateless".to_owned()),
    }
}

/// El guest contra la salida publicada. Un pánico es una falla con nombre propio:
/// adentro de un zkVM dejaría al bloque sin salida.
fn compare(input: &[u8], output: &[u8]) -> Outcome {
    let Some(expected) = Expected::of(output) else {
        return Outcome::Fail {
            kind: "fixture",
            detail: format!(
                "`statelessOutputBytes` no tiene la forma de una salida: {}",
                alloy_primitives::hex::encode(output)
            ),
        };
    };
    let Ok(verdict) = std::panic::catch_unwind(|| judge(input)) else {
        return Outcome::Fail {
            kind: "panic",
            detail: format!("se esperaba {expected:?}"),
        };
    };
    if verdict.encode() == output {
        return Outcome::Match {
            expected,
            class: class(&verdict),
        };
    }
    let kind = match (expected, &verdict) {
        (Expected::Sentinel, _) | (_, Verdict::Unreadable(_)) => "decode",
        (Expected::Valid, Verdict::Judged { result: Err(_), .. }) => "rejected-valid",
        (Expected::Rejected, Verdict::Judged { result: Ok(()), .. }) => "accepted-invalid",
        _ => "output",
    };
    Outcome::Fail {
        kind,
        detail: format!("se esperaba {expected:?}; el guest: {}", class(&verdict)),
    }
}

/// ¿El guest rechazó porque al witness le falta un nodo, un bytecode o un header?
fn is_short_witness(verdict: &Verdict) -> bool {
    let Verdict::Judged {
        result: Err(Reject::Block(error)),
        ..
    } = verdict
    else {
        return false;
    };
    match error {
        GuestError::Witness(_) => true,
        GuestError::Vm { message, .. } => message.contains("el witness no alcanza"),
        _ => false,
    }
}

/// La clase del rechazo, sin los valores del caso: el nombre de la regla, y donde el
/// guest solo da un texto, ese texto. Vacía si validó.
fn class(verdict: &Verdict) -> String {
    if is_short_witness(verdict) {
        return SHORT_WITNESS.to_owned();
    }
    let error = match verdict {
        Verdict::Unreadable(e) => return format!("Unreadable: {}", variant(e)),
        Verdict::Judged { result: Ok(()), .. } => return String::new(),
        Verdict::Judged { result: Err(e), .. } => e,
    };
    match error {
        Reject::Block(GuestError::Block(e)) => variant(e),
        Reject::Block(GuestError::Vm { message, .. }) => without_values(message),
        Reject::Block(GuestError::Signature(message)) => {
            // `tx N: motivo`.
            let motive = message
                .split_once(": ")
                .map_or(message.as_str(), |(_, m)| m);
            format!("Signature: {}", without_values(motive))
        }
        Reject::Block(e) => variant(e),
        e => variant(e),
    }
}

/// El nombre de la variante de un error, sin sus campos.
fn variant(error: &impl std::fmt::Debug) -> String {
    format!("{error:?}")
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect()
}

/// Un texto sin hashes ni números, para que agrupe por causa.
fn without_values(text: &str) -> String {
    let mut parts = text.split("0x");
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        out.push('#');
        out.push_str(part.trim_start_matches(|c: char| c.is_ascii_hexdigit()));
    }
    out.retain(|c| !c.is_ascii_digit());
    out
}

/// ¿La clase es la regla que el fixture declara violada? Sin declaración, o con un
/// witness al que le falta algo, no hay regla que contrastar.
fn names_the_rule(exception: &str, class: &str) -> bool {
    exception == UNDECLARED
        || class == SHORT_WITNESS
        || RULES
            .iter()
            .any(|(rule, names)| *rule == class && names_any(exception, names))
}

pub fn print_report(report: &Report) {
    eprintln!("== {PINNED_TAG}: {} archivos ==", report.files);
    for (title, counts) in [
        ("casos", &report.cases),
        ("bloques que validan", &report.valid),
        ("bloques que no validan", &report.rejected),
        ("entradas ilegibles", &report.sentinel),
        ("bloques sin bytes stateless", &report.without_bytes),
        (
            "bloques inválidos rechazados porque el witness no alcanza, sin juzgar su regla",
            &report.short_witness,
        ),
    ] {
        eprintln!("{title}: {}", counts.values().sum::<u64>());
        for (network, count) in counts {
            eprintln!("  {count:>7}  {network}");
        }
    }
    eprintln!("== razones del guest en lo que la EF también rechaza ==");
    for (exception, classes) in &report.reasons {
        eprintln!("{exception}");
        for (class, count) in classes {
            let mark = if names_the_rule(exception, class) {
                ""
            } else {
                "  [otra regla]"
            };
            eprintln!("  {count:>7}  {class}{mark}");
        }
    }
    eprintln!("== no coinciden: {} ==", report.failures.len());
    for failure in report.failures.iter().take(MAX_PRINTED_FAILURES) {
        eprintln!("{} [{}] {}", failure.kind, failure.network, failure.case);
        eprintln!("    └─ {}", failure.detail);
    }
}

/// Las fallas que se imprimen; todas van al volcado.
const MAX_PRINTED_FAILURES: usize = 40;

fn baseline_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("eest-stateless-baseline.json")
}

/// El trinquete del eje: cada conteo, por red y exacto en los dos sentidos, y las
/// fallas conocidas **caso por caso**.
///
/// # Errors
/// Los fixtures salieron de otro commit, el baseline no se puede leer, algún
/// conteo difiere, falla un bloque que no está en la lista o uno que está dejó de
/// fallar igual.
pub fn check_ratchet(report: &Report) -> Result<(), String> {
    report.revision.check_commit_against(&REVISION)?;
    check_against(report, &ratchet::read_baseline(&baseline_path())?)
}

fn check_against(report: &Report, baseline: &Value) -> Result<(), String> {
    let measure = |field, kind, observed| Measure {
        field,
        kind,
        observed,
    };
    let counts = ratchet::check(
        baseline,
        &[
            measure("valid_by_fork", Kind::Passing, &report.valid),
            measure("rejected_by_fork", Kind::Passing, &report.rejected),
            measure("sentinel_by_fork", Kind::Passing, &report.sentinel),
            measure(
                "without_bytes_by_fork",
                Kind::OutOfScope,
                &report.without_bytes,
            ),
            measure(
                "rejected_by_short_witness_by_fork",
                Kind::Debt,
                &report.short_witness,
            ),
        ],
    );
    let known = check_known(report, baseline);
    let reasons = check_reasons(report, baseline);
    let errors: Vec<String> = [counts.err(), reasons.err(), known.as_ref().err().cloned()]
        .into_iter()
        .flatten()
        .collect();
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    eprintln!(
        "[KNOWN] {} bloques no coinciden y están nombrados en el baseline con su causa.",
        known.unwrap_or_default()
    );
    eprintln!("[baseline] cada red coincide con su pin.");
    Ok(())
}

/// Los rechazos son los de `reasons`, conteo por conteo, y los que no nombran la regla
/// que el fixture declara son exactamente los de `other_rule`, cada uno con su causa.
fn check_reasons(report: &Report, baseline: &Value) -> Result<(), String> {
    let malformed = "`reasons` u `other_rule` del baseline están mal formados";
    let pinned: Reasons = baseline
        .get("reasons")
        .cloned()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or(malformed)?;
    let mut accepted = BTreeSet::new();
    let entries = baseline.get("other_rule").and_then(Value::as_array);
    for entry in entries.ok_or(malformed)? {
        let text = |field: &str| entry.get(field).and_then(Value::as_str).ok_or(malformed);
        text("cause")?;
        accepted.insert((text("exception")?, text("class")?));
    }
    let rows = |reasons: &Reasons| -> BTreeMap<(String, String), u64> {
        reasons
            .iter()
            .flat_map(|(exception, classes)| {
                classes
                    .iter()
                    .map(|(class, count)| ((exception.clone(), class.clone()), *count))
            })
            .collect()
    };
    let (observed, pinned) = (rows(&report.reasons), rows(&pinned));
    let mut diffs = Vec::new();
    for key in observed
        .keys()
        .chain(pinned.keys())
        .collect::<BTreeSet<_>>()
    {
        let (now, pin) = (observed.get(key), pinned.get(key));
        if now != pin {
            diffs.push(format!(
                "reasons: {} → {}: {} bloques, el pin dice {}",
                key.0,
                key.1,
                now.unwrap_or(&0),
                pin.unwrap_or(&0)
            ));
        }
    }
    let other: BTreeSet<_> = observed
        .keys()
        .filter(|(exception, class)| !names_the_rule(exception, class))
        .map(|(exception, class)| (exception.as_str(), class.as_str()))
        .collect();
    for (exception, class) in other.symmetric_difference(&accepted) {
        diffs.push(format!(
            "other_rule: {exception} → {class} se rechaza por otra regla y no está en la \
             lista, o está y ya no pasa"
        ));
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        Err(diffs.join("\n"))
    }
}

/// Las fallas observadas son exactamente las de `known_failures`: una lista de
/// causas, cada una con la clase de la falla y los bloques que la muestran.
/// Devuelve cuántas son.
fn check_known(report: &Report, baseline: &Value) -> Result<usize, String> {
    let malformed = "`known_failures` del baseline está mal formado: cada entrada lleva `cause`, \
                     `kind` y `blocks`";
    let entries = baseline
        .get("known_failures")
        .and_then(Value::as_array)
        .ok_or(malformed)?;
    let mut known = BTreeSet::new();
    for entry in entries {
        let text = |field: &str| entry.get(field).and_then(Value::as_str).ok_or(malformed);
        text("cause")?;
        let kind = text("kind")?;
        let blocks = entry.get("blocks").and_then(Value::as_array);
        for block in blocks.ok_or(malformed)? {
            known.insert((kind, block.as_str().ok_or(malformed)?));
        }
    }
    let observed: BTreeSet<_> = report
        .failures
        .iter()
        .map(|f| (f.kind, f.case.as_str()))
        .collect();
    let mut diffs = Vec::new();
    for (kind, case) in observed.difference(&known) {
        diffs.push(format!("falla fuera de la lista: {kind} {case}"));
    }
    for (kind, case) in known.difference(&observed) {
        diffs.push(format!(
            "la lista dice que falla y no falla así: {kind} {case}"
        ));
    }
    if diffs.is_empty() {
        Ok(known.len())
    } else {
        Err(diffs.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENTINEL_HEX: &str =
        "0x00000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

    fn block(input: impl Into<Value>, output: impl Into<Value>) -> Value {
        serde_json::json!({"statelessInputBytes": input.into(), "statelessOutputBytes": output.into()})
    }

    fn kind(outcome: &Outcome) -> &str {
        match outcome {
            Outcome::Match { .. } => "match",
            Outcome::WithoutBytes => "without-bytes",
            Outcome::Fail { kind, .. } => kind,
        }
    }

    /// Un bloque sin bytes no se mide y no pasa; uno a medias o que no se entiende
    /// es una falla.
    #[test]
    fn a_block_is_compared_only_when_it_carries_both_fields() {
        let mut verdict_two = [0u8; OUTPUT_LEN];
        verdict_two[VERDICT_BYTE] = 2;
        let two = alloy_primitives::hex::encode_prefixed(verdict_two);
        for (block, expected) in [
            (block("0x", SENTINEL_HEX), "match"),
            (block(Value::Null, Value::Null), "without-bytes"),
            (serde_json::json!({}), "without-bytes"),
            (block("0x", Value::Null), "fixture"),
            (block(Value::Null, SENTINEL_HEX), "fixture"),
            (block("0xzz", SENTINEL_HEX), "fixture"),
            (block(7, SENTINEL_HEX), "fixture"),
            (block("0x", "0x00"), "fixture"),
            (block("0x", two), "fixture"),
        ] {
            assert_eq!(kind(&run_fixture_block(&block)), expected, "{block}");
        }
    }

    /// La salida se compara entera: con el veredicto igual y otro root, falla.
    #[test]
    fn an_unexpected_output_is_a_failure() {
        let mut other_root = [0u8; OUTPUT_LEN];
        other_root[0] = 1;
        assert_eq!(kind(&compare(&[], &other_root)), "decode");
    }

    fn failing(case: &str, kind: &'static str) -> Report {
        Report {
            failures: vec![Failure {
                network: "Amsterdam".to_owned(),
                case: case.to_owned(),
                kind,
                detail: String::new(),
            }],
            ..Report::default()
        }
    }

    /// Las fallas conocidas son una lista exacta: ni una nueva, ni una que dejó de
    /// fallar, ni la misma fallando de otra forma.
    #[test]
    fn the_known_failures_are_an_exact_list() {
        let baseline = serde_json::json!({
            "known_failures": [{"cause": "c", "kind": "panic", "blocks": ["a #0"]}]
        });
        assert_eq!(check_known(&failing("a #0", "panic"), &baseline), Ok(1));
        for report in [
            failing("b #0", "panic"),
            failing("a #0", "accepted-invalid"),
            Report::default(),
        ] {
            assert!(check_known(&report, &baseline).is_err());
        }
    }

    #[test]
    fn a_known_failure_without_a_cause_is_refused() {
        for entries in [
            Value::Null,
            serde_json::json!([{"kind": "panic", "blocks": ["a #0"]}]),
            serde_json::json!([{"cause": "c", "blocks": ["a #0"]}]),
            serde_json::json!([{"cause": "c", "kind": "panic"}]),
        ] {
            let baseline = serde_json::json!({"known_failures": entries});
            assert!(check_known(&failing("a #0", "panic"), &baseline).is_err());
        }
    }

    /// Un conteo que se mueve rompe el eje aunque las fallas coincidan.
    #[test]
    fn every_count_is_pinned() {
        let baseline = match ratchet::read_baseline(&baseline_path()) {
            Ok(value) => value,
            Err(e) => panic!("{e}"),
        };
        let Err(e) = check_against(&Report::default(), &baseline) else {
            panic!("un reporte vacío no puede coincidir con el baseline");
        };
        for field in [
            "valid_by_fork",
            "rejected_by_fork",
            "sentinel_by_fork",
            "without_bytes_by_fork",
            "rejected_by_short_witness_by_fork",
            "reasons",
            "other_rule",
            "la lista dice que falla",
        ] {
            assert!(e.contains(field), "falta `{field}` en: {e}");
        }
    }

    fn rejected(error: GuestError) -> Verdict {
        Verdict::Judged {
            request_root: [0; 32],
            chain_id: 1,
            result: Err(Reject::Block(error)),
        }
    }

    #[test]
    fn a_class_groups_by_rule_and_not_by_value() {
        let vm = |message: &str| {
            class(&rejected(GuestError::Vm {
                message: message.to_owned(),
                tx: Some(3),
            }))
        };
        assert_eq!(
            vm("el witness no alcanza: falta nodo 0xab12 del trie"),
            SHORT_WITNESS
        );
        assert_eq!(vm("nonce 0xab12, espera 7"), "nonce #, espera ");
        assert_eq!(
            class(&rejected(GuestError::Signature(
                "tx 12: yParity".to_owned()
            ))),
            "Signature: yParity"
        );
        assert_eq!(
            class(&rejected(GuestError::SystemContractEmpty(
                alloy_primitives::Address::ZERO
            ))),
            "SystemContractEmpty"
        );
        assert_eq!(
            class(&rejected(GuestError::Block(
                repo_b_block::BlockError::LogsBloom
            ))),
            "LogsBloom"
        );
    }

    /// Rechazar por otra regla que la declarada rompe el eje, igual que un conteo que
    /// se mueve; lo que está en la lista tiene que seguir pasando.
    #[test]
    fn a_rejection_by_another_rule_is_refused_unless_it_is_named() {
        let report = |exception: Option<&str>, class: &str| {
            let mut report = Report::default();
            let outcome = Outcome::Match {
                expected: Expected::Rejected,
                class: class.to_owned(),
            };
            report.record("Amsterdam", "a #0".to_owned(), exception, outcome);
            report
        };
        let baseline = |exception: &str, class: &str, other_rule: Value| {
            serde_json::json!({
                "reasons": {exception: {class: 1}},
                "other_rule": other_rule,
            })
        };
        let gas = "BlockException.X|BlockException.INVALID_GAS_USED";
        let none = || serde_json::json!([]);
        let named = serde_json::json!([{"cause": "c", "exception": gas, "class": "LogsBloom"}]);

        let right = report(Some(gas), "GasUsed");
        assert_eq!(
            check_reasons(&right, &baseline(gas, "GasUsed", none())),
            Ok(())
        );
        let wrong = report(Some(gas), "LogsBloom");
        assert!(check_reasons(&wrong, &baseline(gas, "LogsBloom", none())).is_err());
        assert_eq!(
            check_reasons(&wrong, &baseline(gas, "LogsBloom", named.clone())),
            Ok(())
        );
        assert!(check_reasons(&right, &baseline(gas, "GasUsed", named)).is_err());
        assert!(check_reasons(&wrong, &baseline(gas, "GasUsed", none())).is_err());
        assert!(check_reasons(&right, &serde_json::json!({"reasons": {}})).is_err());

        for (exception, class) in [(None, "LogsBloom"), (Some(gas), SHORT_WITNESS)] {
            let pin = baseline(exception.unwrap_or(UNDECLARED), class, none());
            assert_eq!(check_reasons(&report(exception, class), &pin), Ok(()));
        }
    }
}
