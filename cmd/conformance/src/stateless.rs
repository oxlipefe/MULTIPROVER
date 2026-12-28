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

/// Lo que pasó con un bloque.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Los 43 bytes coinciden. `reason` es la del guest, vacía si validó;
    /// `short_witness`, si rechazó porque al witness le falta algo.
    Match {
        expected: Expected,
        reason: String,
        short_witness: bool,
    },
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
    /// Por qué rechazó el guest, en los bloques donde la EF también rechaza. No
    /// decide el gate: es lo que delata un rechazo por la razón equivocada.
    reasons: BTreeMap<(Expected, String), u64>,
    revision: Observed,
    failures: Vec<Failure>,
}

impl Report {
    fn record(&mut self, network: &str, case: String, exception: bool, outcome: Outcome) {
        match outcome {
            Outcome::Match {
                expected,
                reason,
                short_witness,
            } => {
                let counts = match expected {
                    Expected::Valid => &mut self.valid,
                    Expected::Rejected => &mut self.rejected,
                    Expected::Sentinel => &mut self.sentinel,
                };
                ratchet::bump(counts, network, 1);
                if exception && short_witness {
                    ratchet::bump(&mut self.short_witness, network, 1);
                }
                if expected != Expected::Valid {
                    let entry = self.reasons.entry((expected, reason)).or_default();
                    *entry = entry.saturating_add(1);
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
                block.get("expectException").is_some(),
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
    let reason = reason(&verdict);
    if verdict.encode() == output {
        return Outcome::Match {
            expected,
            reason,
            short_witness: is_short_witness(&verdict),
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
        detail: format!("se esperaba {expected:?}; el guest: {reason}"),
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

/// El rechazo en una línea, sin los valores del caso —ni hashes ni números—: así
/// agrupa por causa.
fn reason(verdict: &Verdict) -> String {
    let full = match verdict {
        Verdict::Unreadable(e) => format!("{e:?}"),
        Verdict::Judged { result: Ok(()), .. } => String::new(),
        Verdict::Judged {
            result: Err(Reject::Block(e)),
            ..
        } => format!("{e:?}"),
        Verdict::Judged { result: Err(e), .. } => format!("{e:?}"),
    };
    full.split(' ')
        .map(|word| if word.contains("0x") { "#" } else { word })
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_ascii_digit())
        .take(REASON_CHARS)
        .collect()
}

/// Cuánto de una razón distingue una causa de otra.
const REASON_CHARS: usize = 140;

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
    let mut rows: Vec<_> = report.reasons.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    for ((expected, reason), count) in rows {
        eprintln!("{count:>7}  {expected:?}  {reason}");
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
    match (counts, known) {
        (Ok(()), Ok(known)) => {
            eprintln!(
                "[KNOWN] {known} bloques no coinciden y están nombrados en el baseline con su causa."
            );
            eprintln!("[baseline] cada red coincide con su pin.");
            Ok(())
        }
        (Err(a), Err(b)) => Err(format!("{a}\n{b}")),
        (Err(e), _) | (_, Err(e)) => Err(e),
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
            "la lista dice que falla",
        ] {
            assert!(e.contains(field), "falta `{field}` en: {e}");
        }
    }

    #[test]
    fn a_reason_groups_by_cause_and_not_by_value() {
        let missing = |hash: &str| Verdict::Judged {
            request_root: [0; 32],
            chain_id: 1,
            result: Err(Reject::Block(GuestError::Vm {
                message: format!("el witness no alcanza: falta nodo 0x{hash} del trie"),
                tx: Some(3),
            })),
        };
        assert_eq!(reason(&missing("ab12")), reason(&missing("cd34")));
        assert!(is_short_witness(&missing("ab12")));
    }
}
