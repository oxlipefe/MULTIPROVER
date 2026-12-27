//! Modo `--eest-blockchain`: el gemelo del `--eest` de `state_test`, para el
//! otro eje del gate de conformance.
//!
//! Mismo contrato que su gemelo: **no exige "todo verde"**,
//! el entregable es el número honesto más el mapa de causas raíz, y el
//! exit code implementa el **trinquete** contra un baseline propio. Sin
//! clustering desde la primera corrida, 42 017 fallas son 42 017 iteraciones.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::driver::{self, CaseOutcome, FailKind};
use super::fixture;
use crate::ratchet::{self, ForkCounts, Kind, Measure};
use crate::revision::Observed;

/// Los forks en scope: todos los de mainnet desde el Merge, más **Amsterdam** desde
/// el primer release estable que trae sus fixtures. BPO1 y BPO2 solo cambian el
/// schedule de blobs, y el release los trae únicamente en este eje.
///
/// `"Merge"` es el alias viejo de Paris y no un fork más: lo resuelve
/// `spec_for_fork` al mismo `Spec`. Por eso el test que compara los dos
/// `IN_SCOPE` lo descuenta en vez de exigirlo del otro lado.
const IN_SCOPE: [&str; 9] = [
    "Paris",
    "Merge",
    "Shanghai",
    "Cancun",
    "Prague",
    "Osaka",
    "BPO1",
    "BPO2",
    "Amsterdam",
];

/// Las redes de transición en scope: cambian de fork en el primer bloque con
/// `timestamp >= 15 000` (`network::resolve`). Solo existen como
/// `blockchain_test`, así que el eje `state_test` no tiene contraparte y el test
/// que compara los dos `IN_SCOPE` no las mira.
///
/// Son todas las que cruza una cadena real de mainnet desde el Merge, incluida la
/// que viene: cada una juzga lo que solo existe en el bloque de activación (los
/// campos del header que aparecen, el `excessBlobGas` que arranca, un predeploy que
/// todavía no se desplegó). Fuera quedan las hipotéticas del release: las redes
/// `AmsterdamBPO…` y `AmsterdamToBPO…` son schedules que mainnet no tiene.
const TRANSITIONS_IN_SCOPE: [&str; 7] = [
    "ParisToShanghaiAtTime15k",
    "ShanghaiToCancunAtTime15k",
    "CancunToPragueAtTime15k",
    "PragueToOsakaAtTime15k",
    "OsakaToBPO1AtTime15k",
    "BPO1ToBPO2AtTime15k",
    "BPO2ToAmsterdamAtTime15k",
];

/// ¿Este `network` se mide?
fn in_scope(network: &str) -> bool {
    IN_SCOPE.contains(&network) || TRANSITIONS_IN_SCOPE.contains(&network)
}

const TOP_CLUSTERS: usize = 25;

/// El tag pineado — el mismo release que consume `--eest`, y lo pinea un test
/// del otro eje (`eest::pin_tests`).
pub(crate) const PINNED_TAG: &str = "tests@v21.0.3";

fn cache_root() -> PathBuf {
    std::env::var("EEST_CACHE_DIR").map_or_else(
        |_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.eest-cache"),
        PathBuf::from,
    )
}

#[derive(Debug, Default)]
pub struct Cluster {
    pub count: u32,
    pub example_case: String,
    pub example_message: String,
}

#[derive(Debug, Default)]
pub struct Report {
    pub passing: u32,
    pub failing: u32,
    /// Casos fuera del scope, por red. Se pinean: una red nueva del release obliga a
    /// decidir si se mide.
    pub out_of_scope: ForkCounts,
    pub files_seen: u32,
    pub files_unparsed: u32,
    pub clusters: BTreeMap<(FailKind, String), Cluster>,
    /// Cuántos bloques inválidos se rechazaron, por clase declarada del
    /// fixture y por la razón real del rechazo. El gate **no** exige que
    /// calcen: atar el string de EEST a un error interno sería acoplamiento a
    /// la nomenclatura del generador, no consenso. Se registra porque es lo
    /// único capaz de delatar un rechazo producido por la razón equivocada.
    pub rejected: BTreeMap<(String, FailKind), u32>,
    /// Los de `rejected` que se rechazaron a mitad de ejecución, por red.
    pub rejected_mid_execution: ForkCounts,
    /// Bloques aceptados, en casos que pasan, cuyo `blockAccessListHash` no es el
    /// de la lista construida (EIP-7928), por red. Tiene que ser cero.
    pub bal_unverified: ForkCounts,
    /// Bloques inválidos que el driver aceptó, por red. Los que solo tienen mal
    /// la lista de accesos van aparte.
    pub accepted_invalid: ForkCounts,
    pub accepted_invalid_access_list: ForkCounts,
    /// De qué revisión de la especificación salieron los fixtures.
    pub revision: Observed,
    /// Pasan/fallan por red del caso.
    pub per_fork: crate::eest::ForkTally,
    /// Una línea por caso fallido (ver `eest::write_failures`).
    pub failures: Vec<String>,
}

impl Report {
    fn record(&mut self, sig: (FailKind, String), case: &str, message: &str) {
        let entry = self.clusters.entry(sig).or_default();
        entry.count = entry.count.saturating_add(1);
        if entry.example_case.is_empty() {
            entry.example_case = case.to_owned();
            entry.example_message = message.chars().take(240).collect();
        }
    }

    pub fn in_scope_total(&self) -> u32 {
        self.passing.saturating_add(self.failing)
    }
}

fn collect_json(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(std::fs::DirEntry::path);
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_json(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(())
}

/// Cuenta, desde `.meta/index.json`, los `blockchain_test` del scope — el
/// cross-check independiente del número de la corrida. Que dos fuentes
/// distintas coincidan es evidencia; que difieran es un hallazgo (esa misma
/// comparación ya destapó 6 622 casos invisibles).
fn index_expected_count(root: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(root.join("fixtures/.meta/index.json")).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let cases = value.get("test_cases")?.as_array()?;
    let count = cases
        .iter()
        .filter(|c| {
            c.get("format").and_then(serde_json::Value::as_str) == Some("blockchain_test")
                && c.get("fork")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(in_scope)
        })
        .count();
    u32::try_from(count).ok()
}

pub fn run() -> Result<Report, String> {
    run_with(false)
}

/// Igual, pero verificando cada bloque **también desde su witness**.
pub fn run_with(witness: bool) -> Result<Report, String> {
    let root = cache_root().join(PINNED_TAG);
    let blockchain_tests = root.join("fixtures/blockchain_tests");
    if !blockchain_tests.is_dir() {
        return Err(format!(
            "no encuentro {} — corré `bash scripts/fetch-eest.sh` primero",
            blockchain_tests.display()
        ));
    }

    let mut files = Vec::new();
    collect_json(&blockchain_tests, &mut files)
        .map_err(|e| format!("recorriendo fixtures: {e}"))?;
    if files.is_empty() {
        return Err("0 fixtures encontrados (fail-closed)".to_owned());
    }

    let mut report = Report::default();
    for path in &files {
        report.files_seen = report.files_seen.saturating_add(1);
        let label = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();

        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) => {
                report.files_unparsed = report.files_unparsed.saturating_add(1);
                report.failing = report.failing.saturating_add(1);
                report.failures.push(crate::eest::failure_line(
                    "?",
                    "parse",
                    "io",
                    &label,
                    &e.to_string(),
                ));
                report.record(
                    (FailKind::Parse, "io".to_owned()),
                    &label,
                    &format!("no se pudo leer: {e}"),
                );
                continue;
            }
        };
        let parsed = crate::fixture::parse_json(&raw).and_then(|root| {
            report.revision.file(&label, &root);
            fixture::parse_root(&root)
        });
        let tests = match parsed {
            Ok(tests) => tests,
            Err(e) => {
                report.files_unparsed = report.files_unparsed.saturating_add(1);
                report.failing = report.failing.saturating_add(1);
                report.failures.push(crate::eest::failure_line(
                    "?",
                    "parse",
                    &head(&e),
                    &label,
                    &e,
                ));
                report.record((FailKind::Parse, head(&e)), &label, &e);
                continue;
            }
        };

        for test in &tests {
            // Filtro por el CAMPO `network`, NUNCA por el path.
            if !in_scope(&test.network) {
                ratchet::bump(&mut report.out_of_scope, &test.network, 1);
                continue;
            }
            let case_label = format!("{label}::{} [{}]", short(&test.name), test.network);
            match driver::run_case_with(test, witness) {
                CaseOutcome::Pass(passed) => {
                    report.passing = report.passing.saturating_add(1);
                    crate::eest::tally(&mut report.per_fork, &test.network, true);
                    if passed.bal_unverified > 0 {
                        ratchet::bump(
                            &mut report.bal_unverified,
                            &test.network,
                            u64::from(passed.bal_unverified),
                        );
                    }
                    for block in passed.rejected {
                        if super::guest_verdict::is_mid_execution(block.reason) {
                            ratchet::bump(&mut report.rejected_mid_execution, &test.network, 1);
                        }
                        let entry = report
                            .rejected
                            .entry((block.expectation, block.reason))
                            .or_default();
                        *entry = entry.saturating_add(1);
                    }
                }
                CaseOutcome::Fail(failure) => {
                    report.failing = report.failing.saturating_add(1);
                    crate::eest::tally(&mut report.per_fork, &test.network, false);
                    let (kind, detail) = failure.signature();
                    match kind {
                        FailKind::AcceptedInvalidBlock => {
                            ratchet::bump(&mut report.accepted_invalid, &test.network, 1);
                        }
                        FailKind::AcceptedInvalidBlockAccessList => ratchet::bump(
                            &mut report.accepted_invalid_access_list,
                            &test.network,
                            1,
                        ),
                        _ => {}
                    }
                    report.failures.push(crate::eest::failure_line(
                        &test.network,
                        kind.as_str(),
                        detail,
                        &case_label,
                        &failure.message,
                    ));
                    report.record((kind, detail.to_owned()), &case_label, &failure.message);
                }
            }
        }
    }

    if let Some(expected) = index_expected_count(&root) {
        let actual = report.in_scope_total();
        if expected == actual {
            eprintln!("[cross-check] índice y corrida coinciden: {expected} casos en scope.");
        } else {
            eprintln!(
                "[AVISO] el índice declara {expected} `blockchain_test` en scope y la corrida vio \
                 {actual}. Diferencia = {}. No es un fallo del gate, pero ES un hallazgo.",
                i64::from(expected) - i64::from(actual)
            );
        }
    }

    Ok(report)
}

pub fn print_report(report: &Report) {
    eprintln!();
    eprintln!("== EEST {PINNED_TAG} — blockchain_test (Paris..Amsterdam) ==");
    eprintln!(
        "archivos: {} ({} no parseables) | casos en scope: {}",
        report.files_seen,
        report.files_unparsed,
        report.in_scope_total()
    );
    eprintln!(
        "PASS {} | FAIL {} | fuera de scope {}",
        report.passing,
        report.failing,
        report.out_of_scope.values().sum::<u64>()
    );
    for (network, count) in &report.out_of_scope {
        eprintln!("  {count:>7}  {network}");
    }
    crate::eest::print_fork_tally(&report.per_fork);
    super::access_list::print_tally();
    let unverified: u64 = report.bal_unverified.values().sum();
    if unverified > 0 {
        eprintln!(
            "[FAIL] bal_unverified: {unverified} bloques aceptados con un `blockAccessListHash` \
             que no es el de la lista construida"
        );
    }

    if !report.rejected.is_empty() {
        let total: u32 = report.rejected.values().copied().sum();
        eprintln!();
        eprintln!("== bloques inválidos rechazados: {total} ==");
        let mut rows: Vec<_> = report.rejected.iter().collect();
        rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        for ((expectation, reason), count) in rows {
            eprintln!("{count:>7}  {expectation}  ⇒  {}", reason.as_str());
        }
        eprintln!(
            "de ellos, juzgados por el RLP crudo porque el header publicado tiene un hueco \
             en el tail: {}",
            driver::GAPPED_HEADERS.load(std::sync::atomic::Ordering::Relaxed)
        );
    }

    if report.clusters.is_empty() {
        return;
    }

    let mut clusters: Vec<_> = report.clusters.iter().collect();
    clusters.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(b.0)));

    eprintln!();
    eprintln!(
        "== causas raíz: {} clusters (top {}) ==",
        clusters.len(),
        TOP_CLUSTERS.min(clusters.len())
    );
    for ((kind, detail), cluster) in clusters.iter().take(TOP_CLUSTERS) {
        eprintln!(
            "{:>7}  {:<18} {}",
            cluster.count,
            kind.as_str(),
            if detail.is_empty() { "—" } else { detail }
        );
        eprintln!("         ej: {}", cluster.example_case);
        eprintln!("         └─ {}", cluster.example_message);
    }
    if clusters.len() > TOP_CLUSTERS {
        let rest: u32 = clusters
            .iter()
            .skip(TOP_CLUSTERS)
            .map(|(_, c)| c.count)
            .sum();
        eprintln!(
            "  … y {} clusters más ({} casos).",
            clusters.len() - TOP_CLUSTERS,
            rest
        );
    }
}

fn baseline_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("eest-blockchain-baseline.json")
}

/// El trinquete del eje `blockchain_test`. Baseline PROPIO: mezclarlo con el de
/// `state_test` dejaría que una mejora de un eje tape una regresión del otro.
/// Fork por fork, por la misma razón (ver [`ratchet`]).
///
/// # Errors
/// El baseline no se puede leer, le falta un campo, o algún conteo difiere.
pub fn check_ratchet(report: &Report) -> Result<(), String> {
    report.revision.check()?;
    check_against(report, &ratchet::read_baseline(&baseline_path())?)
}

fn check_against(report: &Report, baseline: &serde_json::Value) -> Result<(), String> {
    let (passing, failing) = crate::eest::split_tally(&report.per_fork, report.files_unparsed);
    let gap = |field, observed| Measure {
        field,
        kind: Kind::Gap,
        observed,
    };
    let measures = [
        Measure {
            field: "passing_by_fork",
            kind: Kind::Passing,
            observed: &passing,
        },
        gap("failing_by_fork", &failing),
        gap("accepted_invalid_block_by_fork", &report.accepted_invalid),
        gap(
            "accepted_invalid_block_access_list_by_fork",
            &report.accepted_invalid_access_list,
        ),
        gap("bal_unverified_by_fork", &report.bal_unverified),
        crate::eest::out_of_scope(&report.out_of_scope),
    ];
    eprintln!();
    ratchet::print_known(&measures);
    ratchet::check(baseline, &measures)?;
    eprintln!("[baseline] cada fork coincide con su pin.");
    Ok(())
}

fn short(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

fn head(msg: &str) -> String {
    msg.split(':')
        .next()
        .unwrap_or(msg)
        .trim()
        .chars()
        .take(60)
        .collect()
}

/// El scope de este eje y el del runner de `state_test` tienen que coincidir en lo
/// que consideran un fork conocido: si `spec_for_fork` dejara de resolver uno, el
/// filtro de arriba mandaría a ejecutar un caso que el motor no sabe correr.
#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::fixture::spec_for_fork;

    /// El eje compara lo que quedó fuera del scope y el origen de los fixtures.
    #[test]
    fn the_axis_judges_the_networks_out_of_scope_and_the_source_of_the_fixtures() {
        let baseline = match ratchet::read_baseline(&baseline_path()) {
            Ok(value) => value,
            Err(e) => panic!("{e}"),
        };
        crate::eest::tests::assert_out_of_scope_is_judged(|out_of_scope| {
            let report = Report {
                out_of_scope,
                ..Report::default()
            };
            check_against(&report, &baseline)
        });
        let Err(e) = check_ratchet(&Report::default()) else {
            panic!("un reporte sin origen tiene que romper");
        };
        assert!(e.starts_with("los fixtures salieron de {}"), "{e}");
    }

    /// Los forks de mainnet que solo cambian el schedule de blobs: el release no
    /// trae ningún `state_test` de ellos.
    const BLOCKS_ONLY: [&str; 2] = ["BPO1", "BPO2"];

    /// Las redes que mainnet cruzó o va a cruzar se miden. Las hipotéticas del
    /// release (blobs que suben o bajan después de Amsterdam) y los forks que
    /// mainnet no tiene quedan fuera.
    #[test]
    fn the_pure_bpo_networks_are_measured_and_the_hypothetical_ones_are_not() {
        for network in BLOCKS_ONLY {
            assert!(in_scope(network), "{network} es un fork de mainnet");
        }
        for network in [
            "BPO3",
            "BPO4",
            "AmsterdamBPOIncrease",
            "AmsterdamBPODecrease",
            "AmsterdamToBPOIncreaseAtTime15k",
            "AmsterdamToBPODecreaseAtTime15k",
            "London",
        ] {
            assert!(!in_scope(network), "{network} no es una red de mainnet");
        }
    }

    #[test]
    fn every_transition_in_scope_resolves_and_switches_fork() {
        for network in TRANSITIONS_IN_SCOPE {
            let forks = super::super::network::resolve(network)
                .unwrap_or_else(|| panic!("{network} está en scope y no resuelve"));
            let before = forks.spec_at(super::super::network::TRANSITION_TIMESTAMP - 1);
            let after = forks.spec_at(super::super::network::TRANSITION_TIMESTAMP);
            assert!(
                before.is_some() && before < after,
                "{network} no cambia de fork"
            );
        }
    }

    #[test]
    fn every_fork_in_scope_resolves_to_a_spec() {
        for fork in IN_SCOPE {
            assert!(
                spec_for_fork(fork).is_some(),
                "{fork} está en scope y `spec_for_fork` no lo resuelve"
            );
        }
    }

    /// **Los dos ejes miden el mismo conjunto de forks.**
    ///
    /// `every_fork_in_scope_resolves_to_a_spec` no ve esto: si un fork entrara
    /// a un solo eje, los dos `IN_SCOPE` seguirían resolviendo y el test
    /// pasaría — mientras un eje mide un fork que el otro ignora, y el gate
    /// reporta dos números que no hablan del mismo alcance. Es la forma exacta
    /// del `--diff fixtures/diff` que corría 0 casos: verde midiendo menos de
    /// lo que dice.
    ///
    /// Las asimetrías permitidas son dos: `"Merge"`, el alias viejo de Paris, que
    /// el eje `state_test` no necesita porque sus fixtures no lo usan, y
    /// [`BLOCKS_ONLY`].
    #[test]
    fn both_axes_measure_the_same_set_of_forks() {
        const ALIAS_DE_PARIS: &str = "Merge";
        let bloques: BTreeSet<&str> = IN_SCOPE
            .iter()
            .copied()
            .filter(|f| *f != ALIAS_DE_PARIS && !BLOCKS_ONLY.contains(f))
            .collect();
        let estados: BTreeSet<&str> = crate::eest::IN_SCOPE.iter().copied().collect();
        assert_eq!(
            bloques, estados,
            "los dos ejes de EEST no miden el mismo conjunto de forks"
        );
        assert!(
            spec_for_fork(ALIAS_DE_PARIS) == spec_for_fork("Paris"),
            "`Merge` tiene que resolver al mismo `Spec` que `Paris`"
        );
    }
}
