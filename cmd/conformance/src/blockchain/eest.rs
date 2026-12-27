//! Modo `--eest-blockchain`: el gemelo del `--eest` de `state_test`, para el
//! otro eje del gate de Fase 2.
//!
//! Mismo contrato que su gemelo: **no exige "todo verde"** (eso es el gate de
//! FASE), el entregable es el número honesto más el mapa de causas raíz, y el
//! exit code implementa el **trinquete** contra un baseline propio. Sin
//! clustering desde la primera corrida, 42 017 fallas son 42 017 iteraciones.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::driver::{self, CaseOutcome, FailKind};
use super::fixture;

/// El scope acumulado del eje: Paris+Shanghai, después Cancun, después Prague
/// (EIP-2935 + EIP-7685), Osaka y ahora **Amsterdam**, desde el primer release
/// estable que trae sus fixtures.
///
/// `"Merge"` es el alias viejo de Paris y no un fork más: lo resuelve
/// `spec_for_fork` al mismo `Spec`. Por eso el test que compara los dos
/// `IN_SCOPE` lo descuenta en vez de exigirlo del otro lado.
const IN_SCOPE: [&str; 7] = [
    "Paris",
    "Merge",
    "Shanghai",
    "Cancun",
    "Prague",
    "Osaka",
    "Amsterdam",
];

/// Las redes de transición en scope: cambian de fork en el primer bloque con
/// `timestamp >= 15 000` (`network::resolve`). Solo existen como
/// `blockchain_test`, así que el eje `state_test` no tiene contraparte y el test
/// que compara los dos `IN_SCOPE` no las mira.
///
/// Son todas las que cruza una cadena real de mainnet desde el Merge, incluida la
/// que viene: cada una
/// juzga lo que solo existe en el bloque de activación (los campos del header
/// que aparecen, el `excessBlobGas` que arranca, un predeploy que todavía no se
/// desplegó). Fuera, con la razón: `BPO2ToBPO3` y `BPO3ToBPO4` exigen forks que
/// mainnet no tiene.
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
    /// Casos con `network` fuera del scope de este sub-slice.
    pub out_of_scope: u32,
    pub files_seen: u32,
    pub files_unparsed: u32,
    pub clusters: BTreeMap<(FailKind, String), Cluster>,
    /// Cuántos bloques inválidos se rechazaron, por clase declarada del
    /// fixture y por la razón real del rechazo. El gate **no** exige que
    /// calcen: atar el string de EEST a un error interno sería acoplamiento a
    /// la nomenclatura del generador, no consenso. Se registra porque es lo
    /// único capaz de delatar un rechazo producido por la razón equivocada.
    pub rejected: BTreeMap<(String, FailKind), u32>,
    /// Bloques aceptados, en casos que pasan, cuyo `blockAccessListHash` no
    /// verificó nadie (EIP-7928).
    pub bal_unverified: u32,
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
/// distintas coincidan es evidencia; que difieran es un hallazgo (en 2.9a esa
/// misma comparación destapó 6 622 casos invisibles).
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
        let tests = match fixture::parse_file(&raw) {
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
                report.out_of_scope = report.out_of_scope.saturating_add(1);
                continue;
            }
            let case_label = format!("{label}::{} [{}]", short(&test.name), test.network);
            match driver::run_case_with(test, witness) {
                CaseOutcome::Pass(passed) => {
                    report.passing = report.passing.saturating_add(1);
                    crate::eest::tally(&mut report.per_fork, &test.network, true);
                    report.bal_unverified =
                        report.bal_unverified.saturating_add(passed.bal_unverified);
                    for block in passed.rejected {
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
    eprintln!("== EEST {PINNED_TAG} — blockchain_test (Paris..Prague, 2.9c-4) ==");
    eprintln!(
        "archivos: {} ({} no parseables) | casos en scope: {}",
        report.files_seen,
        report.files_unparsed,
        report.in_scope_total()
    );
    eprintln!(
        "PASS {} | FAIL {} | fuera del scope de 2.9c-4 {}",
        report.passing, report.failing, report.out_of_scope
    );
    crate::eest::print_fork_tally(&report.per_fork);
    if report.bal_unverified > 0 {
        eprintln!(
            "[KNOWN] bal_unverified: {} bloques aceptados sin verificar su `blockAccessListHash` \
             (EIP-7928): el motor no computa la lista de accesos, y el guest los rechaza",
            report.bal_unverified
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
pub fn check_ratchet(report: &Report) -> Result<(), String> {
    let path = baseline_path();
    let current = report.passing;

    let baseline = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok());
    let count = |field: &str| {
        baseline
            .as_ref()
            .and_then(|v| v.get(field))
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
    };

    let Some(previous) = count("passing") else {
        let body = serde_json::json!({
            "_comment": "Trinquete del eje blockchain_test (scope 2.9c-4: Paris..Prague). \
                         Subirlo es un acto EXPLÍCITO y commiteado.",
            "tag": PINNED_TAG,
            "scope": "Paris..Prague",
            "in_scope": report.in_scope_total(),
            "passing": current,
            "bal_unverified": report.bal_unverified,
        });
        let rendered = format!(
            "{}\n",
            serde_json::to_string_pretty(&body).unwrap_or_default()
        );
        std::fs::write(&path, rendered)
            .map_err(|e| format!("no pude escribir el baseline {}: {e}", path.display()))?;
        eprintln!();
        eprintln!(
            "[baseline] establecido en {current} casos pasando → {}",
            path.display()
        );
        eprintln!("[baseline] COMMITEALO: a partir de acá, retroceder rompe el gate.");
        return Ok(());
    };

    eprintln!();
    if current < previous {
        return Err(format!(
            "REGRESIÓN: {current} casos pasando, el baseline es {previous} (−{}). \
             El trinquete no permite retroceder.",
            previous - current
        ));
    }
    if current > previous {
        eprintln!(
            "[baseline] {current} pasando vs baseline {previous} (+{}). \
             Subí el baseline en un commit explícito.",
            current - previous
        );
    } else {
        eprintln!("[baseline] {current} pasando, sin cambio.");
        check_bal_unverified(count("bal_unverified"), report.bal_unverified)?;
    }
    Ok(())
}

/// Con los mismos casos pasando, los bloques aceptados sin verificar su
/// `blockAccessListHash` son un número fijo: si se mueve, el hueco cambió de
/// tamaño sin que el trinquete lo viera. Un baseline sin el campo no lo mide.
///
/// # Errors
/// Si el baseline trae el número y la corrida da otro.
fn check_bal_unverified(previous: Option<u32>, current: u32) -> Result<(), String> {
    match previous {
        Some(previous) if previous != current => Err(format!(
            "bal_unverified: {current} bloques aceptados sin verificar su lista de accesos, el \
             baseline declara {previous} con los mismos casos pasando."
        )),
        _ => Ok(()),
    }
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

/// El scope de este sub-slice y el del runner de `state_test` tienen que
/// coincidir en lo que consideran un fork conocido: si `spec_for_fork` dejara
/// de resolver uno de los tres, el filtro de arriba mandaría a ejecutar un caso
/// que el motor no sabe correr.
#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::fixture::spec_for_fork;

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
    /// La única asimetría permitida es `"Merge"`, el alias viejo de Paris, que
    /// el eje `state_test` no necesita porque sus fixtures no lo usan.
    #[test]
    fn both_axes_measure_the_same_set_of_forks() {
        const ALIAS_DE_PARIS: &str = "Merge";
        let bloques: BTreeSet<&str> = IN_SCOPE
            .iter()
            .copied()
            .filter(|f| *f != ALIAS_DE_PARIS)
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

    /// El hueco de la lista de accesos no cambia de tamaño en silencio, ni para
    /// arriba ni para abajo.
    #[test]
    fn the_unverified_access_list_count_is_pinned() {
        assert!(check_bal_unverified(Some(7), 7).is_ok());
        assert!(check_bal_unverified(Some(7), 8).is_err());
        assert!(check_bal_unverified(Some(7), 6).is_err());
        assert!(check_bal_unverified(None, 7).is_ok());
    }
}
