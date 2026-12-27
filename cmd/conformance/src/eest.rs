//! Modo `--eest`: corre el set de `execution-spec-tests` (EEST) pineado.
//!
//! El artefacto NO se vendorea: lo baja y lo verifica por `sha256`
//! `scripts/fetch-eest.sh` (content-addressing).
//!
//! **Este modo NO exige "todo verde"**. Acá el
//! entregable es el **número honesto + el mapa de causas raíz**: sin clustering,
//! 39 025 fallas son 39 025 iteraciones.
//!
//! El exit code implementa el **trinquete**: falla si el harness crashea o si
//! algún conteo de algún fork difiere del baseline versionado. Nunca sale 0 por "no encontré fixtures" (fail-closed).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::fixture::{self, spec_for_fork};
use crate::ratchet::{self, ForkCounts, Kind, Measure};
use crate::revision::Observed;
use crate::runner::{self, CaseOutcome, FailKind};

/// Forks en scope de Repo B (post-Merge).
///
/// `tests@v21.0.3` trae de Frontier a Amsterdam: lo de abajo de Paris se saltea
/// explícitamente. **Osaka** está porque mainnet corre ahí desde el 2025-12-03
/// y medir un fork atrás es afirmar "Type-1-exacto" sobre una red que ya no
/// existe; **Amsterdam** entra apenas hay fixtures oficiales estables, con lo
/// que todavía no pasa medido en el trinquete y no escondido fuera del scope.
///
/// **BPO1 y BPO2 no tienen eje `state_test`:** el release no trae ningún
/// `state_test` de esos forks; sus redes de transición `…AtTime15k` son
/// `blockchain_test` y se miden en ese eje (`blockchain::eest`). Lo que la
/// fracción de BPO cambia dentro de una tx (`BLOBBASEFEE`, la validez de
/// `maxFeePerBlobGas`) lo juzga el set diferencial `blob-schedule`.
pub(crate) const IN_SCOPE: [&str; 6] = [
    "Paris",
    "Shanghai",
    "Cancun",
    "Prague",
    "Osaka",
    "Amsterdam",
];

/// Cuántos clusters se listan en el reporte. El reporte tiene que **caber en
/// una pantalla**: el objetivo es decidir qué atacar, no leer 39 025 líneas.
const TOP_CLUSTERS: usize = 25;

pub(crate) fn cache_root() -> PathBuf {
    std::env::var("EEST_CACHE_DIR").map_or_else(
        |_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.eest-cache"),
        PathBuf::from,
    )
}

/// El tag pineado — debe coincidir con `scripts/fetch-eest.sh`, y lo pinea un
/// test (`pin_tests`). Desde `tests@v20.0.2` el release ya no sale de
/// `ethereum/execution-spec-tests` (archivado) sino de `ethereum/execution-specs`.
pub(crate) const PINNED_TAG: &str = "tests@v21.0.3";
pub(crate) const PINNED_SHA256: &str =
    "46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24";

#[derive(Debug, Default)]
pub struct Cluster {
    pub count: u32,
    /// Un caso representativo, para reproducir el cluster con un comando.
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
    /// De qué revisión de la especificación salieron los fixtures.
    pub revision: Observed,
    pub files_seen: u32,
    /// Archivos que no se pudieron leer/parsear. **No son skips**: cuentan
    /// como falla de categoría `parse`.
    pub files_unparsed: u32,
    pub clusters: BTreeMap<(FailKind, String), Cluster>,
    /// Pasan/fallan por fork del caso.
    pub per_fork: ForkTally,
    /// Txs que el fixture declara inválidas y el motor ejecutó, por fork: la
    /// dirección peligrosa, contada aparte del resto de las fallas.
    pub accepted_invalid: ForkCounts,
    /// Una línea por caso fallido (ver [`write_failures`]).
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

/// Pasan y fallan por fork (o red de transición). El trinquete mira el total;
/// esto deja leer de qué fork sale cada número, que es lo que separa "cambió el
/// corpus de un fork" de "cambió el motor en otro".
pub(crate) type ForkTally = BTreeMap<String, (u32, u32)>;

/// Suma un caso a su fork.
pub(crate) fn tally(per_fork: &mut ForkTally, fork: &str, passed: bool) {
    let entry = per_fork.entry(fork.to_owned()).or_default();
    if passed {
        entry.0 = entry.0.saturating_add(1);
    } else {
        entry.1 = entry.1.saturating_add(1);
    }
}

pub(crate) fn print_fork_tally(per_fork: &ForkTally) {
    if per_fork.is_empty() {
        return;
    }
    eprintln!();
    eprintln!("== por fork: pasan / fallan ==");
    for (fork, (pass, fail)) in per_fork {
        eprintln!("{fork:<36} {pass:>7} / {fail:>6}");
    }
}

/// Cuánto del mensaje de una falla entra al volcado: lo justo para separar
/// causas dentro de un mismo cluster sin volverlo ilegible.
const FAILURE_MESSAGE_CHARS: usize = 200;

/// La línea de un caso fallido en el volcado: `fork`, categoría, detalle, caso
/// y el comienzo del mensaje, separados por tabs. Los tabs y saltos de línea se
/// aplanan para que cada caso sea exactamente una línea.
pub(crate) fn failure_line(
    fork: &str,
    kind: &str,
    detail: &str,
    case: &str,
    message: &str,
) -> String {
    let flat = |s: &str| s.replace(['\t', '\n', '\r'], " ");
    let message: String = message.chars().take(FAILURE_MESSAGE_CHARS).collect();
    format!(
        "{}\t{}\t{}\t{}\t{}",
        flat(fork),
        flat(kind),
        flat(detail),
        flat(case),
        flat(&message)
    )
}

/// Si `EEST_FAILURES_OUT` nombra un archivo, escribe ahí una línea por caso
/// fallido, en el orden de la corrida (determinista). Es el volcado contra el
/// que se verifica una regresión con `diff`: el neto puede esconder una
/// regresión compensada por una mejora.
///
/// # Errors
/// Si la variable está definida y el archivo no se puede escribir: pedir el
/// volcado y no obtenerlo no es un éxito.
pub(crate) fn write_failures(lines: &[String]) -> Result<(), String> {
    let Ok(path) = std::env::var("EEST_FAILURES_OUT") else {
        return Ok(());
    };
    let mut body = lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }
    std::fs::write(&path, body).map_err(|e| format!("no pude escribir el volcado {path}: {e}"))?;
    eprintln!("[volcado] {} casos fallidos → {path}", lines.len());
    Ok(())
}

/// Recorre `dir` juntando los `.json` (recursivo, orden determinista).
pub(crate) fn collect_json(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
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

/// Cuenta, desde `.meta/index.json`, los `state_test` en scope — el
/// **cross-check independiente** del número que produce la corrida. Que dos
/// fuentes distintas den el mismo total es evidencia; que difieran es un
/// hallazgo (no confiar en una sola señal).
pub(crate) fn index_expected_count(root: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(root.join("fixtures/.meta/index.json")).ok()?;
    let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let cases = value.get("test_cases")?.as_array()?;
    let count = cases
        .iter()
        .filter(|c| {
            c.get("format").and_then(serde_json::Value::as_str) == Some("state_test")
                && c.get("fork")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|f| IN_SCOPE.contains(&f))
        })
        .count();
    u32::try_from(count).ok()
}

/// Corre el set completo. `Err` = el harness no pudo correr (fail-closed).
pub fn run() -> Result<Report, String> {
    let root = cache_root().join(PINNED_TAG);
    let state_tests = root.join("fixtures/state_tests");
    if !state_tests.is_dir() {
        return Err(format!(
            "no encuentro {} — corré `bash scripts/fetch-eest.sh` primero",
            state_tests.display()
        ));
    }

    let mut files = Vec::new();
    collect_json(&state_tests, &mut files).map_err(|e| format!("recorriendo fixtures: {e}"))?;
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
                report
                    .failures
                    .push(failure_line("?", "parse", "io", &label, &e.to_string()));
                report.record(
                    (FailKind::Parse, "io".to_owned()),
                    &label,
                    &format!("no se pudo leer: {e}"),
                );
                continue;
            }
        };
        let parsed = fixture::parse_json(&raw).and_then(|root| {
            report.revision.file(&label, &root);
            fixture::parse_root(&root)
        });
        let tests = match parsed {
            Ok(tests) => tests,
            Err(e) => {
                report.files_unparsed = report.files_unparsed.saturating_add(1);
                report.failing = report.failing.saturating_add(1);
                report
                    .failures
                    .push(failure_line("?", "parse", &head(&e), &label, &e));
                report.record((FailKind::Parse, head(&e)), &label, &e);
                continue;
            }
        };

        for test in &tests {
            for case in &test.posts {
                // Filtro por el CAMPO fork del caso, NUNCA por el path: un
                // test bajo `tests/osaka/` puede estar parametrizado a
                // Cancun/Prague.
                if spec_for_fork(&case.fork).is_none() {
                    ratchet::bump(&mut report.out_of_scope, &case.fork, 1);
                    continue;
                }
                let case_label = format!("{label}::{} [{}]", short(&test.name), case.fork);
                match runner::run_case(test, case) {
                    CaseOutcome::Pass => {
                        report.passing = report.passing.saturating_add(1);
                        tally(&mut report.per_fork, &case.fork, true);
                    }
                    CaseOutcome::SkippedFork(_) => {
                        ratchet::bump(&mut report.out_of_scope, &case.fork, 1);
                    }
                    CaseOutcome::Fail(failure) => {
                        report.failing = report.failing.saturating_add(1);
                        tally(&mut report.per_fork, &case.fork, false);
                        let (kind, detail) = failure.signature();
                        if kind == FailKind::AcceptedInvalidTx {
                            ratchet::bump(&mut report.accepted_invalid, &case.fork, 1);
                        }
                        report.failures.push(failure_line(
                            &case.fork,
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
    }

    // Cross-check independiente contra el índice del release.
    if let Some(expected) = index_expected_count(&root) {
        let actual = report.in_scope_total();
        if expected != actual {
            eprintln!(
                "[AVISO] el índice declara {expected} `state_test` en scope y la corrida vio \
                 {actual}. Diferencia = {}. No es un fallo del gate, pero ES un hallazgo: \
                 investigar antes de confiar en el número.",
                i64::from(expected) - i64::from(actual)
            );
        } else {
            eprintln!("[cross-check] índice y corrida coinciden: {expected} casos en scope.");
        }
    }

    Ok(report)
}

pub fn print_report(report: &Report) {
    eprintln!();
    eprintln!("== EEST {PINNED_TAG} (sha256 {}…) ==", &PINNED_SHA256[..16]);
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
    print_fork_tally(&report.per_fork);

    if report.clusters.is_empty() {
        return;
    }

    // Orden determinista: por conteo desc, después por firma.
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
            "{:>7}  {:<16} {}",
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
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("eest-baseline.json")
}

/// Un caso que ni siquiera se pudo leer no tiene fork: se cuenta bajo esta
/// clave, que ningún baseline puede pinear.
const UNPARSED: &str = "archivos no parseables";

/// Los que pasan y los que fallan, por fork, en la forma del trinquete. Los
/// archivos no parseables son una falla sin fork.
pub(crate) fn split_tally(per_fork: &ForkTally, unparsed: u32) -> (ForkCounts, ForkCounts) {
    let (mut passing, mut failing) = (ForkCounts::new(), ForkCounts::new());
    for (fork, (pass, fail)) in per_fork {
        passing.insert(fork.clone(), u64::from(*pass));
        if *fail > 0 {
            failing.insert(fork.clone(), u64::from(*fail));
        }
    }
    if unparsed > 0 {
        failing.insert(UNPARSED.to_owned(), u64::from(unparsed));
    }
    (passing, failing)
}

/// El trinquete del eje, fork por fork (ver [`ratchet`]).
///
/// # Errors
/// El baseline no se puede leer, le falta un campo, o algún conteo difiere.
pub fn check_ratchet(report: &Report) -> Result<(), String> {
    report.revision.check_commit()?;
    check_against(report, &ratchet::read_baseline(&baseline_path())?)
}

/// Las redes que el eje no mide, en la forma del trinquete.
pub(crate) fn out_of_scope(observed: &ForkCounts) -> Measure<'_> {
    Measure {
        field: "out_of_scope_by_fork",
        kind: Kind::OutOfScope,
        observed,
    }
}

fn check_against(report: &Report, baseline: &serde_json::Value) -> Result<(), String> {
    let (passing, failing) = split_tally(&report.per_fork, report.files_unparsed);
    let measures = [
        Measure {
            field: "passing_by_fork",
            kind: Kind::Passing,
            observed: &passing,
        },
        Measure {
            field: "failing_by_fork",
            kind: Kind::Gap,
            observed: &failing,
        },
        Measure {
            field: "accepted_invalid_tx_by_fork",
            kind: Kind::Gap,
            observed: &report.accepted_invalid,
        },
        out_of_scope(&report.out_of_scope),
    ];
    eprintln!();
    ratchet::print_known(&measures);
    ratchet::check(baseline, &measures)?;
    eprintln!("[baseline] cada fork coincide con su pin.");
    Ok(())
}

pub(crate) fn short(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

pub(crate) fn head(msg: &str) -> String {
    msg.split(':')
        .next()
        .unwrap_or(msg)
        .trim()
        .chars()
        .take(60)
        .collect()
}

/// El release se pinea en **cinco** lugares: el script que lo baja y cuatro
/// constantes de Rust. Cuatro de ellos son inertes —nadie verifica nada con
/// ellos, solo arman un path— así que un pin desactualizado no rompe nada:
/// simplemente hace que un eje mida un corpus y el otro mida otro, o que el
/// harness busque un directorio que el script nunca creó. Estos tests hacen
/// del acuerdo una propiedad chequeada y no una convención recordada.
#[cfg(test)]
mod pin_tests {
    use super::PINNED_SHA256;
    use super::PINNED_TAG;

    /// Extrae `NOMBRE="valor"` de un script de shell, exigiendo la asignación
    /// al principio de la línea (así `TAG_URL=` no se confunde con `TAG=`).
    fn shell_var(script: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}=\"");
        script.lines().find_map(|line| {
            let rest = line.strip_prefix(&prefix)?;
            rest.strip_suffix('"').map(str::to_owned)
        })
    }

    fn fetch_script() -> String {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/fetch-eest.sh");
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("no pude leer {}: {e}", path.display()))
    }

    #[test]
    fn the_script_and_the_code_pin_the_same_release() {
        let script = fetch_script();
        assert_eq!(
            shell_var(&script, "TAG").as_deref(),
            Some(PINNED_TAG),
            "`TAG` de scripts/fetch-eest.sh y `PINNED_TAG` de eest.rs discrepan"
        );
        assert_eq!(
            shell_var(&script, "SHA256").as_deref(),
            Some(PINNED_SHA256),
            "`SHA256` de scripts/fetch-eest.sh y `PINNED_SHA256` de eest.rs discrepan"
        );
    }

    /// El `@` del tag no es representable tal cual en una URL de GitHub: va
    /// percent-encodeado. Que las dos formas nombren el mismo tag es lo que
    /// impide bajar un release y buscarlo en el directorio de otro.
    #[test]
    fn the_url_form_of_the_tag_is_the_percent_encoded_tag() {
        let script = fetch_script();
        let tag_url = shell_var(&script, "TAG_URL").unwrap_or_default();
        assert_eq!(
            tag_url.replace("%40", "@"),
            PINNED_TAG,
            "`TAG_URL` no es `TAG` percent-encodeado"
        );
    }

    /// Los **baselines** declaran contra qué release se midieron, y ese campo
    /// no puede quedar viejo.
    ///
    /// Un trinquete es un número contra un corpus: `39 025 pasando` no quiere
    /// decir nada sin decir *de cuántos y de cuáles*. Si el `tag` del baseline
    /// se queda en el release anterior mientras el código consume otro, el piso
    /// se sigue comparando —sale verde— pero está midiendo un corpus que ya no
    /// existe. Sin este test, rebajar un baseline a mano es un acto sin
    /// testigos.
    #[test]
    fn every_baseline_declares_the_release_it_was_measured_against() {
        for file in [
            "eest-baseline.json",
            "eest-blockchain-baseline.json",
            "witness-eest-baseline.json",
        ] {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(file);
            let raw = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("no pude leer {}: {e}", path.display()));
            let value: serde_json::Value = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("{file} no es JSON válido: {e}"));
            let field = |k: &str| {
                value
                    .get(k)
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            };
            assert_eq!(
                field("tag").as_deref(),
                Some(PINNED_TAG),
                "{file} declara otro `tag` que el release pineado"
            );
            assert_eq!(
                field("sha256").as_deref(),
                Some(PINNED_SHA256),
                "{file} declara otro `sha256` que el release pineado"
            );
            assert!(
                field("_comment").is_some_and(|c| !c.trim().is_empty()),
                "{file} sin `_comment`: un piso sin motivo escrito no se puede auditar"
            );
        }
    }

    /// Los otros tres pines de Rust apuntan al mismo release.
    #[test]
    fn every_rust_pin_names_the_same_release() {
        assert_eq!(
            crate::blockchain::eest::PINNED_TAG,
            PINNED_TAG,
            "el eje `blockchain_test` pinea otro release que el eje `state_test`"
        );
        assert_eq!(
            crate::fuzz::seeds::PINNED_TAG,
            PINNED_TAG,
            "el corpus semilla del fuzzer pinea otro release que el gate"
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Contra su baseline commiteado, un eje que midió una red de más fuera del
    /// scope lo dice con su nombre.
    #[track_caller]
    pub(crate) fn assert_out_of_scope_is_judged(judge: impl Fn(ForkCounts) -> Result<(), String>) {
        let Err(e) = judge(ForkCounts::from([("Nueva".to_owned(), 3)])) else {
            panic!("una red nueva tiene que romper el eje");
        };
        let difference = "Nueva: `out_of_scope_by_fork` medido 3, baseline 0";
        assert!(e.contains(difference), "{e}");
    }

    /// El eje compara lo que quedó fuera del scope y el origen de los fixtures.
    #[test]
    fn the_axis_judges_the_networks_out_of_scope_and_the_source_of_the_fixtures() {
        let baseline = match ratchet::read_baseline(&baseline_path()) {
            Ok(value) => value,
            Err(e) => panic!("{e}"),
        };
        assert_out_of_scope_is_judged(|out_of_scope| {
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
}

#[cfg(test)]
mod dump_tests {
    use super::{FAILURE_MESSAGE_CHARS, ForkTally, failure_line, tally};

    /// Un caso fallido es UNA línea de cinco columnas, aunque el mensaje
    /// traiga tabs o saltos de línea: si no, un `diff` de volcados compararía
    /// fragmentos de casos.
    #[test]
    fn a_failure_is_one_line_of_five_columns() {
        let line = failure_line("Osaka", "state_root", "suc\tcess", "a\nb", "x\ty\nz\r");
        assert!(!line.contains('\n') && !line.contains('\r'), "{line:?}");
        assert_eq!(line.split('\t').count(), 5, "{line:?}");
    }

    #[test]
    fn the_message_is_truncated_and_the_rest_is_kept() {
        let long = "m".repeat(FAILURE_MESSAGE_CHARS.saturating_mul(2));
        let line = failure_line("Paris", "parse", "io", "caso", &long);
        let message = line.rsplit('\t').next().unwrap_or_default();
        assert_eq!(message.chars().count(), FAILURE_MESSAGE_CHARS);
        assert!(line.starts_with("Paris\tparse\tio\tcaso\t"), "{line:?}");
    }

    #[test]
    fn the_tally_counts_each_fork_apart() {
        let mut per_fork = ForkTally::new();
        tally(&mut per_fork, "Osaka", true);
        tally(&mut per_fork, "Osaka", false);
        tally(&mut per_fork, "Osaka", true);
        tally(&mut per_fork, "Paris", false);
        assert_eq!(per_fork.get("Osaka"), Some(&(2, 1)));
        assert_eq!(per_fork.get("Paris"), Some(&(0, 1)));
        assert_eq!(per_fork.len(), 2);
    }
}

#[cfg(test)]
mod scope_tests {
    use super::IN_SCOPE;
    use crate::fixture::spec_for_fork;
    use repo_b_evm::Spec;

    /// **El scope llega hasta el último fork con nombre del motor.** Un fork
    /// que existe en `Spec` y en el corpus pero no en `IN_SCOPE` es un fork que
    /// el gate deja de medir sin que nada se queje: el cross-check contra el
    /// índice usa la MISMA constante y no lo ve. Y el scope va en orden de
    /// activación, sin repetidos, para que cada fork resuelva a uno distinto.
    #[test]
    fn the_scope_runs_in_order_up_to_the_newest_named_fork() {
        let specs: Vec<Option<Spec>> = IN_SCOPE.iter().map(|f| spec_for_fork(f)).collect();
        assert!(
            specs.iter().all(Option::is_some),
            "un fork en scope no resuelve: {IN_SCOPE:?}"
        );
        assert!(
            specs.windows(2).all(|w| w[0] < w[1]),
            "el scope no va en orden de activación o repite un fork: {IN_SCOPE:?}"
        );
        assert_eq!(IN_SCOPE.first().copied(), Some("Paris"));
        assert_eq!(
            specs.last().copied().flatten(),
            Some(Spec::Amsterdam),
            "el fork más nuevo del motor no está en scope: {IN_SCOPE:?}"
        );
    }

    /// La revisión de Amsterdam es la del release que corren los dos ejes. Esto fija
    /// el tag; el commit lo contrastan los dos ejes contra los fixtures, y los EIPs
    /// `--eest-blockchain`: acá los fixtures no están (ver [`crate::revision`]).
    #[test]
    fn the_amsterdam_revision_names_the_pinned_release() {
        let tag = repo_b_common::spec::AMSTERDAM_REVISION.tag;
        assert_eq!(tag, super::PINNED_TAG);
        assert_eq!(tag, crate::blockchain::eest::PINNED_TAG);
    }
}
