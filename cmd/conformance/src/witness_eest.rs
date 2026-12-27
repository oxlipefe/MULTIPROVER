//! Modo `--witness-eest`: el eje `state_test` de EEST **por el witness**.
//!
//! No hay que construir un corpus para juzgar el camino stateless: hay que
//! **re-apuntar** el que ya está en verde. Cada uno de los 39 025 casos se graba, se le arma el witness
//! de lo que tocó, y se vuelve a ejecutar **solo desde él**, verificando cada
//! lectura contra el pre-state root.
//!
//! Tres diferencias con `--witness` (el mismo camino sobre el subset
//! vendoreado), y las tres son consecuencia de la escala:
//!
//! 1. **El residuo es un mapa, no una lista.** Un `eprintln` por falla
//!    funciona con 327 casos hechos a mano; con 39 025 serían 39 025 líneas
//!    que nadie lee. Acá se clusteriza por firma.
//! 2. **Los diferidos se declaran por CONTEO trinquetado**, no por nombre.
//!    Siguen siendo un resultado de primera clase, pero una lista de nombres
//!    no escala. El trinquete es **bidireccional**: que el
//!    conteo suba rompe el gate igual que si bajara el de ejecutados, porque
//!    una deuda que puede crecer sin que nadie la firme no está declarada.
//! 3. **El peso se mide con su distribución, no con un promedio.** Un promedio
//!    no ve la cola, y la cola es lo que paga quien prueba.
//!
//! El camino en sí NO se reimplementa: es `record::witness_outcome`, el mismo
//! que corre el gate del subset. Dos implementaciones del mismo camino pueden
//! discrepar, y entonces ninguna de las dos prueba nada.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::eest::{
    PINNED_SHA256, PINNED_TAG, cache_root, collect_json, head, index_expected_count, short,
};
use crate::fixture::{self, spec_for_fork};
use crate::ratchet::{self, ForkCounts, Kind, Measure};
use crate::record::{GuestJudgement, WitnessOutcome, WitnessRun, witness_outcome};

/// Cuántos clusters se listan. El reporte tiene que **caber en una pantalla**.
const TOP_CLUSTERS: usize = 25;

/// Las categorías de falla del camino de witness. Separadas porque responden
/// preguntas distintas: la primera dice que el grabador no es transparente (y
/// entonces nada de lo que siga mide el camino real), la segunda que el log ya
/// era insuficiente (bug del grabador) y la tercera que el log alcanzaba y el
/// witness no (bug del witness).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FailKind {
    NotTransparent,
    LogInsufficient,
    WitnessMismatch,
    /// El caso ejecutó desde el witness, pero el post-state root recomputado
    /// solo desde él no coincide. Categoría propia: sin ella, la regla nueva
    /// queda tapada por las viejas.
    PostRoot,
    /// El input del guest no sobrevivió el viaje por bytes.
    Codec,
    /// **El sender derivado de la firma no es el que el fixture declara.**
    /// Categoría propia y con dientes: `Codec` y `PostRoot` se clusterizan sin
    /// sumar a `failing` (son deuda tolerada), y bajo esa clave una divergencia
    /// de sender saldría en el reporte con el eje en verde.
    Sender,
    /// El guest en `Mode::StateTest` publicó otro root que el fixture, o otro
    /// veredicto. Con dientes.
    GuestStateTest,
    /// Un caso sin envelope que darle al guest en `Mode::StateTest`. No suma
    /// a `failing`; lo acota el techo de `GUEST_UNJUDGED_MAX`.
    GuestUnjudged,
    Parse,
}

impl FailKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotTransparent => "no-transparente",
            Self::LogInsufficient => "log-insuficiente",
            Self::WitnessMismatch => "witness-mismatch",
            Self::PostRoot => "post-root",
            Self::Codec => "codec",
            Self::Sender => "sender",
            Self::GuestStateTest => "guest-state-test",
            Self::GuestUnjudged => "guest-sin-input",
            Self::Parse => "parse",
        }
    }
}

#[derive(Debug, Default)]
pub struct Cluster {
    pub count: u32,
    pub example_case: String,
    pub example_message: String,
}

#[derive(Debug, Default)]
pub struct Report {
    /// Casos que ejecutaron **solo desde el witness** reproduciendo el
    /// veredicto.
    pub executed: u32,
    /// De esos, los que además **corrieron la tx**. Un caso cuya tx se rechaza
    /// antes de tocar estado pasa trivialmente, y contarlo junto a los otros
    /// inflaría el número sin evidencia detrás.
    pub executed_tx: u32,
    /// De los ejecutados, en cuántos el post-root recomputado desde el witness
    /// coincidió.
    pub root_ok: u32,
    /// Casos cuyo input pasó por bytes y produjo lo mismo.
    pub codec_ok: u32,
    /// El guest en `Mode::StateTest` publicó el `stateRoot` del fixture.
    pub guest_ok: u32,
    /// El guest (o el decode del `txbytes`) rechazó la tx por la razón que el
    /// fixture espera.
    pub guest_rejected: u32,
    /// Casos sin envelope que darle al guest. Tienen techo.
    pub guest_unjudged: u32,
    /// Casos que pidieron una pieza que el witness todavía no lleva. Deuda con
    /// razón y conteo, no casos restados del denominador.
    pub deferred: u32,
    /// Las mismas tres poblaciones, por fork del caso. Son lo que mira el
    /// trinquete: en el total, un fork que gana casos taparía a otro que los pierde.
    pub executed_by_fork: ForkCounts,
    pub root_ok_by_fork: ForkCounts,
    pub deferred_by_fork: ForkCounts,
    /// Fallas del guest en `Mode::StateTest` contra el fixture, por fork. No
    /// suman a `failing`: las juzga `compare_guest_failures` contra el pin del
    /// baseline, que para un fork sin entrada es cero.
    pub guest_failing_by_fork: GuestFailsByFork,
    pub failing: u32,
    /// De `failing`, los casos que además están en `executed` (hoy: el sender
    /// no sale de la firma). Cuentan para el exit code, no dos veces en el total.
    pub failing_executed: u32,
    pub out_of_scope: u32,
    pub files_seen: u32,
    pub files_unparsed: u32,
    pub clusters: BTreeMap<(FailKind, String), Cluster>,
    /// Bytes de witness por caso ejecutado. Se guardan **todos** porque la
    /// distribución es el entregable: un promedio no ve la cola.
    pub weights: Vec<u64>,
    pub nodes_total: u64,
    /// El caso más pesado, con nombre. Sin nombre, un p99 no se puede ir a ver.
    pub heaviest: (u64, String),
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

    /// Un caso que ejecutó desde el witness: clusteriza lo que salió mal y lo
    /// suma a sus poblaciones.
    fn record_executed(&mut self, run: &WitnessRun, case_label: &str, fork: &str) {
        if let Err(e) = &run.root {
            self.record((FailKind::PostRoot, head(e)), case_label, e);
        }
        if let Err(e) = &run.codec {
            self.record((FailKind::Codec, head(e)), case_label, e);
        }
        // **Con dientes, a diferencia de `codec` y `root`**: que el sender no
        // salga de la firma no es deuda tolerada, es la afirmación que la
        // prueba sostiene.
        if let Err(e) = &run.sender {
            self.failing = self.failing.saturating_add(1);
            self.failing_executed = self.failing_executed.saturating_add(1);
            self.record((FailKind::Sender, head(e)), case_label, e);
        }
        match &run.guest {
            Err(e) => {
                let entry = self
                    .guest_failing_by_fork
                    .entry(fork.to_owned())
                    .or_default();
                *entry = entry.saturating_add(1);
                self.record((FailKind::GuestStateTest, head(e)), case_label, e);
            }
            // Sin dientes caso a caso, pero con techo en el trinquete y con
            // su razón en el reporte.
            Ok(GuestJudgement::Unjudged(e)) => {
                self.record((FailKind::GuestUnjudged, head(e)), case_label, e);
            }
            Ok(_) => {}
        }
        self.tally(run, case_label, fork);
    }

    fn record_deferred(&mut self, fork: &str) {
        self.deferred = self.deferred.saturating_add(1);
        ratchet::bump(&mut self.deferred_by_fork, fork, 1);
    }

    fn tally(&mut self, run: &WitnessRun, case_label: &str, fork: &str) {
        self.executed = self.executed.saturating_add(1);
        ratchet::bump(&mut self.executed_by_fork, fork, 1);
        if run.executed_tx {
            self.executed_tx = self.executed_tx.saturating_add(1);
        }
        if run.root.is_ok() {
            self.root_ok = self.root_ok.saturating_add(1);
            ratchet::bump(&mut self.root_ok_by_fork, fork, 1);
        }
        if run.codec.is_ok() {
            self.codec_ok = self.codec_ok.saturating_add(1);
        }
        match &run.guest {
            Ok(GuestJudgement::Matched) => self.guest_ok = self.guest_ok.saturating_add(1),
            Ok(GuestJudgement::Rejected) => {
                self.guest_rejected = self.guest_rejected.saturating_add(1);
            }
            Ok(GuestJudgement::Unjudged(_)) => {
                self.guest_unjudged = self.guest_unjudged.saturating_add(1);
            }
            Err(_) => {}
        }
        self.weights.push(run.bytes);
        self.nodes_total = self.nodes_total.saturating_add(run.nodes);
        if run.bytes > self.heaviest.0 {
            self.heaviest = (run.bytes, case_label.to_owned());
        }
    }

    /// El denominador: todo caso en scope cae en exactamente una de las tres.
    pub fn in_scope_total(&self) -> u32 {
        self.executed
            .saturating_add(self.deferred)
            .saturating_add(self.failing.saturating_sub(self.failing_executed))
    }
}

/// Corre el eje entero. `Err` = el harness no pudo correr (fail-closed).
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
                report.record((FailKind::Parse, head(&e)), &label, &e);
                continue;
            }
        };

        for test in &tests {
            for case in &test.posts {
                // Filtro por el CAMPO fork, NUNCA por el path: un test bajo
                // `tests/osaka/` puede estar parametrizado a Cancun/Prague.
                if spec_for_fork(&case.fork).is_none() {
                    report.out_of_scope = report.out_of_scope.saturating_add(1);
                    continue;
                }
                let case_label = format!("{label}::{} [{}]", short(&test.name), case.fork);
                match witness_outcome(test, case) {
                    // Un caso que ejecuta desde el witness pero no puede
                    // cerrar el root NO es una falla: es la deuda declarada del
                    // post-root, con su conteo trinquetado. Se clusteriza para
                    // que se vea la causa, y no suma a `failing`.
                    WitnessOutcome::Executed(run) => {
                        report.record_executed(&run, &case_label, &case.fork);
                    }
                    WitnessOutcome::NeedsBlockHash => {
                        report.record_deferred(&case.fork);
                    }
                    // Un caso en scope que el camino declara fuera de scope no
                    // se saltea en silencio: es una falla con cluster propio.
                    // Saltearlo sería mover el denominador sin que nadie lo vea.
                    WitnessOutcome::OutOfScope(e) => {
                        report.failing = report.failing.saturating_add(1);
                        report.record((FailKind::Parse, head(&e)), &case_label, &e);
                    }
                    WitnessOutcome::NotTransparent { base, wrapped } => {
                        report.failing = report.failing.saturating_add(1);
                        let msg = format!("sin envolver: {base} | envuelto: {wrapped}");
                        report.record(
                            (FailKind::NotTransparent, head(&wrapped)),
                            &case_label,
                            &msg,
                        );
                    }
                    WitnessOutcome::Mismatch {
                        base,
                        witness,
                        log_sufficient,
                    } => {
                        report.failing = report.failing.saturating_add(1);
                        let kind = if log_sufficient {
                            FailKind::WitnessMismatch
                        } else {
                            FailKind::LogInsufficient
                        };
                        let msg = format!("completo: {base} | witness: {witness}");
                        report.record((kind, head(&witness)), &case_label, &msg);
                    }
                }
            }
        }
    }

    // Cross-check independiente contra el índice del release: que dos fuentes
    // distintas den el mismo total es evidencia; que difieran es un hallazgo.
    if let Some(expected) = index_expected_count(&root) {
        let actual = report.in_scope_total();
        if expected == actual {
            eprintln!("[cross-check] índice y corrida coinciden: {expected} casos en scope.");
        } else {
            eprintln!(
                "[AVISO] el índice declara {expected} `state_test` en scope y la corrida vio \
                 {actual}. Diferencia = {}. Investigar antes de confiar en el número.",
                i64::from(expected) - i64::from(actual)
            );
        }
    }

    Ok(report)
}

/// El percentil `p` (0..=100) de una lista **ya ordenada**, por el método del
/// índice más cercano. Sin floats: la regla dura del guest no aplica al
/// harness, pero un percentil con `f64` no aporta nada y sí una dependencia
/// más de redondeo.
pub(crate) fn percentile(sorted: &[u64], p: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * usize::try_from(p).unwrap_or(0)) / 100;
    sorted.get(idx).copied().unwrap_or(0)
}

pub fn print_report(report: &Report) {
    eprintln!();
    eprintln!(
        "== EEST {PINNED_TAG} (sha256 {}…) — el eje `state_test` por el witness ==",
        &PINNED_SHA256[..16]
    );
    eprintln!(
        "archivos: {} ({} no parseables) | casos en scope: {}",
        report.files_seen,
        report.files_unparsed,
        report.in_scope_total()
    );
    eprintln!(
        "DESDE EL WITNESS {} | diferidos {} | FAIL {} | fuera de scope (pre-Merge) {}",
        report.executed, report.deferred, report.failing, report.out_of_scope
    );
    // La deuda se imprime SIEMPRE y con su razón: una deuda que no se lee en
    // cada corrida deja de existir a las dos semanas.
    if report.deferred > 0 {
        eprintln!(
            "  diferido ({}): {}",
            report.deferred, DEFERRED_REASON_BLOCK_HASH
        );
    }
    // La auditoría, en el reporte y no escondida en el total: un caso cuya tx
    // se rechaza antes de tocar estado pasa por el witness trivialmente.
    eprintln!(
        "  de los {} que ejecutan desde el witness, {} corrieron la tx y {} la tuvieron rechazada antes de tocar estado",
        report.executed,
        report.executed_tx,
        report.executed.saturating_sub(report.executed_tx),
    );

    eprintln!(
        "  post-state root recomputado SOLO desde el witness: {} de {}",
        report.root_ok, report.executed,
    );
    let deuda = report.executed.saturating_sub(report.root_ok);
    if deuda > 0 {
        eprintln!("  deuda de post-root ({deuda}): {DEUDA_POST_ROOT}");
    }

    eprintln!(
        "  input del guest por bytes (encode → decode → ejecutar): {} de {}",
        report.codec_ok, report.executed,
    );
    {
        use core::sync::atomic::Ordering;
        eprintln!(
            "  el guest en Mode::StateTest (run_bytes) contra el stateRoot del fixture: {} coinciden | {} rechazados por la razón del fixture (de ellos {} por un txbytes que no decodifica) | {} sin input",
            report.guest_ok,
            report.guest_rejected,
            crate::record::GUEST_TXBYTES_UNDECODABLE.load(Ordering::Relaxed),
            report.guest_unjudged,
        );
        eprintln!(
            "    envelope que corrió el guest: {} del txbytes del fixture | {} firmados por el harness (sin txbytes)",
            crate::record::GUEST_FROM_TXBYTES.load(Ordering::Relaxed),
            crate::record::GUEST_FROM_SIGNATURE.load(Ordering::Relaxed),
        );
    }

    {
        use core::sync::atomic::Ordering;
        eprintln!(
            "    senders DERIVADOS de su firma y contrastados contra el declarado: {} (authority: {}) | sin firma construible: {}",
            crate::record::SENDERS_DERIVADOS.load(Ordering::Relaxed),
            crate::record::AUTHORITIES_DERIVADAS.load(Ordering::Relaxed),
            crate::record::SIN_FIRMA.load(Ordering::Relaxed),
        );
        eprintln!(
            "    cobertura del codec: access-list {} · blob-hashes {} · authorization-list {} casos | {} bytes de input de promedio",
            crate::record::CON_ACCESS_LIST.load(Ordering::Relaxed),
            crate::record::CON_BLOBS.load(Ordering::Relaxed),
            crate::record::CON_AUTH.load(Ordering::Relaxed),
            crate::record::CODEC_BYTES
                .load(Ordering::Relaxed)
                .checked_div(u64::from(report.executed))
                .unwrap_or(0),
        );
    }

    print_weights(report);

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
            "{:>7}  {:<17} {}",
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

/// El peso del witness con su **distribución**. Un promedio no ve la cola, y
/// la cola es lo que se paga cuando esto se pruebe.
fn print_weights(report: &Report) {
    if report.weights.is_empty() {
        return;
    }
    let mut sorted = report.weights.clone();
    sorted.sort_unstable();
    let total: u64 = sorted.iter().copied().sum();
    let n = u64::try_from(sorted.len()).unwrap_or(1);
    eprintln!();
    eprintln!(
        "== peso del witness ({} casos, {} nodos, {} KiB en total) ==",
        sorted.len(),
        report.nodes_total,
        total / 1024,
    );
    eprintln!(
        "  promedio {} B | p50 {} B | p90 {} B | p99 {} B | máx {} B",
        total / n,
        percentile(&sorted, 50),
        percentile(&sorted, 90),
        percentile(&sorted, 99),
        sorted.last().copied().unwrap_or(0),
    );
    eprintln!("  el más pesado: {}", report.heaviest.1);
}

/// La razón del diferido, escrita una sola vez.
///
/// En un `state_test` **no hay headers**: el valor de un ancestro sale de la
/// convención del formato (`keccak256` del número en ASCII decimal, ver
/// `runner::state_test_block_hash`), y **ningún header lo produce** — no existe
/// un header cuyo `keccak(rlp(·))` dé ese valor. No es deuda de
/// implementación, es el formato del corpus, y EEST lo dice con todas las
/// letras: marca estos casos `state_test_only` porque *"the asserted non-zero
/// hash would not match the real genesis hash of a derived blockchain-test
/// fixture"*.
///
/// Lo que el otro eje prueba es **la regla del opcode** —la ventana
/// `[number-256, number-1]` y la lectura del hash— sobre 41 446 bloques con
/// cadena contigua de headers reales. Lo que no se puede probar por witness es
/// **el valor de convención**, y por eso el diferido tiene conteo trinquetado
/// en vez de excusa abierta.
pub const DEFERRED_REASON_BLOCK_HASH: &str = "BLOCKHASH en un `state_test` se sirve de la convención del formato (keccak del \
     número), y no hay header que la produzca: EEST marca estos casos \
     `state_test_only`. La regla del opcode la prueba el eje de bloques, con \
     headers reales.";

/// El techo de casos sin input para el guest. Ver `GuestJudgement::Unjudged`.
/// Cero: los 80 casos sin `secretKey` del corpus (`test_bad_v_r_s`, cuya firma
/// es inválida a propósito y no sale de ninguna clave) se juzgan con su
/// `txbytes`.
///
/// Con este techo y las fallas pineadas por fork, los que el guest juzgó quedan
/// fijos sin un piso propio: todo caso que ejecuta cae en uno de los tres grupos
/// (ver `Report::tally`), y los que ejecutan se pinean por fork.
pub const GUEST_UNJUDGED_MAX: u32 = 0;

fn compare_guest_unjudged(report: &Report) -> Result<(), String> {
    if report.guest_unjudged > GUEST_UNJUDGED_MAX {
        return Err(format!(
            "REGRESIÓN en el juez de Mode::StateTest: {} casos sin input, el techo es 
             {GUEST_UNJUDGED_MAX}.",
            report.guest_unjudged
        ));
    }
    Ok(())
}

/// Fallas del guest en `Mode::StateTest`, por fork del caso.
pub type GuestFailsByFork = BTreeMap<String, u32>;

/// La clave del baseline donde se pinean las fallas del guest de un fork en
/// construcción.
const GUEST_FAILS_KEY: &str = "guest_failing_by_fork";

/// **Las fallas del guest contra el fixture, fork por fork.** Un fork con el
/// motor completo exige cero. Un fork en construcción (el motor todavía no
/// implementa sus EIPs) tiene su conteo pineado en el baseline, y el número
/// tiene que ser EXACTO: más es regresión; menos también rompe, porque bajar el
/// pin es un acto explícito y, si no, el próximo retroceso quedaría escondido
/// debajo de la mejora. Un fork sin entrada exige cero: no hay exención general.
fn compare_guest_failures(
    observed: &GuestFailsByFork,
    pinned: &GuestFailsByFork,
) -> Result<(), String> {
    for fork in observed.keys().chain(pinned.keys()) {
        let actual = observed.get(fork).copied().unwrap_or(0);
        let pin = pinned.get(fork).copied().unwrap_or(0);
        if actual > pin {
            return Err(format!(
                "REGRESIÓN en el juez de Mode::StateTest: {actual} fallas del guest en {fork}, \
                 el baseline pinea {pin} (+{}).",
                actual.saturating_sub(pin)
            ));
        }
        if actual < pin {
            return Err(format!(
                "{fork}: {actual} fallas del guest, el baseline pinea {pin} (−{}). Bajá \
                 `{GUEST_FAILS_KEY}` en el baseline en un commit explícito.",
                pin.saturating_sub(actual)
            ));
        }
    }
    Ok(())
}

/// Lee el pin por fork del baseline. Ausente o mal formado es un error: un pin
/// ilegible no puede leerse como cero ni como exención. Solo un fork de
/// `ratchet::UNDER_CONSTRUCTION` admite pin.
fn parse_guest_failures(baseline: &serde_json::Value) -> Result<GuestFailsByFork, String> {
    let raw = baseline
        .get(GUEST_FAILS_KEY)
        .ok_or_else(|| format!("el baseline no trae `{GUEST_FAILS_KEY}`"))?;
    let map = raw
        .as_object()
        .ok_or_else(|| format!("`{GUEST_FAILS_KEY}` del baseline no es un objeto"))?;
    let mut pinned = GuestFailsByFork::new();
    for (fork, count) in map {
        if !crate::ratchet::is_under_construction(fork) {
            return Err(format!(
                "`{GUEST_FAILS_KEY}.{fork}`: {fork} no es un fork en construcción, exige cero y no \
                 admite un pin"
            ));
        }
        let count = count
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| format!("`{GUEST_FAILS_KEY}.{fork}` del baseline no es un u32"))?;
        pinned.insert(fork.clone(), count);
    }
    Ok(pinned)
}

fn print_known_guest_failures(pinned: &GuestFailsByFork) {
    for (fork, count) in pinned {
        eprintln!(
            "[KNOWN] {fork} es un fork en construcción: {count} fallas del guest contra el \
             fixture, pineadas en el baseline (el juez de conformance es `--eest`)."
        );
    }
}

/// La razón de la deuda del post-root, escrita una sola vez.
///
/// El witness alcanza para **leer** y no siempre para **escribir**, y el
/// recómputo falla **cerrado** en vez de inventar un nodo.
///
/// De las dos causas conocidas, una está resuelta y la otra no. El **colapso**
/// —un branch que al borrar queda con un solo hijo y hay que fundir con el
/// hermano— se cierra pidiendo los hermanos de las claves borradas. Lo que
/// queda **no pasa por ahí**, y su causa está medida pero no explicada.
pub const DEUDA_POST_ROOT: &str = "el colapso de un branch al borrar necesita el hermano intacto, que el witness de los \
     caminos tocados no lleva";

fn baseline_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("witness-eest-baseline.json")
}

/// El trinquete: cada población, fork por fork y exacta en los dos sentidos
/// (ver [`ratchet`]).
///
/// Que la deuda crezca rompe igual que perder un ejecutado: sin esto, "N ejecutan"
/// taparía al próximo caso que se declare diferido por un motivo nuevo. Y mejorar
/// también pide firma, o una regresión posterior se mediría contra un piso viejo.
///
/// # Errors
/// El baseline no se puede leer, le falta un campo, o algún conteo difiere.
pub fn check_ratchet(report: &Report) -> Result<(), String> {
    check_against(report, &ratchet::read_baseline(&baseline_path())?)
}

fn check_against(report: &Report, baseline: &serde_json::Value) -> Result<(), String> {
    let pinned_guest_failures = parse_guest_failures(baseline)?;
    compare_guest_failures(&report.guest_failing_by_fork, &pinned_guest_failures)?;
    print_known_guest_failures(&pinned_guest_failures);

    let measures = [
        Measure {
            field: "executed_by_fork",
            kind: Kind::Passing,
            observed: &report.executed_by_fork,
        },
        Measure {
            field: "root_ok_by_fork",
            kind: Kind::Passing,
            observed: &report.root_ok_by_fork,
        },
        Measure {
            field: "deferred_by_fork",
            kind: Kind::Debt,
            observed: &report.deferred_by_fork,
        },
    ];
    eprintln!();
    ratchet::check(baseline, &measures)?;
    compare_guest_unjudged(report)?;
    eprintln!("[baseline] cada fork coincide con su pin.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratchet::FUTURE;

    fn report(executed: u32, deferred: u32) -> Report {
        Report {
            executed,
            deferred,
            ..Report::default()
        }
    }

    /// El percentil de una lista de un solo elemento es ese elemento, y el de
    /// una vacía es 0 — no un panic por indexar fuera de rango.
    #[test]
    fn percentiles_have_no_implicit_panic_at_the_edges() {
        assert_eq!(percentile(&[], 99), 0);
        assert_eq!(percentile(&[7], 0), 7);
        assert_eq!(percentile(&[7], 100), 7);
    }

    #[test]
    fn the_percentile_picks_the_nearest_index() {
        let sorted: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&sorted, 50), 50);
        assert_eq!(percentile(&sorted, 99), 99);
        assert_eq!(percentile(&sorted, 100), 100);
    }

    /// La cola es lo que el promedio no ve: 99 casos de 100 bytes y uno de un
    /// millón dan un promedio de ~10 KB y un p50 de 100.
    #[test]
    fn the_average_hides_the_tail_and_the_percentiles_do_not() {
        let mut weights = vec![100_u64; 99];
        weights.push(1_000_000);
        weights.sort_unstable();
        let total: u64 = weights.iter().sum();
        assert_eq!(percentile(&weights, 50), 100);
        assert!(total / 100 > 10_000);
        assert_eq!(weights.last().copied(), Some(1_000_000));
    }

    /// El denominador es la suma de las tres poblaciones: ningún caso en scope
    /// puede desaparecer del total.
    #[test]
    fn every_in_scope_case_lands_in_exactly_one_population() {
        let mut r = report(10, 2);
        r.failing = 3;
        assert_eq!(r.in_scope_total(), 15);
    }

    /// Un caso que ejecuta desde el witness y además falla (el sender no sale
    /// de la firma) suma a `failing` para el exit code, pero en el denominador
    /// es UN caso: contarlo en `executed` y en `failing` inflaría el total y el
    /// cross-check contra el índice daría una diferencia que no existe.
    #[test]
    fn a_case_that_executes_and_fails_is_counted_once() {
        let mut r = Report::default();
        let run = WitnessRun {
            bytes: 10,
            nodes: 1,
            root: Ok(()),
            codec: Ok(()),
            input: None,
            guest: Ok(GuestJudgement::Matched),
            sender: Err("otro sender".to_owned()),
            executed_tx: true,
        };
        r.record_executed(&run, "caso", "Osaka");
        assert_eq!(r.failing, 1, "el sender equivocado tiene dientes");
        assert_eq!(r.executed, 1);
        assert_eq!(r.in_scope_total(), 1);
    }

    /// Un caso cuya tx fue rechazada antes de ejecutar cuenta como ejecutado
    /// desde el witness, pero **no** como "corrió la tx".
    #[test]
    fn a_rejected_tx_counts_as_executed_but_not_as_having_run() {
        let mut r = Report::default();
        r.tally(
            &WitnessRun {
                bytes: 10,
                nodes: 1,
                root: Ok(()),
                codec: Ok(()),
                input: None,
                guest: Ok(GuestJudgement::Matched),
                sender: Ok(()),
                executed_tx: false,
            },
            "caso",
            "Osaka",
        );
        assert_eq!(r.executed, 1);
        assert_eq!(r.executed_tx, 0);
    }

    /// El caso más pesado se registra CON NOMBRE: un p99 que no se puede ir a
    /// ver no sirve de nada.
    #[test]
    fn the_heaviest_case_keeps_its_name() {
        let mut r = Report::default();
        for (bytes, name) in [(10_u64, "chico"), (900, "grande"), (20, "mediano")] {
            r.tally(
                &WitnessRun {
                    bytes,
                    nodes: 1,
                    root: Ok(()),
                    codec: Ok(()),
                    input: None,
                    guest: Ok(GuestJudgement::Matched),
                    sender: Ok(()),
                    executed_tx: true,
                },
                name,
                "Osaka",
            );
        }
        assert_eq!(r.heaviest, (900, "grande".to_owned()));
    }

    /// Un caso sin input para el guest rompe el eje.
    #[test]
    fn an_unjudged_case_breaks_the_axis() {
        let report = Report {
            guest_unjudged: GUEST_UNJUDGED_MAX.saturating_add(1),
            ..healthy()
        };
        let Err(e) = check_against(&report, &healthy_baseline()) else {
            panic!("uno sin input de más tiene que romper el techo");
        };
        assert!(e.contains("1 casos sin input"), "{e}");
    }

    /// **Todo caso que ejecuta cae en un solo grupo del juez**: juzgado, sin input
    /// o fallado. Es lo que deja fijos a los juzgados sin pinearlos: con los que
    /// ejecutan, las fallas y los sin input pineados, uno que se deja de juzgar
    /// mueve alguno de los tres.
    #[test]
    fn every_executed_case_is_judged_unjudged_or_failing() {
        let verdicts = [
            Ok(GuestJudgement::Matched),
            Ok(GuestJudgement::Rejected),
            Ok(GuestJudgement::Unjudged("sin firma".to_owned())),
            Err("otro root".to_owned()),
        ];
        let mut r = Report::default();
        for guest in verdicts {
            let run = WitnessRun {
                bytes: 10,
                nodes: 1,
                root: Ok(()),
                codec: Ok(()),
                input: None,
                guest,
                sender: Ok(()),
                executed_tx: true,
            };
            r.record_executed(&run, "caso", "Osaka");
        }
        assert_eq!(
            r.executed_by_fork,
            ForkCounts::from([("Osaka".to_owned(), 4)])
        );
        assert_eq!((r.guest_ok, r.guest_rejected, r.guest_unjudged), (1, 1, 1));
        assert_eq!(r.guest_failing_by_fork, forks(&[("Osaka", 1)]));
    }

    fn forks(entries: &[(&str, u32)]) -> GuestFailsByFork {
        entries.iter().map(|(f, n)| ((*f).to_owned(), *n)).collect()
    }

    /// Un fork en construcción con tantas fallas del guest como su pin pasa.
    #[test]
    fn guest_failures_equal_to_the_pin_pass() {
        let pinned = forks(&[(FUTURE, 15)]);
        assert_eq!(
            compare_guest_failures(&forks(&[(FUTURE, 15)]), &pinned),
            Ok(())
        );
    }

    /// Más fallas que el pin es una regresión.
    #[test]
    fn guest_failures_above_the_pin_fail() {
        let pinned = forks(&[(FUTURE, 15)]);
        let Err(e) = compare_guest_failures(&forks(&[(FUTURE, 16)]), &pinned) else {
            panic!("una falla de más tiene que romper el eje");
        };
        assert!(e.contains("REGRESIÓN") && e.contains(FUTURE), "{e}");
    }

    /// Menos fallas que el pin también falla: el pin se baja en un commit
    /// explícito, o el próximo retroceso queda escondido debajo de la mejora.
    /// Incluye el fork pineado que ya no falla nada.
    #[test]
    fn guest_failures_below_the_pin_ask_for_a_new_baseline() {
        let pinned = forks(&[(FUTURE, 15)]);
        for observed in [forks(&[(FUTURE, 14)]), forks(&[])] {
            let Err(e) = compare_guest_failures(&observed, &pinned) else {
                panic!("una mejora sin firmar tiene que romper el eje: {observed:?}");
            };
            assert!(e.contains("baseline"), "{e}");
        }
    }

    /// Un fork sin entrada explícita exige cero, aunque otro fork tenga pin:
    /// no hay exención general.
    #[test]
    fn a_fork_without_a_pin_demands_zero_guest_failures() {
        let pinned = forks(&[(FUTURE, 15)]);
        let observed = forks(&[(FUTURE, 15), ("Osaka", 1)]);
        let Err(e) = compare_guest_failures(&observed, &pinned) else {
            panic!("una falla en un fork sin pin tiene que romper el eje");
        };
        assert!(e.contains("REGRESIÓN") && e.contains("Osaka"), "{e}");
        assert_eq!(compare_guest_failures(&forks(&[]), &forks(&[])), Ok(()));
    }

    /// Un reporte que cierra con [`healthy_baseline`].
    fn healthy() -> Report {
        let executed = || ForkCounts::from([("Osaka".to_owned(), 40), ("Prague".to_owned(), 11)]);
        Report {
            executed_by_fork: executed(),
            root_ok_by_fork: executed(),
            deferred_by_fork: ForkCounts::from([("Osaka".to_owned(), 2)]),
            guest_failing_by_fork: forks(&[(FUTURE, 1)]),
            ..Report::default()
        }
    }

    fn healthy_baseline() -> serde_json::Value {
        serde_json::json!({
            "executed_by_fork": {"Osaka": 40, "Prague": 11},
            "root_ok_by_fork": {"Osaka": 40, "Prague": 11},
            "deferred_by_fork": {"Osaka": 2},
            GUEST_FAILS_KEY: {FUTURE: 1},
        })
    }

    type Population = fn(&mut Report) -> &mut ForkCounts;
    const POPULATIONS: [(&str, Population); 3] = [
        ("executed_by_fork", |r| &mut r.executed_by_fork),
        ("root_ok_by_fork", |r| &mut r.root_ok_by_fork),
        ("deferred_by_fork", |r| &mut r.deferred_by_fork),
    ];

    /// Cada población se pinea exacta: uno de más o uno de menos en un fork rompe.
    /// Se afirma sobre la línea de la diferencia: el error lleva además todo lo
    /// medido, así que el nombre del campo y el del fork aparecen siempre.
    #[test]
    fn every_population_is_pinned_both_ways() {
        for (field, population) in POPULATIONS {
            for delta in [-1_i64, 1] {
                let mut moved = healthy();
                let counts = population(&mut moved);
                let pin = counts["Osaka"];
                let got = pin.saturating_add_signed(delta);
                counts.insert("Osaka".to_owned(), got);
                let Err(e) = check_against(&moved, &healthy_baseline()) else {
                    panic!("{field} {delta} tiene que romper");
                };
                let difference = format!("Osaka: `{field}` medido {got}, baseline {pin} (");
                assert!(e.contains(&difference), "{e}");
            }
        }
    }

    /// **La compensación**: el total no cambia, y un fork perdió un caso que otro
    /// ganó.
    #[test]
    fn a_gain_in_one_fork_does_not_hide_a_loss_in_another() {
        for (field, population) in POPULATIONS {
            let mut crossed = healthy();
            let counts = population(&mut crossed);
            for count in counts.values_mut().take(1) {
                *count = count.saturating_sub(1);
            }
            ratchet::bump(counts, "Prague", 1);
            let Err(e) = check_against(&crossed, &healthy_baseline()) else {
                panic!("{field}: dos forks se compensaron");
            };
            for fork in ["Osaka", "Prague"] {
                assert!(e.contains(&format!("{fork}: `{field}` medido ")), "{e}");
            }
        }
    }

    /// Un caso que ejecuta y uno que se difiere suman al fork del caso, no solo al
    /// total.
    #[test]
    fn a_case_is_counted_in_its_own_fork() {
        let run = |root| WitnessRun {
            bytes: 10,
            nodes: 1,
            root,
            codec: Ok(()),
            input: None,
            guest: Ok(GuestJudgement::Matched),
            sender: Ok(()),
            executed_tx: true,
        };
        let mut r = Report::default();
        r.record_executed(&run(Ok(())), "caso", "Osaka");
        r.record_executed(&run(Ok(())), "caso", "Prague");
        r.record_executed(&run(Err("otro root".to_owned())), "caso", "Paris");
        r.record_deferred("Cancun");
        let ones = |forks: &[&str]| -> ForkCounts {
            forks.iter().map(|fork| ((*fork).to_owned(), 1)).collect()
        };
        assert_eq!(r.executed_by_fork, ones(&["Osaka", "Paris", "Prague"]));
        assert_eq!(r.root_ok_by_fork, ones(&["Osaka", "Prague"]));
        assert_eq!(r.deferred_by_fork, ones(&["Cancun"]));
        assert_eq!((r.executed, r.root_ok, r.deferred), (3, 2, 1));
    }

    /// **El trinquete completo mira las fallas del guest**, no solo la función
    /// que las compara: con todo lo demás en orden, una de más rompe el eje.
    #[test]
    fn the_whole_ratchet_judges_the_guest_failures() {
        assert_eq!(check_against(&healthy(), &healthy_baseline()), Ok(()));
        for observed in [
            forks(&[(FUTURE, 2)]),
            forks(&[]),
            forks(&[(FUTURE, 1), ("Osaka", 1)]),
        ] {
            let report = Report {
                guest_failing_by_fork: observed,
                ..healthy()
            };
            assert!(check_against(&report, &healthy_baseline()).is_err());
        }
    }

    /// Un campo que falta es un error: ni se lee como cero ni reescribe el
    /// archivo.
    #[test]
    fn a_baseline_without_a_field_is_an_error() {
        for field in [
            "executed_by_fork",
            "deferred_by_fork",
            "root_ok_by_fork",
            GUEST_FAILS_KEY,
        ] {
            let mut without = healthy_baseline();
            if let Some(object) = without.as_object_mut() {
                object.remove(field);
            }
            let Err(e) = check_against(&healthy(), &without) else {
                panic!("sin `{field}` tiene que romper");
            };
            assert!(e.contains(&format!("el baseline no trae `{field}`")), "{e}");
        }
    }

    #[test]
    fn the_guest_pin_is_parsed_strictly() {
        let parse = |pin: serde_json::Value| {
            parse_guest_failures(&serde_json::json!({ GUEST_FAILS_KEY: pin }))
        };
        assert_eq!(
            parse(serde_json::json!({FUTURE: 7})),
            Ok(forks(&[(FUTURE, 7)]))
        );
        assert_eq!(parse(serde_json::json!({})), Ok(forks(&[])));
        assert!(
            parse_guest_failures(&serde_json::json!({})).is_err(),
            "clave ausente"
        );
        for malformed in [
            serde_json::json!(7),
            serde_json::json!([FUTURE]),
            serde_json::json!({FUTURE: "7"}),
            serde_json::json!({FUTURE: null}),
            serde_json::json!({FUTURE: 1.5}),
            serde_json::json!({FUTURE: -1}),
            serde_json::json!({FUTURE: u64::from(u32::MAX) + 1}),
        ] {
            assert!(parse(malformed.clone()).is_err(), "{malformed}");
        }
    }

    /// **Un fork terminado no se exime editando el JSON**, ni siquiera con el
    /// número correcto.
    #[test]
    fn a_finished_fork_cannot_have_a_guest_pin() {
        for fork in ["Paris", "Osaka", "amsterdam"] {
            let pinned = serde_json::json!({ GUEST_FAILS_KEY: {fork: 1} });
            let Err(e) = parse_guest_failures(&pinned) else {
                panic!("{fork} no puede tener pin");
            };
            assert!(e.contains(fork), "{e}");
        }
    }
}
