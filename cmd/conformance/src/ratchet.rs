//! El trinquete por fork que comparten los ejes de EEST.
//!
//! **Un total esconde compensaciones**: un caso nuevo que pasa en un fork en
//! construcción taparía uno que dejó de pasar en un fork terminado. Por eso cada
//! conteo se pinea por fork y se exige EXACTO en los dos sentidos: menos es
//! regresión, y más se firma moviendo el baseline en un commit explícito, o el
//! próximo retroceso quedaría escondido debajo de la mejora.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Los forks cuyo motor todavía no implementa todos sus EIPs. Son los únicos que
/// pueden tener huecos pineados: en cualquier otro, un baseline que declare una
/// falla es un error y no una exención.
///
/// Hoy no hay ninguno: todo lo que se mide exige cero fallas.
pub const UNDER_CONSTRUCTION: [&str; 0] = [];

/// Un fork que no existe, en construcción solo para los tests del trinquete: sus
/// reglas se prueban aunque la lista de verdad esté vacía.
#[cfg(test)]
pub const FUTURE: &str = "Futuro";

pub fn under_construction() -> impl Iterator<Item = &'static str> {
    #[cfg(test)]
    let extra = Some(FUTURE);
    #[cfg(not(test))]
    let extra = None;
    UNDER_CONSTRUCTION.into_iter().chain(extra)
}

pub fn is_under_construction(fork: &str) -> bool {
    under_construction().any(|building| building == fork)
}

/// Un conteo por fork (o red de transición) del caso.
pub type ForkCounts = BTreeMap<String, u64>;

/// Suma uno al conteo de un fork.
pub fn bump(counts: &mut ForkCounts, fork: &str, by: u64) {
    let entry = counts.entry(fork.to_owned()).or_default();
    *entry = entry.saturating_add(by);
}

/// Qué clase de conteo es: en qué dirección está la regresión, y si un fork
/// terminado puede tenerlo distinto de cero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Casos que pasan. Todo fork lo tiene.
    Passing,
    /// Algo que falta o está mal. Cero en todo fork terminado.
    Gap,
    /// Lo que no se pudo medir, con su razón escrita en el baseline. Un fork
    /// terminado puede tenerlo; que crezca es deuda sin firmar.
    Debt,
    /// Casos de redes que el eje no mide. No hay dirección mejor: que cambien dice
    /// que cambió el release o el scope, y las dos cosas se firman.
    OutOfScope,
}

/// Un conteo por fork, con el campo del baseline que lo pinea.
#[derive(Debug, Clone, Copy)]
pub struct Measure<'a> {
    pub field: &'static str,
    pub kind: Kind,
    pub observed: &'a ForkCounts,
}

/// Lee un baseline. Que falte o no parsee es un error: el trinquete no se
/// inventa ni se reescribe solo.
///
/// # Errors
/// El archivo no se puede leer o no es JSON.
pub fn read_baseline(path: &Path) -> Result<serde_json::Value, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("no pude leer el baseline {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("el baseline {} no parsea: {e}", path.display()))
}

/// Contrasta cada conteo contra su campo del baseline, fork por fork, y junta
/// todas las diferencias: un cambio suele mover más de un número.
///
/// # Errors
/// Un campo falta o está mal formado, un fork terminado tiene un hueco pineado,
/// o algún conteo difiere. El mensaje lleva lo medido, en el formato del baseline.
pub fn check(baseline: &serde_json::Value, measures: &[Measure<'_>]) -> Result<(), String> {
    let mut diffs = Vec::new();
    for measure in measures {
        match parse(baseline, measure) {
            Ok(pinned) => compare(measure, &pinned, &mut diffs),
            Err(e) => diffs.push(e),
        }
    }
    if diffs.is_empty() {
        return Ok(());
    }
    let measured: BTreeMap<&str, &ForkCounts> =
        measures.iter().map(|m| (m.field, m.observed)).collect();
    Err(format!(
        "{}\nmedido: {}",
        diffs.join("\n"),
        serde_json::to_string(&measured).unwrap_or_default()
    ))
}

fn parse(baseline: &serde_json::Value, measure: &Measure<'_>) -> Result<ForkCounts, String> {
    let field = measure.field;
    let map = baseline
        .get(field)
        .ok_or_else(|| format!("el baseline no trae `{field}`: sin pin no hay trinquete"))?
        .as_object()
        .ok_or_else(|| format!("`{field}` del baseline no es un objeto por fork"))?;
    let mut pinned = ForkCounts::new();
    for (fork, count) in map {
        if measure.kind == Kind::Gap && !is_under_construction(fork) {
            return Err(format!(
                "`{field}.{fork}`: {fork} es un fork terminado y exige cero, no admite un pin"
            ));
        }
        let count = count
            .as_u64()
            .ok_or_else(|| format!("`{field}.{fork}` del baseline no es un conteo"))?;
        pinned.insert(fork.clone(), count);
    }
    Ok(pinned)
}

fn compare(measure: &Measure<'_>, pinned: &ForkCounts, diffs: &mut Vec<String>) {
    let forks: BTreeSet<&String> = pinned.keys().chain(measure.observed.keys()).collect();
    for fork in forks {
        let pin = pinned.get(fork).copied().unwrap_or_default();
        let got = measure.observed.get(fork).copied().unwrap_or_default();
        if pin == got {
            continue;
        }
        let worse = match measure.kind {
            Kind::Passing => got < pin,
            Kind::Gap | Kind::Debt => got > pin,
            Kind::OutOfScope => false,
        };
        let verdict = if worse {
            "REGRESIÓN"
        } else if measure.kind == Kind::OutOfScope {
            "cambió lo que no se mide: decidí si entra al scope y mové el baseline en un commit \
             explícito"
        } else {
            "mejora sin firmar: mové el baseline en un commit explícito"
        };
        diffs.push(format!(
            "{fork}: `{}` medido {got}, baseline {pin} ({verdict})",
            measure.field
        ));
    }
}

/// Los huecos de los forks en construcción, a la vista aunque coincidan.
pub fn print_known(measures: &[Measure<'_>]) {
    for measure in measures.iter().filter(|m| m.kind == Kind::Gap) {
        for (fork, count) in measure
            .observed
            .iter()
            .filter(|(fork, n)| is_under_construction(fork) && **n > 0)
        {
            eprintln!(
                "[KNOWN] {fork} es un fork en construcción: `{}` = {count}, pineado en el baseline.",
                measure.field
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(entries: &[(&str, u64)]) -> ForkCounts {
        entries.iter().map(|(f, n)| ((*f).to_owned(), *n)).collect()
    }

    fn baseline() -> serde_json::Value {
        serde_json::json!({
            "pasan": {"Osaka": 10, FUTURE: 3},
            "fallan": {FUTURE: 7},
        })
    }

    #[track_caller]
    fn against(
        baseline: &serde_json::Value,
        pass: &[(&str, u64)],
        fail: &[(&str, u64)],
    ) -> Result<(), String> {
        let (pass, fail) = (counts(pass), counts(fail));
        check(
            baseline,
            &[
                Measure {
                    field: "pasan",
                    kind: Kind::Passing,
                    observed: &pass,
                },
                Measure {
                    field: "fallan",
                    kind: Kind::Gap,
                    observed: &fail,
                },
            ],
        )
    }

    #[track_caller]
    fn rejects(result: Result<(), String>, needles: &[&str]) {
        match result {
            Ok(()) => panic!("tiene que romper el eje"),
            Err(e) => {
                for needle in needles {
                    assert!(e.contains(needle), "falta `{needle}` en: {e}");
                }
            }
        }
    }

    #[test]
    fn the_pinned_counts_pass() {
        assert_eq!(
            against(&baseline(), &[("Osaka", 10), (FUTURE, 3)], &[(FUTURE, 7)]),
            Ok(())
        );
    }

    /// **La compensación**: el total es el mismo, y un fork terminado perdió un
    /// caso.
    #[test]
    fn a_new_pass_in_one_fork_does_not_hide_a_loss_in_another() {
        rejects(
            against(
                &baseline(),
                &[("Osaka", 9), (FUTURE, 4)],
                &[("Osaka", 1), (FUTURE, 6)],
            ),
            &["REGRESIÓN", "Osaka"],
        );
    }

    /// Una mejora sin firmar rompe, en los dos conteos.
    #[test]
    fn an_unsigned_improvement_asks_for_a_new_baseline() {
        rejects(
            against(&baseline(), &[("Osaka", 10), (FUTURE, 4)], &[(FUTURE, 6)]),
            &[FUTURE, "commit explícito"],
        );
    }

    #[test]
    fn more_failures_than_the_pin_is_a_regression() {
        rejects(
            against(&baseline(), &[("Osaka", 10), (FUTURE, 3)], &[(FUTURE, 8)]),
            &["REGRESIÓN", FUTURE],
        );
    }

    /// Lo que no se pudo medir se admite en un fork terminado, y que crezca es la
    /// regresión: al revés que lo que pasa.
    #[test]
    fn a_growing_debt_is_a_regression_and_a_finished_fork_may_have_one() {
        let pinned = serde_json::json!({"diferidos": {"Osaka": 2}});
        let measured = |count| {
            check(
                &pinned,
                &[Measure {
                    field: "diferidos",
                    kind: Kind::Debt,
                    observed: &counts(&[("Osaka", count)]),
                }],
            )
        };
        assert_eq!(measured(2), Ok(()));
        rejects(measured(3), &["REGRESIÓN", "Osaka"]);
        rejects(measured(1), &["mejora sin firmar", "Osaka"]);
    }

    /// Lo que queda fuera del scope se pinea por red en los dos sentidos: una red
    /// nueva, una que desaparece y un conteo que cambia rompen, y no por regresión.
    #[test]
    fn every_change_out_of_scope_asks_for_a_signature() {
        let pinned = serde_json::json!({"fuera": {"London": 2, "Berlin": 1}});
        let measured = |entries: &[(&str, u64)]| {
            check(
                &pinned,
                &[Measure {
                    field: "fuera",
                    kind: Kind::OutOfScope,
                    observed: &counts(entries),
                }],
            )
        };
        assert_eq!(measured(&[("London", 2), ("Berlin", 1)]), Ok(()));
        for (entries, difference) in [
            (
                &[("London", 2), ("Berlin", 1), ("Nueva", 4)][..],
                "Nueva: `fuera` medido 4, baseline 0 (cambió lo que no se mide",
            ),
            (
                &[("London", 2)],
                "Berlin: `fuera` medido 0, baseline 1 (cambió lo que no se mide",
            ),
            (
                &[("London", 3), ("Berlin", 0)],
                "London: `fuera` medido 3, baseline 2 (cambió lo que no se mide",
            ),
        ] {
            rejects(measured(entries), &[difference]);
        }
    }

    /// Un campo que falta no se lee como cero ni como exención: sin él, el
    /// conteo dejaría de medirse en silencio.
    #[test]
    fn a_missing_or_malformed_field_is_an_error() {
        let pass = [("Osaka", 10), (FUTURE, 3)];
        let fail = [(FUTURE, 7)];
        for field in ["pasan", "fallan"] {
            let mut without = baseline();
            if let Some(object) = without.as_object_mut() {
                object.remove(field);
            }
            rejects(against(&without, &pass, &fail), &[field]);
            let mut wrong = baseline();
            wrong[field] = serde_json::json!(13);
            rejects(against(&wrong, &pass, &fail), &[field]);
            let mut negative = baseline();
            negative[field][FUTURE] = serde_json::json!(-1);
            rejects(against(&negative, &pass, &fail), &[field, FUTURE]);
        }
    }

    /// Un fork que se midió y no está pineado rompe; uno pineado que no se
    /// midió, también.
    #[test]
    fn a_fork_on_only_one_side_is_a_difference() {
        rejects(
            against(
                &baseline(),
                &[("Osaka", 10), (FUTURE, 3), ("Prague", 1)],
                &[(FUTURE, 7)],
            ),
            &["Prague"],
        );
        rejects(
            against(&baseline(), &[(FUTURE, 3)], &[(FUTURE, 7)]),
            &["REGRESIÓN", "Osaka"],
        );
    }

    /// **Un baseline no puede eximir a un fork terminado**, aunque lo pineado y
    /// lo medido coincidan.
    #[test]
    fn a_finished_fork_cannot_pin_a_failure() {
        let mut exempt = baseline();
        exempt["pasan"]["Osaka"] = serde_json::json!(9);
        exempt["fallan"]["Osaka"] = serde_json::json!(1);
        rejects(
            against(
                &exempt,
                &[("Osaka", 9), (FUTURE, 3)],
                &[("Osaka", 1), (FUTURE, 7)],
            ),
            &["Osaka"],
        );
    }
}
