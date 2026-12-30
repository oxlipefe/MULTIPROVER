//! Las reglas en las que este motor **se aparta a propósito de la spec ejecutable**.
//!
//! La spec manda, así que cada una es una deuda y no un permiso: está acá porque los
//! EIPs no dicen nada, ningún contrato de sistema canónico la ejercita y la pregunta
//! sigue abierta río arriba. El inventario es ejecutable: cada entrada nombra los casos
//! que la spec juzgó (`fixtures/spec-judged/cases.json`), y el test exige que diverjan
//! justo esos, en lo que la entrada dice, y que todos los demás pasen. Si el motor o el
//! fixture se mueven, el inventario deja de ser cierto y el test falla.

/// Una regla en la que el motor no hace lo que hace la spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecDivergence {
    pub rule: &'static str,
    pub ours: &'static str,
    pub spec: &'static str,
    /// Dónde se discute, y qué hacen otros según esa fuente.
    pub source: &'static str,
    /// El nombre de sus casos en el fixture.
    pub case: &'static str,
    /// Lo que dice la diferencia de post-state, para no confundirla con otra.
    pub difference: &'static str,
}

pub const SPEC_DIVERGENCES: &[SpecDivergence] = &[
    SpecDivergence {
        rule: "`GASPRICE` adentro de una system call",
        ours: "0: nadie paga ese gas",
        spec: "el base fee del bloque",
        source: "https://github.com/ethereum/execution-specs/issues/4096 (abierto): los EIPs \
                 no lo fijan y hay implementaciones que dan 0",
        case: "gasprice",
        difference: "post-state: cuenta 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02",
    },
    SpecDivergence {
        rule: "un contrato que nace y se destruye adentro de una system call",
        ours: "desaparece, como al final de una tx (EIP-6780)",
        spec: "queda con nonce 1: no aplica esas destrucciones a una system call",
        source: "https://github.com/ethereum/execution-specs/issues/4273 (abierto): revm lo \
                 borra, medido ahí, y go-ethereum también, leído en su código",
        case: "born_and_destroyed",
        difference: "post-state: falta la cuenta 0x5fD01c78456ddf2996f41040e3A1b686BbF0336b",
    },
];

/// Vuelca el inventario junto al veredicto de los ejes que juzga la spec.
pub fn print_spec_divergences() {
    eprintln!();
    eprintln!("divergencias deliberadas vs la spec ejecutable (ningún fixture oficial las mide):");
    for divergence in SPEC_DIVERGENCES {
        eprintln!("  · {}", divergence.rule);
        eprintln!("      nosotros: {}", divergence.ours);
        eprintln!("      spec: {}", divergence.spec);
        eprintln!("      fuente: {}", divergence.source);
        eprintln!(
            "      caso: `{}`, difiere en `{}`",
            divergence.case, divergence.difference
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use super::SPEC_DIVERGENCES;
    use crate::blockchain::driver::{CaseOutcome, FailKind, Failure, run_case_with};
    use crate::blockchain::fixture::{BlockchainTest, parse_root};
    use crate::fixture::parse_json;

    fn load(name: &str) -> Vec<BlockchainTest> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/spec-judged")
            .join(name);
        let tests = std::fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|raw| parse_json(&raw))
            .and_then(|root| parse_root(&root));
        match tests {
            Ok(tests) => tests,
            Err(e) => panic!("{name}: {e}"),
        }
    }

    fn failure(test: &BlockchainTest) -> Option<Failure> {
        match run_case_with(test, true) {
            CaseOutcome::Pass(_) => None,
            CaseOutcome::Fail(failure) => Some(failure),
        }
    }

    /// Divergen los casos del inventario, en lo que el inventario dice, y ninguno más.
    #[test]
    fn the_engine_departs_from_the_spec_exactly_where_the_inventory_says() {
        const FORKS: usize = 2;
        let mut seen = BTreeMap::<&str, usize>::new();
        let mut agreed = 0usize;
        for test in load("cases.json") {
            let known = SPEC_DIVERGENCES
                .iter()
                .find(|known| test.name.contains(&format!("-name_{}]", known.case)));
            match (known, failure(&test)) {
                (None, None) => agreed = agreed.saturating_add(1),
                (None, Some(failure)) => panic!("{}: {}", test.name, failure.message),
                (Some(known), None) => panic!(
                    "{}: ya hace lo que la spec; sacá la entrada `{}`",
                    test.name, known.rule
                ),
                (Some(known), Some(failure)) => {
                    assert_eq!(failure.kind, FailKind::StateRoot, "{}", test.name);
                    assert!(
                        failure.message.contains(known.difference),
                        "{}: {}",
                        test.name,
                        failure.message
                    );
                    let count = seen.entry(known.case).or_default();
                    *count = count.saturating_add(1);
                }
            }
        }
        for known in SPEC_DIVERGENCES {
            assert_eq!(seen.get(known.case), Some(&FORKS), "{}", known.rule);
        }
        assert_eq!(agreed, 13);
    }

    /// **Un bloque del fork siguiente corrido como Amsterdam se rechaza.** Los dos son
    /// bloques válidos con system calls que Amsterdam no hace (EIP-8483). Con requests
    /// los caza el `requestsHash`. Con la cola vacía el estado y los requests son los
    /// mismos y solo quedan las lecturas: los caza la lista de accesos, y nada más.
    #[test]
    fn a_block_with_system_calls_this_fork_does_not_make_is_refused() {
        let kinds: Vec<_> = load("next-fork-as-amsterdam.json")
            .iter()
            .map(|test| {
                (
                    test.name.contains("rejected"),
                    failure(test).map(|f| f.kind),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (false, Some(FailKind::Requests)),
                (true, Some(FailKind::BlockAccessListHash)),
            ]
        );
    }
}
