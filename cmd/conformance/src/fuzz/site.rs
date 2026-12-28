//! **Dónde** se originó una divergencia: la mitad de la clave de cluster que
//! dice *por qué*, no *qué*.
//!
//! La firma vieja (`triage::signature`) dice qué campos difieren. Eso alcanza
//! para contar y no alcanza para deduplicar: dos bugs sin relación que muevan
//! el gas caen en el mismo balde, y **el mismo** bug produce conjuntos
//! distintos según cuánto arrastre cada caso. Medido: una sola causa
//! (una colisión de CREATE) generó 12 conjuntos distintos en una campaña.
//!
//! ## El sitio es el ÚLTIMO paso COMÚN, no el primero divergente
//!
//! `trace_diff::first_divergence` reporta el paso donde las trazas **ya** se
//! separaron, o sea el siguiente al culpable — y en la mitad de los casos ese
//! paso solo existe del lado del oráculo. Medido sobre los 13 hallazgos de
//! 033: el primer paso divergente nombraba `PUSH1`, `STOP`, `ADDRESS` y
//! `UNKNOWN` para una **única** causa. El opcode después de cuya ejecución las
//! trazas se separan sí la nombra.
//!
//! ## Cuando nuestro lado no ejecutó un solo opcode
//!
//! No hay último paso común, y ahí el sitio lo da **nuestro propio veredicto**
//! (halt, revert, rechazo de la tx). Comparar esa taxonomía contra la de revm
//! es un punto ciego declarado del oráculo y sigue siéndolo: acá no se compara
//! nada, se lee **un solo lado** para nombrar el lugar. Un nombre no es un
//! veredicto.
//!
//! ## Costo
//!
//! Trazar cuesta dos ejecuciones extra, y se paga **por divergencia**, no por
//! caso: en una campaña sana es ruido y en una campaña con un bug plantado es
//! el precio de saber qué se plantó. Las trazas van acotadas
//! (`MAX_TRACE_STEPS`) porque el corpus de EEST trae casos de 1 650 028 pasos
//! y una traza sin tope es memoria alimentada por el generador.

use repo_b_evm::OwnVm;
use repo_b_evm::result::ExecutionResult;
use repo_b_evm::types::Spec;
use repo_b_evm::vm::Vm;

use crate::diff::{only_an_early_delegation_differs, trace_source};
use crate::fixture::{PostCase, StateTest, spec_for_fork};
use crate::runner::MemoryState;
use crate::trace_diff::{Culprit, culprit as first_divergence_culprit};

/// Tope de pasos que se guardan de cada traza. Acotado y nombrado como todo
/// recurso alimentado por input externo: la traza más larga del corpus semilla
/// mide 1 650 028 pasos, y guardar dos de ésas por divergencia es memoria que
/// el generador controla. Un sitio que no se resolvió dentro del tope se
/// **nombra** (`traza-truncada`), no se inventa.
pub const MAX_TRACE_STEPS: usize = 100_000;

/// Lo que se agrega al sitio de un rechazo por el tope del gas total cuando el caso
/// de verdad lo pasa.
const TOTAL_GAS_CAP_FACT: &str = "[Amsterdam, gas_limit >= 2^32]";

/// El primer `gas_limit` inválido desde Amsterdam (EIP-8037). Escrito acá y no
/// tomado del motor: es contra lo que se juzga su rechazo.
const FIRST_GAS_LIMIT_OVER_TOTAL_CAP: u64 = 1 << 32;

/// El motivo del motor, con sus números: el sitio los borra.
const TOTAL_GAS_CAP_REASON: &str = "gas limit de la tx excede 2^32 - 1 (EIP-8037)";

/// ¿El rechazo es por el tope del gas total, y la tx lo pasa?
///
/// Rechazar ahí es correcto y revm no lo hace. Rechazar por ese motivo una tx que
/// NO lo pasa, o en un fork anterior, es un bug del motor con el mismo texto: tiene
/// que caer en otro cluster.
fn exceeds_total_gas_cap(test: &StateTest, case: &PostCase, differences: &[String]) -> bool {
    differences
        .first()
        .is_some_and(|message| message.contains(TOTAL_GAS_CAP_REASON))
        && spec_for_fork(&case.fork).is_some_and(|spec| spec.is_enabled(Spec::Amsterdam))
        && test
            .tx
            .gas_limit
            .get(case.gas_index)
            .is_some_and(|gas_limit| *gas_limit >= FIRST_GAS_LIMIT_OVER_TOTAL_CAP)
}

/// El sitio de un caso que diverge solo porque revm resuelve la delegación en un fork
/// anterior a Prague ([`only_an_early_delegation_differs`]).
const EARLY_DELEGATION_SITE: &str = "revm-delega-antes-de-Prague";

/// El sitio, ya renderizado. `String` y no un enum: se usa como clave, se
/// imprime y se persiste, y no hay lógica que despache sobre él.
///
/// `Err` no existe a propósito: un sitio que no se pudo computar es un sitio
/// **nombrado** (`sin-traza`), porque un hallazgo sin cluster se caería del
/// reporte y eso es exactamente lo que el triage tiene que impedir.
pub fn site_of(test: &StateTest, case: &PostCase, differences: &[String]) -> String {
    if only_an_early_delegation_differs(test, case) {
        return EARLY_DELEGATION_SITE.to_owned();
    }
    // Una divergencia de VEREDICTO no tiene sitio en la traza: uno de los dos
    // motores no debería estar ejecutando. Se resuelve del veredicto, y de paso
    // sale gratis — no traza nada.
    if let Some(site) = crate::fuzz::triage::verdict_site(differences) {
        return if exceeds_total_gas_cap(test, case, differences) {
            format!("{site} {TOTAL_GAS_CAP_FACT}")
        } else {
            site
        };
    }
    let Some(spec) = spec_for_fork(&case.fork) else {
        // Un caso fuera de scope no diverge: nunca se corrió.
        return "fork-fuera-de-scope".to_owned();
    };
    let ours = match trace_source::ours_capped(test, case, spec, MAX_TRACE_STEPS) {
        Ok(steps) => steps,
        // Nuestro lado ni siquiera pudo trazar: el sitio es nuestro veredicto.
        Err(_) => return our_verdict_label(test, case, spec),
    };
    let Ok(oracle) = trace_source::revm_capped(test, case, spec, MAX_TRACE_STEPS) else {
        return "oráculo-sin-traza".to_owned();
    };

    match first_divergence_culprit(&ours, &oracle) {
        Culprit::Identical => {
            if ours.len() >= MAX_TRACE_STEPS {
                return "traza-truncada".to_owned();
            }
            // Las trazas coinciden paso a paso: la divergencia está fuera de lo
            // que EIP-3155 registra — liquidación de la tx (gas intrínseco,
            // refund, fees) o los logs emitidos.
            "fuera-de-traza".to_owned()
        }
        // Nuestro lado no ejecutó un solo opcode: el sitio es nuestro veredicto.
        Culprit::OursEmpty => format!("sin-pasos:{}", our_verdict_label(test, case, spec)),
        Culprit::OracleEmpty => "oráculo-sin-pasos".to_owned(),
        // Los dos ejecutan y ya difieren en el PRIMER opcode: la divergencia es
        // anterior a la ejecución (gas intrínseco, el estado de arranque, la
        // resolución del código a correr).
        Culprit::AtStart => "arranque".to_owned(),
        Culprit::Step(step) => match ours.get(step) {
            Some(step) => format!("op:{}", step.op_name),
            None => "sin-paso-culpable".to_owned(),
        },
    }
}

/// Cómo terminó **nuestro** motor, en una palabra y sin valores.
///
/// Se lee de un solo lado a propósito (ver el doc del módulo). El `Debug` del
/// `HaltReason` es el nombre del variante y nada más: un enum cerrado, sin
/// campos, así que no puede colar un valor en la clave: con valores adentro, un
/// solo bug se parte en cientos de clusters.
fn our_verdict_label(test: &StateTest, case: &PostCase, spec: Spec) -> String {
    let Ok(tx) = test.transaction_for(case) else {
        return "caso-no-construible".to_owned();
    };
    let env = test.block_env(spec);
    let state = MemoryState::from_pre(&test.pre).with_block_hashes(test.env.block_hashes.clone());
    match OwnVm::new().execute_tx(&tx, &env, &state) {
        Ok(outcome) => match outcome.result {
            ExecutionResult::Success { .. } => "Success".to_owned(),
            ExecutionResult::Revert { .. } => "Revert".to_owned(),
            ExecutionResult::Halt { reason, .. } => format!("{reason:?}"),
        },
        Err(repo_b_evm::VmError::Consensus(_)) => "tx-rechazada".to_owned(),
        Err(repo_b_evm::VmError::Internal(_)) => "error-interno".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{CaseOutcome, run_case};
    use crate::fixture::FixtureAccount;
    use crate::fuzz::triage::cluster_key;
    use crate::oracle::{VERDICT_TX_VALIDITY, known_cluster};
    use repo_b_common::authorization::delegation_designator;
    use repo_b_common::primitives::{Address, B256, U256};

    const CAP: u64 = 4_294_967_295;

    /// El caso sintético con ese fork y ese gas, y saldo y bloque de sobra: lo
    /// único que puede invalidar la tx es el tope.
    fn case_with(fork: &str, gas_limit: u64) -> (StateTest, PostCase) {
        let mut corpus = crate::fuzz::mutate::synthetic_corpus();
        let Some(case) = corpus.cases.pop() else {
            panic!("corpus sintético vacío");
        };
        let (mut test, mut post) = (case.test, case.post);
        fork.clone_into(&mut post.fork);
        test.env.gas_limit = u64::MAX >> 1;
        test.env.slot_number = Some(0);
        test.tx.gas_limit = vec![gas_limit];
        post.gas_index = 0;
        (test, post)
    }

    fn known_rule(fork: &str, gas_limit: u64, reason: &str) -> Option<&'static str> {
        let (test, post) = case_with(fork, gas_limit);
        let differences = vec![format!(
            "{VERDICT_TX_VALIDITY}: nuestro la RECHAZA (consensus error: invalid \
             transaction: {reason}) y revm la ejecuta"
        )];
        let key = cluster_key(&differences, &site_of(&test, &post, &differences));
        known_cluster(&key).map(|known| known.rule)
    }

    /// Con los dos motores: el borde está en 2^32 y lo que se etiqueta es lo que
    /// el motor dice de verdad.
    #[test]
    fn a_tx_over_the_total_gas_cap_is_a_known_divergence_and_one_at_the_cap_is_none() {
        let (test, post) = case_with("Amsterdam", CAP);
        let at_the_cap = run_case(&test, &post);
        assert!(matches!(at_the_cap, CaseOutcome::Same), "{at_the_cap:?}");

        let (test, post) = case_with("Amsterdam", CAP + 1);
        let CaseOutcome::Diverged { differences } = run_case(&test, &post) else {
            panic!("revm no tiene el tope: tenía que divergir");
        };
        let key = cluster_key(&differences, &site_of(&test, &post, &differences));
        assert!(known_cluster(&key).is_some(), "{key}");
    }

    /// El mismo texto sobre una tx que no pasa el tope, o en un fork que no lo
    /// tiene, es un rechazo INDEBIDO; y pasarlo no excusa otro motivo.
    #[test]
    fn the_total_gas_cap_excuses_nothing_else() {
        assert!(known_rule("Amsterdam", CAP + 1, TOTAL_GAS_CAP_REASON).is_some());
        assert_eq!(known_rule("Amsterdam", CAP, TOTAL_GAS_CAP_REASON), None);
        assert_eq!(known_rule("Osaka", CAP + 1, TOTAL_GAS_CAP_REASON), None);
        for reason in [
            "gas limit de la tx excede 2^24 - 1 (EIP-7825)",
            "gas limit de la tx excede 2^24 (EIP-7825)",
            "nonce too low",
        ] {
            assert_eq!(known_rule("Amsterdam", CAP + 1, reason), None, "{reason}");
        }
    }

    /// Un remitente cuyo código es `code`, en `fork`, con el resto de la tx válido.
    fn sender_with_code(fork: &str, code: &[u8]) -> (StateTest, PostCase) {
        let (mut test, post) = case_with(fork, 100_000);
        let sender = test.tx.sender;
        let Some(account) = test.pre.get_mut(&sender) else {
            panic!("el sintético no trae a su remitente");
        };
        account.code = code.to_vec().into();
        (test, post)
    }

    fn rule_of(test: &StateTest, post: &PostCase, differences: &[String]) -> Option<&'static str> {
        known_cluster(&cluster_key(differences, &site_of(test, post, differences)))
            .map(|known| known.rule)
    }

    /// Con los dos motores, en los forks de los dos lados del borde y con el código
    /// de los dos lados de la forma exacta.
    #[test]
    fn only_a_delegation_before_prague_is_a_known_divergence() {
        let designator = delegation_designator(Address::repeat_byte(0x44)).to_vec();
        for fork in ["Paris", "Shanghai", "Cancun"] {
            let (test, post) = sender_with_code(fork, &designator);
            let CaseOutcome::Diverged { differences } = run_case(&test, &post) else {
                panic!("{fork}: revm acepta a ese remitente: tenía que divergir");
            };
            assert!(rule_of(&test, &post, &differences).is_some(), "{fork}");
        }
        let longer = [designator.as_slice(), &[0]].concat();
        let other_version = [&[0xEF, 0x01, 0x01], &designator[3..]].concat();
        for (fork, code) in [
            ("Prague", &designator),
            ("Osaka", &designator),
            ("Cancun", &longer),
            ("Cancun", &other_version),
        ] {
            let (test, post) = sender_with_code(fork, code);
            let outcome = run_case(&test, &post);
            assert!(!matches!(outcome, CaseOutcome::Diverged { .. }), "{fork}");
            // Si uno de esos divergiera, sería nuevo.
            let rejection = vec![format!(
                "{VERDICT_TX_VALIDITY}: nuestro la RECHAZA (consensus error: invalid \
                 transaction: el sender tiene código (EIP-3607)) y revm la ejecuta"
            )];
            assert_eq!(rule_of(&test, &post, &rejection), None, "{fork}");
        }
    }

    /// Desde Prague una delegación que no se aplica es un bug, aunque revm con el código
    /// literal coincida: acá nadie la toca y coincide siempre.
    #[test]
    fn from_prague_on_the_shape_excuses_nothing() {
        for fork in ["Prague", "Osaka", "Amsterdam"] {
            let (mut test, post) = case_with(fork, 100_000);
            test.pre
                .insert(Address::repeat_byte(0x55), delegated_account());
            let differences = vec!["gas_used: nuestro 1 vs revm 2 (delta -1)".to_owned()];
            assert_eq!(rule_of(&test, &post, &differences), None, "{fork}");
        }
    }

    fn delegated_account() -> FixtureAccount {
        FixtureAccount {
            balance: U256::ZERO,
            nonce: 1,
            code: delegation_designator(Address::repeat_byte(0x44)),
            storage: std::collections::BTreeMap::new(),
        }
    }

    /// Un caso con esa forma y OTRA causa conserva el cluster de la otra. Acá, una
    /// delegación que nadie toca y una tx que pasa el tope de blobs de Cancun.
    #[test]
    fn an_early_delegation_does_not_cover_another_cause() {
        let (mut test, post) = case_with("Cancun", 100_000);
        test.env.excess_blob_gas = Some(0);
        test.tx.gas_price = None;
        test.tx.max_fee_per_gas = Some(1_000);
        test.tx.max_priority_fee_per_gas = Some(0);
        test.tx.max_fee_per_blob_gas = Some(1);
        test.tx.blob_versioned_hashes = Some(vec![B256::repeat_byte(0x01); 7]);
        test.pre
            .insert(Address::repeat_byte(0x55), delegated_account());
        let CaseOutcome::Diverged { differences } = run_case(&test, &post) else {
            panic!("revm no mira el tope de blobs: tenía que divergir");
        };
        let rule = rule_of(&test, &post, &differences);
        assert!(
            rule.is_some_and(|rule| rule.contains("tope de blobs")),
            "{rule:?}"
        );
    }
}
