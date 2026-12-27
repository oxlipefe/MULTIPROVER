//! El guest como segundo juez de los bloques que el driver rechaza.
//!
//! El driver rechaza un bloque por su header o su cuerpo (antes de ejecutar) o
//! a mitad de la ejecución (antes de `finish_block`). En los dos casos el guest
//! recibe el mismo bloque por bytes y tiene que rechazarlo por la misma regla:
//! aceptarlo es un bloque inválido probado como válido, y rechazarlo por otra
//! regla es que los dos no aplicaron la misma.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use repo_b_common::primitives::Bytes;
use repo_b_evm::types::Spec;
use repo_b_guest::GuestError;
use repo_b_guest::journal::Mode;

use super::driver::{FailKind, Failure, RunBlock};
use super::fixture::{BlockHeader, BlockchainTest, TestBlock};
use crate::ratchet::{ForkCounts, UNDER_CONSTRUCTION, is_under_construction, under_construction};

/// Qué hizo el guest con un bloque que el driver rechazó durante la ejecución.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GuestVerdict {
    /// Lo rechazó por la clase de regla equivalente a la del driver.
    Attributed,
    /// Lo rechazó porque el witness parcial no le alcanzó. NO es un acierto de
    /// la regla y **falla el caso**: el witness sale de todo lo que el driver
    /// leyó hasta el rechazo, así que tiene que alcanzarle. Aceptarlo como
    /// neutro dejaría pasar un guest (o un input) que no juzga nada.
    Unattributed,
    /// Lo rechazó por otra clase de regla: falla el caso, igual que aceptarlo,
    /// porque la regla que el driver aplicó no es la que el guest aplicó.
    OtherClass,
    /// Lo ACEPTÓ. Es un bloque inválido probado como válido.
    Accepted,
}

impl GuestVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attributed => "atribuido",
            Self::Unattributed => "no atribuido (witness)",
            Self::OtherClass => "otra clase",
            Self::Accepted => "ACEPTADO",
        }
    }

    /// Qué hizo mal el guest, si algo: todo veredicto que no sea atribuido
    /// falla el caso.
    #[must_use]
    pub fn failure(self) -> Option<&'static str> {
        match self {
            Self::Attributed => None,
            Self::Unattributed => Some("no lo pudo juzgar: el witness no le alcanzó"),
            Self::OtherClass => Some("lo rechazó por otra regla"),
            Self::Accepted => Some("lo ACEPTÓ"),
        }
    }
}

/// Cómo empieza el texto de un `VmError` que es el estado que no pudo contestar.
/// El guest conserva el error del motor como texto (`GuestError::Vm`), así que
/// la taxonomía de `evm::error` se lee de su `Display`.
const VM_STATE_ACCESS_PREFIX: &str = "internal error: state access";

/// Qué error tiene que devolver el guest para que su rechazo sea la MISMA
/// regla que la del driver. Lo arma el driver en el punto del rechazo, con el
/// error que tiene en la mano: no se deduce después de la clase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestRule {
    /// Exactamente este error: el guest corre el mismo crate de bloque y la
    /// misma política de system calls sobre el mismo bloque, así que el error
    /// es comparable campo por campo.
    Exact(GuestError),
    /// Un rechazo de la ruta de firma de la tx `index`. El texto del motivo es
    /// del decoder del guest, que el driver no corre (arma la tx desde el JSON
    /// del fixture): se exige la clase y el índice.
    SignatureOf(usize),
    /// El RLP crudo del bloque no decodifica.
    Undecodable,
}

impl GuestRule {
    #[must_use]
    pub fn matches(&self, error: &GuestError) -> bool {
        use repo_b_block::BlockError as B;
        match self {
            Self::Exact(expected) => error == expected,
            Self::SignatureOf(index) => matches!(
                error,
                GuestError::Signature(msg) if msg.starts_with(&format!("tx {index}: "))
            ),
            Self::Undecodable => matches!(
                error,
                GuestError::Block(B::BlockRlp(_) | B::HeaderRlp(_) | B::HeaderTrailingBytes { .. })
            ),
        }
    }
}

/// ¿El guest no pudo juzgar el bloque porque el witness no le alcanzó? Es un
/// error de witness o una lectura de estado que el motor no pudo hacer.
fn is_witness_shortfall(error: &GuestError) -> bool {
    match error {
        GuestError::Witness(_) => true,
        GuestError::Vm { message, .. } => message.starts_with(VM_STATE_ACCESS_PREFIX),
        _ => false,
    }
}

/// El veredicto del guest contra la regla que el driver aplicó.
///
/// Un witness insuficiente se separa antes de mirar la regla: no es la regla
/// que falla, es el guest que no llegó a evaluarla. Sin regla (un rechazo que
/// el driver no supo describir) nada es atribuible: fail-closed.
pub fn classify_guest_rejection<T>(
    rule: Option<&GuestRule>,
    guest: &Result<T, GuestError>,
) -> GuestVerdict {
    let Err(error) = guest else {
        return GuestVerdict::Accepted;
    };
    if is_witness_shortfall(error) {
        return GuestVerdict::Unattributed;
    }
    match rule {
        Some(rule) if rule.matches(error) => GuestVerdict::Attributed,
        _ => GuestVerdict::OtherClass,
    }
}

/// ¿Una clase de rechazo sale del lifecycle (antes de `finish_block`) y no de
/// las reglas de header o cuerpo? Son las que juzga
/// [`guest_rejects_execution`]; el reporte de `--witness-blocks` exige que el
/// guest haya visto exactamente esa cantidad de bloques.
pub fn is_mid_execution(kind: FailKind) -> bool {
    matches!(
        kind,
        FailKind::ExecuteError
            | FailKind::Signature
            | FailKind::Envelope
            | FailKind::SystemCall
            | FailKind::SystemContractEmpty
            | FailKind::Requests
            | FailKind::BlockAccessListSize
            | FailKind::DepositLayout
    )
}

/// Lo que el guest hizo con los rechazos, que se llena durante la corrida.
/// `registered` lo completa el eje al terminar.
pub static JUDGEMENT: Mutex<Judgement> = Mutex::new(Judgement {
    seen: BTreeMap::new(),
    registered: ForkCounts::new(),
    header: ForkCounts::new(),
});

/// **Un bloque que el driver rechaza durante la ejecución, el guest también.**
///
/// El witness sale del log del grabador hasta el punto de falla: es todo lo
/// que la ejecución del driver leyó, y el guest corre el mismo lifecycle, así
/// que debería alcanzarle para llegar a la misma regla. Contrato duro: el guest
/// rechaza el bloque por la misma regla que el driver. Aceptarlo, rechazarlo
/// por otra regla o no poder juzgarlo (witness insuficiente) falla el caso.
pub(super) fn guest_rejects_execution(
    args: &RunBlock<'_>,
    log: &repo_b_witness::AccessLog,
    failure: &Failure,
) -> Option<Failure> {
    let number = args.header.fields.number;
    let witness = crate::witness_build::build_block(
        args.pre,
        log,
        args.chain,
        number,
        &crate::witness_build::ShapeChanges::default(),
    );
    let input = guest_input_of(args, &witness);
    let bytes = repo_b_guest::codec::encode_block_input(&input);
    let guest = repo_b_guest::codec::decode_block_input(&bytes)
        .map_err(|_| repo_b_guest::GuestError::Input("el input no decodifica"))
        .and_then(|decoded| repo_b_guest::run_block_input(Mode::Full, &decoded));
    let verdict = classify_guest_rejection(failure.guest_rule.as_deref(), &guest);
    if let Ok(mut judgement) = JUDGEMENT.lock() {
        let entry = judgement
            .seen
            .entry((args.test.network.clone(), failure.kind.as_str(), verdict))
            .or_default();
        *entry = entry.saturating_add(1);
    }
    verdict.failure().map(|what| {
        Failure::new(
            FailKind::Witness,
            args.shape,
            format!(
                "bloque {number}: el driver lo rechaza por `{}` ({}) y el guest {what}: {guest:?}",
                failure.kind.as_str(),
                failure.message
            ),
        )
    })
}

/// El input del guest para este bloque: el bloque **tal como viaja** (el `rlp`
/// del fixture, que es lo que un cliente recibe y lo que mide EIP-7934), el
/// fork, el `chain_id` y el witness sin `keys`. Nada más: el `env`, el
/// `pre_state_root` y las system calls los deriva el guest.
pub(super) fn guest_input_of(
    args: &RunBlock<'_>,
    witness: &repo_b_common::witness::ExecutionWitness,
) -> repo_b_guest::codec::BlockInput {
    repo_b_guest::codec::BlockInput {
        fork: args.spec,
        chain_id: args.test.chain_id,
        block: args.block.rlp.clone(),
        witness: repo_b_common::witness::ExecutionWitness {
            keys: Vec::new(),
            ..witness.clone()
        },
    }
}

/// **Un bloque que el driver rechaza por su header o su cuerpo, el guest
/// también, por la misma regla.** El witness es solo el padre: la validación
/// del guest corre antes de tocar el estado, así que el rechazo tiene que
/// llegar antes de que falte un nodo. Se exige el error que el driver produjo
/// ([`GuestRule`]): el mismo `BlockError`, o un error de decodificación si el
/// driver no pudo decodificar el header. Un input que no se puede armar falla
/// el caso: no juzgar no es pasar.
pub(super) fn guest_rejects_header(
    spec: Spec,
    test: &BlockchainTest,
    block: &TestBlock,
    head: &BlockHeader,
    failure: &Failure,
) -> Option<Failure> {
    let shape = failure.detail.as_str();
    let input = repo_b_guest::codec::BlockInput {
        fork: spec,
        chain_id: test.chain_id,
        block: block.rlp.clone(),
        witness: repo_b_common::witness::ExecutionWitness {
            headers: vec![Bytes::from(head.fields.rlp())],
            ..Default::default()
        },
    };
    let bytes = repo_b_guest::codec::encode_block_input(&input);
    let guest = repo_b_guest::codec::decode_block_input(&bytes)
        .map_err(|_| GuestError::Input("el input no decodifica"))
        .and_then(|decoded| repo_b_guest::run_block_input(Mode::Full, &decoded));
    let verdict = classify_guest_rejection(failure.guest_rule.as_deref(), &guest);
    let Some(what) = verdict.failure() else {
        if let Ok(mut judgement) = JUDGEMENT.lock() {
            crate::ratchet::bump(&mut judgement.header, &test.network, 1);
        }
        return None;
    };
    Some(Failure::new(
        FailKind::Witness,
        shape,
        format!(
            "el hijo del bloque {}: el driver lo rechaza por `{}` ({}) y el guest {what}: {guest:?}",
            head.fields.number,
            failure.kind.as_str(),
            failure.message
        ),
    ))
}

/// El baseline del eje: cuántos rechazos juzgó el guest, por clase y
/// veredicto, y cuántos por su header o su cuerpo. Pineado EXACTO en los dos
/// sentidos: que bajen los atribuidos es una regresión, y que suban (o
/// aparezca una clase) es un cambio que se firma en un commit explícito. Sin
/// esto, "el guest vio todo lo que el eje registró" pasaría con 0 de 0.
///
/// Cada red terminada tiene su pin en `by_network` y cada fork en construcción el
/// suyo en `under_construction`, para que un número de uno no compense el de otro.
/// Los totales de los terminados se pinean además aparte.
fn baseline_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("witness-blocks-baseline.json")
}

/// La clave de un veredicto en el baseline: `<clase> ⇒ <veredicto>`.
fn verdict_key(kind: &str, verdict: GuestVerdict) -> String {
    format!("{kind} ⇒ {}", verdict.as_str())
}

/// Lo que el eje midió sobre los rechazos, todo por red del caso.
#[derive(Debug, Default, Clone)]
pub struct Judgement {
    /// Los rechazos a mitad de ejecución que el guest vio, por clase y
    /// veredicto. Incluye los de casos que después fallan.
    pub seen: BTreeMap<(String, &'static str, GuestVerdict), u64>,
    /// Los que el eje registró: solo los de casos que pasan.
    pub registered: ForkCounts,
    /// Los rechazados por su header o su cuerpo.
    pub header: ForkCounts,
}

/// Los conteos de un grupo de forks, en la forma del baseline.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Pin {
    mid_execution: BTreeMap<String, u64>,
    header: u64,
}

impl Judgement {
    fn seen_in(&self, fork: &str) -> u64 {
        self.seen
            .iter()
            .filter(|((f, _, _), _)| f == fork)
            .map(|(_, count)| *count)
            .sum()
    }

    /// Lo medido en los forks que `keep` elige.
    fn pin_of(&self, keep: impl Fn(&str) -> bool) -> Pin {
        let mut pin = Pin::default();
        for ((fork, kind, verdict), count) in &self.seen {
            if keep(fork) {
                crate::ratchet::bump(&mut pin.mid_execution, &verdict_key(kind, *verdict), *count);
            }
        }
        pin.header = self
            .header
            .iter()
            .filter(|(fork, _)| keep(fork))
            .map(|(_, count)| *count)
            .sum();
        pin
    }

    /// El juicio completo contra el baseline commiteado.
    ///
    /// # Errors
    /// El baseline falta, no parsea o le falta un campo, o algún conteo difiere.
    pub fn check_ratchet(&self) -> Result<(), String> {
        self.check(&crate::ratchet::read_baseline(&baseline_path())?)
    }

    fn check(&self, baseline: &serde_json::Value) -> Result<(), String> {
        let mut diffs = Vec::new();
        self.check_finished(baseline, &mut diffs)?;
        for fork in under_construction() {
            self.check_under_construction(fork, baseline, &mut diffs)?;
        }
        if let Some(pinned) = baseline
            .get("under_construction")
            .and_then(serde_json::Value::as_object)
        {
            for fork in pinned.keys().filter(|f| !is_under_construction(f)) {
                diffs.push(format!(
                    "`under_construction.{fork}`: {fork} es un fork terminado, no admite un pin propio"
                ));
            }
        }
        if diffs.is_empty() {
            return Ok(());
        }
        Err(format!(
            "el juicio del guest se movió contra su baseline ({}): {}. Si es un cambio \
             deliberado, se firma moviendo el baseline en un commit explícito.",
            baseline_path().display(),
            diffs.join("; ")
        ))
    }

    /// Un fork terminado no tiene casos que fallen, así que el guest tiene que
    /// haber visto exactamente los rechazos que el eje registró, red por red: si
    /// el camino se apagara en silencio, nada más lo diría.
    fn check_finished(
        &self,
        baseline: &serde_json::Value,
        diffs: &mut Vec<String>,
    ) -> Result<(), String> {
        let forks: BTreeSet<&str> = self
            .seen
            .keys()
            .map(|(fork, _, _)| fork.as_str())
            .chain(self.registered.keys().map(String::as_str))
            .filter(|fork| !is_under_construction(fork))
            .collect();
        for fork in forks {
            let (seen, registered) = (
                self.seen_in(fork),
                self.registered.get(fork).copied().unwrap_or_default(),
            );
            if seen != registered {
                diffs.push(format!(
                    "{fork}: el guest vio {seen} rechazos a mitad de ejecución y el eje \
                     registró {registered}"
                ));
            }
        }
        ratchet_diff(
            "forks terminados",
            &read_pin(baseline)?,
            &self.pin_of(|fork| !is_under_construction(fork)),
            diffs,
        );
        self.check_networks(baseline, diffs)
    }

    /// El juicio de cada red terminada contra su propio pin. Se recorren las
    /// pineadas y las medidas: una que esté de un solo lado es una diferencia.
    fn check_networks(
        &self,
        baseline: &serde_json::Value,
        diffs: &mut Vec<String>,
    ) -> Result<(), String> {
        let pinned = baseline
            .get("by_network")
            .and_then(serde_json::Value::as_object)
            .ok_or("el baseline no trae `by_network`")?;
        let measured = self
            .seen
            .keys()
            .map(|(network, _, _)| network)
            .chain(self.header.keys())
            .filter(|network| !is_under_construction(network));
        for network in pinned.keys().chain(measured).collect::<BTreeSet<_>>() {
            if is_under_construction(network) {
                diffs.push(format!(
                    "`by_network.{network}`: {network} está en construcción, su pin va en \
                     `under_construction`"
                ));
                continue;
            }
            let pin = match pinned.get(network) {
                Some(value) => read_pin(value).map_err(|e| format!("{network}: {e}"))?,
                None => Pin::default(),
            };
            ratchet_diff(network, &pin, &self.pin_of(|f| f == network), diffs);
        }
        Ok(())
    }

    /// En un fork en construcción el eje no registra los rechazos de los casos
    /// que fallan y el guest sí los ve, así que los dos números difieren. Cada
    /// uno se compara contra su propio pin.
    fn check_under_construction(
        &self,
        fork: &str,
        baseline: &serde_json::Value,
        diffs: &mut Vec<String>,
    ) -> Result<(), String> {
        let pinned = baseline
            .get("under_construction")
            .and_then(|v| v.get(fork))
            .ok_or_else(|| format!("el baseline no trae `under_construction.{fork}`"))?;
        ratchet_diff(fork, &read_pin(pinned)?, &self.pin_of(|f| f == fork), diffs);
        let want = read_count(pinned, "registered_mid_execution")?;
        let got = self.registered.get(fork).copied().unwrap_or_default();
        if want != got {
            diffs.push(format!(
                "{fork}: `registered_mid_execution`: baseline {want}, medido {got}"
            ));
        }
        Ok(())
    }

    /// Rechazos a mitad de ejecución que el guest no atribuyó a la regla del
    /// driver, en cualquier fork.
    #[must_use]
    pub fn unattributed(&self) -> u64 {
        self.seen
            .iter()
            .filter(|((_, _, verdict), _)| *verdict != GuestVerdict::Attributed)
            .map(|(_, count)| *count)
            .sum()
    }

    pub fn print(&self) {
        for (title, building) in [("forks terminados", false), ("en construcción", true)] {
            if building && UNDER_CONSTRUCTION.is_empty() {
                continue;
            }
            let keep = |fork: &str| is_under_construction(fork) == building;
            let pin = self.pin_of(keep);
            let sum = |counts: &ForkCounts| -> u64 {
                counts
                    .iter()
                    .filter(|(fork, _)| keep(fork))
                    .map(|(_, count)| *count)
                    .sum()
            };
            let seen: u64 = pin.mid_execution.values().sum();
            let registered = sum(&self.registered);
            eprintln!(
                "{title}: el guest vio {seen} bloques rechazados a mitad de ejecución (el eje \
                 registró {registered}) y rechazó {} por su header o su cuerpo",
                pin.header
            );
            for (key, count) in &pin.mid_execution {
                eprintln!("  {count:>7}  {key}");
            }
            if building {
                eprintln!(
                    "[KNOWN] fork en construcción: {} rechazos son de casos que fallan y el eje \
                     no registra",
                    seen.saturating_sub(registered)
                );
            }
        }
    }
}

fn read_count(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("el baseline no trae el conteo `{field}`"))
}

fn read_pin(value: &serde_json::Value) -> Result<Pin, String> {
    let mid_execution = value
        .get("guest_mid_execution")
        .and_then(serde_json::Value::as_object)
        .ok_or("el baseline no trae `guest_mid_execution`")?
        .iter()
        .map(|(key, value)| {
            value
                .as_u64()
                .map(|count| (key.clone(), count))
                .ok_or_else(|| format!("`{key}` no es un conteo"))
        })
        .collect::<Result<_, String>>()?;
    Ok(Pin {
        mid_execution,
        header: read_count(value, "guest_header_rejected")?,
    })
}

/// Las diferencias entre lo pineado y lo medido, en los dos sentidos.
fn ratchet_diff(group: &str, pinned: &Pin, measured: &Pin, diffs: &mut Vec<String>) {
    for key in pinned
        .mid_execution
        .keys()
        .chain(measured.mid_execution.keys())
        .collect::<BTreeSet<_>>()
    {
        let (want, got) = (
            pinned.mid_execution.get(key).copied().unwrap_or(0),
            measured.mid_execution.get(key).copied().unwrap_or(0),
        );
        if want != got {
            diffs.push(format!("{group}: `{key}`: baseline {want}, medido {got}"));
        }
    }
    if pinned.header != measured.header {
        diffs.push(format!(
            "{group}: rechazos por header o cuerpo: baseline {}, medido {}",
            pinned.header, measured.header
        ));
    }
}

#[cfg(test)]
mod tests {
    use crate::ratchet::FUTURE;
    use repo_b_evm::error::{ConsensusError, InternalError, VmError};

    use super::*;

    /// Solo un veredicto atribuido pasa: no poder juzgar el bloque por falta de
    /// witness falla igual que aceptarlo.
    #[test]
    fn only_an_attributed_verdict_passes_the_case() {
        assert_eq!(GuestVerdict::Attributed.failure(), None);
        for verdict in [
            GuestVerdict::Unattributed,
            GuestVerdict::OtherClass,
            GuestVerdict::Accepted,
        ] {
            assert!(verdict.failure().is_some(), "{verdict:?}");
        }
    }

    fn verdict(rule: &GuestRule, guest: GuestError) -> GuestVerdict {
        classify_guest_rejection(Some(rule), &Err::<(), _>(guest))
    }

    /// Un rechazo por witness insuficiente NUNCA es un acierto de la regla, y
    /// un `Ok` es un bloque inválido aceptado, sea cual sea la regla.
    #[test]
    fn a_witness_shortfall_is_never_attributed_and_ok_is_accepted() {
        let state_access = VmError::Internal(InternalError::StateAccess(
            repo_b_evm::error::StateError::Database("falta un nodo".to_owned()),
        ));
        for rule in [
            GuestRule::Exact(GuestError::Vm {
                message: "consensus error: nonce invalid: expected 1, got 0".to_owned(),
                tx: Some(0),
            }),
            GuestRule::Undecodable,
            GuestRule::SignatureOf(0),
            GuestRule::Exact(GuestError::Witness("falta un nodo".to_owned())),
        ] {
            assert_eq!(
                verdict(&rule, GuestError::Witness("falta un nodo".to_owned())),
                GuestVerdict::Unattributed,
                "{rule:?}"
            );
            assert_eq!(
                verdict(&rule, GuestError::vm(&state_access, Some(0))),
                GuestVerdict::Unattributed,
                "{rule:?}"
            );
            assert_eq!(
                classify_guest_rejection(Some(&rule), &Ok::<(), GuestError>(())),
                GuestVerdict::Accepted,
                "{rule:?}"
            );
        }
    }

    /// Sin regla no hay atribución posible: un rechazo que el driver no supo
    /// describir no lo puede confirmar el guest.
    #[test]
    fn without_a_rule_nothing_is_attributed() {
        let any = Err::<(), _>(GuestError::Signature("tx 0: r = 0".to_owned()));
        assert_eq!(
            classify_guest_rejection(None, &any),
            GuestVerdict::OtherClass
        );
    }

    /// Los errores de bloque y de system call se comparan por VARIANTE CONCRETA,
    /// no por la familia del `GuestError`: un rechazo de header no confirma
    /// uno de requests, y "sin código" no confirma "falló".
    #[test]
    fn block_and_system_call_errors_are_compared_by_their_concrete_variant() {
        use repo_b_block::BlockError as B;
        use repo_b_common::primitives::{Address, B256};
        let requests = B::RequestsHash {
            declared: B256::ZERO,
            computed: B256::repeat_byte(1),
        };
        let rule = GuestRule::Exact(GuestError::Block(requests.clone()));
        assert_eq!(
            verdict(&rule, GuestError::Block(requests)),
            GuestVerdict::Attributed
        );
        for other in [
            B::NonZeroDifficulty,
            B::DepositLayout { reason: "x" },
            B::WithdrawalsRoot {
                declared: B256::ZERO,
                computed: B256::ZERO,
            },
            B::RequestsHash {
                declared: B256::ZERO,
                computed: B256::repeat_byte(2),
            },
        ] {
            assert_eq!(
                verdict(&rule, GuestError::Block(other.clone())),
                GuestVerdict::OtherClass,
                "{other:?}"
            );
        }

        let address = Address::repeat_byte(0x70);
        let empty = GuestRule::Exact(GuestError::SystemContractEmpty(address));
        let failed = repo_b_evm::result::ExecutionResult::Revert {
            gas_used: 1,
            gas_refunded: 0,
            output: Bytes::new(),
        };
        let failed = GuestError::SystemCall {
            address,
            result: failed,
        };
        assert_eq!(
            verdict(&empty, GuestError::SystemContractEmpty(address)),
            GuestVerdict::Attributed
        );
        assert_eq!(verdict(&empty, failed.clone()), GuestVerdict::OtherClass);
        assert_eq!(
            verdict(&empty, GuestError::SystemContractEmpty(Address::ZERO)),
            GuestVerdict::OtherClass
        );
        assert_eq!(
            verdict(
                &GuestRule::Exact(failed.clone()),
                GuestError::SystemContractEmpty(address)
            ),
            GuestVerdict::OtherClass
        );
        assert_eq!(
            verdict(&GuestRule::Exact(failed.clone()), failed),
            GuestVerdict::Attributed
        );
    }

    /// La firma se exige con su índice; el decode del header, como error de
    /// decodificación y no como otra regla de bloque.
    #[test]
    fn signature_and_undecodable_rules_name_their_index_and_their_class() {
        use repo_b_block::BlockError as B;
        let sig = GuestRule::SignatureOf(2);
        assert_eq!(
            verdict(&sig, GuestError::Signature("tx 2: s alto".to_owned())),
            GuestVerdict::Attributed
        );
        for other in [
            GuestError::Signature("tx 1: s alto".to_owned()),
            GuestError::Signature("tx 21: s alto".to_owned()),
            GuestError::Block(B::NonZeroNonce),
        ] {
            assert_eq!(
                verdict(&sig, other.clone()),
                GuestVerdict::OtherClass,
                "{other:?}"
            );
        }
        let undecodable = GuestRule::Undecodable;
        assert_eq!(
            verdict(
                &undecodable,
                GuestError::Block(B::HeaderTrailingBytes { trailing: 1 })
            ),
            GuestVerdict::Attributed
        );
        assert_eq!(
            verdict(&undecodable, GuestError::Block(B::NonZeroDifficulty)),
            GuestVerdict::OtherClass
        );
    }

    /// Un rechazo del motor solo lo confirma EL MISMO error de consenso: otra
    /// variante, otros valores o un error interno que no es de estado son otra
    /// regla. Los textos salen del `Display` real del motor, no de un literal.
    #[test]
    fn an_engine_rejection_is_confirmed_only_by_the_same_consensus_error() {
        let nonce = |expected, actual| {
            GuestError::vm(
                &VmError::Consensus(ConsensusError::NonceInvalid { expected, actual }),
                Some(3),
            )
        };
        let rule = GuestRule::Exact(nonce(1, 0));
        assert_eq!(verdict(&rule, nonce(1, 0)), GuestVerdict::Attributed);
        let balance = VmError::Consensus(ConsensusError::InsufficientBalance {
            required: "1".to_owned(),
            available: "0".to_owned(),
        });
        let engine_bug = VmError::Internal(InternalError::EvmInternal("bug".to_owned()));
        for other in [
            nonce(2, 0),
            GuestError::vm(&balance, Some(3)),
            GuestError::vm(&engine_bug, Some(3)),
        ] {
            assert_eq!(
                verdict(&rule, other.clone()),
                GuestVerdict::OtherClass,
                "{other:?}"
            );
        }
    }

    /// El mismo error de consenso en OTRA tx no es el mismo rechazo: el driver
    /// rechazó la tx 3 y un guest que rechaza la tx 1 (o fuera de una tx) por
    /// el mismo texto no aplicó la regla en el mismo lugar.
    #[test]
    fn an_engine_rejection_in_another_tx_is_not_attributed() {
        let nonce = VmError::Consensus(ConsensusError::NonceInvalid {
            expected: 1,
            actual: 0,
        });
        let rule = GuestRule::Exact(GuestError::vm(&nonce, Some(3)));
        assert_eq!(
            verdict(&rule, GuestError::vm(&nonce, Some(3))),
            GuestVerdict::Attributed
        );
        for tx in [Some(1), Some(4), None] {
            assert_eq!(
                verdict(&rule, GuestError::vm(&nonce, tx)),
                GuestVerdict::OtherClass,
                "{tx:?}"
            );
        }
    }

    const REQUESTS: &str = "requests";

    fn judgement(osaka: u64, amsterdam: u64) -> Judgement {
        let forks =
            |o: u64, a: u64| ForkCounts::from([("Osaka".to_owned(), o), (FUTURE.to_owned(), a)]);
        Judgement {
            seen: BTreeMap::from([
                (
                    ("Osaka".to_owned(), REQUESTS, GuestVerdict::Attributed),
                    osaka,
                ),
                (
                    (FUTURE.to_owned(), REQUESTS, GuestVerdict::Attributed),
                    amsterdam,
                ),
            ]),
            registered: forks(osaka, 1),
            header: forks(5, 6),
        }
    }

    #[track_caller]
    fn rejects(result: &Result<(), String>, needles: &[&str]) {
        let Err(e) = result else {
            panic!("tiene que romper el eje");
        };
        for needle in needles {
            assert!(e.contains(needle), "falta `{needle}` en: {e}");
        }
    }

    fn pinned() -> serde_json::Value {
        serde_json::json!({
            "guest_mid_execution": {"requests ⇒ atribuido": 2},
            "guest_header_rejected": 5,
            "by_network": {"Osaka": {
                "guest_mid_execution": {"requests ⇒ atribuido": 2},
                "guest_header_rejected": 5,
            }},
            "under_construction": {FUTURE: {
                "guest_mid_execution": {"requests ⇒ atribuido": 4},
                "guest_header_rejected": 6,
                "registered_mid_execution": 1,
            }},
        })
    }

    /// El trinquete exige igualdad en los dos sentidos: un atribuido de menos
    /// rompe, uno de más también, y una clase o un veredicto nuevos también. En
    /// un fork en construcción, que el guest vea más que el eje es lo pineado.
    #[test]
    fn the_ratchet_pins_every_count_both_ways() {
        assert_eq!(judgement(2, 4).check(&pinned()), Ok(()));
        for (osaka, amsterdam) in [(1, 4), (3, 4), (0, 4), (2, 3), (2, 5), (2, 0)] {
            assert!(
                judgement(osaka, amsterdam).check(&pinned()).is_err(),
                "{osaka} {amsterdam}"
            );
        }
        for fork in ["Osaka", FUTURE] {
            let mut new_verdict = judgement(2, 4);
            new_verdict
                .seen
                .insert((fork.to_owned(), REQUESTS, GuestVerdict::Unattributed), 1);
            assert!(new_verdict.check(&pinned()).is_err(), "{fork}");
            assert_eq!(new_verdict.unattributed(), 1);
            type Field = fn(&mut Judgement) -> &mut ForkCounts;
            let fields: [Field; 2] = [|j| &mut j.header, |j| &mut j.registered];
            for change in fields {
                let mut moved = judgement(2, 4);
                crate::ratchet::bump(change(&mut moved), fork, 1);
                assert!(moved.check(&pinned()).is_err(), "{fork}");
            }
        }
    }

    /// Un rechazo de más en Amsterdam no tapa uno de menos en Osaka.
    #[test]
    fn a_fork_under_construction_does_not_compensate_a_finished_one() {
        assert!(judgement(1, 5).check(&pinned()).is_err());
        assert!(judgement(3, 3).check(&pinned()).is_err());
    }

    /// Dos redes terminadas no se compensan entre sí: la igualdad entre lo que
    /// el guest vio y lo que el eje registró es red por red.
    #[test]
    fn seen_and_registered_agree_network_by_network() {
        let mut crossed = judgement(2, 4);
        crossed.registered.insert("Osaka".to_owned(), 1);
        crossed.registered.insert("Prague".to_owned(), 1);
        let Err(e) = crossed.check(&pinned()) else {
            panic!("dos redes se compensaron");
        };
        assert!(e.contains("Osaka") && e.contains("Prague"), "{e}");
    }

    /// **La compensación**: los totales no cambian, y una red perdió un rechazo que
    /// otra ganó. Vale para los de header y para cada clase de los de ejecución.
    #[test]
    fn two_finished_networks_do_not_compensate_each_other() {
        let mut by_header = judgement(2, 4);
        by_header.header.insert("Osaka".to_owned(), 4);
        by_header.header.insert("Prague".to_owned(), 1);
        rejects(
            &by_header.check(&pinned()),
            &[
                "Osaka: rechazos por header o cuerpo: baseline 5, medido 4",
                "Prague: rechazos por header o cuerpo: baseline 0, medido 1",
            ],
        );

        let mut by_class = judgement(1, 4);
        by_class
            .seen
            .insert(("Prague".to_owned(), REQUESTS, GuestVerdict::Attributed), 1);
        by_class.registered.insert("Prague".to_owned(), 1);
        rejects(
            &by_class.check(&pinned()),
            &[
                "Osaka: `requests ⇒ atribuido`: baseline 2, medido 1",
                "Prague: `requests ⇒ atribuido`: baseline 0, medido 1",
            ],
        );
    }

    /// Una red pineada que ya no se mide rompe: su pin no se saltea por no tener
    /// contraparte.
    #[test]
    fn a_pinned_network_that_is_not_measured_is_a_difference() {
        let mut extra = pinned();
        extra["by_network"]["Prague"] = serde_json::json!({
            "guest_mid_execution": {},
            "guest_header_rejected": 3,
        });
        rejects(
            &judgement(2, 4).check(&extra),
            &["Prague: rechazos por header o cuerpo: baseline 3, medido 0"],
        );
    }

    /// Un fork en construcción se pinea en un solo lugar.
    #[test]
    fn a_fork_under_construction_is_not_pinned_by_network() {
        let mut twice = pinned();
        twice["by_network"][FUTURE] = twice["under_construction"][FUTURE].clone();
        rejects(
            &judgement(2, 4).check(&twice),
            &[&format!("`by_network.{FUTURE}`")],
        );
    }

    /// Un campo ausente no es un cero, y un fork terminado no tiene pin propio.
    #[test]
    fn a_missing_field_or_a_finished_fork_with_its_own_pin_is_an_error() {
        let good = judgement(2, 4);
        for field in [
            "guest_mid_execution",
            "guest_header_rejected",
            "by_network",
            "under_construction",
        ] {
            let mut without = pinned();
            if let Some(object) = without.as_object_mut() {
                object.remove(field);
            }
            assert!(good.check(&without).is_err(), "{field}");
        }
        for field in [
            "guest_mid_execution",
            "guest_header_rejected",
            "registered_mid_execution",
        ] {
            let mut without = pinned();
            if let Some(object) = without["under_construction"][FUTURE].as_object_mut() {
                object.remove(field);
            }
            assert!(good.check(&without).is_err(), "futuro.{field}");
        }
        for field in ["guest_mid_execution", "guest_header_rejected"] {
            let mut without = pinned();
            if let Some(object) = without["by_network"]["Osaka"].as_object_mut() {
                object.remove(field);
            }
            assert!(good.check(&without).is_err(), "Osaka.{field}");
        }
        let mut exempt = pinned();
        exempt["under_construction"]["Osaka"] = serde_json::json!({});
        assert!(good.check(&exempt).is_err());
    }

    /// Los totales commiteados son la suma de las redes: los dos pines hablan de la
    /// misma corrida.
    #[test]
    fn the_committed_totals_are_the_sum_of_the_networks() {
        let read = |value: &serde_json::Value| match read_pin(value) {
            Ok(pin) => pin,
            Err(e) => panic!("{e}"),
        };
        let value = match crate::ratchet::read_baseline(&baseline_path()) {
            Ok(value) => value,
            Err(e) => panic!("{e}"),
        };
        let mut sum = Pin::default();
        for (_, network) in value["by_network"].as_object().into_iter().flatten() {
            let pin = read(network);
            sum.header += pin.header;
            for (key, count) in &pin.mid_execution {
                crate::ratchet::bump(&mut sum.mid_execution, key, *count);
            }
        }
        assert!(sum.header > 0 && !sum.mid_execution.is_empty());
        assert_eq!(sum, read(&value));
    }

    /// El baseline commiteado parsea y no pinea un solo veredicto que no sea
    /// atribuido.
    #[test]
    fn the_committed_baseline_only_pins_attributed_verdicts() {
        let value = match crate::ratchet::read_baseline(&baseline_path()) {
            Ok(value) => value,
            Err(e) => panic!("{e}"),
        };
        let networks = value["by_network"].as_object().into_iter().flatten();
        let mut pins = vec![read_pin(&value)];
        pins.extend(networks.map(|(_, pin)| read_pin(pin)));
        for fork in UNDER_CONSTRUCTION {
            pins.push(read_pin(&value["under_construction"][fork]));
        }
        for pin in pins {
            let pin = match pin {
                Ok(pin) => pin,
                Err(e) => panic!("{e}"),
            };
            for (key, count) in &pin.mid_execution {
                assert!(key.ends_with("⇒ atribuido"), "{key}");
                assert!(*count > 0, "{key}");
            }
        }
    }
}
