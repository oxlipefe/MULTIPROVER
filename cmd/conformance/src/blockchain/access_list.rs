//! EIP-7928 — la lista de accesos que construye el motor contra la que publica el
//! fixture.
//!
//! El juez es el hash del header. La lista publicada **no decide nada**: dice
//! DÓNDE divergió la nuestra, y separa una divergencia propia de las entradas que
//! faltan porque el motor no corre las llamadas de EIP-8282.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

use repo_b_block::{BlockError, Header};
use repo_b_common::block_access_list::{AccountChanges, BlockAccessList};
use repo_b_common::primitives::Address;
use repo_b_evm::types::Spec;

use super::driver::{ExecutedBlock, FailKind, Failure};
use super::fixture::TestBlock;
use super::guest_verdict::GuestRule;
use crate::runner::compute_state_root;

/// Los predeploys de EIP-8282 (depósitos y salidas de builders). El protocolo los
/// llama al cerrar cada bloque de Amsterdam, así que toda lista los trae; el motor
/// todavía no lo hace.
const BUILDER_PREDEPLOYS: [Address; 2] = [
    Address::new([
        0x00, 0x00, 0xbf, 0xf4, 0x69, 0x84, 0xe3, 0x72, 0x56, 0x91, 0xfa, 0x54, 0x0a, 0x8c, 0x75,
        0x89, 0x30, 0x0d, 0x82, 0x82,
    ]),
    Address::new([
        0x00, 0x00, 0x64, 0xd6, 0x78, 0x50, 0x5a, 0xd4, 0x8f, 0x8c, 0xcb, 0x09, 0x3b, 0xc6, 0x56,
        0x13, 0x80, 0x0e, 0x82, 0x82,
    ]),
];

/// Cuánto se parece la lista construida a la que el header compromete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agreement {
    /// El hash del header es el de la lista construida.
    Exact,
    /// Lo sería si se le agregaran, tal como las publica el fixture, las entradas
    /// de los predeploys de EIP-8282 que el motor no tocó. Un bloque inválido por
    /// una de esas entradas también cae acá: **no se lo puede juzgar**.
    MissingBuilderPredeploys,
    /// Difieren en algo más.
    Divergent,
}

/// Compara la lista construida contra el header. `published` es la del fixture.
pub fn agreement(
    header: &Header,
    built: &BlockAccessList,
    published: Option<&BlockAccessList>,
) -> Agreement {
    let Some(declared) = header.block_access_list_hash else {
        return Agreement::Divergent;
    };
    if built.hash() == declared {
        return Agreement::Exact;
    }
    let completed = published.map(|list| with_builder_predeploys(built, list).hash());
    if completed == Some(declared) {
        Agreement::MissingBuilderPredeploys
    } else {
        Agreement::Divergent
    }
}

fn with_builder_predeploys(
    built: &BlockAccessList,
    published: &BlockAccessList,
) -> BlockAccessList {
    let touched: BTreeSet<Address> = built.0.iter().map(|account| account.address).collect();
    let mut accounts = built.0.clone();
    accounts.extend(
        published
            .0
            .iter()
            .filter(|account| {
                BUILDER_PREDEPLOYS.contains(&account.address) && !touched.contains(&account.address)
            })
            .cloned(),
    );
    accounts.sort_by_key(|account| account.address);
    BlockAccessList(accounts)
}

/// ¿La lista cumple el orden de la spec, sin repetidos? Una que no lo cumple está
/// mal formada antes de compararla con nada.
pub fn is_canonical(list: &BlockAccessList) -> bool {
    strictly_ascending(list.0.iter().map(|account| account.address))
        && list.0.iter().all(|account| {
            strictly_ascending(account.storage_changes.iter().map(|slot| slot.slot))
                && strictly_ascending(account.storage_reads.iter())
                && strictly_ascending(account.balance_changes.iter().map(|c| c.index))
                && strictly_ascending(account.nonce_changes.iter().map(|c| c.index))
                && strictly_ascending(account.code_changes.iter().map(|c| c.index))
                && account
                    .storage_changes
                    .iter()
                    .all(|slot| strictly_ascending(slot.changes.iter().map(|c| c.index)))
        })
}

fn strictly_ascending<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let items: Vec<T> = items.collect();
    items.windows(2).all(|pair| matches!(pair, [a, b] if a < b))
}

/// Las diferencias, cuenta por cuenta. Las entradas de EIP-8282 que faltan enteras
/// no se listan: están en todos los bloques.
pub fn differences(built: &BlockAccessList, published: &BlockAccessList) -> Vec<String> {
    let addresses: BTreeSet<Address> = built
        .0
        .iter()
        .chain(&published.0)
        .map(|account| account.address)
        .collect();
    let find = |list: &BlockAccessList, address| {
        list.0
            .iter()
            .find(|account| account.address == address)
            .cloned()
    };
    let mut out = Vec::new();
    for address in addresses {
        match (find(built, address), find(published, address)) {
            (Some(ours), None) => out.push(format!("{address} sobra: {ours:?}")),
            (None, Some(_)) if BUILDER_PREDEPLOYS.contains(&address) => {}
            (None, Some(theirs)) => out.push(format!("{address} falta: {theirs:?}")),
            (Some(ours), Some(theirs)) => out.extend(field_differences(&ours, &theirs)),
            (None, None) => {}
        }
    }
    if out.is_empty() && !is_canonical(published) {
        out.push("la lista publicada no está en orden canónico".to_owned());
    }
    out
}

fn field_differences(ours: &AccountChanges, theirs: &AccountChanges) -> Vec<String> {
    let address = ours.address;
    let rows = [
        (
            "storage",
            format!("{:?}", ours.storage_changes),
            format!("{:?}", theirs.storage_changes),
        ),
        (
            "lecturas",
            format!("{:?}", ours.storage_reads),
            format!("{:?}", theirs.storage_reads),
        ),
        (
            "balance",
            format!("{:?}", ours.balance_changes),
            format!("{:?}", theirs.balance_changes),
        ),
        (
            "nonce",
            format!("{:?}", ours.nonce_changes),
            format!("{:?}", theirs.nonce_changes),
        ),
        (
            "código",
            format!("{:?}", ours.code_changes),
            format!("{:?}", theirs.code_changes),
        ),
    ];
    rows.into_iter()
        .filter(|(_, ours, theirs)| ours != theirs)
        .map(|(field, ours, theirs)| format!("{address} {field}: {ours} ≠ {theirs}"))
        .collect()
}

/// El detalle de una falla en la que lo único que falta son las entradas de los
/// predeploys de EIP-8282.
pub const MISSING_BUILDER_PREDEPLOYS_DETAIL: &str = "solo faltan los predeploys de EIP-8282";

/// Cuántas diferencias entran en un mensaje.
const MAX_DIFFERENCES: usize = 12;

/// En qué difiere la lista construida de la publicada, para un mensaje.
pub(super) fn explain(block: &TestBlock, executed: &ExecutedBlock) -> String {
    let (Some(built), Some(published)) = (&executed.block_access_list, &block.block_access_list)
    else {
        return "el fixture no publica la lista".to_owned();
    };
    let found = differences(built, published);
    let shown: Vec<&str> = found
        .iter()
        .take(MAX_DIFFERENCES)
        .map(String::as_str)
        .collect();
    format!("{} diferencias: {}", found.len(), shown.join(" ; "))
}

/// La falla de un bloque cuyo hash de lista no cierra, con su clase.
pub(super) fn failure(
    header: &Header,
    error: BlockError,
    block: &TestBlock,
    executed: &ExecutedBlock,
    shape: &'static str,
) -> Failure {
    let published = block.block_access_list.as_ref();
    let missing_only = executed.block_access_list.as_ref().is_some_and(|built| {
        agreement(header, built, published) == Agreement::MissingBuilderPredeploys
    });
    let kind = if published.is_none_or(is_canonical) {
        FailKind::BlockAccessListHash
    } else {
        FailKind::BlockAccessListOrder
    };
    let detail = if missing_only {
        MISSING_BUILDER_PREDEPLOYS_DETAIL
    } else {
        shape
    };
    Failure::new(
        kind,
        detail,
        format!(
            "bloque {}: {} | {error}",
            header.number,
            explain(block, executed)
        ),
    )
    .judged_by(GuestRule::Exact(repo_b_guest::GuestError::Block(error)))
}

/// La lista de un bloque contra su header, si su `stateRoot` y su `gasUsed` cierran.
/// `None` = no hay nada que comparar.
pub(super) fn measure(
    header: &Header,
    spec: Spec,
    block: &TestBlock,
    executed: &ExecutedBlock,
) -> Option<Agreement> {
    if !spec.is_enabled(Spec::Amsterdam)
        || executed.gas_used != header.gas_used
        || compute_state_root(&executed.post) != header.state_root
    {
        return None;
    }
    let published = block.block_access_list.as_ref();
    Some(
        executed
            .block_access_list
            .as_ref()
            .map_or(Agreement::Divergent, |built| {
                agreement(header, built, published)
            }),
    )
}

/// Bloques con el `stateRoot` y el `gasUsed` del header, por cómo salió su lista:
/// con el hash exacto, sin los predeploys de EIP-8282, divergentes.
///
/// Se cuentan aunque el bloque falle por otra cosa: la lista no depende de los
/// logs, y un bloque que falla por su `receiptsRoot` igual la mide.
pub struct Tally([AtomicU64; 3]);

impl Tally {
    const fn new() -> Self {
        Self([AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)])
    }

    pub(super) fn count(&self, agreement: Agreement) {
        let [exact, missing, divergent] = &self.0;
        let counter = match agreement {
            Agreement::Exact => exact,
            Agreement::MissingBuilderPredeploys => missing,
            Agreement::Divergent => divergent,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn read(&self) -> [u64; 3] {
        self.0.each_ref().map(|c| c.load(Ordering::Relaxed))
    }
}

/// Bloques válidos: acá una divergencia es una falla del motor.
pub static VALID: Tally = Tally::new();
/// Bloques inválidos **por su lista**: acá la divergencia es el acierto, y un hash
/// exacto sería aceptar el bloque.
pub static INVALID: Tally = Tally::new();

pub fn print_tally() {
    for (what, tally) in [("válidos", &VALID), ("inválidos por su lista", &INVALID)] {
        let [exact, missing, divergent] = tally.read();
        let total = exact.saturating_add(missing).saturating_add(divergent);
        if total > 0 {
            eprintln!(
                "lista de accesos de los bloques {what} con stateRoot y gasUsed iguales: {total} \
                 ({exact} con el hash del header, {missing} a las que solo les faltan los \
                 predeploys de EIP-8282, {divergent} divergentes)"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use repo_b_common::primitives::U256;

    fn account(address: Address, reads: &[u64]) -> AccountChanges {
        AccountChanges {
            address,
            storage_reads: reads.iter().copied().map(U256::from).collect(),
            ..AccountChanges::default()
        }
    }

    fn list(mut accounts: Vec<AccountChanges>) -> BlockAccessList {
        accounts.sort_by_key(|account| account.address);
        BlockAccessList(accounts)
    }

    fn committing_to(list: &BlockAccessList) -> Header {
        Header {
            block_access_list_hash: Some(list.hash()),
            ..crate::blockchain::driver::tests::shanghai_header()
        }
    }

    const EOA: Address = Address::new([0xee; 20]);

    #[test]
    fn only_a_whole_missing_builder_predeploy_is_forgiven() {
        let [deposit, exit] = BUILDER_PREDEPLOYS;
        let full = list(vec![
            account(deposit, &[0, 1]),
            account(exit, &[0]),
            account(EOA, &[3]),
        ]);
        let header = committing_to(&full);
        let judge = |built: &BlockAccessList| agreement(&header, built, Some(&full));
        assert_eq!(judge(&full), Agreement::Exact);
        let ours = list(vec![account(EOA, &[3])]);
        assert_eq!(judge(&ours), Agreement::MissingBuilderPredeploys);
        assert!(differences(&ours, &full).is_empty());
        // Una entrada propia que difiere, y un predeploy tocado a medias.
        for wrong in [
            list(vec![account(EOA, &[4])]),
            list(vec![account(EOA, &[3]), account(deposit, &[0])]),
            list(vec![]),
        ] {
            assert_eq!(judge(&wrong), Agreement::Divergent);
            assert!(!differences(&wrong, &full).is_empty());
        }
        // Sin lista publicada no hay nada que perdonar.
        assert_eq!(agreement(&header, &ours, None), Agreement::Divergent);
        // Y un hash que no es el de la lista publicada tampoco se explica.
        let mut lying = header.clone();
        lying.block_access_list_hash = Some(Default::default());
        assert_eq!(agreement(&lying, &ours, Some(&full)), Agreement::Divergent);
    }

    #[test]
    fn canonical_means_strictly_ascending_everywhere() {
        let sorted = list(vec![account(EOA, &[1, 2]), account(Address::ZERO, &[])]);
        assert!(is_canonical(&sorted));
        let mut swapped = sorted.clone();
        swapped.0.reverse();
        assert!(!is_canonical(&swapped));
        for reads in [&[2, 1][..], &[1, 1][..]] {
            assert!(!is_canonical(&list(vec![account(EOA, reads)])));
        }
    }
}
