//! EIP-7928 — la lista de accesos que construye el motor contra la que publica el
//! fixture.
//!
//! El juez es el hash del header. La lista publicada **no decide nada**: dice
//! DÓNDE divergió la nuestra.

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

/// Las diferencias, cuenta por cuenta.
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

/// Cuántas diferencias entran en un mensaje.
const MAX_DIFFERENCES: usize = 12;

/// En qué difiere la lista construida de la publicada, para un mensaje.
fn explain(block: &TestBlock, executed: &ExecutedBlock) -> String {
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
    let kind = if published.is_none_or(is_canonical) {
        FailKind::BlockAccessListHash
    } else {
        FailKind::BlockAccessListOrder
    };
    Failure::new(
        kind,
        shape,
        format!(
            "bloque {}: {} | {error}",
            header.number,
            explain(block, executed)
        ),
    )
    .judged_by(GuestRule::Exact(repo_b_guest::GuestError::Block(error)))
}

/// La lista de un bloque contra su header, si su `stateRoot` y su `gasUsed` cierran.
/// `None`: no hay nada que comparar.
pub(super) fn measure(header: &Header, spec: Spec, executed: &ExecutedBlock) -> Option<bool> {
    if !spec.is_enabled(Spec::Amsterdam)
        || executed.gas_used != header.gas_used
        || compute_state_root(&executed.post) != header.state_root
    {
        return None;
    }
    let built = executed.block_access_list.as_ref();
    Some(built.is_some_and(|list| Some(list.hash()) == header.block_access_list_hash))
}

/// Bloques con el `stateRoot` y el `gasUsed` del header: con el hash de su lista
/// exacto, y divergentes.
///
/// Se cuentan aunque el bloque falle por otra cosa, así la lista se mide sola.
struct Tally([AtomicU64; 2]);

/// Bloques válidos: acá una divergencia es una falla del motor.
static VALID: Tally = Tally([AtomicU64::new(0), AtomicU64::new(0)]);
/// Bloques inválidos **por su lista**: acá la divergencia es el acierto, y un hash
/// exacto sería aceptar el bloque.
static INVALID: Tally = Tally([AtomicU64::new(0), AtomicU64::new(0)]);

pub(super) fn count(
    header: &Header,
    spec: Spec,
    block: &TestBlock,
    executed: &ExecutedBlock,
    invalid_by_access_list: bool,
) {
    let Tally([exact, divergent]) = match (block.expect_exception.is_some(), invalid_by_access_list)
    {
        (false, _) => &VALID,
        (true, true) => &INVALID,
        (true, false) => return,
    };
    if let Some(matches) = measure(header, spec, executed) {
        let counter = if matches { exact } else { divergent };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn print_tally() {
    for (what, tally) in [("válidos", &VALID), ("inválidos por su lista", &INVALID)] {
        let [exact, divergent] = tally.0.each_ref().map(|c| c.load(Ordering::Relaxed));
        if exact.saturating_add(divergent) > 0 {
            eprintln!(
                "lista de accesos de los bloques {what} con stateRoot y gasUsed iguales: \
                 {exact} con el hash del header, {divergent} divergentes"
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

    const EOA: Address = Address::new([0xee; 20]);

    #[test]
    fn every_kind_of_difference_is_named() {
        let full = list(vec![account(EOA, &[3]), account(Address::ZERO, &[])]);
        assert!(differences(&full, &full).is_empty());
        for (built, word) in [
            (list(vec![account(EOA, &[3])]), "falta"),
            (
                list(vec![account(EOA, &[4]), account(Address::ZERO, &[])]),
                "lecturas",
            ),
        ] {
            let found = differences(&built, &full);
            assert!(
                matches!(found.as_slice(), [one] if one.contains(word)),
                "{found:?}"
            );
        }
        let short = list(vec![account(EOA, &[3])]);
        assert!(
            differences(&full, &short)
                .iter()
                .all(|d| d.contains("sobra"))
        );
        let mut swapped = full.clone();
        swapped.0.reverse();
        assert_eq!(differences(&full, &swapped).len(), 1);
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
