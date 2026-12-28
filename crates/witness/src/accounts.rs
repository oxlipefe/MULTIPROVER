//! Las cuentas que el estado ya resolvió.
//!
//! Leer un slot necesita el `storage_root` de su cuenta, y llegar a él es caminar el
//! trie de cuentas entero. El pre-estado no cambia durante el bloque, así que ese
//! camino se hace una vez por cuenta y el resultado se guarda acá.
//!
//! **Por qué no un mapa.** El seam lee con `&self` y pide `Sync`; un mapa necesitaría
//! un lock, que el guest no tiene. Esto es un árbol binario al que solo se le agregan
//! hojas: cada enlace se escribe una vez y nunca cambia, así que se puede leer
//! mientras crece. La forma depende del orden de las lecturas; lo que contesta, no.

use alloc::boxed::Box;

use alloy_trie::TrieAccount;
use once_cell::race::OnceBox;
use repo_b_common::primitives::Address;

#[derive(Debug)]
struct Entry {
    address: Address,
    /// `None` = su ausencia está probada.
    account: Option<TrieAccount>,
    /// Las que difieren de ésta, según el bit de su dirección a esta altura.
    below: [OnceBox<Entry>; 2],
}

#[derive(Debug, Default)]
pub(crate) struct ResolvedAccounts {
    root: OnceBox<Entry>,
}

impl ResolvedAccounts {
    /// La cuenta de `address`; si todavía no está, la que diga `resolve`. Un error no
    /// se guarda.
    pub(crate) fn get_or_resolve<E>(
        &self,
        address: Address,
        resolve: impl Fn() -> Result<Option<TrieAccount>, E>,
    ) -> Result<Option<&TrieAccount>, E> {
        let mut link = &self.root;
        // Dos direcciones distintas difieren en algún bit: no hay más niveles que ésos.
        let mut bits = low_bits(address);
        loop {
            let entry = match link.get() {
                Some(entry) => entry,
                None => {
                    let account = resolve()?;
                    link.get_or_init(|| {
                        Box::new(Entry {
                            address,
                            account,
                            below: [OnceBox::new(), OnceBox::new()],
                        })
                    })
                }
            };
            // Otro hilo pudo haber ocupado el lugar con otra cuenta: se sigue bajando.
            if entry.address == address {
                return Ok(entry.account.as_ref());
            }
            let [zero, one] = &entry.below;
            link = if bits.next().unwrap_or(false) {
                one
            } else {
                zero
            };
        }
    }
}

/// Los bits de una dirección desde el último: las precompiles y los contratos del
/// sistema comparten casi todos los primeros.
fn low_bits(address: Address) -> impl Iterator<Item = bool> {
    address
        .0
        .0
        .into_iter()
        .rev()
        .flat_map(|byte| (0u8..8).map(move |bit| byte & (1u8 << bit) != 0))
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use repo_b_common::primitives::{B256, U256};

    use super::*;

    fn account(nonce: u64) -> TrieAccount {
        TrieAccount {
            nonce,
            balance: U256::ZERO,
            storage_root: B256::repeat_byte(1),
            code_hash: B256::repeat_byte(2),
        }
    }

    /// Direcciones que difieren solo en el primer bit, solo en el último, o en
    /// cualquiera del medio: cada una es otra cuenta, y se resuelve una sola vez.
    #[test]
    fn each_address_is_resolved_once_and_is_never_another() {
        let mut addresses = alloc::vec![Address::ZERO, Address::repeat_byte(0xff)];
        for at in 0..20 {
            for bit in 0..8 {
                let mut address = Address::ZERO;
                address.0[at] = 1 << bit;
                addresses.push(address);
            }
        }
        let accounts = ResolvedAccounts::default();
        let resolved = Cell::new(0usize);
        for _ in 0..2 {
            for (nonce, address) in (0u64..).zip(&addresses) {
                // Una de cada tres no existe, y eso también se guarda.
                let expected = (nonce % 3 != 0).then(|| account(nonce));
                let found = accounts.get_or_resolve(*address, || {
                    resolved.set(resolved.get() + 1);
                    Ok::<_, ()>(expected)
                });
                assert_eq!(found, Ok(expected.as_ref()));
            }
        }
        assert_eq!(resolved.get(), addresses.len());
    }

    /// Direcciones que se reparten por sus bits quedan a poca altura, no en fila.
    #[test]
    fn the_tree_branches_on_the_bits_of_the_address() {
        fn height(link: &OnceBox<Entry>) -> usize {
            link.get().map_or(0, |entry| {
                1 + entry.below.iter().map(height).max().unwrap_or(0)
            })
        }
        let accounts = ResolvedAccounts::default();
        for last in 0..=u8::MAX {
            let address = Address::with_last_byte(last);
            assert!(
                accounts
                    .get_or_resolve(address, || Ok::<_, ()>(None))
                    .is_ok()
            );
        }
        assert_eq!(height(&accounts.root), 9);
    }

    #[test]
    fn an_error_is_not_remembered() {
        let accounts = ResolvedAccounts::default();
        assert_eq!(accounts.get_or_resolve(Address::ZERO, || Err(7)), Err(7));
        let found = accounts.get_or_resolve(Address::ZERO, || Ok::<_, ()>(Some(account(1))));
        assert_eq!(found, Ok(Some(&account(1))));
    }
}
