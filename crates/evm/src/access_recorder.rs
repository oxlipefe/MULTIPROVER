//! EIP-7928 (Amsterdam) — la lista de accesos del bloque, armada mientras se
//! ejecuta.
//!
//! Dos fuentes, con reglas distintas:
//!
//! - **Qué se tocó** lo dice cada ejecución ([`Accesses`]), y no se deshace con un
//!   revert: una cuenta leída en un frame que falló se leyó igual.
//! - **Qué cambió** no se arma sumando diffs: se compara el estado del bloque al
//!   abrir el índice contra el estado al cerrarlo. Varias llamadas del protocolo y
//!   las withdrawals comparten índice, y lo que una escribe y otra deshace no es
//!   un cambio.
//!
//! Todo vive en mapas ordenados: el orden de la lista es consenso.

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};

use repo_b_common::account::AccountUpdate;
use repo_b_common::block_access_list::{
    AccountChanges, BalanceChange, BlockAccessList, CodeChange, NonceChange, SlotChanges,
    StorageChange,
};
use repo_b_common::primitives::{Address, Bytes, KECCAK256_EMPTY, U256};

use crate::block::BlockState;
use crate::error::StateError;
use crate::state::State;
use crate::types::AccountInfo;

/// Las cuentas y los slots que leyó una ejecución, haya terminado como haya
/// terminado. Vacío antes de Amsterdam.
#[derive(Debug, Clone, Default)]
pub(crate) struct Accesses {
    pub accounts: BTreeSet<Address>,
    pub slots: BTreeSet<(Address, U256)>,
    /// De esos, los que una cuenta recién creada dejó escritos en cero.
    pub zeroed: BTreeSet<(Address, U256)>,
}

/// Lo acumulado de una cuenta en los índices ya cerrados.
#[derive(Debug, Clone, Default)]
struct RecordedAccount {
    /// Todos los slots tocados; los que además cambiaron están en
    /// `storage_changes`.
    slots: BTreeSet<U256>,
    storage_changes: BTreeMap<U256, BTreeMap<u32, U256>>,
    balances: BTreeMap<u32, U256>,
    nonces: BTreeMap<u32, u64>,
    codes: BTreeMap<u32, Bytes>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AccessRecorder {
    accounts: BTreeMap<Address, RecordedAccount>,
    index: u32,
    /// Lo que valía, al abrir el índice en curso, cada cosa que se escribió en él.
    opening_accounts: BTreeMap<Address, AccountInfo>,
    opening_slots: BTreeMap<(Address, U256), U256>,
}

impl AccessRecorder {
    /// ¿Sigue abierto el índice de las llamadas de apertura?
    pub(crate) fn is_opening(&self) -> bool {
        self.index == 0
    }

    /// Anota una ejecución. `state` es el del bloque **antes** de aplicarle
    /// `changes`.
    ///
    /// Una cuenta destruida no enumera sus slots en el diff, y no hace falta: desde
    /// Cancun solo se destruye lo que nació en la misma tx, y al destruirse sus
    /// escrituras quedan como lecturas.
    ///
    /// Una cuenta creada donde ya había otra borra el storage anterior, y eso **no**
    /// es un cambio de los slots que nadie escribió. Uno escrito en cero sí lo es si
    /// antes valía otra cosa, y el diff no lo trae: por eso se abre aparte.
    pub(crate) fn record(
        &mut self,
        state: &BlockState,
        accesses: &Accesses,
        changes: &[AccountUpdate],
    ) -> Result<(), StateError> {
        for address in &accesses.accounts {
            self.accounts.entry(*address).or_default();
        }
        for (address, slot) in &accesses.slots {
            self.accounts
                .entry(*address)
                .or_default()
                .slots
                .insert(*slot);
        }
        for update in changes {
            self.open_account(state, update.address)?;
            for slot in update.storage.keys() {
                self.open_slot(state, update.address, *slot)?;
            }
        }
        for (address, slot) in &accesses.zeroed {
            if state.account(*address)?.is_some() {
                self.open_slot(state, *address, *slot)?;
            }
        }
        Ok(())
    }

    /// Una cuenta que el protocolo lee por su cuenta, sin ejecutar nada.
    pub(crate) fn record_account(
        &mut self,
        state: &BlockState,
        address: Address,
    ) -> Result<(), StateError> {
        self.accounts.entry(address).or_default();
        self.open_account(state, address)
    }

    /// Cierra el índice en curso contra el estado con que terminó y abre el
    /// siguiente. `None` = no hay índice siguiente.
    pub(crate) fn close_index(&mut self, state: &BlockState) -> Result<Option<()>, StateError> {
        let index = self.index;
        for (address, opening) in core::mem::take(&mut self.opening_accounts) {
            let closing = account_or_absent(state, address)?;
            let recorded = self.accounts.entry(address).or_default();
            if closing.balance != opening.balance {
                recorded.balances.insert(index, closing.balance);
            }
            if closing.nonce != opening.nonce {
                recorded.nonces.insert(index, closing.nonce);
            }
            if closing.code_hash != opening.code_hash {
                recorded.codes.insert(index, state.code(closing.code_hash)?);
            }
        }
        for ((address, slot), opening) in core::mem::take(&mut self.opening_slots) {
            let recorded = self.accounts.entry(address).or_default();
            recorded.slots.insert(slot);
            let closing = state.storage(address, slot)?;
            if closing != opening {
                recorded
                    .storage_changes
                    .entry(slot)
                    .or_default()
                    .insert(index, closing);
            }
        }
        let Some(next) = index.checked_add(1) else {
            return Ok(None);
        };
        self.index = next;
        Ok(Some(()))
    }

    /// La lista de los índices cerrados.
    pub(crate) fn into_list(self) -> BlockAccessList {
        BlockAccessList(
            self.accounts
                .into_iter()
                .map(|(address, recorded)| recorded.into_changes(address))
                .collect(),
        )
    }

    fn open_account(&mut self, state: &BlockState, address: Address) -> Result<(), StateError> {
        if let Entry::Vacant(entry) = self.opening_accounts.entry(address) {
            entry.insert(account_or_absent(state, address)?);
        }
        Ok(())
    }

    fn open_slot(
        &mut self,
        state: &BlockState,
        address: Address,
        slot: U256,
    ) -> Result<(), StateError> {
        if let Entry::Vacant(entry) = self.opening_slots.entry((address, slot)) {
            entry.insert(state.storage(address, slot)?);
        }
        Ok(())
    }
}

impl RecordedAccount {
    fn into_changes(self, address: Address) -> AccountChanges {
        let Self {
            slots,
            storage_changes,
            balances,
            nonces,
            codes,
        } = self;
        AccountChanges {
            address,
            // Un slot que cambió en algún índice no se repite como lectura.
            storage_reads: slots
                .into_iter()
                .filter(|slot| !storage_changes.contains_key(slot))
                .collect(),
            storage_changes: storage_changes
                .into_iter()
                .map(|(slot, changes)| SlotChanges {
                    slot,
                    changes: changes
                        .into_iter()
                        .map(|(index, new_value)| StorageChange { index, new_value })
                        .collect(),
                })
                .collect(),
            balance_changes: balances
                .into_iter()
                .map(|(index, post_balance)| BalanceChange {
                    index,
                    post_balance,
                })
                .collect(),
            nonce_changes: nonces
                .into_iter()
                .map(|(index, new_nonce)| NonceChange { index, new_nonce })
                .collect(),
            code_changes: codes
                .into_iter()
                .map(|(index, new_code)| CodeChange { index, new_code })
                .collect(),
        }
    }
}

fn account_or_absent(state: &BlockState, address: Address) -> Result<AccountInfo, StateError> {
    Ok(state.account(address)?.unwrap_or(AccountInfo {
        balance: U256::ZERO,
        nonce: 0,
        code_hash: KECCAK256_EMPTY,
    }))
}
