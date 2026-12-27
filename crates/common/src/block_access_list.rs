//! EIP-7928 (Amsterdam) — la lista de accesos del bloque.
//!
//! Qué cuentas y slots tocó el bloque, y con qué valor quedó cada uno al cerrar
//! cada índice: 0 para las llamadas de apertura, `i + 1` para la tx `i`, y
//! `n + 1` para lo que cierra el bloque. El header compromete su hash.
//!
//! El orden es consenso: cuentas por dirección, slots por valor numérico,
//! cambios por índice. Estos tipos no lo imponen — se codifican tal cual están —;
//! lo garantiza quien construye la lista desde mapas ordenados.

use alloc::vec::Vec;

use alloy_rlp::{RlpEncodable, RlpEncodableWrapper};

use crate::primitives::{Address, B256, Bytes, U256, keccak256};

/// El valor con que quedó un slot al cerrar un índice.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct StorageChange {
    pub index: u32,
    pub new_value: U256,
}

/// Los cambios de un slot, por índice.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct SlotChanges {
    pub slot: U256,
    pub changes: Vec<StorageChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct BalanceChange {
    pub index: u32,
    pub post_balance: U256,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct NonceChange {
    pub index: u32,
    pub new_nonce: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
pub struct CodeChange {
    pub index: u32,
    pub new_code: Bytes,
}

/// Todo lo de una cuenta. Una que solo se leyó aparece con las listas vacías.
#[derive(Debug, Clone, Default, PartialEq, Eq, RlpEncodable)]
pub struct AccountChanges {
    pub address: Address,
    pub storage_changes: Vec<SlotChanges>,
    /// Slots leídos que no cambiaron en ningún índice.
    pub storage_reads: Vec<U256>,
    pub balance_changes: Vec<BalanceChange>,
    pub nonce_changes: Vec<NonceChange>,
    pub code_changes: Vec<CodeChange>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, RlpEncodableWrapper)]
pub struct BlockAccessList(pub Vec<AccountChanges>);

impl BlockAccessList {
    /// `keccak256(rlp(lista))`: lo que el header compromete.
    #[must_use]
    pub fn hash(&self) -> B256 {
        keccak256(alloy_rlp::encode(self))
    }

    /// Direcciones más slots distintos por cuenta, cambiados o leídos: lo que el
    /// `gas_limit` del bloque acota.
    #[must_use]
    pub fn item_count(&self) -> u64 {
        self.0
            .iter()
            .fold(0usize, |total, account| {
                total
                    .saturating_add(1)
                    .saturating_add(account.storage_changes.len())
                    .saturating_add(account.storage_reads.len())
            })
            .try_into()
            .unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    /// `keccak(0xc0)`: el valor es público, no sale de este código.
    #[test]
    fn the_hash_of_an_empty_list_is_the_hash_of_an_empty_rlp_list() {
        let expected = "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";
        assert_eq!(
            alloc::format!("{:?}", BlockAccessList::default().hash()),
            expected
        );
        assert_eq!(BlockAccessList::default().item_count(), 0);
    }

    /// El orden de los campos y el entero sin ceros a la izquierda, byte a byte.
    #[test]
    fn an_account_encodes_its_six_fields_in_order() {
        let list = BlockAccessList(vec![AccountChanges {
            address: Address::repeat_byte(0x11),
            storage_changes: vec![SlotChanges {
                slot: U256::ZERO,
                changes: vec![StorageChange {
                    index: 0,
                    new_value: U256::from(0x1234),
                }],
            }],
            storage_reads: vec![U256::from(2)],
            balance_changes: vec![BalanceChange {
                index: 1,
                post_balance: U256::ZERO,
            }],
            nonce_changes: vec![NonceChange {
                index: 1,
                new_nonce: 3,
            }],
            code_changes: vec![CodeChange {
                index: 2,
                new_code: Bytes::from_static(&[0xfe, 0x00]),
            }],
        }]);
        let mut expected = vec![0, 0, 0x94];
        expected.extend([0x11; 20]);
        // [[0, [[0, 0x1234]]]]
        expected.extend([0xc8, 0xc7, 0x80, 0xc5, 0xc4, 0x80, 0x82, 0x12, 0x34]);
        // [2]
        expected.extend([0xc1, 0x02]);
        // [[1, 0]]
        expected.extend([0xc3, 0xc2, 0x01, 0x80]);
        // [[1, 3]]
        expected.extend([0xc3, 0xc2, 0x01, 0x03]);
        // [[2, 0xfe00]]
        expected.extend([0xc5, 0xc4, 0x02, 0x82, 0xfe, 0x00]);
        // Los dos encabezados: la cuenta y la lista que la contiene.
        let body = expected.len() - 2;
        expected[1] = 0xc0 + u8::try_from(body).unwrap_or(0);
        expected[0] = expected[1] + 1;
        assert_eq!(alloy_rlp::encode(&list), expected);
        assert_eq!(list.item_count(), 3);
    }
}
