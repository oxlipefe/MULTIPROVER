//! Lo que una tx paga antes de ejecutar: gas intrínseco y floor de calldata.
//!
//! Un solo punto que elige las reglas por fork, para que la validación de la tx,
//! su liquidación y la traza no puedan derivarlos distinto.

use alloc::string::ToString;

use repo_b_common::access_list::AccessList;
use repo_b_common::transaction::Transaction;
use repo_b_interpreter::amsterdam;
use repo_b_interpreter::gas::cost;

use crate::error::{InternalError, VmError};
use crate::own_vm::{WORD_BYTES, calldata_bytes, calldata_floor_gas, intrinsic_gas};
use crate::types::Spec;

/// Las dos cotas de una tx, ya resueltas para su fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntrinsicGas {
    /// Gas cobrado antes del primer opcode.
    pub execution: u64,
    /// Piso del gas cobrado (EIP-7623). Cero antes de Prague, donde no existe.
    pub floor: u64,
}

impl IntrinsicGas {
    /// Las cotas de `tx` bajo las reglas de `spec`.
    ///
    /// # Errors
    /// `InternalError` si alguna suma no entra en `u64`: exige una tx más grande
    /// que cualquier bloque representable.
    pub fn of(tx: &Transaction, spec: Spec) -> Result<Self, VmError> {
        if spec.is_enabled(Spec::Amsterdam) {
            return amsterdam_intrinsic(tx)
                .ok_or_else(|| internal("overflow calculando el gas intrínseco de Amsterdam"));
        }
        let floor = if spec.is_enabled(Spec::Prague) {
            calldata_floor_gas(&tx.input)?
        } else {
            0
        };
        Ok(Self {
            execution: intrinsic_gas(
                &tx.input,
                tx.to.is_none(),
                &tx.access_list,
                &tx.authorization_list,
                spec,
            )?,
            floor,
        })
    }

    /// El menor `gas_limit` con el que la tx es válida.
    #[must_use]
    pub fn minimum(&self) -> u64 {
        self.execution.max(self.floor)
    }
}

/// EIP-2780 + 7976 + 7981. `None` = overflow.
///
/// El floor se apoya en la base de la tx —destinatario y value incluidos—, no en
/// `TX_BASE` a secas, y los datos de la access list cuentan en las dos cotas: la
/// tx los paga gane la que gane.
fn amsterdam_intrinsic(tx: &Transaction) -> Option<IntrinsicGas> {
    let bytes = u64::try_from(tx.input.len()).ok()?;
    let base = amsterdam::TX_BASE.checked_add(recipient_gas(tx))?;
    let access_list = AccessListGas::of(&tx.access_list)?;
    let init_code = if tx.to.is_none() {
        bytes
            .div_ceil(WORD_BYTES)
            .checked_mul(cost::INITCODE_WORD)?
    } else {
        0
    };
    let (zero_bytes, nonzero_bytes) = calldata_bytes(&tx.input).ok()?;
    let calldata = nonzero_bytes
        .checked_mul(crate::own_vm::TX_DATA_NONZERO_TOKENS)?
        .checked_add(zero_bytes)?
        .checked_mul(amsterdam::TX_DATA_TOKEN_STANDARD)?;
    let authorizations = u64::try_from(tx.authorization_list.len())
        .ok()?
        .checked_mul(amsterdam::EXECUTION_PER_AUTH_BASE_COST)?;

    let execution = base
        .checked_add(init_code)?
        .checked_add(calldata)?
        .checked_add(access_list.entries)?
        .checked_add(access_list.data)?
        .checked_add(authorizations)?;
    let floor = bytes
        .checked_mul(amsterdam::FLOOR_TOKENS_PER_BYTE)?
        .checked_mul(amsterdam::TX_DATA_TOKEN_FLOOR)?
        .checked_add(base)?
        .checked_add(access_list.data)?;
    Some(IntrinsicGas { execution, floor })
}

/// Lo que cuesta la cuenta de destino. Una tx a sí mismo no toca otra cuenta, y
/// una creación no paga el value aparte: escribir la cuenta nueva ya lo incluye.
fn recipient_gas(tx: &Transaction) -> u64 {
    match tx.to {
        None => amsterdam::CREATE_ACCESS,
        Some(to) if to == tx.sender => 0,
        Some(_) if tx.value.is_zero() => amsterdam::COLD_ACCOUNT_ACCESS,
        Some(_) => amsterdam::COLD_ACCOUNT_ACCESS + amsterdam::TX_VALUE_COST,
    }
}

/// Las dos partes del costo de una access list. Sin dedup: se paga lo declarado.
struct AccessListGas {
    /// Calentar cada entrada (EIP-2930).
    entries: u64,
    /// Transportar sus bytes (EIP-7981).
    data: u64,
}

impl AccessListGas {
    fn of(access_list: &AccessList) -> Option<Self> {
        let addresses = u64::try_from(access_list.len()).ok()?;
        let mut keys: u64 = 0;
        for item in access_list {
            keys = keys.checked_add(u64::try_from(item.storage_keys.len()).ok()?)?;
        }
        let entries = addresses
            .checked_mul(amsterdam::TX_ACCESS_LIST_ADDRESS)?
            .checked_add(keys.checked_mul(amsterdam::TX_ACCESS_LIST_STORAGE_KEY)?)?;
        let data = addresses
            .checked_mul(amsterdam::ACCESS_LIST_ADDRESS_FLOOR_TOKENS)?
            .checked_add(keys.checked_mul(amsterdam::ACCESS_LIST_STORAGE_KEY_FLOOR_TOKENS)?)?
            .checked_mul(amsterdam::TX_DATA_TOKEN_FLOOR)?;
        Some(Self { entries, data })
    }
}

/// El gas que la tx tiene para ejecutar, repartido en sus dos dimensiones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EvmGas {
    pub execution: u64,
    /// EIP-8037: lo que excede el tope de ejecución. Cero antes de Amsterdam,
    /// donde no hay una segunda dimensión que financiar.
    pub reservoir: u64,
}

impl EvmGas {
    /// `None` = el intrínseco no entra en el límite o supera el tope de
    /// ejecución: una tx que la validación ya tuvo que rechazar.
    pub(crate) fn split(gas_limit: u64, intrinsic: u64, spec: Spec) -> Option<Self> {
        let available = gas_limit.checked_sub(intrinsic)?;
        if !spec.is_enabled(Spec::Amsterdam) {
            return Some(Self {
                execution: available,
                reservoir: 0,
            });
        }
        let budget = amsterdam::TX_MAX_GAS_LIMIT.checked_sub(intrinsic)?;
        let execution = available.min(budget);
        Some(Self {
            execution,
            reservoir: available.checked_sub(execution)?,
        })
    }
}

/// Lo que una tx —o un bloque entero— le consume al gas del bloque.
///
/// No es lo que paga el sender: desde Amsterdam (EIP-7778) los refunds no hacen
/// lugar en el bloque, y cada dimensión se cuenta por separado (EIP-8037).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BlockGas {
    /// Hasta Osaka, todo el gas cobrado.
    pub execution: u64,
    /// Cero hasta Osaka.
    pub state: u64,
}

impl BlockGas {
    /// Lo que una tx de Amsterdam consume: `spent` es su gas total antes del
    /// refund. El floor es de la dimensión de ejecución.
    pub(crate) fn of_amsterdam_tx(spent: u64, state: u64, floor: u64) -> Option<Self> {
        Some(Self {
            execution: spent.checked_sub(state)?.max(floor),
            state,
        })
    }

    pub(crate) fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            execution: self.execution.checked_add(other.execution)?,
            state: self.state.checked_add(other.state)?,
        })
    }

    /// El `gasUsed` del header: el bloque está tan lleno como su dimensión más
    /// llena.
    pub(crate) fn header_gas_used(self) -> u64 {
        self.execution.max(self.state)
    }
}

fn internal(msg: &str) -> VmError {
    VmError::Internal(InternalError::EvmInternal(msg.to_string()))
}
