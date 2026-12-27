//! Las constantes de gas de Amsterdam (EIP-2780, 7976, 7981, 8037 y 8038), con
//! los nombres de `execution-specs` para que el mapeo sea auditable línea a
//! línea. Las que la spec deriva de otras se derivan igual acá: copiar el
//! resultado dejaría dos fuentes para el mismo número.
//!
//! Los costos que Amsterdam no cambió siguen en [`crate::gas::cost`].

use crate::gas::cost::{CALL_STIPEND, WARM_ACCESS};

/// EIP-8038: primer acceso de la tx a una cuenta.
pub const COLD_ACCOUNT_ACCESS: u64 = 3_000;
/// EIP-8038: primer acceso de la tx a un slot.
pub const COLD_STORAGE_ACCESS: u64 = 2_100;
/// EIP-8038: escribir la hoja de una cuenta.
pub const ACCOUNT_WRITE: u64 = 9_000;
/// EIP-8038: surcharge de mover value en CALL/CALLCODE.
pub const CALL_VALUE: u64 = ACCOUNT_WRITE + CALL_STIPEND;
/// EIP-8038: tocar y escribir la cuenta que una creación estrena. **No** incluye
/// el estado nuevo: ese se cobra aparte, en su propia dimensión.
pub const CREATE_ACCESS: u64 = ACCOUNT_WRITE + COLD_ACCOUNT_ACCESS;

/// EIP-2780: base de toda tx, que paga la firma y la cuenta del sender.
pub const TX_BASE: u64 = 12_000;
/// EIP-2780: escribir al destinatario cuando la tx le mueve value.
pub const TX_VALUE_COST: u64 = 6_000;
/// Costo por token de calldata (un byte cero es 1 token, uno no cero 4).
pub const TX_DATA_TOKEN_STANDARD: u64 = 4;
/// EIP-7976: costo por token en el floor.
pub const TX_DATA_TOKEN_FLOOR: u64 = 16;
/// EIP-7976: tokens de floor por byte de calldata, **sea cero o no**.
pub const FLOOR_TOKENS_PER_BYTE: u64 = 4;
/// EIP-2930 con los precios de EIP-8038: dirección declarada.
pub const TX_ACCESS_LIST_ADDRESS: u64 = COLD_ACCOUNT_ACCESS - WARM_ACCESS;
/// EIP-2930 con los precios de EIP-8038: storage key declarada.
pub const TX_ACCESS_LIST_STORAGE_KEY: u64 = COLD_STORAGE_ACCESS - WARM_ACCESS;
/// EIP-7981: tokens de floor que aporta cada dirección (20 bytes por 4).
pub const ACCESS_LIST_ADDRESS_FLOOR_TOKENS: u64 = 80;
/// EIP-7981: tokens de floor que aporta cada storage key (32 bytes por 4).
pub const ACCESS_LIST_STORAGE_KEY_FLOOR_TOKENS: u64 = 128;

/// Bytes de una tupla de autorización serializada.
const AUTH_TUPLE_BYTES: u64 = 101;
/// Recuperar el firmante de una tupla: el precio de la precompile ECRECOVER.
const ECRECOVER: u64 = 3_000;
/// EIP-7702 con los precios de EIP-8038: lo que cada tupla paga en el intrínseco,
/// se aplique o no. Lo que depende del estado del firmante se cobra al aplicarla.
pub const EXECUTION_PER_AUTH_BASE_COST: u64 =
    AUTH_TUPLE_BYTES * TX_DATA_TOKEN_FLOOR + ECRECOVER + COLD_ACCOUNT_ACCESS + 2 * WARM_ACCESS;
