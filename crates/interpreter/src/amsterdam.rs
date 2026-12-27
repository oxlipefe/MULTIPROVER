//! Las constantes de Amsterdam (el gas de EIP-2780, 7976, 7981, 8037 y 8038, y
//! los topes de tamaño de EIP-7954), con los nombres de `execution-specs` para que el mapeo sea auditable línea a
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

/// EIP-8037: precio de un byte de estado nuevo.
pub const COST_PER_STATE_BYTE: u64 = 1_530;
/// EIP-8037: gas de estado de estrenar un slot (64 bytes).
pub const STATE_STORAGE_SET: u64 = 64 * COST_PER_STATE_BYTE;
/// EIP-8037: gas de estado de una cuenta nueva (120 bytes).
pub const STATE_NEW_ACCOUNT: u64 = 120 * COST_PER_STATE_BYTE;
/// EIP-8037: gas de estado de un designator de delegación nuevo (23 bytes).
pub const STATE_AUTH_BASE: u64 = 23 * COST_PER_STATE_BYTE;

/// EIP-8038: sacar un slot del valor con el que arrancó la tx. Devolverlo a ese
/// valor lo reembolsa entero.
pub const STORAGE_WRITE: u64 = 10_000;
/// EIP-3529 con los precios de EIP-8038: lo que devuelve vaciar un slot, la
/// misma proporción (4800 de 5000) de lo que cuesta escribirlo en frío.
pub const REFUND_STORAGE_CLEAR: i64 =
    ((STORAGE_WRITE + COLD_STORAGE_ACCESS) * 4_800 / 5_000) as i64;
/// EIP-8038: el slot volvió al valor con el que arrancó la tx.
pub const REFUND_STORAGE_WRITE: i64 = STORAGE_WRITE as i64;

/// EIP-7954: tope del código que una creación puede desplegar.
pub const EIP7954_MAX_CODE_SIZE: usize = 0x10000;
/// EIP-7954: tope del initcode, que sigue siendo el doble.
pub const EIP7954_MAX_INITCODE_SIZE: usize = 2 * EIP7954_MAX_CODE_SIZE;

/// EIP-7825: tope del gas de **ejecución** de una tx, intrínseco incluido.
pub const TX_MAX_GAS_LIMIT: u64 = 1 << 24;
/// EIP-8037: tope del `gas_limit` declarado, que suma las dos dimensiones.
pub const TX_MAX_TOTAL_GAS_LIMIT: u64 = u32::MAX as u64;

/// EIP-8037: slots nuevos que una system call puede escribir sin gastar su gas
/// de ejecución.
const SYSTEM_MAX_SSTORES_PER_CALL: u64 = 16;
/// EIP-8037: reservorio de una system call.
pub const SYSTEM_CALL_STATE_GAS: u64 = STATE_STORAGE_SET * SYSTEM_MAX_SSTORES_PER_CALL;
