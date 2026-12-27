//! Contador de gas + gas-schedule del fork target (Prague), en UN solo lugar
//! mapeado tight a la spec. El gas es consenso: un costo
//! mal = divergencia. Aritmética `checked_*` explícita (overflow de
//! implementación = `Halt`, fail-closed).

use crate::result::Halt;

/// Costos estáticos por opcode (Yellow Paper apéndice G + EIPs; fork Prague).
/// Nombres de la spec para que el mapeo sea auditable línea-a-línea.
pub mod cost {
    /// `G_zero` — STOP, RETURN, REVERT.
    pub const ZERO: u64 = 0;
    /// `G_base` — POP, PUSH0 (EIP-3855).
    pub const BASE: u64 = 2;
    /// `G_verylow` — ADD, SUB, PUSH*, DUP*, SWAP*, MLOAD, MSTORE,
    /// DUPN, SWAPN, EXCHANGE.
    pub const VERYLOW: u64 = 3;
    /// `G_low` — MUL, DIV, SDIV, MOD, SMOD, SIGNEXTEND.
    pub const LOW: u64 = 5;
    /// `G_mid` — JUMP, ADDMOD, MULMOD.
    pub const MID: u64 = 8;
    /// `G_exp` — costo base de EXP.
    pub const EXP: u64 = 10;
    /// `G_expbyte` — costo por byte NO-CERO del exponente de EXP.
    /// **50 desde EIP-160 (Tangerine/Spurious Dragon); era 10 antes.** El fork
    /// target es Prague, así que 50 es el único valor vigente acá.
    pub const EXP_BYTE: u64 = 50;
    /// `G_high` — JUMPI.
    pub const HIGH: u64 = 10;
    /// `G_jumpdest` — JUMPDEST.
    pub const JUMPDEST: u64 = 1;
    /// `G_keccak256` — costo base de KECCAK256.
    pub const KECCAK256: u64 = 30;
    /// `G_keccak256word` — costo por palabra (32 bytes) hasheada por KECCAK256.
    pub const KECCAK256_WORD: u64 = 6;
    /// `G_copy` — costo por palabra copiada (CALLDATACOPY/CODECOPY/…).
    pub const COPY: u64 = 3;
    /// `G_memory` — costo lineal por palabra de expansión de memoria.
    pub const MEMORY_WORD: u64 = 3;
    /// Divisor del término cuadrático de expansión de memoria (`w²/512`).
    pub const MEMORY_QUAD_DIVISOR: u64 = 512;
    /// EIP-2929 — costo de un acceso "frío" (primero en la tx) a un slot de
    /// storage. SLOAD cold y el surcharge de SSTORE cold.
    pub const COLD_SLOAD: u64 = 2100;
    /// EIP-2929 — costo de un acceso "caliente" a storage. Reusado por SLOAD
    /// warm, el costo base "dirty" de SSTORE y TLOAD/TSTORE (EIP-1153 usa el
    /// mismo número, sin distinción cold/warm).
    pub const WARM_ACCESS: u64 = 100;
    /// EIP-2929 — costo de un acceso "frío" (primero en la tx) a una CUENTA
    /// (BALANCE/EXTCODESIZE/EXTCODECOPY/EXTCODEHASH). Superficie de consenso
    /// distinta de `COLD_SLOAD` (2100 para storage), aunque comparten fuente.
    pub const COLD_ACCOUNT_ACCESS: u64 = 2600;
    /// EIP-2929 — acceso "caliente" a una cuenta. Mismo valor que
    /// `WARM_ACCESS` pero nombrado aparte (account access vs storage access
    /// son superficies de consenso distintas).
    pub const WARM_ACCOUNT_ACCESS: u64 = 100;
    /// EIP-2929 — **surcharge** de un acceso frío sobre el precio warm
    /// (`2600 − 100`). revm lo modela así (`cold_account_additional_cost`) y
    /// EIP-7702 lo necesita explícito: resolver una delegación cuesta 100 y,
    /// solo si la cuenta delegada está fría, estos 2500 encima.
    pub const COLD_ACCOUNT_ADDITIONAL: u64 = COLD_ACCOUNT_ACCESS - WARM_ACCOUNT_ACCESS;
    /// EIP-2200 — sentry de SSTORE: con `gas.remaining() <= SSTORE_SENTRY`
    /// haltea con `OutOfGas` antes de tocar stack o estado (protege el
    /// stipend de 2300 que financia CALL con value).
    pub const SSTORE_SENTRY: u64 = 2300;
    /// EIP-2200 — costo base de SSTORE cuando `original == 0` (primera
    /// escritura del slot en la vida de la cuenta).
    pub const SSTORE_SET: u64 = 20000;
    /// EIP-2200 — costo base de SSTORE cuando `original != 0` y
    /// `current == original` (primer cambio del slot en esta tx).
    pub const SSTORE_RESET: u64 = 2900;
    /// `G_blockhash` — BLOCKHASH.
    pub const BLOCKHASH: u64 = 20;
    /// EIP-4844 — BLOBHASH.
    pub const BLOBHASH: u64 = 3;
    /// EIP-1884 — SELFBALANCE.
    pub const SELFBALANCE: u64 = 5;
    /// `G_log` — costo base de LOG0..LOG4.
    pub const LOG: u64 = 375;
    /// `G_logtopic` — costo por topic de LOG0..LOG4.
    pub const LOG_TOPIC: u64 = 375;
    /// `G_logdata` — costo por byte de datos de LOG0..LOG4.
    pub const LOG_DATA: u64 = 8;
    /// `G_callvalue` — surcharge de CALL/CALLCODE cuando `value > 0`.
    pub const CALL_VALUE: u64 = 9000;
    /// `G_newaccount` — CALL con `value > 0` a una cuenta **muerta**
    /// (EIP-161: inexistente o vacía). NO aplica a CALLCODE/DELEGATECALL/
    /// STATICCALL (revm: `create_empty_account` solo es `true` en CALL).
    pub const NEW_ACCOUNT: u64 = 25000;
    /// `G_callstipend` — gas que el sub-frame recibe GRATIS cuando la call
    /// mueve value: se SUMA al forwarded, no se le descuenta al caller.
    pub const CALL_STIPEND: u64 = 2300;
    /// `G_create` — costo base de CREATE/CREATE2 (y de una tx `to == None`,
    /// donde es `G_txcreate`: el mismo número, EIP-2/Homestead). **Ya incluye
    /// "crear la cuenta": CREATE NO cobra `NEW_ACCOUNT` encima.**
    pub const CREATE: u64 = 32000;
    /// EIP-3860 — costo por palabra (32 bytes) de initcode, tanto en el opcode
    /// CREATE/CREATE2 como en el gas intrínseco de una tx de creación.
    pub const INITCODE_WORD: u64 = 2;
    /// `G_codedeposit` — costo por byte de código desplegado, cobrado del gas
    /// REMANENTE del frame de creación (EIP-2 punto 3: si no alcanza, la
    /// creación falla con OOG en vez de dejar un contrato vacío).
    pub const CODE_DEPOSIT: u64 = 200;
    /// `G_selfdestruct` — costo base de SELFDESTRUCT (0xFF).
    pub const SELFDESTRUCT: u64 = 5000;
    /// EIP-2929 — surcharge de SELFDESTRUCT con `beneficiary` frío. Es el
    /// MISMO número que `COLD_ACCOUNT_ACCESS` pero por otra vía: revm lo
    /// calcula como `cold_account_additional_cost (2500) + warm_storage_read
    /// (100)`, y a diferencia de BALANCE/EXTCODE* **no cobra nada extra
    /// cuando la cuenta ya está warm**.
    pub const SELFDESTRUCT_COLD: u64 = 2600;
}

/// EIP-170 (Spurious Dragon) — tope del código que una creación puede
/// desplegar. Superarlo haltea la creación (no trunca).
pub const EIP170_MAX_CODE_SIZE: usize = 24576;

/// EIP-3860 (Shanghai) — tope del initcode: el doble de `EIP170_MAX_CODE_SIZE`.
pub const EIP3860_MAX_INITCODE_SIZE: usize = 2 * EIP170_MAX_CODE_SIZE;

/// EIP-150 (63/64): el caller retiene `⌊remaining/64⌋` y solo puede reenviar
/// el resto, por más gas que pida el opcode.
pub const CALL_GAS_RETENTION_DIVISOR: u64 = 64;

/// Gas máximo reenviable a un sub-frame desde `remaining` (EIP-150).
pub fn max_forwardable(remaining: u64) -> u64 {
    remaining.saturating_sub(remaining / CALL_GAS_RETENTION_DIVISOR)
}

/// Deltas de refund de SSTORE (EIP-3529). `i64` porque un refund puede
/// des-acreditarse (deshacer un `SSTORE_CLEARS` previo en la misma tx).
pub mod refund {
    /// Se libera un slot que tenía `original != 0` por primera vez en la tx.
    pub const SSTORE_CLEARS: i64 = 4800;
    /// Slot "dirty" que vuelve a su `original == 0`: deshace el costo de
    /// haberlo puesto en no-cero durante la tx.
    pub const SSTORE_SET_UNDO: i64 = 19900;
    /// Slot "dirty" que vuelve a su `original != 0`.
    pub const SSTORE_RESET_UNDO: i64 = 2800;
}

/// Contador de gas de una ejecución. `remaining` solo baja; nunca se
/// re-acredita acá (los refunds de protocolo llegan con SSTORE, Fase 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gas {
    limit: u64,
    remaining: u64,
}

impl Gas {
    pub fn new(limit: u64) -> Self {
        Self {
            limit,
            remaining: limit,
        }
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Gas consumido hasta ahora. `remaining <= limit` es invariante del tipo,
    /// pero se satura igual (fail-closed, sin panic implícito).
    pub fn used(&self) -> u64 {
        self.limit.saturating_sub(self.remaining)
    }

    /// Descuenta `amount`; si no alcanza, `Halt::OutOfGas` sin consumir
    /// parcialmente (el caller decide: un Halt consume todo vía `consume_all`).
    pub fn consume(&mut self, amount: u64) -> Result<(), Halt> {
        self.remaining = self.remaining.checked_sub(amount).ok_or(Halt::OutOfGas)?;
        Ok(())
    }

    /// Consume TODO el gas restante (semántica de Halt).
    pub fn consume_all(&mut self) {
        self.remaining = 0;
    }

    /// Re-acredita el gas NO usado por un sub-frame (EIP-150: lo reenviado que
    /// el hijo no gastó vuelve al caller).
    ///
    /// `remaining` puede subir por encima de lo que había antes del CALL: el
    /// stipend de 2300 se le regala al hijo y vuelve si no lo usa. No puede
    /// superar `limit`, porque el stipend solo existe si el caller ya pagó los
    /// 9000 de `G_callvalue` — igual se satura, fail-closed sin panic.
    pub fn restore(&mut self, amount: u64) {
        self.remaining = self.remaining.saturating_add(amount).min(self.limit);
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consume_within_limit_updates_remaining_and_used() {
        let mut gas = Gas::new(100);
        assert_eq!(gas.consume(40), Ok(()));
        assert_eq!(gas.remaining(), 60);
        assert_eq!(gas.used(), 40);
    }

    #[test]
    fn consume_exact_remaining_succeeds() {
        let mut gas = Gas::new(10);
        assert_eq!(gas.consume(10), Ok(()));
        assert_eq!(gas.remaining(), 0);
    }

    #[test]
    fn consume_one_more_than_remaining_is_out_of_gas() {
        let mut gas = Gas::new(10);
        assert_eq!(gas.consume(11), Err(Halt::OutOfGas));
        // Fail-closed: el descuento fallido no consume parcialmente.
        assert_eq!(gas.remaining(), 10);
    }

    #[test]
    fn consume_all_zeroes_remaining() {
        let mut gas = Gas::new(100);
        gas.consume_all();
        assert_eq!(gas.remaining(), 0);
        assert_eq!(gas.used(), 100);
    }

    #[test]
    fn zero_limit_rejects_any_nonzero_cost() {
        let mut gas = Gas::new(0);
        assert_eq!(gas.consume(1), Err(Halt::OutOfGas));
        assert_eq!(gas.consume(0), Ok(()));
    }
}
