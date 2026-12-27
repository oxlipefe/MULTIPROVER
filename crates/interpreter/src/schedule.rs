//! Los números que cambian según el fork: los costos de tocar cuentas y los topes
//! de tamaño del código.
//!
//! Solo **números**: lo que cambia de forma —la dimensión de estado, las reglas de
//! SSTORE— vive en el opcode que la aplica. Un frame resuelve su tabla una vez y
//! los opcodes no preguntan por el fork para saber un precio.

use repo_b_common::spec::Spec;

use crate::amsterdam;
use crate::gas::{EIP170_MAX_CODE_SIZE, EIP3860_MAX_INITCODE_SIZE, cost};

/// Precios de acceso a cuentas de un fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessCosts {
    /// Primer acceso de la tx a una cuenta (EIP-2929).
    pub cold_account: u64,
    /// EIP-8038: leer el código de una cuenta es una segunda lectura, además de
    /// la de la cuenta.
    pub code_read: u64,
    /// Surcharge de CALL/CALLCODE cuando mueven value.
    pub call_value: u64,
    /// Base de CREATE/CREATE2.
    pub create: u64,
    /// Lo que un `beneficiary` frío le suma a SELFDESTRUCT.
    pub selfdestruct_cold: u64,
}

const PRE_AMSTERDAM: AccessCosts = AccessCosts {
    cold_account: cost::COLD_ACCOUNT_ACCESS,
    code_read: 0,
    call_value: cost::CALL_VALUE,
    create: cost::CREATE,
    selfdestruct_cold: cost::SELFDESTRUCT_COLD,
};

const AMSTERDAM: AccessCosts = AccessCosts {
    cold_account: amsterdam::COLD_ACCOUNT_ACCESS,
    code_read: cost::WARM_ACCESS,
    call_value: amsterdam::CALL_VALUE,
    create: amsterdam::CREATE_ACCESS,
    selfdestruct_cold: amsterdam::COLD_ACCOUNT_ACCESS,
};

impl AccessCosts {
    #[must_use]
    pub fn for_spec(spec: Spec) -> &'static Self {
        if spec.is_enabled(Spec::Amsterdam) {
            &AMSTERDAM
        } else {
            &PRE_AMSTERDAM
        }
    }

    /// Un acceso a cuenta, frío o caliente.
    #[must_use]
    pub const fn account(&self, is_cold: bool) -> u64 {
        if is_cold {
            self.cold_account
        } else {
            cost::WARM_ACCOUNT_ACCESS
        }
    }
}

/// Tope del código que una creación puede desplegar (EIP-170; EIP-7954 lo sube).
#[must_use]
pub fn code_size_limit(spec: Spec) -> usize {
    if spec.is_enabled(Spec::Amsterdam) {
        amsterdam::EIP7954_MAX_CODE_SIZE
    } else {
        EIP170_MAX_CODE_SIZE
    }
}

/// Tope del initcode, el mismo para una tx de creación y para CREATE/CREATE2
/// (EIP-3860; EIP-7954 lo sube). `None`: antes de Shanghai no hay.
#[must_use]
pub fn initcode_size_limit(spec: Spec) -> Option<usize> {
    if spec.is_enabled(Spec::Amsterdam) {
        Some(amsterdam::EIP7954_MAX_INITCODE_SIZE)
    } else if spec.is_enabled(Spec::Shanghai) {
        Some(EIP3860_MAX_INITCODE_SIZE)
    } else {
        None
    }
}

/// ¿Un initcode de `len` bytes supera el tope del fork? `len` puede venir del
/// stack: uno que no entra en `usize` lo supera.
#[must_use]
pub fn exceeds_initcode_limit(len: u64, spec: Spec) -> bool {
    initcode_size_limit(spec)
        .is_some_and(|limit| usize::try_from(len).map_or(true, |len| len > limit))
}
