//! `repo-b-evm` — el seam `Vm`/`State` (contrato **vendoreado de zeth**, NO
//! redefinido) + la implementación del EVM propio.
//!
//! El contrato de los seams se copia tal cual de zeth para que el EVM sea
//! **drop-in** detrás del seam `Vm` de Repo A. Adaptado a
//! `no_std` (zeth lo tiene en `std`): usa `core::fmt`, no `std::error::Error`.
//!
//! `OwnVm` es **fail-closed**: lo que no sabe ejecutar es un error, nunca una
//! aproximación. NO redefinir las firmas.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub(crate) mod access_recorder;
pub mod blob;
pub mod block;
pub(crate) mod code_cache;
pub mod crypto;
pub mod error;
pub mod execution;
pub(crate) mod frames;
pub mod journal;
pub mod own_vm;
pub(crate) mod scratch;
// `pub` y no `pub(crate)` **solo por el observador**: el corte del nivel 3
// (`precompiles::observe`, detrás de su feature) le pregunta al motor qué
// precompile resolvió. El dispatch y la tabla siguen siendo `pub(crate)`: lo
// que sale del crate es la anotación, no la implementación.
pub mod precompiles;
pub mod result;
pub mod state;
pub mod system_call;
pub mod tx_gas;
pub mod types;
pub mod vm;
pub mod witness;

pub use error::{ConsensusError, HaltReason, InternalError, StateError, VmError};
pub use journal::{Checkpoint, Journal};
pub use own_vm::OwnVm;
pub use result::{ExecutionOutcome, ExecutionResult, StateChanges};
pub use state::State;
pub use system_call::{
    BEACON_ROOTS_ADDRESS, BUILDER_DEPOSIT_REQUESTS_ADDRESS, BUILDER_EXIT_REQUESTS_ADDRESS,
    CONSOLIDATION_REQUESTS_ADDRESS, HISTORY_STORAGE_ADDRESS, WITHDRAWAL_REQUESTS_ADDRESS,
};
pub use types::{
    AccountInfo, AccountOverride, BlockEnv, CallRequest, CodeMetadata, SYSTEM_ADDRESS,
    SYSTEM_CALL_GAS_LIMIT, Spec, StateOverrides,
};
pub use vm::Vm;
pub use witness::ExecutionWitness;
