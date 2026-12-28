//! `CallContext` — los inputs **inmutables** de un frame de ejecución.
//!
//! No es world-state (eso lo da el seam `Host`): son los datos del
//! frame que alimentan ADDRESS/CALLER/CALLVALUE/CALLDATA*/CODE* y, más adelante,
//! el gate `is_static` de las escrituras y el bound de profundidad de call.

use repo_b_common::primitives::{Address, Bytes, U256};

use crate::bytecode::Bytecode;

/// Inmutables de un frame. Un CALL/CREATE abre un frame nuevo con su contexto.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContext {
    /// Cuenta en ejecución (`ADDRESS`). En DELEGATECALL es la del caller.
    pub address: Address,
    /// Quién invocó este frame (`CALLER`).
    pub caller: Address,
    /// Wei enviados con la llamada (`CALLVALUE`).
    pub value: U256,
    /// Datos de entrada (`CALLDATALOAD`/`CALLDATASIZE`/`CALLDATACOPY`).
    pub calldata: Bytes,
    /// Código que corre este frame, con sus destinos de salto ya analizados.
    /// `CODESIZE`/`CODECOPY` ven los mismos bytes que se ejecutan.
    pub bytecode: Bytecode,
    /// Contexto estático (STATICCALL): prohíbe escrituras de estado. +.
    pub is_static: bool,
    /// Profundidad de la pila de calls (bound `CALL_DEPTH_LIMIT`). +.
    pub depth: usize,
}

impl CallContext {
    /// Frame "desnudo" para tests de opcodes puros / uso sin contexto de tx:
    /// todo en cero salvo el código a ejecutar, que se analiza acá.
    pub fn for_code(code: Bytes) -> Self {
        Self {
            address: Address::ZERO,
            caller: Address::ZERO,
            value: U256::ZERO,
            calldata: Bytes::new(),
            bytecode: Bytecode::analyze(code),
            is_static: false,
            depth: 0,
        }
    }
}
