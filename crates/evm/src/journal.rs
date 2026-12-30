//! `Journal` — el overlay journaled sobre el seam `State` que implementa
//! `interpreter::Host`.
//!
//! Es el componente **más sutil de consenso** del motor: acá viven
//! `original`-vs-`current` de EIP-2200, los accessed sets de EIP-2929 (+ el
//! pre-warming de tx y EIP-3651), el contador de refund de EIP-3529, el
//! transient storage de EIP-1153 y la semántica de revert. Por eso su gate no
//! es "los tests pasan" sino el **diferencial byte-a-byte vs revm**.
//!
//! Invariantes:
//! - **Un `Journal` vive exactamente UNA tx.** El transient storage (EIP-1153)
//!   se descarta al terminar la tx: acá eso es por construcción, no por una
//!   rutina de limpieza que alguien pueda olvidarse de llamar.
//! - **El motor no muta estado:** el journal lee del `State` (read-through) y
//!   acumula un diff; `storage_changes()` es ese diff.
//! - **Fail-closed:** `Host` no puede devolver `Result`, así que un error del
//!   `State` se registra y el caller lo convierte en `VmError`. Un fallo de
//!   lectura JAMÁS se aproxima como cero.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use repo_b_common::access_list::AccessList;
use repo_b_common::account::AccountUpdate;
use repo_b_common::authorization::{delegation_designator, delegation_target};
use repo_b_common::primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256};
use repo_b_common::receipt::Log;
use repo_b_interpreter::Bytecode;
use repo_b_interpreter::call::CreateKind;
use repo_b_interpreter::host::{
    AccountLoad, BlockEnv as HostBlockEnv, CreateTarget, Host, SStoreResult, SelfDestructResult,
    StateLoad, TxEnv as HostTxEnv,
};

use crate::access_recorder::Accesses;
use crate::code_cache::DepositedCode;
use crate::error::{InternalError, StateError, VmError};
use crate::result::StateChanges;
use crate::scratch::Scratch;
use crate::state::State;
use crate::types::{AccountInfo, BlockEnv, SYSTEM_ADDRESS, Spec};

/// EIP-3529: el refund liquidable es a lo sumo `gas_used / REFUND_QUOTIENT`.
pub const REFUND_QUOTIENT: u64 = 5;

/// EIP-7708: `keccak256("Transfer(address,address,uint256)")`, el primer topic
/// del log que deja cada movimiento de ETH.
pub const TRANSFER_TOPIC: B256 = B256::new([
    0xdd, 0xf2, 0x52, 0xad, 0x1b, 0xe2, 0xc8, 0x9b, 0x69, 0xc2, 0xb0, 0x68, 0xfc, 0x37, 0x8d, 0xaa,
    0x95, 0x2b, 0xa7, 0xf1, 0x63, 0xc4, 0xa1, 0x16, 0x28, 0xf5, 0x5a, 0x4d, 0xf5, 0x23, 0xb3, 0xef,
]);

/// Por qué un movimiento de balance no se pudo hacer. **No es un halt**: una
/// call sin fondos pushea 0 al caller y le devuelve el gas reenviado
/// (execution-specs `generic_call`); en la liquidación de la tx, en cambio, es
/// un bug de validación (el chequeo de balance debió atraparlo antes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    InsufficientBalance,
    /// Overflow de U256 en el receptor. Imposible en mainnet (el supply no
    /// llega); fail-closed igual, nunca wrapping silencioso.
    BalanceOverflow,
}

/// Un slot tocado en la tx. `original` es el valor con el que ARRANCÓ la tx
/// (lo que exige el gas de EIP-2200); `current`, el valor vigente.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SlotState {
    original: U256,
    current: U256,
}

/// Entradas de deshacer. Un `revert_to` las aplica en orden inverso.
#[derive(Debug, Clone, Copy)]
enum JournalEntry {
    SlotChanged {
        addr: Address,
        key: U256,
        previous: U256,
    },
    SlotWarmed {
        addr: Address,
        key: U256,
    },
    AddressWarmed {
        addr: Address,
    },
    TransientChanged {
        addr: Address,
        key: U256,
        previous: U256,
    },
    RefundChanged {
        delta: i64,
    },
    LogAdded,
    BalanceChanged {
        addr: Address,
        previous: U256,
    },
    NonceChanged {
        addr: Address,
        previous: u64,
    },
    /// Código depositado por una creación. Deshacer = SACAR la
    /// entrada del overlay, no restaurar una anterior: la regla de colisión
    /// (`nonce != 0` o código no vacío ⇒ la creación falla) garantiza que una
    /// dirección no puede recibir código dos veces sin un revert en el medio.
    ///
    /// **EIP-7702 es la única excepción** —dos autorizaciones sobre la
    /// misma `authority` escriben código dos veces— y no la rompe: el único
    /// checkpoint que puede alcanzar esas entradas es anterior a la PRIMERA
    /// autorización (la preparación de una tx de Amsterdam), así que las deshace
    /// todas y sacar la entrada vuelve al código del `State`.
    CodeDeposited {
        addr: Address,
    },
    /// La tx escribió un código que no había escrito antes.
    CodeWritten {
        hash: B256,
    },
    /// La dirección se marcó como "creada en esta tx" (EIP-6780).
    AccountCreated {
        addr: Address,
    },
    /// La cuenta ejecutó SELFDESTRUCT y se creó en esta tx (EIP-6780).
    AccountDestroyed {
        addr: Address,
    },
}

/// Marca de un punto del journal. Opaco a propósito: solo `revert_to`/`commit`
/// del mismo journal saben interpretarlo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    entries: usize,
}

/// De dónde salió un código: lo escribió esta tx, y ya está analizado, o lo sirvió
/// el `State` bajo el hash con el que se pidió.
enum LoadedCode {
    Written(Bytecode),
    State { code_hash: B256, code: Bytes },
}

/// Overlay journaled sobre `State`. Implementa el seam `Host` del intérprete.
pub struct Journal<'a> {
    state: &'a dyn State,
    storage: BTreeMap<(Address, U256), SlotState>,
    transient: BTreeMap<(Address, U256), U256>,
    warm_addresses: BTreeSet<Address>,
    warm_slots: BTreeSet<(Address, U256)>,
    logs: Vec<Log>,
    refund: i64,
    entries: Vec<JournalEntry>,
    error: Option<StateError>,
    /// Entorno/tx proyectados para el seam `Host`. Default (todo
    /// cero) hasta que `with_frame_context` los fija; los tests de storage/
    /// refund/transient de este módulo nunca los leen.
    host_env: HostBlockEnv,
    host_tx: HostTxEnv,
    /// Fork en el que corre esta tx. Lo exige el constructor: con uno por omisión, un
    /// journal mal construido contestaría la regla de otro fork en silencio.
    spec: Spec,
    /// EIP-7928: las cuentas que la ejecución leyó, en el orden que sea. **No es
    /// journaled**: un revert deshace lo escrito, no el hecho de haber leído. Se
    /// llena desde Amsterdam; antes nadie la pide.
    accessed: BTreeSet<Address>,
    /// Las cuentas del `State` ya leídas en esta tx, sin overlays. El `State` no
    /// cambia mientras la tx corre, así que la segunda lectura da lo mismo; pero
    /// cada una puede ser un recorrido entero del trie, y una llamada a una
    /// dirección caliente —100 de gas— hace varias. Solo entran lecturas que
    /// salieron bien, y cada dirección nueva paga su acceso frío.
    state_accounts: BTreeMap<Address, Option<AccountInfo>>,
    /// Overlay de balances. Read-through al `State` la primera vez;
    /// desde acá salen `BALANCE`/`SELFBALANCE`/`EXTCODEHASH` (EIP-161) y el
    /// diff final. Es el journal —no `own_vm`— quien mueve balance, porque con
    /// sub-calls el value puede terminar en CUALQUIER cuenta y hay que poder
    /// revertirlo por frame.
    balances: BTreeMap<Address, U256>,
    /// Overlay de nonces. Lo mueven el bump del sender, el bump del creador en
    /// CREATE y el `nonce = 1` del contrato nuevo (EIP-161); `is_empty` (y con
    /// él los 25000 de `G_newaccount`) lo lee: un nonce leído del `State`
    /// post-bump sería falso.
    nonces: BTreeMap<Address, u64>,
    /// Overlay de código depositado por CREATE/CREATE2. Es la
    /// ÚNICA vía por la que una cuenta estrena código dentro de una tx, así
    /// que EXTCODESIZE/EXTCODECOPY/EXTCODEHASH lo consultan ANTES del `State`.
    ///
    /// Guarda el código ya analizado: así el revert que saca la entrada se lleva
    /// también sus destinos de salto, y volver a crear en la misma dirección
    /// estrena los suyos.
    code: BTreeMap<Address, DepositedCode>,
    /// Todo código que la tx escribió y ningún revert deshizo, por su hash. No es un
    /// índice de `code`: el código sigue acá aunque la cuenta que lo estrenó lo
    /// cambie o se destruya, y sirve para CUALQUIER cuenta que lleve ese hash. Un
    /// witness no lo trae, porque la especificación no lo lee del estado previo.
    ///
    /// La clave la calcula el journal sobre esos bytes: encontrarlo acá es la
    /// verificación.
    code_writes: BTreeMap<B256, Bytecode>,
    /// Lo que se reusa entre txs: códigos analizados y buffers de frames. Lo trae
    /// y se lo lleva el dueño del bloque; un journal suelto arranca con el suyo
    /// vacío.
    pub(crate) scratch: Scratch,
    /// Direcciones creadas en ESTA tx (EIP-6780): es lo único que le permite a
    /// SELFDESTRUCT destruir la cuenta de verdad. Journaled: el revert de un
    /// frame de creación borra la marca.
    created: BTreeSet<Address>,
    /// Cuentas efectivamente destruidas (EIP-6780). Qué queda de cada una
    /// lo decide `destroyed_update`.
    destroyed: BTreeSet<Address>,
}

impl<'a> Journal<'a> {
    pub fn new(state: &'a dyn State, spec: Spec) -> Self {
        Self {
            state,
            storage: BTreeMap::new(),
            transient: BTreeMap::new(),
            warm_addresses: BTreeSet::new(),
            warm_slots: BTreeSet::new(),
            logs: Vec::new(),
            refund: 0,
            entries: Vec::new(),
            error: None,
            host_env: HostBlockEnv::default(),
            host_tx: HostTxEnv::default(),
            spec,
            accessed: BTreeSet::new(),
            state_accounts: BTreeMap::new(),
            balances: BTreeMap::new(),
            nonces: BTreeMap::new(),
            code: BTreeMap::new(),
            code_writes: BTreeMap::new(),
            scratch: Scratch::default(),
            created: BTreeSet::new(),
            destroyed: BTreeSet::new(),
        }
    }

    /// Fija lo que el seam `Host` expone de entorno/tx
    /// (`env`/`tx`/`block_hash`). El balance propio ya no se pasa: sale del
    /// overlay de balances, que es quien conoce el estado vivo de la tx.
    #[must_use]
    pub fn with_frame_context(mut self, env: HostBlockEnv, tx: HostTxEnv) -> Self {
        self.host_env = env;
        self.host_tx = tx;
        self
    }

    /// Arranca con lo que dejaron las txs anteriores del bloque.
    #[must_use]
    pub(crate) fn with_scratch(mut self, scratch: Scratch) -> Self {
        self.scratch = scratch;
        self
    }

    /// Lo devuelve, para la tx que sigue.
    pub(crate) fn take_scratch(&mut self) -> Scratch {
        core::mem::take(&mut self.scratch)
    }

    fn is_amsterdam(&self) -> bool {
        self.spec.is_enabled(Spec::Amsterdam)
    }

    /// Pre-warming de la tx (EIP-2929 §tx + EIP-3651 + EIP-2930). Se corre
    /// ANTES de ejecutar y fuera de todo checkpoint: estas direcciones/slots
    /// no se enfrían con un revert de la tx.
    ///
    /// La access list calienta cada `(address, storage_key)` declarado
    /// (`storage_keys` en big-endian, igual que el resto del motor:
    /// `U256::from_be_bytes`). La dedup de calentamiento la maneja el
    /// `BTreeSet` de `warm_address`/`warm_slot` (insertar dos veces es
    /// no-op) — eso es independiente del gas intrínseco de la AL
    /// (`own_vm::intrinsic_gas`), que SIEMPRE cuenta por entrada declarada.
    pub fn prewarm_tx(
        &mut self,
        sender: Address,
        to: Option<Address>,
        access_list: &AccessList,
        env: &BlockEnv,
    ) {
        self.warm_address(sender);
        if let Some(to) = to {
            self.warm_address(to);
        }
        // EIP-3651 (Shanghai+): el coinbase arranca warm.
        if env.spec.is_enabled(Spec::Shanghai) {
            self.warm_address(env.coinbase);
        }
        for item in access_list {
            self.warm_address(item.address);
            for key in &item.storage_keys {
                self.warm_slot(item.address, U256::from_be_bytes(key.0));
            }
        }
        // EIP-2929: las precompiles arrancan WARM desde el inicio de la tx, no
        // solo tras el primer acceso.
        //
        // **Solo las activas en ESTE fork.** Una dirección del rango reservado
        // cuyo EIP todavía no entró es una cuenta vacía normal: acceder a ella
        // cuesta cold (2600), no warm (100). Calentar el rango entero era un
        // recargo de 2500 regalado por dirección — el bug se veía en el gas,
        // no en el output, que es justo lo que un post-state no muestra.
        for address in crate::precompiles::active_addresses(env.spec) {
            self.warm_address(address);
        }
    }

    /// Marca de deshacer. Todo lo journaled a partir de acá se revierte con
    /// `revert_to`.
    pub fn checkpoint(&mut self) -> Checkpoint {
        Checkpoint {
            entries: self.entries.len(),
        }
    }

    /// Deshace todo lo journaled después de `checkpoint`, en orden inverso.
    pub fn revert_to(&mut self, checkpoint: Checkpoint) {
        while self.entries.len() > checkpoint.entries {
            let Some(entry) = self.entries.pop() else {
                break;
            };
            self.undo(entry);
        }
    }

    /// Acepta lo hecho desde `checkpoint`. Las entradas quedan en el journal:
    /// un checkpoint EXTERIOR todavía puede deshacerlas (semántica de revm;
    /// la necesitan las sub-calls).
    pub fn commit(&mut self, _checkpoint: Checkpoint) {}

    /// Contador crudo de refund (EIP-3529). Puede ser negativo dentro de la tx.
    pub fn refund_total(&self) -> i64 {
        self.refund
    }

    /// Refund efectivamente liquidable (EIP-3529): `min(contador, gas_used/5)`
    /// con piso 0 — un contador negativo no le cobra de más al sender.
    pub fn settled_refund(&self, gas_used: u64) -> u64 {
        self.settled_refund_with(0, gas_used)
    }

    /// Igual, sumándole al contador del frame un refund EXTERNO: el de
    /// EIP-7702, que se acumula fuera de todo frame y entra al
    /// MISMO tope de EIP-3529 (revm: `record_refund` + `set_final_refund`).
    pub fn settled_refund_with(&self, extra: u64, gas_used: u64) -> u64 {
        let counter = u64::try_from(self.refund).unwrap_or(0);
        counter
            .saturating_add(extra)
            .min(gas_used / REFUND_QUOTIENT)
    }

    /// ¿La dirección está en el accessed set (EIP-2929)?
    pub fn is_address_warm(&self, addr: Address) -> bool {
        self.warm_addresses.contains(&addr)
    }

    pub fn logs(&self) -> &[Log] {
        &self.logs
    }

    /// Agrega un log journaled. (Los opcodes LOG0..4 llegan en el;
    /// el hogar journaled de los logs se fija acá, con su revert.)
    pub fn push_log(&mut self, log: Log) {
        self.logs.push(log);
        self.entries.push(JournalEntry::LogAdded);
    }

    // -------------------------------------------------- balances y nonces

    /// Balance vigente de una cuenta (read-through al `State` la primera vez).
    /// **No toca el accessed set**: el gas de EIP-2929 lo decide `load_account`.
    pub fn balance(&mut self, addr: Address) -> U256 {
        if let Some(balance) = self.balances.get(&addr) {
            return *balance;
        }
        let balance = self.account_info(addr).0;
        self.balances.insert(addr, balance);
        balance
    }

    /// Nonce vigente de una cuenta (read-through al `State` la primera vez).
    pub fn nonce(&mut self, addr: Address) -> u64 {
        if let Some(nonce) = self.nonces.get(&addr) {
            return *nonce;
        }
        let nonce = self.account_info(addr).1;
        self.nonces.insert(addr, nonce);
        nonce
    }

    /// Incrementa el nonce del sender (protocolo: ANTES de ejecutar).
    pub fn bump_nonce(&mut self, addr: Address) -> Result<(), TransferError> {
        let previous = self.nonce(addr);
        let next = previous
            .checked_add(1)
            .ok_or(TransferError::BalanceOverflow)?;
        self.entries
            .push(JournalEntry::NonceChanged { addr, previous });
        self.nonces.insert(addr, next);
        Ok(())
    }

    /// Suma `amount` al balance de `addr` (journaled).
    pub fn credit(&mut self, addr: Address, amount: U256) -> Result<(), TransferError> {
        let previous = self.balance(addr);
        let next = previous
            .checked_add(amount)
            .ok_or(TransferError::BalanceOverflow)?;
        self.set_balance(addr, previous, next);
        Ok(())
    }

    /// Resta `amount` del balance de `addr` (journaled). Sin fondos ⇒ error,
    /// NUNCA wrapping.
    pub fn debit(&mut self, addr: Address, amount: U256) -> Result<(), TransferError> {
        let previous = self.balance(addr);
        let next = previous
            .checked_sub(amount)
            .ok_or(TransferError::InsufficientBalance)?;
        self.set_balance(addr, previous, next);
        Ok(())
    }

    /// Mueve `amount` de `from` a `to` (journaled, atómico: si el crédito
    /// falla, el débito no queda hecho).
    ///
    /// Semántica de revm (`transfer_loaded`), verificada en la fuente:
    /// - `from == to` ⇒ **solo** chequeo de fondos (CALLCODE con value, o una
    ///   self-call): mover a sí mismo no cambia nada.
    /// - `amount == 0` ⇒ touch del receptor sin mover balance. Acá el touch es
    ///   implícito: leer el balance mete la cuenta en el overlay, y el diff
    ///   solo emite lo que DIFIERE del `State`, así que un touch de cero no
    ///   crea una cuenta vacía (EIP-161).
    ///
    /// Desde Amsterdam (EIP-7708), mover algo a otra cuenta deja un log. Es
    /// journaled como cualquier otro: si el frame falla, se va con el value.
    pub fn transfer(
        &mut self,
        from: Address,
        to: Address,
        amount: U256,
    ) -> Result<(), TransferError> {
        if from == to {
            if amount > self.balance(from) {
                return Err(TransferError::InsufficientBalance);
            }
            return Ok(());
        }
        if amount.is_zero() {
            self.balance(to);
            return Ok(());
        }
        let from_balance = self.balance(from);
        let from_next = from_balance
            .checked_sub(amount)
            .ok_or(TransferError::InsufficientBalance)?;
        let to_balance = self.balance(to);
        let to_next = to_balance
            .checked_add(amount)
            .ok_or(TransferError::BalanceOverflow)?;
        self.set_balance(from, from_balance, from_next);
        self.set_balance(to, to_balance, to_next);
        if self.is_amsterdam() {
            self.push_log(transfer_log(from, to, amount));
        }
        Ok(())
    }

    fn set_balance(&mut self, addr: Address, previous: U256, next: U256) {
        self.entries
            .push(JournalEntry::BalanceChanged { addr, previous });
        self.balances.insert(addr, next);
    }

    /// Fija el nonce de una cuenta (journaled). Lo usa la creación de un
    /// contrato: EIP-161 exige que el contrato nuevo arranque en `1`, no `0`.
    pub fn set_nonce(&mut self, addr: Address, nonce: u64) {
        let previous = self.nonce(addr);
        self.entries
            .push(JournalEntry::NonceChanged { addr, previous });
        self.nonces.insert(addr, nonce);
    }

    /// Los bytes del código de una cuenta. Fail-closed: un error del `State` se
    /// registra y el caller lo convierte en `VmError`.
    ///
    /// El overlay de código gana sobre el `State`: un contrato creado en esta
    /// misma tx todavía no existe para el `State`.
    pub fn code_of(&mut self, addr: Address) -> Bytes {
        match self.load_code(addr) {
            LoadedCode::Written(bytecode) => bytecode.bytes().clone(),
            LoadedCode::State { code, .. } => code,
        }
    }

    fn load_code(&mut self, addr: Address) -> LoadedCode {
        if let Some(code) = self.code.get(&addr) {
            return LoadedCode::Written(code.bytecode().clone());
        }
        let code_hash = self.account_info(addr).2;
        self.code_by_hash(code_hash)
    }

    /// El código de un hash: lo que escribió la tx y, si no fue ella, el `State`,
    /// que contesta primero con lo que escribió el bloque.
    fn code_by_hash(&mut self, code_hash: B256) -> LoadedCode {
        if let Some(written) = self.code_writes.get(&code_hash) {
            return LoadedCode::Written(written.clone());
        }
        let code = match self.state.code(code_hash) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.record_error(err);
                Bytes::new()
            }
        };
        LoadedCode::State { code_hash, code }
    }

    /// El código de una cuenta con sus destinos de salto. Lee del `State` lo
    /// mismo que [`Self::code_of`]; solo el análisis puede venir hecho.
    fn bytecode_of(&mut self, addr: Address) -> Bytecode {
        match self.load_code(addr) {
            LoadedCode::Written(bytecode) => bytecode,
            LoadedCode::State { code_hash, code } => self.scratch.code.analyzed(code_hash, code),
        }
    }

    // ------------------------------------------------- delegación 7702

    /// EIP-7702: dirección delegada de `addr`, si su código es un designator en el
    /// fork de la ejecución.
    /// **No toca el accessed set** (el warm lo decide `load_delegated_account`,
    /// que es quien reporta el cold/warm que el intérprete cobra).
    pub fn delegation_of(&mut self, addr: Address) -> Option<Address> {
        delegation_target(&self.code_of(addr), self.spec)
    }

    /// La precompile que corre al llamar a `addr`, si corre alguna.
    ///
    /// Ninguna si la cuenta de esa dirección tiene un designator de EIP-7702: la
    /// delegación se resuelve antes de decidir y, resuelta, no corre ninguna
    /// precompile, ni la llamada ni la del delegado. En una red real la cuenta de
    /// una precompile no tiene código; un estado inicial sí puede ponérselo.
    pub fn precompile_to_run(&mut self, addr: Address) -> Option<u8> {
        let id = crate::precompiles::precompile_for(addr, self.spec)?;
        if self.delegation_of(addr).is_some() {
            return None;
        }
        #[cfg(feature = "observe-precompiles")]
        crate::precompiles::observe::anotar(id);
        Some(id)
    }

    /// El bytecode que un frame sobre `addr` tiene que EJECUTAR: el código de
    /// la cuenta, o —si es un designator— el de la cuenta delegada.
    ///
    /// **Un solo hop, sin recursión** (EIP-7702 §Delegation Designation): si
    /// el delegado TAMBIÉN está delegado, se devuelven esos 23 bytes tal cual
    /// y se ejecutan literalmente, lo que haltea de inmediato (`0xEF` no es un
    /// opcode válido — EIP-3541/EIP-3540). Verificado contra revm
    /// (`load_account_delegated` y `create_init_frame` resuelven un nivel).
    ///
    /// **Una delegación a una precompile corre código vacío**, tenga lo que tenga en
    /// el estado esa cuenta: ni la precompile ni lo guardado ahí. El código se lee
    /// igual, porque la especificación lo lee antes de decidirlo y un witness que no
    /// lo traiga tiene que fallar.
    pub fn code_to_execute(&mut self, addr: Address) -> Bytecode {
        match self.delegation_of(addr) {
            Some(target) => {
                if crate::precompiles::precompile_for(target, self.spec).is_some() {
                    self.code_of(target);
                    Bytecode::default()
                } else {
                    self.bytecode_of(target)
                }
            }
            None => self.bytecode_of(addr),
        }
    }

    /// EIP-7702 §paso 8: escribe (o limpia, con `Address::ZERO`) el designator
    /// de delegación de `authority` y le bumpea el nonce. Journaled por el
    /// MISMO overlay `code` que usa CREATE — no hay un segundo overlay.
    pub fn set_delegation(
        &mut self,
        authority: Address,
        target: Address,
    ) -> Result<(), TransferError> {
        let code = if target.is_zero() {
            Bytes::new()
        } else {
            delegation_designator(target)
        };
        self.set_code(authority, code);
        self.bump_nonce(authority)
    }

    /// ¿La cuenta existe en el `State` (aunque esté vacía)? Es la mitad de la
    /// condición de refund de EIP-7702 §paso 7, que revm escribe como
    /// `!(info.is_empty() && is_loaded_as_not_existing_not_touched())`.
    /// Fail-closed: un error del `State` se registra (y aborta la tx después),
    /// nunca se aproxima como "no existe".
    fn exists_in_state(&mut self, addr: Address) -> bool {
        match self.load_state_account(addr) {
            Ok(account) => account.is_some(),
            Err(err) => {
                self.record_error(err);
                false
            }
        }
    }

    /// EIP-7702 §paso 7: ¿esta autorización aplicada devuelve
    /// `PER_EMPTY_ACCOUNT_COST − PER_AUTH_BASE_COST`? Sí salvo que la cuenta
    /// sea vacía (EIP-161) **y** no exista en el trie.
    pub fn authorization_refunds(&mut self, authority: Address) -> bool {
        self.has_leaf(authority)
    }

    /// ¿La cuenta tiene hoja en el trie, con lo que hizo la tx encima? Una cuenta
    /// que existe VACÍA la tiene.
    pub(crate) fn has_leaf(&mut self, authority: Address) -> bool {
        let is_empty = self.account_load(authority).is_empty;
        // Forma equivalente a la de revm (`!(is_empty && loaded_as_not_
        // existing_not_touched)`), reescrita para que el corto-circuito evite
        // la lectura al `State` cuando la cuenta ya se sabe no-vacía.
        !is_empty || self.exists_in_state(authority)
    }

    /// ¿La cuenta estaba delegada (EIP-7702) ANTES de la tx? Mira el `State`, sin
    /// lo que la tx haya escrito encima. Fail-closed como el resto de lecturas.
    pub(crate) fn was_delegated_before_tx(&mut self, addr: Address) -> bool {
        let (_, _, code_hash) = self.account_info(addr);
        if code_hash == KECCAK256_EMPTY {
            return false;
        }
        let code = match self.code_by_hash(code_hash) {
            LoadedCode::Written(bytecode) => bytecode.bytes().clone(),
            LoadedCode::State { code, .. } => code,
        };
        delegation_target(&code, self.spec).is_some()
    }

    /// ¿Cuenta inexistente o vacía (EIP-161)?
    pub(crate) fn is_empty_account(&mut self, addr: Address) -> bool {
        self.account_load(addr).is_empty
    }

    // ------------------------------------------- creación y destrucción

    /// Deposita el código de un contrato recién creado (journaled).
    pub fn set_code(&mut self, addr: Address, code: Bytes) {
        let deposited = DepositedCode::new(code);
        let hash = deposited.hash();
        if !deposited.bytecode().is_empty() && !self.code_writes.contains_key(&hash) {
            self.code_writes.insert(hash, deposited.bytecode().clone());
            self.entries.push(JournalEntry::CodeWritten { hash });
        }
        self.entries.push(JournalEntry::CodeDeposited { addr });
        self.code.insert(addr, deposited);
    }

    /// Marca la dirección como creada en ESTA tx (EIP-6780). Journaled: si el
    /// frame de creación revierte, la marca se va con él.
    pub fn mark_created(&mut self, addr: Address) {
        if self.created.insert(addr) {
            self.entries.push(JournalEntry::AccountCreated { addr });
        }
    }

    /// ¿La cuenta se creó en esta tx? Es la condición ÚNICA de EIP-6780 para
    /// que SELFDESTRUCT destruya de verdad.
    pub fn is_created_in_tx(&self, addr: Address) -> bool {
        self.created.contains(&addr)
    }

    /// ¿La dirección ya está ocupada? La colisión de CREATE mira **dos** cosas, en
    /// todos los forks: `nonce != 0` o código no vacío. El balance no cuenta —se
    /// le puede mandar ETH a una dirección futura— y el storage tampoco: si la
    /// cuenta tenía, la creación lo borra (ver `slot` y `wipe_created`).
    pub fn is_create_collision(&mut self, addr: Address) -> bool {
        self.nonce(addr) != 0 || self.code_hash_of(addr) != KECCAK256_EMPTY
    }

    /// Mete `addr` en el accessed set (EIP-2929) y devuelve si estaba fría.
    /// Público porque el executor warmea la dirección del contrato nuevo
    /// ANTES del checkpoint de la creación (orden de revm: la dirección queda
    /// warm incluso si la creación falla).
    pub fn warm(&mut self, addr: Address) -> bool {
        self.warm_address(addr)
    }

    // ------------------------------------------------------------ el diff

    /// El diff de la tx: balances y nonces que DIFIEREN del `State`, más el
    /// storage cambiado. Orden determinista (`BTreeMap` por address).
    ///
    /// El filtro "difiere del `State`" es lo que mantiene la semántica de
    /// EIP-161: una cuenta apenas tocada (un `BALANCE`, una call de value 0)
    /// no genera update, así que no se crea una cuenta vacía en el trie.
    ///
    /// Fail-closed: con un error del `State` pendiente (registrado y todavía
    /// no drenado por `take_error`) no hay diff. Una lectura que falló después
    /// del último drenaje —la liquidación de fees corre después— no puede
    /// convertirse en un diff calculado sobre ceros.
    pub fn state_changes(&self) -> Result<StateChanges, StateError> {
        if let Some(err) = &self.error {
            return Err(err.clone());
        }
        let mut updates: BTreeMap<Address, AccountUpdate> = BTreeMap::new();
        for (addr, balance) in &self.balances {
            let (state_balance, _, _) = self.state_account_info(*addr)?;
            if *balance == state_balance {
                continue;
            }
            updates
                .entry(*addr)
                .or_insert_with(|| empty_update(*addr))
                .balance = Some(*balance);
        }
        for (addr, nonce) in &self.nonces {
            let (_, state_nonce, _) = self.state_account_info(*addr)?;
            if *nonce == state_nonce {
                continue;
            }
            updates
                .entry(*addr)
                .or_insert_with(|| empty_update(*addr))
                .nonce = Some(*nonce);
        }
        for (addr, code) in &self.code {
            updates
                .entry(*addr)
                .or_insert_with(|| empty_update(*addr))
                .code = Some(code.bytecode().bytes().clone());
        }
        for (addr, storage) in self.storage_changes() {
            updates
                .entry(addr)
                .or_insert_with(|| empty_update(addr))
                .storage = storage;
        }
        let mut wiped = self.wipe_created(&mut updates)?;
        for addr in &self.destroyed {
            if self.destroyed_update(*addr, &mut updates)? {
                wiped.insert(*addr);
            }
        }
        let mut changes = Vec::with_capacity(updates.len().saturating_add(wiped.len()));
        for (addr, update) in updates {
            if wiped.contains(&addr) {
                changes.push(removed_update(addr));
            }
            changes.push(update);
        }
        Ok(changes)
    }

    /// Las cuentas creadas en esta tx sobre una dirección que **ya existía**: la
    /// creación borra el storage que hubiera, y el diff lo dice emitiendo primero
    /// el borrado de la cuenta y después lo que quedó.
    ///
    /// No se mira si había storage: el `State` no lo contesta sin enumerar slots, y
    /// borrar uno vacío es lo mismo que no borrarlo. Como el borrado se lleva la
    /// cuenta entera, el segundo update lleva el balance aunque no haya cambiado; el
    /// nonce cambió siempre, porque la creación exige que fuera cero y lo sube.
    fn wipe_created(
        &self,
        updates: &mut BTreeMap<Address, AccountUpdate>,
    ) -> Result<BTreeSet<Address>, StateError> {
        let mut wiped = BTreeSet::new();
        for addr in self.created.difference(&self.destroyed) {
            let Some(info) = self.state_account(*addr)? else {
                continue;
            };
            let update = updates.entry(*addr).or_insert_with(|| empty_update(*addr));
            update.balance = Some(self.balances.get(addr).copied().unwrap_or(info.balance));
            wiped.insert(*addr);
        }
        Ok(wiped)
    }

    /// Los códigos que la tx deja escritos, por hash, para las que siguen en el bloque.
    /// El diff no alcanza: no lleva el de una cuenta que lo cambió o se destruyó.
    pub(crate) fn take_code_writes(&mut self) -> BTreeMap<B256, Bytes> {
        core::mem::take(&mut self.code_writes)
            .into_iter()
            .map(|(hash, code)| (hash, code.bytes().clone()))
            .collect()
    }

    /// El diff de una cuenta destruida en esta tx, que reemplaza a lo que hubieran
    /// puesto los overlays.
    ///
    /// Hasta Osaka la cuenta se borra ENTERA. Desde Amsterdam (EIP-8246) pierde
    /// código, nonce y storage pero **conserva el saldo**, y solo se borra si es
    /// cero (EIP-161).
    ///
    /// Devuelve si el saldo conservado va precedido del borrado de la cuenta: hace
    /// falta cuando la dirección ya existía, que es cuando puede haber storage
    /// anterior a la creación.
    fn destroyed_update(
        &self,
        addr: Address,
        updates: &mut BTreeMap<Address, AccountUpdate>,
    ) -> Result<bool, StateError> {
        let previous = self.state_account(addr)?;
        let balance = self
            .balances
            .get(&addr)
            .copied()
            .or_else(|| previous.as_ref().map(|info| info.balance))
            .unwrap_or_default();
        if !self.is_amsterdam() || balance.is_zero() {
            updates.insert(addr, removed_update(addr));
            return Ok(false);
        }
        updates.insert(
            addr,
            AccountUpdate {
                balance: Some(balance),
                ..empty_update(addr)
            },
        );
        Ok(previous.is_some())
    }

    /// El diff de storage de la tx: SOLO los slots cuyo valor final difiere
    /// del que tenían al arrancar (tocar y volver al original no es un cambio).
    pub fn storage_changes(&self) -> BTreeMap<Address, BTreeMap<U256, U256>> {
        let mut changes: BTreeMap<Address, BTreeMap<U256, U256>> = BTreeMap::new();
        for ((addr, key), slot) in &self.storage {
            if slot.current != slot.original {
                changes.entry(*addr).or_default().insert(*key, slot.current);
            }
        }
        changes
    }

    /// EIP-7928: lo que la ejecución tocó, incluido lo de los frames revertidos.
    /// Vacío antes de Amsterdam.
    ///
    /// Los slots salen del overlay de storage: tocar uno —leerlo o escribirlo— lo
    /// mete ahí, y un revert le restaura el valor sin sacarlo.
    pub(crate) fn accesses(&self) -> Accesses {
        if !self.is_amsterdam() {
            return Accesses::default();
        }
        Accesses {
            accounts: self.accessed.clone(),
            slots: self.storage.keys().copied().collect(),
            zeroed: self.zeroed_slots(),
        }
    }

    /// Los slots de cuentas creadas en esta tx que quedaron escritos en cero.
    ///
    /// Para el gas y para el diff no son un cambio —la cuenta arrancó vacía—, pero la
    /// lista de accesos compara contra lo que el slot valía al abrir el índice, que
    /// pudo no ser cero. Una escritura revertida ya no está en `entries`.
    fn zeroed_slots(&self) -> BTreeSet<(Address, U256)> {
        if self.created.is_empty() {
            return BTreeSet::new();
        }
        self.entries
            .iter()
            .filter_map(|entry| match entry {
                JournalEntry::SlotChanged { addr, key, .. } => Some((*addr, *key)),
                _ => None,
            })
            .filter(|(addr, _)| self.created.contains(addr) && !self.destroyed.contains(addr))
            .filter(|slot| {
                self.storage
                    .get(slot)
                    .is_some_and(|slot| slot.current.is_zero())
            })
            .collect()
    }

    /// Consume el primer error del `State` ocurrido durante la ejecución.
    /// El caller DEBE chequearlo antes de aceptar el resultado (fail-closed).
    pub fn take_error(&mut self) -> Option<StateError> {
        self.error.take()
    }

    /// **El cierre de todo camino que leyó estado a través del journal.**
    ///
    /// Un error del `State` registrado en cualquier punto gana sobre el
    /// resultado, sea cual sea: un `Ok`, un rechazo de consenso o un error
    /// interno. Las lecturas fallidas se respondieron con cuentas vacías, así
    /// que cualquier veredicto posterior se computó sobre datos que no existen
    /// — un balance "insuficiente" que en realidad no se pudo leer no es un
    /// rechazo de la tx, es un witness incompleto.
    ///
    /// Se aplica una sola vez, al final, sobre el resultado entero: así no
    /// depende de que cada salida temprana (`?`) se acuerde de drenar antes.
    ///
    /// # Errors
    /// `InternalError::StateAccess` si hubo un error de lectura; si no, el
    /// error de `result`.
    pub fn state_error_wins<T>(&mut self, result: Result<T, VmError>) -> Result<T, VmError> {
        match self.take_error() {
            Some(err) => Err(VmError::Internal(InternalError::StateAccess(err))),
            None => result,
        }
    }

    // ------------------------------------------------------------- internos

    fn undo(&mut self, entry: JournalEntry) {
        match entry {
            JournalEntry::SlotChanged {
                addr,
                key,
                previous,
            } => {
                if let Some(slot) = self.storage.get_mut(&(addr, key)) {
                    slot.current = previous;
                }
            }
            JournalEntry::SlotWarmed { addr, key } => {
                self.warm_slots.remove(&(addr, key));
            }
            JournalEntry::AddressWarmed { addr } => {
                self.warm_addresses.remove(&addr);
            }
            JournalEntry::TransientChanged {
                addr,
                key,
                previous,
            } => {
                self.transient.insert((addr, key), previous);
            }
            JournalEntry::RefundChanged { delta } => {
                self.refund = self.refund.saturating_sub(delta);
            }
            JournalEntry::LogAdded => {
                self.logs.pop();
            }
            JournalEntry::BalanceChanged { addr, previous } => {
                self.balances.insert(addr, previous);
            }
            JournalEntry::NonceChanged { addr, previous } => {
                self.nonces.insert(addr, previous);
            }
            JournalEntry::CodeDeposited { addr } => {
                self.code.remove(&addr);
            }
            JournalEntry::CodeWritten { hash } => {
                self.code_writes.remove(&hash);
            }
            JournalEntry::AccountCreated { addr } => {
                self.created.remove(&addr);
            }
            JournalEntry::AccountDestroyed { addr } => {
                self.destroyed.remove(&addr);
            }
        }
    }

    /// Mete `addr` en el accessed set y devuelve si estaba **fría** (EIP-2929:
    /// BALANCE/EXTCODE* cobran 2600 vs 100 con este flag). Distinto del
    /// accessed set de `(addr, slot)` que usa `warm_slot`.
    fn warm_address(&mut self, addr: Address) -> bool {
        let was_cold = self.warm_addresses.insert(addr);
        if was_cold {
            self.entries.push(JournalEntry::AddressWarmed { addr });
        }
        was_cold
    }

    /// `(balance, nonce, code_hash)` del `State`, sin overlay. Read-through
    /// fail-closed: un error se registra y el caller lo convierte en `VmError`
    /// (jamás se aproxima como cuenta inexistente).
    ///
    /// Los overlays se llenan desde acá, así que **la primera lectura de cada
    /// cuenta pasa por este punto**: es donde EIP-7928 la da por tocada.
    fn account_info(&mut self, addr: Address) -> (U256, u64, B256) {
        if self.is_amsterdam() {
            self.accessed.insert(addr);
        }
        match self.load_state_account(addr) {
            Ok(account) => account_fields(account.as_ref()),
            Err(err) => {
                self.record_error(err);
                (U256::ZERO, 0, KECCAK256_EMPTY)
            }
        }
    }

    /// `code_hash` de una cuenta con el overlay de código encima: un contrato
    /// creado en esta tx no existe todavía para el `State`, y su hash real es
    /// lo que EXTCODEHASH/EIP-161 tienen que ver.
    fn code_hash_of(&mut self, addr: Address) -> B256 {
        if let Some(code) = self.code.get(&addr) {
            return code.hash();
        }
        self.account_info(addr).2
    }

    /// Igual que `account_info` pero propagando el error: lo usa el diff, que
    /// SÍ puede devolver `Result` (y no debe tragarse un `State` roto).
    fn state_account_info(&self, addr: Address) -> Result<(U256, u64, B256), StateError> {
        Ok(account_fields(self.state_account(addr)?.as_ref()))
    }

    /// La cuenta como está en el `State`, sin overlays: la ya leída en esta tx o,
    /// si nadie la leyó, una lectura que no se guarda.
    fn state_account(&self, addr: Address) -> Result<Option<AccountInfo>, StateError> {
        match self.state_accounts.get(&addr) {
            Some(account) => Ok(account.clone()),
            None => self.state.account(addr),
        }
    }

    /// La cuenta del `State`, leída una sola vez por tx. Un error no se guarda.
    fn load_state_account(&mut self, addr: Address) -> Result<Option<AccountInfo>, StateError> {
        if let Some(account) = self.state_accounts.get(&addr) {
            return Ok(account.clone());
        }
        let account = self.state.account(addr)?;
        self.state_accounts.insert(addr, account.clone());
        Ok(account)
    }

    /// Balance/code_hash/vacuidad de una cuenta:
    /// balance y nonce salen de los overlays vivos de la tx (transfers de
    /// sub-calls, gas prepagado, bump de nonce); el `code_hash` sale del
    /// `State` — sin CREATE ninguna cuenta puede estrenar código dentro
    /// de la tx.
    fn account_load(&mut self, addr: Address) -> AccountLoad {
        let code_hash = self.code_hash_of(addr);
        let balance = self.balance(addr);
        let nonce = self.nonce(addr);
        // EIP-161: inexistente O (nonce=0 ∧ balance=0 ∧ code vacío). Una
        // cuenta inexistente lee (0, 0, KECCAK256_EMPTY) ⇒ el mismo predicado
        // la cubre sin una rama de `exists` aparte.
        let is_empty = nonce == 0 && balance.is_zero() && code_hash == KECCAK256_EMPTY;
        AccountLoad {
            balance,
            code_hash,
            is_empty,
        }
    }

    /// Mete `(addr, key)` en el accessed set y devuelve si estaba **frío**
    /// (EIP-2929: el intérprete cobra 2100 vs 100 con este flag).
    fn warm_slot(&mut self, addr: Address, key: U256) -> bool {
        let was_cold = self.warm_slots.insert((addr, key));
        if was_cold {
            self.entries.push(JournalEntry::SlotWarmed { addr, key });
        }
        was_cold
    }

    /// Slot del overlay, leyendo del `State` la primera vez (read-through).
    /// Esa primera lectura fija el `original` de la tx.
    ///
    /// Una cuenta creada en esta tx arranca con el storage vacío aunque el `State`
    /// tenga slots en su dirección: leen cero, y cero es también su `original`.
    /// Nada de antes puede estar en el overlay: sus slots solo los toca su propio
    /// código, y con código la creación hubiera colisionado.
    fn slot(&mut self, addr: Address, key: U256) -> SlotState {
        if let Some(slot) = self.storage.get(&(addr, key)) {
            return *slot;
        }
        let original = if self.created.contains(&addr) {
            U256::ZERO
        } else {
            match self.state.storage(addr, key) {
                Ok(value) => value,
                Err(err) => {
                    self.record_error(err);
                    U256::ZERO
                }
            }
        };
        let slot = SlotState {
            original,
            current: original,
        };
        self.storage.insert((addr, key), slot);
        slot
    }

    /// Guarda el PRIMER error (el que causó la divergencia); los siguientes
    /// son ruido derivado.
    fn record_error(&mut self, err: StateError) {
        if self.error.is_none() {
            self.error = Some(err);
        }
    }
}

impl Host for Journal<'_> {
    fn is_account_cold(&self, addr: Address) -> bool {
        !self.warm_addresses.contains(&addr)
    }

    fn is_slot_cold(&self, addr: Address, key: U256) -> bool {
        !self.warm_slots.contains(&(addr, key))
    }

    fn sload(&mut self, addr: Address, key: U256) -> StateLoad<U256> {
        let is_cold = self.warm_slot(addr, key);
        StateLoad {
            data: self.slot(addr, key).current,
            is_cold,
        }
    }

    fn sstore(&mut self, addr: Address, key: U256, value: U256) -> StateLoad<SStoreResult> {
        let is_cold = self.warm_slot(addr, key);
        let slot = self.slot(addr, key);
        self.entries.push(JournalEntry::SlotChanged {
            addr,
            key,
            previous: slot.current,
        });
        self.storage.insert(
            (addr, key),
            SlotState {
                original: slot.original,
                current: value,
            },
        );
        StateLoad {
            data: SStoreResult {
                original: slot.original,
                current: slot.current,
                new: value,
            },
            is_cold,
        }
    }

    fn tload(&mut self, addr: Address, key: U256) -> U256 {
        self.transient
            .get(&(addr, key))
            .copied()
            .unwrap_or(U256::ZERO)
    }

    fn tstore(&mut self, addr: Address, key: U256, value: U256) {
        let previous = self.tload(addr, key);
        self.entries.push(JournalEntry::TransientChanged {
            addr,
            key,
            previous,
        });
        self.transient.insert((addr, key), value);
    }

    fn refund(&mut self, delta: i64) {
        self.refund = self.refund.saturating_add(delta);
        self.entries.push(JournalEntry::RefundChanged { delta });
    }

    fn env(&self) -> &HostBlockEnv {
        &self.host_env
    }

    fn tx(&self) -> &HostTxEnv {
        &self.host_tx
    }

    fn self_balance(&mut self, addr: Address) -> U256 {
        self.balance(addr)
    }

    /// El intérprete ya validó la ventana `[number-256, number-1]` antes de
    /// llamar acá (`interpreter::block_hash_word`); esto es un read-through
    /// fail-closed idéntico a `slot()`: un error del `State` se registra, NUNCA
    /// se aproxima como cero silenciosamente.
    fn block_hash(&mut self, number: u64) -> B256 {
        match self.state.block_hash(number) {
            Ok(hash) => hash,
            Err(err) => {
                self.record_error(err);
                B256::ZERO
            }
        }
    }

    fn log(&mut self, log: Log) {
        self.push_log(log);
    }

    fn load_account(&mut self, addr: Address) -> StateLoad<AccountLoad> {
        let is_cold = self.warm_address(addr);
        StateLoad {
            data: self.account_load(addr),
            is_cold,
        }
    }

    fn create_target(
        &mut self,
        creator: Address,
        kind: CreateKind,
        init_code: &Bytes,
        value: U256,
    ) -> Option<CreateTarget> {
        let nonce = self.nonce(creator);
        if self.balance(creator) < value || nonce == u64::MAX {
            return None;
        }
        let address = crate::frames::derive_address(creator, kind, init_code, nonce);
        self.warm_address(address);
        Some(CreateTarget {
            address,
            is_empty: self.account_load(address).is_empty,
        })
    }

    /// Read-through fail-closed idéntico a `slot()`/`block_hash()`: un error
    /// del `State` se registra, NUNCA se aproxima como bytes vacíos en
    /// silencio (el caller lo convierte en `VmError` antes de aceptar nada).
    ///
    /// **No resuelve delegaciones EIP-7702**: EXTCODESIZE/EXTCODECOPY ven el
    /// designator crudo de 23 bytes (verificado contra revm).
    fn code_by_address(&mut self, addr: Address) -> StateLoad<Bytes> {
        let is_cold = self.warm_address(addr);
        let data = self.code_of(addr);
        StateLoad { data, is_cold }
    }

    fn load_delegated_account(&mut self, addr: Address) -> Option<StateLoad<Address>> {
        let target = self.delegation_of(addr)?;
        let is_cold = self.warm_address(target);
        Some(StateLoad {
            data: target,
            is_cold,
        })
    }

    /// SELFDESTRUCT (EIP-6780), en el orden exacto de revm
    /// (`journal/inner.rs::selfdestruct`):
    /// 1. cargar (y warmear) el `beneficiary`; su vacuidad EIP-161 se mide
    ///    ANTES de recibir nada — después siempre existiría.
    /// 2. si `beneficiary != addr`, moverle TODO el balance de `addr`.
    /// 3. si `addr` se creó en esta tx: marcarla destruida y dejar su balance
    ///    en 0 (con `beneficiary == addr` eso equivale a **quemar** el saldo).
    ///    Desde Amsterdam (EIP-8246) nada se quema: ese saldo se queda.
    /// 4. si NO se creó en esta tx: la cuenta **sobrevive** con su código y su
    ///    storage; solo se movió el balance. Ese es el cambio de 6780.
    fn selfdestruct(
        &mut self,
        addr: Address,
        beneficiary: Address,
    ) -> StateLoad<SelfDestructResult> {
        let is_cold = self.warm_address(beneficiary);
        let target_exists = !self.account_load(beneficiary).is_empty;
        let balance = self.balance(addr);
        let had_value = !balance.is_zero();
        let previously_destroyed = self.destroyed.contains(&addr);

        if addr != beneficiary {
            // No puede fallar: se mueve exactamente el balance que hay.
            if self.transfer(addr, beneficiary, balance).is_err() {
                self.record_error(StateError::Database(alloc::string::String::from(
                    "SELFDESTRUCT no pudo mover el balance completo (invariante rota)",
                )));
            }
        }
        // EIP-6780 **empieza en Cancun**: antes, SELFDESTRUCT destruye la
        // cuenta entera se haya creado en esta tx o no. Literal del oráculo
        // (`revm::journal::inner::selfdestruct`):
        //     if acc.is_created_locally() || !is_cancun_enabled { ... }
        let destroys = self.is_created_in_tx(addr) || !self.spec.is_enabled(Spec::Cancun);
        if destroys {
            if addr == beneficiary && !self.is_amsterdam() && self.debit(addr, balance).is_err() {
                self.record_error(StateError::Database(alloc::string::String::from(
                    "SELFDESTRUCT no pudo quemar el balance propio (invariante rota)",
                )));
            }
            if self.destroyed.insert(addr) {
                self.entries.push(JournalEntry::AccountDestroyed { addr });
            }
        }

        StateLoad {
            data: SelfDestructResult {
                had_value,
                target_exists,
                previously_destroyed,
            },
            is_cold,
        }
    }
}

/// `(balance, nonce, code_hash)`; una cuenta que no existe se lee vacía.
fn account_fields(account: Option<&AccountInfo>) -> (U256, u64, B256) {
    account.map_or((U256::ZERO, 0, KECCAK256_EMPTY), |info| {
        (info.balance, info.nonce, info.code_hash)
    })
}

/// EIP-7708: el log de un movimiento de ETH. Lo emite la dirección de sistema,
/// así que ningún contrato puede falsificarlo.
fn transfer_log(from: Address, to: Address, amount: U256) -> Log {
    Log {
        address: SYSTEM_ADDRESS,
        topics: alloc::vec![
            TRANSFER_TOPIC,
            B256::left_padding_from(from.as_slice()),
            B256::left_padding_from(to.as_slice()),
        ],
        data: Bytes::copy_from_slice(&amount.to_be_bytes::<32>()),
    }
}

/// El borrado de una cuenta entera, storage incluido.
fn removed_update(address: Address) -> AccountUpdate {
    AccountUpdate {
        destroyed: true,
        ..empty_update(address)
    }
}

/// `AccountUpdate` sin cambios: el esqueleto que rellena `state_changes`.
fn empty_update(address: Address) -> AccountUpdate {
    AccountUpdate {
        address,
        ..AccountUpdate::default()
    }
}
