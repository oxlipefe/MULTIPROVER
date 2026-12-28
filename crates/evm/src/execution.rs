//! Ejecución de una tx: arma el frame raíz sobre el `Journal`, lo corre en el
//! frame stack explícito (`crate::frames`) y liquida el gas.
//!
//! Alcance: **calls anidadas + creación de contratos**. El `Journal` es dueño de
//! balances y nonces, así que el orden del protocolo se modela literal:
//!
//! 1. Pre-warming de la tx (EIP-2929 §tx + EIP-3651).
//! 2. **Prepago del gas** (`gas_limit · precio efectivo`) y bump del nonce del
//!    sender — fuera de todo checkpoint: no se revierten con la tx. En una
//!    tx de CREACIÓN (`to == None`) el bump del nonce lo hace la
//!    apertura del frame de creación, que necesita el valor pre-bump para
//!    derivar la dirección (orden de revm, ver `prepare`).
//! 3. Checkpoint + transferencia del `value` de la tx: eso SÍ se revierte.
//! 4. El árbol de frames.
//! 5. Devolución del gas no usado al sender y tip al coinbase.
//!
//! Liquidación de gas (consenso):
//! - `Success` ⇒ se commitea; se cobra `intrínseco + intérprete − refund`, con
//!   el refund capado a `gas_used/5` (EIP-3529).
//! - `Revert` ⇒ se revierte; se cobra lo consumido (el resto vuelve).
//! - `Halt` ⇒ se revierte; se consume TODO el gas de la tx.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::ToString;

use repo_b_common::authorization::{Authorization, delegation_target};
use repo_b_common::primitives::{Address, B256, Bytes, U256};
use repo_b_common::transaction::{Transaction, TxType};
use repo_b_interpreter::call::{CreateInputs, CreateKind};
use repo_b_interpreter::context::CallContext;
use repo_b_interpreter::gas::Gas;
use repo_b_interpreter::host::{BlockEnv as HostBlockEnv, CreateTarget, Host, TxEnv as HostTxEnv};
use repo_b_interpreter::interpreter::Interpreter;
use repo_b_interpreter::result::{Halt, InterpreterOutcome};
use repo_b_interpreter::schedule::AccessCosts;
use repo_b_interpreter::{StateGas, amsterdam};

use crate::access_recorder::Accesses;
use crate::error::{ConsensusError, HaltReason, InternalError, VmError};
use crate::frames::{self, CreateOpening, Frame, PlainRunner};
use crate::journal::{Checkpoint, Journal};
use crate::result::{ExecutionResult, StateChanges};
use crate::scratch::Scratch;
use crate::state::State;
use crate::tx_gas::{BlockGas, EvmGas};
use crate::types::{BlockEnv, Spec};

/// Lo que la ejecución de la tx le deja a `OwnVm`. El gas efectivamente
/// cobrado (ya neto de refund y del clamp de EIP-7623) vive en
/// `result.gas_used()` — no hay un segundo número separado que pueda
/// desincronizarse del que ve `settle_fees`.
pub(crate) struct TxOutcome {
    pub result: ExecutionResult,
    pub state_changes: StateChanges,
    /// Lo que la tx le consume al bloque. Cero en una system call.
    pub block_gas: BlockGas,
    /// EIP-7928: lo que tocó. Vacío antes de Amsterdam.
    pub accesses: Accesses,
    /// Los códigos que dejó escritos, por hash.
    pub code_writes: BTreeMap<B256, Bytes>,
}

/// Inputs de la ejecución de una tx. Agrupados en un struct para que
/// `execute_tx` y `trace_tx` no puedan diverger en qué reciben.
pub(crate) struct TxRequest<'a> {
    pub tx: &'a Transaction,
    pub env: &'a BlockEnv,
    pub state: &'a dyn State,
    /// Destino de la tx. `None` = **transacción de creación de contrato**: el
    /// frame raíz es un frame de creación (`tx.input` como initcode) y NO hay
    /// `bytecode` que cargar.
    pub to: Option<Address>,
    pub intrinsic_gas: u64,
    /// Precio efectivo EIP-1559 (`Host::tx().gas_price`), ya calculado por el
    /// caller (`own_vm::gas_prices`).
    pub effective_price: u128,
    /// EIP-7623 (Prague), pre-calculado por `tx_gas::IntrinsicGas`: el piso de
    /// gas que `settle` aplica al gas COBRADO real (no solo al reportado); cero
    /// en los forks donde no existe. Pasarlo ya calculado
    /// evita que `execute_tx`/`trace_tx` puedan divergir en cómo lo derivan.
    pub floor_gas: u64,
    /// EIP-4844, pre-calculado por `own_vm::total_blob_gas`: 0
    /// en toda tx no-4844. **Nunca se mezcla** con `intrinsic_gas`/
    /// `floor_gas`/refunds de ejecución — es un mercado de fees separado
    /// (`prepare` lo debita al precio YA resuelto del bloque, quemado
    /// completo, antes del checkpoint de la tx).
    pub blob_gas_used: u64,
}

/// `evm::types::BlockEnv` (seam vendoreado, intocable) → la proyección mínima
/// que pide `interpreter::host::Host::env`: el intérprete solo
/// depende de `common`). `blob_base_fee` es el único campo derivado
/// (EIP-4844 `fake_exponential`); el resto es passthrough.
pub(crate) fn host_env(env: &BlockEnv) -> Result<HostBlockEnv, VmError> {
    Ok(HostBlockEnv {
        chain_id: env.chain_id,
        number: env.number,
        coinbase: env.coinbase,
        timestamp: env.timestamp,
        gas_limit: env.gas_limit,
        base_fee: env.base_fee,
        prevrandao: env.prevrandao,
        blob_base_fee: crate::blob::blob_base_fee(env.blob_excess_gas, env.spec)?,
        slot_number: slot_number(env)?,
    })
}

/// EIP-7843: el slot que ve `SLOTNUM`. Desde Amsterdam es un dato obligatorio del
/// bloque: un `env` sin él es un error de quien lo armó, nunca un cero inventado
/// —el slot cero existe y el contrato no podría distinguirlos.
fn slot_number(env: &BlockEnv) -> Result<u64, VmError> {
    match env.slot_number {
        Some(slot) => Ok(slot),
        None if env.spec.is_enabled(Spec::Amsterdam) => Err(VmError::Internal(
            InternalError::EvmInternal("un bloque de Amsterdam sin slot_number (EIP-7843)".into()),
        )),
        None => Ok(0),
    }
}

/// El firmante de una autorización aplicable, o `None` si la tupla se saltea
/// (pasos 1 a 6 de [`apply_authorizations`]). Calienta la dirección del firmante
/// aunque después la saltee.
fn valid_authority(
    journal: &mut Journal<'_>,
    authorization: &Authorization,
    env: &BlockEnv,
) -> Option<Address> {
    if !authorization.chain_id.is_zero() && authorization.chain_id != U256::from(env.chain_id) {
        return None;
    }
    if authorization.nonce == u64::MAX {
        return None;
    }
    let authority = authorization.authority?;
    journal.warm(authority);
    let code = journal.code_of(authority);
    if !code.is_empty() && delegation_target(&code, env.spec).is_none() {
        return None;
    }
    (journal.nonce(authority) == authorization.nonce).then_some(authority)
}

/// EIP-7702 hasta Osaka: aplica la lista de autorizaciones de una tx tipo 4.
/// Devuelve el **refund** acumulado (`AUTH_EXISTING_ACCOUNT_REFUND` por cada
/// autorización aplicada sobre una cuenta que ya existía).
///
/// Orden verificado literal contra revm (`pre_execution::apply_auth_list`):
/// 1. `chain_id` distinto de 0 y del bloque ⇒ saltear.
/// 2. `nonce == u64::MAX` (bumpearlo desbordaría) ⇒ saltear.
/// 3. firma inválida (`authority == None`) ⇒ saltear. **No invalida la tx.**
/// 4. **warm de `authority` (EIP-2929) ACÁ**: después de los tres chequeos
///    anteriores y ANTES de los dos siguientes — una tupla salteada por (5) o
///    (6) deja la dirección CALIENTE igual.
/// 5. código de `authority` no vacío y que NO es designator ⇒ saltear (no se
///    pisa el código de un contrato real).
/// 6. `nonce` de `authority` distinto del declarado ⇒ saltear.
/// 7. refund si la cuenta no es (vacía ∧ inexistente en el trie).
/// 8. escribir el designator (o limpiarlo si `address == 0`) y `nonce += 1`.
fn apply_authorizations(
    journal: &mut Journal<'_>,
    tx: &Transaction,
    env: &BlockEnv,
) -> Result<u64, VmError> {
    if tx.tx_type != TxType::Eip7702 {
        return Ok(0);
    }
    let mut refunded_accounts: u64 = 0;
    for authorization in &tx.authorization_list {
        let Some(authority) = valid_authority(journal, authorization, env) else {
            continue;
        };
        if journal.authorization_refunds(authority) {
            refunded_accounts = refunded_accounts
                .checked_add(1)
                .ok_or_else(|| internal("overflow contando autorizaciones con refund"))?;
        }
        journal
            .set_delegation(authority, authorization.address)
            .map_err(|_| internal("overflow de nonce del authority (chequeo previo roto)"))?;
    }
    refunded_accounts
        .checked_mul(crate::own_vm::AUTH_EXISTING_ACCOUNT_REFUND)
        .ok_or_else(|| internal("overflow calculando el refund de EIP-7702"))
}

/// Cómo arranca la tx: con un frame listo para correr, o con un
/// `InterpreterOutcome` ya resuelto que nunca necesitó un `Interpreter` real
/// (colisión de una tx de creación, o —— una tx cuyo `to` apunta
/// directo a un precompile implementado: `resolve_precompile_outcome` corre
/// síncrono, igual que dentro de un CALL anidado, y acá no hay bytecode que
/// cargar).
pub(crate) enum RootStart {
    /// `Box` por la misma razón que `CreateOpening::Opened`: el `Frame` lleva
    /// el `Interpreter` entero.
    Frame(Box<Frame>),
    Resolved(InterpreterOutcome, StateGas),
}

/// La tx lista para correr.
pub(crate) struct Prepared {
    root: RootStart,
    /// Refund de EIP-7702, acumulado fuera de todo frame. Cero desde Amsterdam.
    auth_refund: u64,
    /// El gas con el que arrancó: contra esto se mide lo gastado.
    gas: EvmGas,
}

/// EIP-2780: aplica las autorizaciones cobrando lo que cada una le cuesta al
/// estado que encuentra.
///
/// La primera escritura de la tx sobre una cuenta se paga una sola vez: la del
/// sender ya la cubre la base de la tx, y la del destinatario, el value.
fn apply_charged_authorizations(
    journal: &mut Journal<'_>,
    tx: &Transaction,
    env: &BlockEnv,
    gas: &mut Gas,
    state_gas: &mut StateGas,
) -> Result<Result<(), Halt>, VmError> {
    let mut paid_writes = BTreeSet::from([tx.sender]);
    if let Some(to) = tx.to
        && !tx.value.is_zero()
    {
        paid_writes.insert(to);
    }
    let mut delegated_in_tx = BTreeSet::new();
    for authorization in &tx.authorization_list {
        let Some(authority) = valid_authority(journal, authorization, env) else {
            continue;
        };
        let charged = charge_authorization(
            journal,
            authority,
            !authorization.address.is_zero() && delegated_in_tx.insert(authority),
            paid_writes.insert(authority),
            gas,
            state_gas,
        );
        if let Err(reason) = charged {
            return Ok(Err(reason));
        }
        journal
            .set_delegation(authority, authorization.address)
            .map_err(|_| internal("overflow de nonce del authority (chequeo previo roto)"))?;
    }
    Ok(Ok(()))
}

/// Lo que cuesta aplicar UNA autorización válida (EIP-2780).
fn charge_authorization(
    journal: &mut Journal<'_>,
    authority: Address,
    first_delegation: bool,
    first_write: bool,
    gas: &mut Gas,
    state_gas: &mut StateGas,
) -> Result<(), Halt> {
    if !journal.has_leaf(authority) {
        state_gas.charge(gas, amsterdam::STATE_NEW_ACCOUNT)?;
    }
    if first_write {
        gas.consume(amsterdam::ACCOUNT_WRITE)?;
    }
    if first_delegation && !journal.was_delegated_before_tx(authority) {
        state_gas.charge(gas, amsterdam::STATE_AUTH_BASE)?;
    }
    Ok(())
}

/// El journal de la tx, todavía sin una sola lectura de estado. Va aparte de
/// `prepare` para que quien lo crea sea también quien lo cierra con
/// [`Journal::state_error_wins`], pase lo que pase en el medio.
fn open_journal<'a>(request: &TxRequest<'a>) -> Result<Journal<'a>, VmError> {
    let tx = request.tx;
    let host_tx = HostTxEnv {
        origin: tx.sender,
        gas_price: request.effective_price,
        // EIP-4844: `own_vm::execute_tx` ya validó el formato
        // (KZG version, no vacío) antes de llegar acá — vacío en toda tx
        // no-4844 por el invariante de construcción de `Transaction`.
        blob_hashes: tx.blob_versioned_hashes.clone(),
    };
    Ok(Journal::new(request.state, request.env.spec)
        .with_frame_context(host_env(request.env)?, host_tx))
}

/// El estado pre-ejecución de la tx: journal pre-warmeado, gas prepagado,
/// nonce bumpeado, value transferido, y el frame raíz (de mensaje o de
/// creación).
///
/// ÚNICO constructor: lo comparten `execute_tx` y `trace_tx` — trazar no puede
/// divergir de ejecutar porque el setup es literalmente el mismo código.
fn prepare(journal: &mut Journal<'_>, request: &TxRequest<'_>) -> Result<Prepared, VmError> {
    let TxRequest {
        tx,
        env,
        state: _,
        to,
        intrinsic_gas,
        effective_price,
        floor_gas: _,
        blob_gas_used,
    } = request;
    let gas = EvmGas::split(tx.gas_limit, *intrinsic_gas, env.spec)
        .ok_or_else(|| internal("gas intrínseco mayor que el límite (validación rota)"))?;

    let host_block_env = host_env(env)?;
    journal.prewarm_tx(tx.sender, tx.to, &tx.access_list, env);

    // Prepago del gas: pasa ANTES del checkpoint de la tx, así que sobrevive a
    // un revert/halt (protocolo: el sender paga igual).
    let gas_prepaid = U256::from(tx.gas_limit)
        .checked_mul(U256::from(*effective_price))
        .ok_or_else(|| internal("overflow calculando el gas prepagado"))?;
    journal
        .debit(tx.sender, gas_prepaid)
        .map_err(|_| balance_error("gas prepagado"))?;

    // EIP-4844: blob fee — débito al precio YA resuelto del
    // bloque (`host_block_env.blob_base_fee`, `crate::blob::blob_base_fee`;
    // NUNCA el `max_fee_per_blob_gas` declarado, que solo gatea el chequeo de
    // balance en `own_vm`). Mismo punto temporal que el gas prepagado (ANTES
    // del checkpoint: sobrevive a un revert/halt del frame raíz) y **QUEMADO
    // COMPLETO** — a diferencia del gas de ejecución (que se devuelve
    // parcialmente en `settle_fees`), acá no hay una devolución ni un tip que
    // acreditar a nadie: verificado contra revm
    // (`pre_execution::calculate_caller_fee` mete el blob fee en el ÚNICO
    // débito de `effective_balance_spending`; ni `reimburse_caller` ni
    // `reward_beneficiary` en `post_execution` lo tocan después).
    if *blob_gas_used > 0 {
        let blob_fee = U256::from(*blob_gas_used)
            .checked_mul(U256::from(host_block_env.blob_base_fee))
            .ok_or_else(|| internal("overflow calculando el blob fee"))?;
        journal
            .debit(tx.sender, blob_fee)
            .map_err(|_| balance_error("blob fee"))?;
    }

    // El bump del nonce del sender pasa ANTES de las autorizaciones y **solo
    // en una tx con `to`** (revm: `validate_against_state_and_deduct_caller`
    // bumpea `if tx.kind().is_call()`). En una tx de CREACIÓN lo hace la
    // apertura del frame de creación —que necesita el valor pre-bump para
    // derivar la dirección—, o sea DESPUÉS de las autorizaciones: una tx tipo
    // 4 de creación que se auto-autoriza usa el nonce SIN bumpear.
    if to.is_some() {
        journal
            .bump_nonce(tx.sender)
            .map_err(|_| internal("overflow de nonce del sender"))?;
    }

    if env.spec.is_enabled(Spec::Amsterdam) {
        let root = prepare_amsterdam_root(journal, request, gas)?;
        return Ok(Prepared {
            root,
            auth_refund: 0,
            gas,
        });
    }

    // EIP-7702: las autorizaciones se aplican DESPUÉS del prepago
    // y del bump del nonce del sender, ANTES de abrir el frame raíz — y fuera
    // de todo checkpoint (un revert de la tx no deshace una delegación).
    let auth_refund = apply_authorizations(journal, tx, env)?;

    let meter = Meter::new(gas);
    let root = match *to {
        None => open_create_root(journal, request, gas, meter, None)?,
        Some(to) => open_call_root(journal, request, gas, meter, to)?,
    };
    Ok(Prepared {
        root,
        auth_refund,
        gas,
    })
}

/// Las dos dimensiones de gas del frame raíz mientras se prepara.
struct Meter {
    gas: Gas,
    state: StateGas,
}

impl Meter {
    fn new(gas: EvmGas) -> Self {
        Self {
            gas: Gas::new(gas.execution),
            state: StateGas::new(gas.reservoir),
        }
    }
}

/// EIP-2780/8037: lo que una tx de Amsterdam paga **después** del intrínseco y
/// antes de su primer opcode, porque depende del estado que encuentra:
/// autorizaciones, cuenta nueva y delegación del destinatario.
///
/// Si no alcanza, la tx no arranca y se deshace todo lo preparado —**incluidas
/// las autorizaciones**, que a un fallo del código sí le sobreviven—. Quedan el
/// prepago y el nonce del sender.
fn prepare_amsterdam_root(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    gas: EvmGas,
) -> Result<RootStart, VmError> {
    let TxRequest { tx, env, to, .. } = request;
    let checkpoint = journal.checkpoint();
    let mut meter = Meter::new(gas);

    if tx.tx_type == TxType::Eip7702 {
        let applied =
            apply_charged_authorizations(journal, tx, env, &mut meter.gas, &mut meter.state)?;
        if let Err(reason) = applied {
            return abort_root(journal, request, gas, checkpoint, reason);
        }
        meter.state.commit();
    }
    let target = match to {
        Some(_) => None,
        None => Some(
            journal
                .create_target(tx.sender, CreateKind::Create, &tx.input, tx.value)
                .ok_or_else(|| internal("creación top-level sin destino (validación rota)"))?,
        ),
    };
    if let Err(reason) = charge_dispatch(journal, request, target, &mut meter) {
        return abort_root(journal, request, gas, checkpoint, reason);
    }
    match to {
        None => open_create_root(journal, request, gas, meter, target),
        Some(to) => open_call_root(journal, request, gas, meter, *to),
    }
}

/// Cobra la cuenta que la tx crea y la delegación que el destinatario resuelve.
fn charge_dispatch(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    target: Option<CreateTarget>,
    meter: &mut Meter,
) -> Result<(), Halt> {
    let creates_account = match (request.to, target) {
        (Some(to), _) => !request.tx.value.is_zero() && journal.is_empty_account(to),
        (None, target) => target.is_some_and(|target| target.is_empty),
    };
    if creates_account {
        meter
            .state
            .charge(&mut meter.gas, amsterdam::STATE_NEW_ACCOUNT)?;
    }
    if let Some(delegated) = request.to.and_then(|to| journal.load_delegated_account(to)) {
        let costs = AccessCosts::for_spec(request.env.spec);
        meter.gas.consume(costs.account(delegated.is_cold))?;
    }
    Ok(())
}

/// La preparación falló: la tx termina como si hubiera halteado al entrar.
fn abort_root(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    gas: EvmGas,
    checkpoint: Checkpoint,
    reason: Halt,
) -> Result<RootStart, VmError> {
    journal.revert_to(checkpoint);
    // En una creación el nonce lo sube la apertura del frame, que no ocurrió.
    if request.to.is_none() {
        journal
            .bump_nonce(request.tx.sender)
            .map_err(|_| internal("overflow de nonce del sender"))?;
    }
    Ok(RootStart::Resolved(
        InterpreterOutcome::Halt {
            reason,
            gas_used: gas.execution,
        },
        StateGas::new(gas.reservoir),
    ))
}

/// Abre el frame raíz de una tx de creación. El bump del nonce del sender ocurre
/// adentro, fuera de todo checkpoint: sobrevive incluso a una colisión.
fn open_create_root(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    gas: EvmGas,
    meter: Meter,
    target: Option<CreateTarget>,
) -> Result<RootStart, VmError> {
    let tx = request.tx;
    let inputs = CreateInputs {
        creator: tx.sender,
        kind: CreateKind::Create,
        value: tx.value,
        init_code: tx.input.clone(),
        gas_limit: gas.execution,
        state_gas: gas.reservoir,
        address: target.map(|target| target.address),
        is_static: false,
    };
    match frames::open_create_frame(journal, 0, &inputs, request.env.spec)? {
        CreateOpening::Opened(frame) => Ok(RootStart::Frame(Box::new(
            frame.metered(meter.gas, meter.state),
        ))),
        // Consume TODO el gas de ejecución de la tx (revm: `CreateCollision` no
        // es `is_ok_or_revert`, así que nada vuelve).
        CreateOpening::Collision => Ok(RootStart::Resolved(
            InterpreterOutcome::Halt {
                reason: Halt::CreateCollision,
                gas_used: gas.execution,
            },
            StateGas::new(gas.reservoir),
        )),
        // Inalcanzable: profundidad 0 y el balance/nonce ya validados por
        // `OwnVm`. Fail-closed igual, nunca "seguir como si nada".
        CreateOpening::NotExecuted => Err(internal(
            "la creación top-level no abrió frame (validación de la tx rota)",
        )),
    }
}

/// Abre el frame raíz de una tx con destinatario, o la resuelve si es una
/// precompile.
fn open_call_root(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    gas: EvmGas,
    mut meter: Meter,
    to: Address,
) -> Result<RootStart, VmError> {
    let tx = request.tx;
    // A partir de acá SÍ se revierte: el value de la tx vuelve si la
    // ejecución falla.
    let checkpoint = journal.checkpoint();
    journal
        .transfer(tx.sender, to, tx.value)
        .map_err(|_| balance_error("value de la tx"))?;

    // Una tx cuyo `to` apunta DIRECTO a una precompile
    // nunca pasa por `frames::open_frame` (eso solo resuelve CALLs anidados
    // desde DENTRO de un frame) — verificado contra revm
    // (`execution::create_init_frame` arma el MISMO `CallInputs` que un CALL
    // anidado y lo entrega al MISMO `make_call_frame` que chequea
    // `precompiles.run(...)` antes de cargar bytecode). Sin este gate, `to`
    // resolvería a bytecode VACÍO vía `code_to_execute` y la tx "tendría
    // éxito" sin correr el precompile — divergencia silenciosa. El `value` YA
    // se transfirió arriba; el
    // commit/revert de ACÁ reemplaza al que `frames::run` le haría al frame
    // raíz si hubiera uno real (acá no lo hay: `RootStart::Resolved` salta
    // `frames::run` por completo).
    if let Some(id) = crate::precompiles::precompile_for(to, request.env.spec) {
        let available = meter.gas.remaining();
        let ran = frames::resolve_precompile_outcome(id, &tx.input, available, request.env.spec);
        let outcome = match ran {
            InterpreterOutcome::Success { output, gas_used } => {
                journal.commit(checkpoint);
                InterpreterOutcome::Success {
                    output,
                    // Lo gastado preparando la tx más lo de la precompile.
                    gas_used: meter.gas.used().saturating_add(gas_used),
                }
            }
            InterpreterOutcome::Halt { reason, .. } => {
                journal.revert_to(checkpoint);
                meter.state.roll_back(&mut meter.gas);
                InterpreterOutcome::Halt {
                    reason,
                    gas_used: gas.execution,
                }
            }
            InterpreterOutcome::Revert { .. } => {
                return Err(internal("una precompile no puede revertir"));
            }
        };
        return Ok(RootStart::Resolved(outcome, meter.state));
    }

    // El código del frame raíz sale del JOURNAL, no del `State`: una
    // autorización de esta misma tx puede haber delegado `to` hace tres
    // líneas (el patrón canónico de EIP-7702 es una EOA que se auto-delega y
    // se manda calldata a sí misma). `code_to_execute` resuelve UN hop
    // (revm: `create_init_frame`), y el `warm` de la delegada replica que
    // revm la cargue —sin cobrar gas— al armar el frame raíz.
    if let Some(delegated) = journal.delegation_of(to) {
        journal.warm(delegated);
    }
    let bytecode = journal.code_to_execute(to);

    let context = CallContext {
        address: to,
        caller: tx.sender,
        value: tx.value,
        calldata: tx.input.clone(),
        bytecode,
        is_static: false,
        depth: 0,
    };
    let buffers = journal.scratch.buffers.take();
    Ok(RootStart::Frame(Box::new(Frame::call(
        Interpreter::with_buffers(context, meter.gas, meter.state, request.env.spec, buffers),
        gas.execution,
        checkpoint,
    ))))
}

/// Corre la tx completa (frame raíz + sub-frames) y la liquida.
///
/// Fail-closed: un fallo de lectura del `State` en cualquier punto —el
/// prepago, las autorizaciones, el árbol de frames o la liquidación— gana
/// sobre el resultado, incluido un rechazo de consenso que se haya computado
/// sobre la cuenta vacía con la que el journal respondió.
///
/// `scratch` vuelve también si la tx falla: lo que se puede reusar no depende de eso.
pub(crate) fn execute_tx(
    request: &TxRequest<'_>,
    scratch: &mut Scratch,
) -> Result<TxOutcome, VmError> {
    let mut journal = open_journal(request)?.with_scratch(core::mem::take(scratch));
    let result = run_tx(&mut journal, request);
    *scratch = journal.take_scratch();
    journal.state_error_wins(result)
}

fn run_tx(journal: &mut Journal<'_>, request: &TxRequest<'_>) -> Result<TxOutcome, VmError> {
    let Prepared {
        root,
        auth_refund,
        gas,
    } = prepare(journal, request)?;
    let (outcome, state_gas) = match root {
        RootStart::Frame(frame) => {
            frames::run(journal, &mut PlainRunner, *frame, request.env.spec)?
        }
        RootStart::Resolved(outcome, state_gas) => (outcome, state_gas),
    };
    // Lo que queda en cualquiera de las dos bolsas vuelve al sender.
    let spent = gas
        .execution
        .checked_sub(outcome.gas_used())
        .and_then(|left| left.checked_add(state_gas.left()))
        .and_then(|left| request.tx.gas_limit.checked_sub(left))
        .ok_or_else(|| internal("la tx devolvió más gas del que recibió"))?;
    let state_used = state_gas.used_since(gas.reservoir);
    settle(journal, request, outcome, auth_refund, spent, state_used)
}

/// Traduce el resultado del frame raíz a gas cobrado + diff, y liquida los
/// balances de fee (devolución al sender, tip al coinbase).
fn settle(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    outcome: InterpreterOutcome,
    auth_refund: u64,
    spent: u64,
    state_used: u64,
) -> Result<TxOutcome, VmError> {
    let charge = |spent: u64, refund: u64| {
        spent
            .checked_sub(refund)
            .ok_or_else(|| internal("refund mayor que el gas usado (tope EIP-3529 roto)"))
    };

    let (result, gas_charged) = match outcome {
        InterpreterOutcome::Success { output, .. } => {
            let refund = journal.settled_refund_with(auth_refund, spent);
            let gas_charged = charge(spent, refund)?;
            (
                ExecutionResult::Success {
                    gas_used: gas_charged,
                    gas_refunded: refund,
                    logs: journal.logs().to_vec(),
                    output,
                },
                gas_charged,
            )
        }
        // El refund acumulado DENTRO del frame se pierde con el revert, pero
        // el de EIP-7702 no: se aplicó fuera de todo frame (revm:
        // `post_execution::refund` corre después de `last_frame_result`, que
        // solo conserva el del frame `if instruction_result.is_ok()`).
        InterpreterOutcome::Revert { output, .. } => {
            let refund = capped_refund(auth_refund, spent);
            let gas_charged = charge(spent, refund)?;
            (
                ExecutionResult::Revert {
                    gas_used: gas_charged,
                    gas_refunded: refund,
                    output,
                },
                gas_charged,
            )
        }
        InterpreterOutcome::Halt { reason, .. } => {
            // Un Halt consume TODO el gas de ejecución de la tx —el
            // reservorio de estado vuelve—, menos el refund de EIP-7702, que
            // también sobrevive al halt.
            let refund = capped_refund(auth_refund, spent);
            let gas_charged = charge(spent, refund)?;
            (
                ExecutionResult::Halt {
                    reason: halt_reason(reason),
                    gas_used: gas_charged,
                    gas_refunded: refund,
                },
                gas_charged,
            )
        }
    };

    // EIP-7623 (Prague), cierre completo: el gas COBRADO real (post-refund)
    // se reemplaza por `max(gas_cobrado, floor_gas)` — verificado contra el
    // handler de revm (`post_execution::eip7623_check_gas_floor`): el clamp
    // corre DESPUÉS del refund y ANTES de `reimburse_caller`/
    // `reward_beneficiary`, así que acá tiene que pasar ANTES de
    // `settle_fees` (que mueve los balances reales de sender/coinbase) — un
    // fixture que solo mirara `gas_used` del resultado y no el balance final
    // podría pasar en verde con el clamp aplicado solo al reporte, no al
    // cobro real. Antes un Halt nunca disparaba el `if` (cobraba
    // `tx.gas_limit` completo y la validación garantiza `gas_limit >=
    // floor_gas`); con el refund de EIP-7702 sobreviviendo al halt, el gas
    // cobrado ya puede caer por debajo del floor — el clamp corre igual para
    // las tres ramas, sin un caso especial que pueda desincronizarse.
    let (result, gas_charged) = if gas_charged < request.floor_gas {
        (
            apply_calldata_floor(result, request.floor_gas),
            request.floor_gas,
        )
    } else {
        (result, gas_charged)
    };

    let block_gas = if request.env.spec.is_enabled(Spec::Amsterdam) {
        BlockGas::of_amsterdam_tx(spent, state_used, request.floor_gas)
            .ok_or_else(|| internal("gas de estado mayor que el gastado por la tx"))?
    } else {
        BlockGas {
            execution: gas_charged,
            state: 0,
        }
    };
    settle_fees(journal, request, gas_charged)?;
    let state_changes = journal.state_changes()?;
    Ok(TxOutcome {
        result,
        state_changes,
        block_gas,
        accesses: journal.accesses(),
        code_writes: journal.take_code_writes(),
    })
}

/// EIP-7623: reescribe el resultado con el gas floor-clampeado. Match TOTAL
/// (sin `_`): un variante nueva de `ExecutionResult` sin caso acá no compila.
/// El resultado pierde el refund reportado (`gas_refunded: 0`) en las TRES
/// ramas: el floor lo absorbe entero (idéntico a `ResultGas::final_refunded`
/// de revm — cuando el floor muerde, el refund efectivo es 0, no el crudo).
fn apply_calldata_floor(result: ExecutionResult, floor_gas: u64) -> ExecutionResult {
    match result {
        ExecutionResult::Success { output, logs, .. } => ExecutionResult::Success {
            gas_used: floor_gas,
            gas_refunded: 0,
            logs,
            output,
        },
        ExecutionResult::Revert { output, .. } => ExecutionResult::Revert {
            gas_used: floor_gas,
            gas_refunded: 0,
            output,
        },
        ExecutionResult::Halt { reason, .. } => ExecutionResult::Halt {
            reason,
            gas_used: floor_gas,
            gas_refunded: 0,
        },
    }
}

/// Tope de EIP-3529 aplicado a un refund que NO viene del contador del frame
/// (el de EIP-7702): mismo `gas_used/5` que `Journal::settled_refund`.
fn capped_refund(refund: u64, gas_used: u64) -> u64 {
    refund.min(gas_used / crate::journal::REFUND_QUOTIENT)
}

/// Devuelve al sender el gas prepagado que no se usó y le paga el tip al
/// coinbase. Fuera del checkpoint de la tx: no se revierte nunca.
fn settle_fees(
    journal: &mut Journal<'_>,
    request: &TxRequest<'_>,
    gas_charged: u64,
) -> Result<(), VmError> {
    let tx = request.tx;
    let unused = tx
        .gas_limit
        .checked_sub(gas_charged)
        .ok_or_else(|| internal("gas cobrado mayor que el límite de la tx"))?;
    let returned = U256::from(unused)
        .checked_mul(U256::from(request.effective_price))
        .ok_or_else(|| internal("overflow devolviendo el gas no usado"))?;
    journal
        .credit(tx.sender, returned)
        .map_err(|_| internal("overflow acreditando el gas devuelto al sender"))?;

    let tip = request
        .effective_price
        .checked_sub(u128::from(request.env.base_fee))
        .ok_or_else(|| internal("precio efectivo menor que base fee (invariante rota)"))?;
    let reward = U256::from(gas_charged)
        .checked_mul(U256::from(tip))
        .ok_or_else(|| internal("overflow en el reward del coinbase"))?;
    // Con tip 0 el crédito es un no-op y el diff no emite update: EIP-161, no
    // se crea el coinbase por un touch de cero.
    journal
        .credit(request.env.coinbase, reward)
        .map_err(|_| internal("overflow acreditando el tip al coinbase"))?;
    Ok(())
}

/// `interpreter::Halt` → `HaltReason` del seam. Mapping **TOTAL** (sin `_`):
/// un `Halt` nuevo sin caso acá no compila.
pub(crate) fn halt_reason(reason: Halt) -> HaltReason {
    match reason {
        Halt::OutOfGas => HaltReason::OutOfGas,
        Halt::StackUnderflow => HaltReason::StackUnderflow,
        Halt::StackOverflow => HaltReason::StackOverflow,
        Halt::InvalidJump => HaltReason::InvalidJump,
        // El seam no nombra el inmediato prohibido de EIP-8024: el par de bytes no
        // codifica ninguna instrucción, que es lo más cercano que sí nombra.
        Halt::OpcodeNotFound | Halt::InvalidImmediateEncoding => HaltReason::OpcodeNotFound,
        Halt::InvalidFEOpcode => HaltReason::InvalidFEOpcode,
        Halt::OutOfOffset => HaltReason::OutOfOffset,
        Halt::StateChangeDuringStaticCall => HaltReason::StateChangeDuringStaticCall,
        Halt::CreateInitCodeSizeLimit => HaltReason::CreateInitCodeSizeLimit,
        Halt::CreateContractSizeLimit => HaltReason::CreateContractSizeLimit,
        Halt::CreateContractStartingWithEF => HaltReason::CreateContractStartingWithEF,
        Halt::CreateCollision => HaltReason::CreateCollision,
    }
}

/// Traza la ejecución de la tx (EIP-3155) emitiendo un `StepRecord` por
/// opcode, **de todos los frames**. Diagnóstico del harness diferencial, no
/// del motor: detrás de la feature `tracer`, que en el guest está apagada (el
/// módulo ni existe).
///
/// Reusa `prepare` + `frames::run`, así que traza EXACTAMENTE lo que ejecuta
/// `execute_tx`. Devuelve `None` si `to` no tiene código (nada que trazar).
#[cfg(feature = "tracer")]
pub fn trace_tx(
    tx: &Transaction,
    env: &BlockEnv,
    state: &dyn State,
    sink: &mut dyn repo_b_interpreter::tracer::StepSink,
) -> Result<Option<InterpreterOutcome>, VmError> {
    use repo_b_common::primitives::KECCAK256_EMPTY;

    // Sin código que correr no hay nada que trazar. Una tx tipo 4 SÍ se traza
    // aunque `to` no tenga código en el pre-state: sus autorizaciones pueden
    // delegarlo antes del frame raíz.
    if let Some(to) = tx.to {
        let has_code = state
            .account(to)?
            .is_some_and(|account| account.code_hash != KECCAK256_EMPTY);
        if !has_code && tx.tx_type != TxType::Eip7702 {
            return Ok(None);
        }
    }
    let intrinsic = crate::tx_gas::IntrinsicGas::of(tx, env.spec)?;
    let request = TxRequest {
        tx,
        env,
        state,
        to: tx.to,
        intrinsic_gas: intrinsic.execution,
        effective_price: crate::own_vm::gas_prices(tx, env)?.0,
        floor_gas: intrinsic.floor,
        blob_gas_used: crate::own_vm::total_blob_gas(tx)?,
    };
    let mut journal = open_journal(&request)?;
    let mut runner = crate::frames::TracingRunner {
        sink,
        refund_total: 0,
    };
    let traced = prepare(&mut journal, &request).and_then(|prepared| match prepared.root {
        RootStart::Frame(frame) => frames::run(&mut journal, &mut runner, *frame, request.env.spec)
            .map(|(outcome, _state_gas)| outcome),
        RootStart::Resolved(outcome, _state_gas) => Ok(outcome),
    });
    // Mismo fail-closed que `execute_tx`: una traza que leyó ceros en lugar
    // de un `State` roto no es la traza de la tx.
    journal.state_error_wins(traced).map(Some)
}

fn internal(msg: &str) -> VmError {
    VmError::Internal(InternalError::EvmInternal(msg.to_string()))
}

/// Un movimiento de balance que la validación de la tx debió hacer imposible.
/// Se reporta como error de consenso (la tx no es ejecutable), no como bug.
fn balance_error(what: &str) -> VmError {
    VmError::Consensus(ConsensusError::InvalidTransaction(alloc::format!(
        "balance insuficiente para {what} (el chequeo previo debió atraparlo)"
    )))
}
