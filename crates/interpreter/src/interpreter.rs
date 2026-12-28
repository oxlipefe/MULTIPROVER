//! El loop de ejecución: dispatch por `match` exhaustivo sobre el byte del
//! opcode (legibilidad/verificabilidad > perf).
//!
//! Semántica de consenso implementada acá:
//! - Caer del final del código = STOP implícito.
//! - Wrapping U256 **de protocolo** explícito (ADD/MUL/SUB); overflow **de
//!   implementación** (gas/offsets) = `Halt`, fail-closed.
//! - Trichotomy: `Halt` consume TODO el gas; `Revert`/`Success` devuelven el
//!   restante al caller (reflejado en `gas_used`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use repo_b_common::primitives::{Address, B256, Bytes, KECCAK256_EMPTY, U256, keccak256};
use repo_b_common::receipt::Log;
use repo_b_common::spec::Spec;

use crate::CALL_DEPTH_LIMIT;
use crate::amsterdam;
use crate::arithmetic;
use crate::buffers::FrameBuffers;
use crate::bytecode::Bytecode;
use crate::call::{
    CallInputs, CallKind, CreateInputs, CreateKind, CreateOutcome, InterpreterAction,
    SubcallOutcome,
};
use crate::context::CallContext;
use crate::gas::{Gas, cost, max_forwardable, refund};
use crate::host::{AccountLoad, Host, SStoreResult, SelfDestructResult};
use crate::memory::{Memory, MemoryWindow};
use crate::opcode;
use crate::result::{Halt, InterpreterOutcome};
use crate::schedule::{AccessCosts, exceeds_initcode_limit};
use crate::stack::Stack;
use crate::state_gas::StateGas;

/// `BLOCKHASH` (EIP-2935 aparte): ancestros válidos = `[number-256, number-1]`.
const BLOCKHASH_WINDOW: u64 = 256;

/// Palabra de stack que el `resume` de una sub-call exitosa pushea.
const CALL_SUCCESS: u64 = 1;

/// Control de flujo interno de un paso del intérprete.
enum Control {
    /// Avanzar el pc `n` bytes (1 + inmediatos).
    Advance(usize),
    /// Salto validado a un `JUMPDEST`.
    Jump(usize),
    /// STOP (explícito o implícito).
    Stop,
    /// RETURN con `[offset, offset+len)` de memoria como output.
    Return { offset: u64, len: u64 },
    /// REVERT con output; devuelve el gas restante.
    Revert { offset: u64, len: u64 },
    /// Abrir un sub-frame: el pc avanza (la call ya se ejecutó desde la
    /// perspectiva de este frame) y el frame queda suspendido.
    Call(Box<CallInputs>),
    /// Abrir un frame de creación (CREATE/CREATE2): mismo tratamiento del pc
    /// que `Call`, pero el `resume` pushea una dirección, no un status.
    Create(Box<CreateInputs>),
}

/// Resultado de aplicar un `Control`: seguir el loop, suspender el frame o
/// terminar la ejecución. Factoreado de `run`/`run_traced` (misma lógica, dos
/// loops distintos por el hook de tracing opt-in — ver `tracer` module).
enum StepOutcome {
    Continue,
    Suspend(InterpreterAction),
    Done(InterpreterOutcome),
}

/// La máquina de pila. Ejecuta un frame de bytecode (con su `CallContext`) bajo
/// un límite de gas; el world access va por el seam `Host`.
///
/// El frame es **suspendible**: `run` no consume `self` y
/// devuelve una `InterpreterAction`. En `Call` el frame queda vivo con todo su
/// estado (stack/memory/pc/gas/returndata) hasta que el executor lo reanuda
/// con `resume`.
#[derive(Debug)]
pub struct Interpreter {
    context: CallContext,
    /// Fork en el que corre este frame. **Obligatorio en el constructor, sin
    /// `Default`**: de acá salen el gating de opcodes (un opcode anterior a su
    /// fork haltea con `OpcodeNotFound`) y el costo por palabra de initcode de
    /// EIP-3860. Un fork por omisión sería una regla de consenso equivocada
    /// contestada en silencio.
    spec: Spec,
    /// Los precios de `spec`, resueltos una vez por frame.
    costs: &'static AccessCosts,
    stack: Stack,
    memory: Memory,
    /// La memoria mientras un sub-frame lee su input de ella. Este frame está
    /// suspendido y no la toca; el `resume` la devuelve a `memory`.
    lent_memory: Option<Arc<Memory>>,
    gas: Gas,
    /// EIP-8037: la dimensión de estado de este frame. En cero antes de Amsterdam.
    state_gas: StateGas,
    /// EIP-8037: el opcode que suspendió el frame pagó una cuenta nueva. Si el
    /// sub-frame falla, esa cuenta no existe y el `resume` devuelve el cobro.
    paid_new_account: bool,
    pc: usize,
    /// EIP-211: output del ÚLTIMO sub-call de ESTE frame. Vacío al entrar
    /// (nunca hereda el del padre).
    return_data: Bytes,
    /// Ventana `[offset, offset+len)` de memoria donde el `resume` vuelca la
    /// returndata; la fija el opcode de call (ya expandida y pagada).
    return_window: (u64, u64),
    /// Halt diferido de un `resume` fallido. Lo devuelve el próximo `run`:
    /// `resume` no puede fallar en silencio (fail-closed) ni obligar al
    /// executor a manejar un `Result` que en la práctica es inalcanzable.
    pending_halt: Option<Halt>,
}

impl Interpreter {
    /// Construye el intérprete para un frame. El código a ejecutar sale del
    /// `context` (`bytecode`), que también alimenta los opcodes de contexto.
    pub fn new(context: CallContext, gas_limit: u64, spec: Spec) -> Self {
        Self::with_meter(context, Gas::new(gas_limit), StateGas::default(), spec)
    }

    /// Como [`Self::new`], con las dos dimensiones de gas ya abiertas: el frame
    /// raíz de una tx de Amsterdam arranca con parte del gas gastada.
    pub fn with_meter(context: CallContext, gas: Gas, state_gas: StateGas, spec: Spec) -> Self {
        Self::with_buffers(context, gas, state_gas, spec, FrameBuffers::default())
    }

    /// Como [`Self::with_meter`], sobre la pila y la memoria que dejó otro frame.
    /// Se vacían acá, vengan de donde vengan: un frame nunca ve bytes de otro.
    pub fn with_buffers(
        context: CallContext,
        gas: Gas,
        state_gas: StateGas,
        spec: Spec,
        buffers: FrameBuffers,
    ) -> Self {
        let (stack, memory) = buffers.into_empty();
        Self {
            context,
            spec,
            costs: AccessCosts::for_spec(spec),
            stack,
            memory,
            lent_memory: None,
            gas,
            state_gas,
            paid_new_account: false,
            pc: 0,
            return_data: Bytes::new(),
            return_window: (0, 0),
            pending_halt: None,
        }
    }

    /// Conveniencia: frame "desnudo" (contexto en cero) para ejecutar código sin
    /// contexto de call — tests de opcodes puros y el arranque de una tx simple.
    pub fn for_code(code: Bytes, gas_limit: u64, spec: Spec) -> Self {
        Self::new(CallContext::for_code(code), gas_limit, spec)
    }

    /// Cierra el frame y entrega su pila y su memoria para que otro las reuse.
    /// Una memoria todavía prestada vuelve solo si nadie más la está mirando.
    #[must_use]
    pub fn into_buffers(self) -> FrameBuffers {
        let memory = match self.lent_memory {
            Some(lent) => Arc::into_inner(lent).unwrap_or_default(),
            None => self.memory,
        };
        FrameBuffers::new(self.stack, memory)
    }

    /// Profundidad de este frame en la pila de calls (raíz = 0).
    pub fn depth(&self) -> usize {
        self.context.depth
    }

    /// Reemplaza las dos dimensiones de gas de un frame que todavía no corrió.
    pub fn set_meter(&mut self, gas: Gas, state_gas: StateGas) {
        self.gas = gas;
        self.state_gas = state_gas;
    }

    /// El medidor de estado del frame (EIP-8037).
    pub fn state_gas(&self) -> StateGas {
        self.state_gas
    }

    /// Cobra el depósito del código que devolvió un initcode. Hasta Osaka es un
    /// precio por byte; desde Amsterdam (EIP-8037), hashearlo es ejecución y
    /// guardarlo es estado.
    ///
    /// # Errors
    /// `OutOfGas` si no alcanza: la creación falla entera (EIP-2).
    pub fn charge_code_deposit(&mut self, code_len: usize) -> Result<(), Halt> {
        let bytes = u64::try_from(code_len).map_err(|_| Halt::OutOfGas)?;
        let price = |per_unit: u64, units: u64| units.checked_mul(per_unit).ok_or(Halt::OutOfGas);
        if !self.spec.is_enabled(Spec::Amsterdam) {
            return self.gas.consume(price(cost::CODE_DEPOSIT, bytes)?);
        }
        self.gas
            .consume(price(cost::KECCAK256_WORD, bytes.div_ceil(32))?)?;
        let deposit = price(amsterdam::COST_PER_STATE_BYTE, bytes)?;
        self.state_gas.charge(&mut self.gas, deposit)
    }

    /// Gas de ejecución gastado por el frame hasta ahora.
    pub fn gas_used(&self) -> u64 {
        self.gas.used()
    }

    /// Corre hasta que el frame termine **o** abra un sub-frame. `host` es
    /// todo lo que toca el mundo; el intérprete no lo posee, solo
    /// lo pide prestado por el run.
    pub fn run(&mut self, host: &mut dyn Host) -> InterpreterAction {
        if let Some(reason) = self.pending_halt.take() {
            return InterpreterAction::Return(self.halt(reason));
        }
        loop {
            let Some(&op) = self.context.bytecode.code().get(self.pc) else {
                // STOP implícito al caer del final del código.
                return InterpreterAction::Return(self.success(Bytes::new()));
            };
            match self.step(op, host) {
                Ok(control) => match self.apply_control(control) {
                    StepOutcome::Continue => {}
                    StepOutcome::Suspend(action) => return action,
                    StepOutcome::Done(outcome) => return InterpreterAction::Return(outcome),
                },
                Err(reason) => return InterpreterAction::Return(self.halt(reason)),
            }
        }
    }

    /// Reanuda el frame con el resultado de su sub-call: status al stack,
    /// returndata a la ventana (truncada, **sin** zero-pad del resto), buffer
    /// completo para RETURNDATA* y re-acreditación del gas no usado.
    ///
    /// Infalible por contrato: la ventana ya fue expandida y pagada por el
    /// opcode de call, y un CALL saca 6-7 palabras del stack y pushea 1, así
    /// que el push no puede desbordar. Si aun así fallara, el halt queda
    /// pendiente y lo devuelve el próximo `run` — nunca se descarta.
    pub fn resume(&mut self, outcome: SubcallOutcome) {
        if let Err(reason) = self.apply_subcall(outcome) {
            self.pending_halt = Some(reason);
        }
    }

    /// Reanuda el frame con el resultado de un CREATE/CREATE2: la DIRECCIÓN
    /// nueva al stack (0 en cualquier fallo), returndata solo si el initcode
    /// revirtió (EIP-211) y re-acreditación del gas no usado.
    ///
    /// Infalible por el mismo contrato que `resume`: CREATE saca 3 palabras
    /// del stack (4 CREATE2) y pushea 1. No hay ventana de memoria de retorno.
    pub fn resume_create(&mut self, outcome: CreateOutcome) {
        let CreateOutcome {
            address,
            output,
            gas_remaining,
            state_gas,
        } = outcome;
        self.gas.restore(gas_remaining);
        self.absorb_state_gas(&state_gas, address.is_some());
        self.return_data = output;
        let word = address.map_or(U256::ZERO, word_from_address);
        if let Err(reason) = self.stack.push(word) {
            self.pending_halt = Some(reason);
        }
    }

    /// El input de un sub-frame: una ventana sobre la memoria de este frame, sin
    /// copiarla. El protocolo cobra expandir la memoria una vez y después cada
    /// call cuesta lo mismo sea cual sea el largo del input, así que copiarlo
    /// sería trabajo que nadie paga.
    fn lend_input(&mut self, offset: u64, len: u64) -> Result<Bytes, Halt> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        // Antes de prestarla: si el rango no fuera válido, la memoria se queda.
        self.memory.slice(offset, len)?;
        let lent = Arc::new(core::mem::take(&mut self.memory));
        self.lent_memory = Some(Arc::clone(&lent));
        Ok(MemoryWindow::new(lent, offset, len)?.into_bytes())
    }

    /// Recupera la memoria prestada. Sin nadie más mirándola vuelve la misma, sin
    /// copia; si algo retuvo el input, este frame sigue sobre un clon y lo
    /// retenido no cambia. Que el executor suelte el sub-frame antes del `resume`
    /// es entonces una cuestión de costo, nunca de resultado.
    fn reclaim_memory(&mut self) {
        if let Some(lent) = self.lent_memory.take() {
            self.memory = Arc::unwrap_or_clone(lent);
        }
    }

    fn apply_subcall(&mut self, outcome: SubcallOutcome) -> Result<(), Halt> {
        self.reclaim_memory();
        let SubcallOutcome {
            success,
            output,
            gas_remaining,
            state_gas,
        } = outcome;
        self.gas.restore(gas_remaining);
        self.absorb_state_gas(&state_gas, success);
        let (offset, len) = self.return_window;
        let output_len = u64::try_from(output.len()).unwrap_or(u64::MAX);
        let copied = len.min(output_len);
        if copied > 0 {
            self.memory.write_padded(offset, &output, 0, copied)?;
        }
        self.return_data = output;
        let status = if success {
            U256::from(CALL_SUCCESS)
        } else {
            U256::ZERO
        };
        self.stack.push(status)
    }

    /// EIP-8037: recupera el medidor del sub-frame y, si falló, el cobro de la
    /// cuenta que no llegó a crearse.
    fn absorb_state_gas(&mut self, child: &StateGas, succeeded: bool) {
        self.state_gas.absorb(&mut self.gas, child, succeeded);
        if core::mem::take(&mut self.paid_new_account) && !succeeded {
            self.state_gas
                .credit(&mut self.gas, amsterdam::STATE_NEW_ACCOUNT);
        }
    }

    /// EIP-8037: cobra la cuenta que el sub-frame está por crear.
    fn charge_new_account(&mut self) -> Result<(), Halt> {
        self.state_gas
            .charge(&mut self.gas, amsterdam::STATE_NEW_ACCOUNT)?;
        self.paid_new_account = true;
        Ok(())
    }

    /// Idéntico a `run`, pero emite un `StepRecord` (EIP-3155) por opcode a
    /// `sink`. Detrás de la feature `tracer`:
    /// sin la feature este método NO EXISTE — cero contaminación del guest.
    ///
    /// El tracer OBSERVA: usa el mismo `step`/`apply_control` que `run`, así
    /// que no puede divergir en semántica de ejecución.
    ///
    /// El `RefundTrackingHost` lo construye **el executor**, no este método:
    /// con frames anidados el refund acumulado de EIP-3155 cruza los frames, y
    /// un wrapper por `run` lo reiniciaría en cada sub-call.
    #[cfg(feature = "tracer")]
    pub fn run_traced(
        &mut self,
        tracked: &mut crate::tracer::RefundTrackingHost<'_>,
        sink: &mut dyn crate::tracer::StepSink,
    ) -> InterpreterAction {
        use crate::tracer::{StepRecord, halt_name, op_name};

        if let Some(reason) = self.pending_halt.take() {
            return InterpreterAction::Return(self.halt(reason));
        }
        loop {
            let Some(&op) = self.context.bytecode.code().get(self.pc) else {
                return InterpreterAction::Return(self.success(Bytes::new()));
            };
            let pc = self.pc;
            let gas_before = self.gas.remaining();
            let stack = self.stack.as_slice().to_vec();
            let depth = self.context.depth;
            let mem_size = self.memory.len();
            let refund = tracked.total();
            match self.step(op, tracked) {
                Ok(control) => {
                    let gas_cost = gas_before.saturating_sub(self.gas.remaining());
                    sink.step(&StepRecord {
                        pc,
                        op,
                        op_name: op_name(op),
                        gas: gas_before,
                        gas_cost,
                        stack,
                        depth,
                        mem_size,
                        refund,
                        error: None,
                    });
                    match self.apply_control(control) {
                        StepOutcome::Continue => {}
                        StepOutcome::Suspend(action) => return action,
                        StepOutcome::Done(outcome) => return InterpreterAction::Return(outcome),
                    }
                }
                Err(reason) => {
                    // `gas_cost` es el delta REAL de este paso, igual que en el
                    // camino feliz. El spend-all de la trichotomy ocurre DESPUÉS
                    // de emitir el record, así que no entra acá — es la
                    // semántica de EIP-3155 y la del inspector de revm, contra
                    // el que la traza se compara paso a paso.
                    let gas_cost = gas_before.saturating_sub(self.gas.remaining());
                    sink.step(&StepRecord {
                        pc,
                        op,
                        op_name: op_name(op),
                        gas: gas_before,
                        gas_cost,
                        stack,
                        depth,
                        mem_size,
                        refund,
                        error: Some(halt_name(reason)),
                    });
                    return InterpreterAction::Return(self.halt(reason));
                }
            }
        }
    }

    /// Aplica un `Control` ya resuelto: avanza pc/jump, o termina la
    /// ejecución (Stop/Return/Revert). Compartido por `run` y `run_traced`.
    fn apply_control(&mut self, control: Control) -> StepOutcome {
        match control {
            Control::Advance(n) => {
                self.pc = self.pc.saturating_add(n);
                StepOutcome::Continue
            }
            Control::Jump(dest) => {
                self.pc = dest;
                StepOutcome::Continue
            }
            Control::Stop => StepOutcome::Done(self.success(Bytes::new())),
            Control::Return { offset, len } => StepOutcome::Done(match self.output(offset, len) {
                Ok(output) => self.success(output),
                Err(reason) => self.halt(reason),
            }),
            Control::Revert { offset, len } => StepOutcome::Done(match self.output(offset, len) {
                Ok(output) => {
                    self.state_gas.roll_back(&mut self.gas);
                    InterpreterOutcome::Revert {
                        output,
                        gas_used: self.gas.used(),
                    }
                }
                Err(reason) => self.halt(reason),
            }),
            Control::Call(inputs) => {
                // El pc avanza ANTES de suspender: cuando el executor
                // reanude, el frame sigue por el opcode siguiente.
                self.pc = self.pc.saturating_add(1);
                StepOutcome::Suspend(InterpreterAction::Call(inputs))
            }
            Control::Create(inputs) => {
                self.pc = self.pc.saturating_add(1);
                StepOutcome::Suspend(InterpreterAction::Create(inputs))
            }
        }
    }

    /// Ejecuta el opcode `op`. Errores = `Halt` (el caller consume todo el gas).
    fn step(&mut self, op: u8, host: &mut dyn Host) -> Result<Control, Halt> {
        // EIP-2718 aplicado a opcodes: uno ANTERIOR a su fork **no existe**, y
        // ejecutarlo haltea con `OpcodeNotFound` consumiendo todo el gas — no
        // es un revert ni un no-op. La tabla se consulta **una vez, acá**:
        // repartir seis `if` por el `match` sería duplicarla, y dos lugares que
        // tienen que coincidir terminan sin coincidir.
        if let Some(activated_in) = activation_fork(op)
            && !self.spec.is_enabled(activated_in)
        {
            return Err(Halt::OpcodeNotFound);
        }
        match op {
            opcode::STOP => Ok(Control::Stop),
            opcode::ADD => {
                self.gas.consume(cost::VERYLOW)?;
                let a = self.stack.pop()?;
                let b = self.stack.pop()?;
                // Wrapping de protocolo (la EVM no paniquea en overflow aritmético).
                self.stack.push(a.wrapping_add(b))?;
                Ok(Control::Advance(1))
            }
            opcode::MUL => {
                self.gas.consume(cost::LOW)?;
                let a = self.stack.pop()?;
                let b = self.stack.pop()?;
                self.stack.push(a.wrapping_mul(b))?;
                Ok(Control::Advance(1))
            }
            opcode::SUB => {
                self.gas.consume(cost::VERYLOW)?;
                let a = self.stack.pop()?;
                let b = self.stack.pop()?;
                self.stack.push(a.wrapping_sub(b))?;
                Ok(Control::Advance(1))
            }
            // --- aritmética ---
            // **Dividir por cero da CERO, no un halt.** Es la regla de la EVM
            // (Yellow Paper §Appendix H), y por eso `checked_div` colapsa a
            // `unwrap_or(ZERO)` en vez de propagar: el `None` de `ruint` es
            // "el divisor era cero", que acá tiene un resultado definido.
            opcode::DIV => self.binary_op(cost::LOW, |a, b| a.checked_div(b).unwrap_or(U256::ZERO)),
            opcode::SDIV => self.binary_op(cost::LOW, arithmetic::signed_div),
            opcode::MOD => self.binary_op(cost::LOW, |a, b| a.checked_rem(b).unwrap_or(U256::ZERO)),
            opcode::SMOD => self.binary_op(cost::LOW, arithmetic::signed_rem),
            // ADDMOD/MULMOD calculan el intermedio en ANCHO COMPLETO (no mod
            // 2^256): `(MAX + 1) mod 3` es 1, no 0. `add_mod`/`mul_mod` de
            // `ruint` ya lo hacen así, y con módulo cero devuelven cero — la
            // misma regla de la EVM. Pineado por un test en `arithmetic`.
            opcode::ADDMOD => self.ternary_op(cost::MID, U256::add_mod),
            opcode::MULMOD => self.ternary_op(cost::MID, U256::mul_mod),
            opcode::EXP => self.exp_op(),
            opcode::SIGNEXTEND => self.binary_op(cost::LOW, arithmetic::sign_extend),
            // --- comparación y bitwise ---
            opcode::LT => self.binary_op(cost::VERYLOW, |a, b| bool_word(a < b)),
            opcode::GT => self.binary_op(cost::VERYLOW, |a, b| bool_word(a > b)),
            opcode::SLT => {
                self.binary_op(cost::VERYLOW, |a, b| bool_word(arithmetic::signed_lt(a, b)))
            }
            opcode::SGT => {
                self.binary_op(cost::VERYLOW, |a, b| bool_word(arithmetic::signed_gt(a, b)))
            }
            opcode::EQ => self.binary_op(cost::VERYLOW, |a, b| bool_word(a == b)),
            opcode::ISZERO => self.unary_op(cost::VERYLOW, |a| bool_word(a.is_zero())),
            opcode::AND => self.binary_op(cost::VERYLOW, |a, b| a & b),
            opcode::OR => self.binary_op(cost::VERYLOW, |a, b| a | b),
            opcode::XOR => self.binary_op(cost::VERYLOW, |a, b| a ^ b),
            opcode::NOT => self.unary_op(cost::VERYLOW, |a| !a),
            opcode::BYTE => self.binary_op(cost::VERYLOW, arithmetic::byte_at),
            // EIP-145. El primer operando es el DESPLAZAMIENTO y el segundo el
            // valor (al revés de lo que sugiere la notación infija). Un
            // desplazamiento `>= 256` satura: 0 para SHL/SHR, y 0 o −1 para SAR
            // según el signo — `wrapping_*`/`arithmetic_shr` de `ruint` ya lo
            // hacen, pineado por un test en `arithmetic`.
            opcode::SHL => self.binary_op(cost::VERYLOW, |shift, value| {
                shift_amount(shift).map_or(U256::ZERO, |n| value.wrapping_shl(n))
            }),
            opcode::SHR => self.binary_op(cost::VERYLOW, |shift, value| {
                shift_amount(shift).map_or(U256::ZERO, |n| value.wrapping_shr(n))
            }),
            opcode::SAR => self.binary_op(cost::VERYLOW, |shift, value| {
                // Sin `n` que quepa en usize el desplazamiento es enorme ⇒ la
                // saturación de SAR, que NO es cero para un valor negativo.
                shift_amount(shift).map_or_else(
                    || value.arithmetic_shr(usize::MAX),
                    |n| value.arithmetic_shr(n),
                )
            }),
            // EIP-7939: `bit_len(0) == 0`, así que la misma expresión cubre
            // el borde especial `CLZ(0) = 256` sin una rama separada.
            opcode::CLZ => self.unary_op(cost::LOW, |value| {
                U256::from(256usize.saturating_sub(value.bit_len()))
            }),
            opcode::POP => {
                self.gas.consume(cost::BASE)?;
                self.stack.pop()?;
                Ok(Control::Advance(1))
            }
            opcode::MLOAD => {
                self.gas.consume(cost::VERYLOW)?;
                let offset = word_offset(self.stack.pop()?)?;
                self.memory.expand(offset, 32, &mut self.gas)?;
                let value = self.memory.load_word(offset)?;
                self.stack.push(value)?;
                Ok(Control::Advance(1))
            }
            opcode::MSTORE => {
                self.gas.consume(cost::VERYLOW)?;
                let offset = word_offset(self.stack.pop()?)?;
                let value = self.stack.pop()?;
                self.memory.expand(offset, 32, &mut self.gas)?;
                self.memory.store_word(offset, value)?;
                Ok(Control::Advance(1))
            }
            // Escribe UN byte: expande de a 1, no de a 32. Cobrar la expansión
            // como si fueran 32 bytes es una divergencia de gas silenciosa
            // justo en el borde de una palabra.
            opcode::MSTORE8 => {
                self.gas.consume(cost::VERYLOW)?;
                let offset = word_offset(self.stack.pop()?)?;
                let value = self.stack.pop()?;
                self.memory.expand(offset, 1, &mut self.gas)?;
                // El byte menos significativo de la palabra (`byte(0)` de
                // `ruint` indexa desde el menos significativo — acá SÍ es el
                // que queremos, al revés que en el opcode BYTE).
                self.memory.write_padded(offset, &[value.byte(0)], 0, 1)?;
                Ok(Control::Advance(1))
            }
            opcode::MCOPY => self.mcopy_op(),
            opcode::JUMP => {
                self.gas.consume(cost::MID)?;
                let dest = self.jump_dest()?;
                Ok(Control::Jump(dest))
            }
            opcode::JUMPI => {
                self.gas.consume(cost::HIGH)?;
                let dest_raw = self.stack.pop()?;
                let condition = self.stack.pop()?;
                if condition.is_zero() {
                    Ok(Control::Advance(1))
                } else {
                    Ok(Control::Jump(validate_jump(
                        &self.context.bytecode,
                        dest_raw,
                    )?))
                }
            }
            opcode::JUMPDEST => {
                self.gas.consume(cost::JUMPDEST)?;
                Ok(Control::Advance(1))
            }
            opcode::PUSH0 => {
                // EIP-3855 (Shanghai+; fork target = Prague).
                self.gas.consume(cost::BASE)?;
                self.stack.push(U256::ZERO)?;
                Ok(Control::Advance(1))
            }
            opcode::PUSH1..=opcode::PUSH32 => {
                self.gas.consume(cost::VERYLOW)?;
                let n = opcode::push_immediate_len(op);
                let value = self.read_push_immediates(n);
                self.stack.push(value)?;
                Ok(Control::Advance(n.saturating_add(1)))
            }
            opcode::DUP1..=opcode::DUP16 => {
                self.gas.consume(cost::VERYLOW)?;
                // `op ∈ [DUP1, DUP16]` garantiza que la resta no underflowea.
                let n = usize::from(op.wrapping_sub(opcode::DUP1)).saturating_add(1);
                self.stack.dup(n)?;
                Ok(Control::Advance(1))
            }
            opcode::SWAP1..=opcode::SWAP16 => {
                self.gas.consume(cost::VERYLOW)?;
                let n = usize::from(op.wrapping_sub(opcode::SWAP1)).saturating_add(1);
                self.stack.swap(n)?;
                Ok(Control::Advance(1))
            }
            // --- EIP-8024: un byte inmediato, que se decodifica después de cobrar ---
            opcode::DUPN => {
                self.gas.consume(cost::VERYLOW)?;
                let n = Stack::decode_single(self.read_immediate_byte())?;
                self.stack.dup(n)?;
                Ok(Control::Advance(2))
            }
            opcode::SWAPN => {
                self.gas.consume(cost::VERYLOW)?;
                let n = Stack::decode_single(self.read_immediate_byte())?;
                self.stack.swap(n)?;
                Ok(Control::Advance(2))
            }
            opcode::EXCHANGE => {
                self.gas.consume(cost::VERYLOW)?;
                let (n, m) = Stack::decode_pair(self.read_immediate_byte())?;
                self.stack.exchange(n, m)?;
                Ok(Control::Advance(2))
            }
            opcode::KECCAK256 => self.keccak256_op(),
            opcode::ADDRESS => self.push_context_word(word_from_address(self.context.address)),
            // --- account access ajeno ---
            opcode::BALANCE => {
                let addr = address_from_word(self.stack.pop()?);
                self.charge_account_access(host.is_account_cold(addr))?;
                let load = host.load_account(addr);
                self.stack.push(load.data.balance)?;
                Ok(Control::Advance(1))
            }
            opcode::CALLER => self.push_context_word(word_from_address(self.context.caller)),
            opcode::CALLVALUE => self.push_context_word(self.context.value),
            opcode::CALLDATALOAD => {
                self.gas.consume(cost::VERYLOW)?;
                let offset = self.stack.pop()?;
                let value = self.calldata_word(offset);
                self.stack.push(value)?;
                Ok(Control::Advance(1))
            }
            opcode::CALLDATASIZE => {
                let size = len_as_word(self.context.calldata.len());
                self.push_context_word(size)
            }
            opcode::CALLDATACOPY => {
                self.gas.consume(cost::VERYLOW)?;
                let dest = self.stack.pop()?;
                let src_offset = self.stack.pop()?;
                let len = self.stack.pop()?;
                let source = self.context.calldata.clone();
                self.copy_to_memory(dest, src_offset, len, &source)?;
                Ok(Control::Advance(1))
            }
            opcode::CODESIZE => {
                let size = len_as_word(self.context.bytecode.len());
                self.push_context_word(size)
            }
            opcode::CODECOPY => {
                self.gas.consume(cost::VERYLOW)?;
                let dest = self.stack.pop()?;
                let src_offset = self.stack.pop()?;
                let len = self.stack.pop()?;
                let source = self.context.bytecode.bytes().clone();
                self.copy_to_memory(dest, src_offset, len, &source)?;
                Ok(Control::Advance(1))
            }
            opcode::EXTCODESIZE => {
                let addr = address_from_word(self.stack.pop()?);
                self.charge_account_access(host.is_account_cold(addr))?;
                self.gas.consume(self.costs.code_read)?;
                let code = host.code_by_address(addr);
                self.stack.push(len_as_word(code.data.len()))?;
                Ok(Control::Advance(1))
            }
            opcode::EXTCODECOPY => self.extcodecopy_op(host),
            // --- returndata del último sub-call ---
            opcode::RETURNDATASIZE => {
                let size = len_as_word(self.return_data.len());
                self.push_context_word(size)
            }
            opcode::RETURNDATACOPY => self.returndatacopy_op(),
            opcode::EXTCODEHASH => {
                let addr = address_from_word(self.stack.pop()?);
                self.charge_account_access(host.is_account_cold(addr))?;
                let load = host.load_account(addr);
                self.stack.push(extcodehash_word(&load.data))?;
                Ok(Control::Advance(1))
            }
            opcode::PC => {
                let pc = len_as_word(self.pc);
                self.push_context_word(pc)
            }
            opcode::MSIZE => {
                let size = len_as_word(self.memory.len());
                self.push_context_word(size)
            }
            opcode::GAS => {
                // El valor es el gas restante DESPUÉS de descontar el propio GAS.
                self.gas.consume(cost::BASE)?;
                self.stack.push(U256::from(self.gas.remaining()))?;
                Ok(Control::Advance(1))
            }
            // --- opcodes de entorno de tx/bloque ---
            opcode::BLOCKHASH => {
                self.gas.consume(cost::BLOCKHASH)?;
                let number_raw = self.stack.pop()?;
                let hash = block_hash_word(host, number_raw);
                self.stack.push(hash)?;
                Ok(Control::Advance(1))
            }
            opcode::ORIGIN => self.push_context_word(word_from_address(host.tx().origin)),
            opcode::GASPRICE => self.push_context_word(U256::from(host.tx().gas_price)),
            opcode::COINBASE => self.push_context_word(word_from_address(host.env().coinbase)),
            opcode::TIMESTAMP => self.push_context_word(U256::from(host.env().timestamp)),
            opcode::NUMBER => self.push_context_word(U256::from(host.env().number)),
            opcode::PREVRANDAO => self.push_context_word(word_from_b256(host.env().prevrandao)),
            opcode::GASLIMIT => self.push_context_word(U256::from(host.env().gas_limit)),
            opcode::CHAINID => self.push_context_word(U256::from(host.env().chain_id)),
            opcode::SELFBALANCE => {
                self.gas.consume(cost::SELFBALANCE)?;
                let balance = host.self_balance(self.context.address);
                self.stack.push(balance)?;
                Ok(Control::Advance(1))
            }
            opcode::BASEFEE => self.push_context_word(U256::from(host.env().base_fee)),
            opcode::BLOBHASH => {
                self.gas.consume(cost::BLOBHASH)?;
                let index_raw = self.stack.pop()?;
                let hash = blob_hash_word(host, index_raw);
                self.stack.push(hash)?;
                Ok(Control::Advance(1))
            }
            opcode::BLOBBASEFEE => self.push_context_word(U256::from(host.env().blob_base_fee)),
            opcode::SLOTNUM => self.push_context_word(U256::from(host.env().slot_number)),
            // --- opcodes de storage ---
            opcode::SLOAD => {
                let key = self.stack.pop()?;
                let gas_cost = if host.is_slot_cold(self.context.address, key) {
                    cost::COLD_SLOAD
                } else {
                    cost::WARM_ACCESS
                };
                self.gas.consume(gas_cost)?;
                let load = host.sload(self.context.address, key);
                self.stack.push(load.data)?;
                Ok(Control::Advance(1))
            }
            opcode::SSTORE => self.sstore_op(host),
            opcode::TLOAD => {
                self.gas.consume(cost::WARM_ACCESS)?;
                let key = self.stack.pop()?;
                let value = host.tload(self.context.address, key);
                self.stack.push(value)?;
                Ok(Control::Advance(1))
            }
            opcode::TSTORE => {
                if self.context.is_static {
                    return Err(Halt::StateChangeDuringStaticCall);
                }
                self.gas.consume(cost::WARM_ACCESS)?;
                let key = self.stack.pop()?;
                let value = self.stack.pop()?;
                host.tstore(self.context.address, key, value);
                Ok(Control::Advance(1))
            }
            opcode::LOG0..=opcode::LOG4 => {
                // `op ∈ [LOG0, LOG4]` garantiza que la resta no underflowea.
                let n_topics = usize::from(op.wrapping_sub(opcode::LOG0));
                self.log_op(host, n_topics)
            }
            // --- creación de contratos ---
            opcode::CREATE => self.create_op(host, false),
            opcode::CREATE2 => self.create_op(host, true),
            opcode::SELFDESTRUCT => self.selfdestruct_op(host),
            // --- sub-calls ---
            opcode::CALL => self.call_op(host, CallKind::Call),
            opcode::CALLCODE => self.call_op(host, CallKind::CallCode),
            opcode::DELEGATECALL => self.call_op(host, CallKind::DelegateCall),
            opcode::STATICCALL => self.call_op(host, CallKind::StaticCall),
            opcode::RETURN => {
                self.gas.consume(cost::ZERO)?;
                let (offset, len) = self.output_range()?;
                Ok(Control::Return { offset, len })
            }
            opcode::REVERT => {
                self.gas.consume(cost::ZERO)?;
                let (offset, len) = self.output_range()?;
                Ok(Control::Revert { offset, len })
            }
            opcode::INVALID => Err(Halt::InvalidFEOpcode),
            // Fail-closed: todo byte no asignado en el set actual halta.
            _ => Err(Halt::OpcodeNotFound),
        }
    }

    /// Lee los `n` bytes inmediatos de un PUSH, rellenando con ceros a la
    /// derecha si el código termina antes (semántica de la spec).
    fn read_push_immediates(&self, n: usize) -> U256 {
        let mut buf = [0u8; 32];
        let code = self.context.bytecode.code();
        let start = self.pc.saturating_add(1);
        let end = start.saturating_add(n).min(code.len());
        let available = code.get(start..end).unwrap_or(&[]);
        // Los inmediatos son los bytes ALTOS del valor: un PUSH2 truncado a un
        // byte vale `byte << 8`, no `byte`.
        let buf_start = 32usize.saturating_sub(n);
        let buf_end = buf_start.saturating_add(available.len());
        if let Some(slot) = buf.get_mut(buf_start..buf_end) {
            slot.copy_from_slice(available);
        }
        U256::from_be_bytes(buf)
    }

    /// El byte que sigue al opcode; cero si el código termina antes.
    fn read_immediate_byte(&self) -> u8 {
        self.context
            .bytecode
            .code()
            .get(self.pc.saturating_add(1))
            .copied()
            .unwrap_or(0)
    }

    fn jump_dest(&mut self) -> Result<usize, Halt> {
        let dest_raw = self.stack.pop()?;
        validate_jump(&self.context.bytecode, dest_raw)
    }

    /// Pop de `(offset, len)` para RETURN/REVERT + expansión de memoria.
    fn output_range(&mut self) -> Result<(u64, u64), Halt> {
        let offset_raw = self.stack.pop()?;
        let len_raw = self.stack.pop()?;
        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        // Con len == 0 el offset no toca memoria (no se valida ni cobra).
        let offset = if len == 0 {
            0
        } else {
            word_offset(offset_raw)?
        };
        self.memory.expand(offset, len, &mut self.gas)?;
        Ok((offset, len))
    }

    fn output(&self, offset: u64, len: u64) -> Result<Bytes, Halt> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let slice = self.memory.slice(offset, len)?;
        Ok(Bytes::copy_from_slice(slice))
    }

    fn success(&self, output: Bytes) -> InterpreterOutcome {
        InterpreterOutcome::Success {
            output,
            gas_used: self.gas.used(),
        }
    }

    /// Opcodes de contexto que cuestan `G_base` y solo apilan un valor
    /// (ADDRESS/CALLER/CALLVALUE/CALLDATASIZE/CODESIZE/PC/MSIZE).
    fn push_context_word(&mut self, value: U256) -> Result<Control, Halt> {
        self.gas.consume(cost::BASE)?;
        self.stack.push(value)?;
        Ok(Control::Advance(1))
    }

    /// KECCAK256: hash de `[offset, offset+len)` de memoria. Gas: 30 + 6·palabras
    /// + expansión. `len == 0` no toca memoria y hashea el vacío (revm-idéntico).
    fn keccak256_op(&mut self) -> Result<Control, Halt> {
        let offset_raw = self.stack.pop()?;
        let len_raw = self.stack.pop()?;
        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        let words = len.div_ceil(32);
        let word_cost = words
            .checked_mul(cost::KECCAK256_WORD)
            .ok_or(Halt::OutOfGas)?;
        self.gas.consume(cost::KECCAK256)?;
        self.gas.consume(word_cost)?;
        let hash = if len == 0 {
            KECCAK256_EMPTY
        } else {
            let offset = word_offset(offset_raw)?;
            self.memory.expand(offset, len, &mut self.gas)?;
            keccak256(self.memory.slice(offset, len)?)
        };
        self.stack.push(U256::from_be_slice(hash.as_slice()))?;
        Ok(Control::Advance(1))
    }

    /// LOG0..LOG4: static ⇒ `StateChangeDuringStaticCall` (antes de tocar
    /// stack/memoria). Gas = `375 + 375·n_topics + 8·len` + expansión.
    /// Yellow Paper: µ_s[0]=offset, µ_s[1]=len, µ_s[2..2+n]=topics (topic1
    /// primero) — el orden de `pop` ya los deja así en `topics`.
    fn log_op(&mut self, host: &mut dyn Host, n_topics: usize) -> Result<Control, Halt> {
        if self.context.is_static {
            return Err(Halt::StateChangeDuringStaticCall);
        }
        let offset_raw = self.stack.pop()?;
        let len_raw = self.stack.pop()?;
        let mut topics = Vec::with_capacity(n_topics);
        for _ in 0..n_topics {
            let topic = self.stack.pop()?;
            topics.push(B256::new(topic.to_be_bytes()));
        }
        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        let n_topics_word = u64::try_from(n_topics).unwrap_or(u64::MAX);
        let topics_cost = n_topics_word
            .checked_mul(cost::LOG_TOPIC)
            .ok_or(Halt::OutOfGas)?;
        let data_cost = len.checked_mul(cost::LOG_DATA).ok_or(Halt::OutOfGas)?;
        let static_cost = cost::LOG
            .checked_add(topics_cost)
            .and_then(|c| c.checked_add(data_cost))
            .ok_or(Halt::OutOfGas)?;
        self.gas.consume(static_cost)?;
        let data = if len == 0 {
            Bytes::new()
        } else {
            let offset = word_offset(offset_raw)?;
            self.memory.expand(offset, len, &mut self.gas)?;
            Bytes::copy_from_slice(self.memory.slice(offset, len)?)
        };
        host.log(Log {
            address: self.context.address,
            topics,
            data,
        });
        Ok(Control::Advance(1))
    }

    /// SSTORE desde Amsterdam (EIP-8037 y EIP-8038): el acceso se cobra siempre,
    /// la escritura cada vez que el slot se aleja de su valor original, y estrenar
    /// un slot es gas de estado.
    ///
    /// El gas de ejecución se cobra antes que el de estado: quedarse corto no toca
    /// el reservorio.
    fn sstore_amsterdam(&mut self, host: &mut dyn Host) -> Result<Control, Halt> {
        if self.gas.remaining() <= cost::SSTORE_SENTRY {
            return Err(Halt::OutOfGas);
        }
        let key = self.stack.pop()?;
        let value = self.stack.pop()?;
        let load = host.sstore(self.context.address, key, value);
        let SStoreResult {
            original,
            current,
            new,
        } = load.data;
        let access = if load.is_cold {
            amsterdam::COLD_STORAGE_ACCESS
        } else {
            cost::WARM_ACCESS
        };
        let leaves_original = original == current && current != new;
        let returns_to_original = current != new && original == new;
        let write = if leaves_original {
            amsterdam::STORAGE_WRITE
        } else {
            0
        };

        if returns_to_original && original.is_zero() {
            self.state_gas
                .credit(&mut self.gas, amsterdam::STATE_STORAGE_SET);
        }
        self.gas
            .consume(access.checked_add(write).ok_or(Halt::OutOfGas)?)?;
        if leaves_original && original.is_zero() {
            self.state_gas
                .charge(&mut self.gas, amsterdam::STATE_STORAGE_SET)?;
        }
        sstore_refund(
            host,
            load.data,
            amsterdam::REFUND_STORAGE_CLEAR,
            amsterdam::REFUND_STORAGE_WRITE,
            amsterdam::REFUND_STORAGE_WRITE,
        );
        Ok(Control::Advance(1))
    }

    /// SSTORE (EIP-2200/2929/3529), en el orden de la spec: sentry → gate de
    /// static → costo (cold surcharge + base) → refund.
    fn sstore_op(&mut self, host: &mut dyn Host) -> Result<Control, Halt> {
        // Sentry EIP-2200: protege el stipend de 2300 que financia CALL con
        // value (sin stack pops todavía — el chequeo no los necesita).
        if self.gas.remaining() <= cost::SSTORE_SENTRY {
            return Err(Halt::OutOfGas);
        }
        if self.context.is_static {
            return Err(Halt::StateChangeDuringStaticCall);
        }
        if self.spec.is_enabled(Spec::Amsterdam) {
            return self.sstore_amsterdam(host);
        }
        // Yellow Paper: µ_s[0] = key (tope), µ_s[1] = value.
        let key = self.stack.pop()?;
        let value = self.stack.pop()?;
        let load = host.sstore(self.context.address, key, value);
        let SStoreResult {
            original,
            current,
            new,
        } = load.data;
        let base = if new == current {
            cost::WARM_ACCESS
        } else if current == original && original.is_zero() {
            cost::SSTORE_SET
        } else if current == original {
            cost::SSTORE_RESET
        } else {
            cost::WARM_ACCESS
        };
        let surcharge = if load.is_cold { cost::COLD_SLOAD } else { 0 };
        let gas_cost = surcharge.checked_add(base).ok_or(Halt::OutOfGas)?;
        self.gas.consume(gas_cost)?;
        sstore_refund(
            host,
            load.data,
            refund::SSTORE_CLEARS,
            refund::SSTORE_SET_UNDO,
            refund::SSTORE_RESET_UNDO,
        );
        Ok(Control::Advance(1))
    }

    /// Lee 32 bytes de calldata desde `offset`, con relleno de ceros más allá del
    /// final (CALLDATALOAD). Un offset irrepresentable ⇒ ventana toda-cero.
    fn calldata_word(&self, offset_raw: U256) -> U256 {
        let mut buf = [0u8; 32];
        let start = usize::try_from(offset_raw).unwrap_or(usize::MAX);
        for (i, slot) in buf.iter_mut().enumerate() {
            if let Some(byte) = start
                .checked_add(i)
                .and_then(|idx| self.context.calldata.get(idx))
            {
                *slot = *byte;
            }
        }
        U256::from_be_slice(&buf)
    }

    /// EIP-2929: costo de un acceso a CUENTA (BALANCE/EXTCODESIZE/
    /// EXTCODECOPY/EXTCODEHASH) — distinto del de storage (`(addr, slot)`).
    ///
    /// **Se cobra ANTES de pedirle el dato al host.** Desde Amsterdam (EIP-7928)
    /// lo leído queda en la lista de accesos del bloque aunque el frame revierta,
    /// así que una lectura que no se pudo pagar no puede haber ocurrido.
    fn charge_account_access(&mut self, is_cold: bool) -> Result<(), Halt> {
        self.gas.consume(self.costs.account(is_cold))
    }

    /// EXTCODECOPY(address, destOffset, offset, length): access cost de la
    /// cuenta + `3·palabras` de copia + expansión (mismo patrón que
    /// `copy_to_memory`/CODECOPY), zero-padded más allá del código real.
    fn extcodecopy_op(&mut self, host: &mut dyn Host) -> Result<Control, Halt> {
        let addr = address_from_word(self.stack.pop()?);
        self.charge_account_access(host.is_account_cold(addr))?;
        self.gas.consume(self.costs.code_read)?;
        let dest = self.stack.pop()?;
        let src_offset = self.stack.pop()?;
        let len = self.stack.pop()?;
        // La copia y la memoria también van antes de leer la cuenta. Con largo
        // cero la cuenta se lee igual.
        let (dest, len) = self.charge_copy(dest, len)?;
        let code = host.code_by_address(addr);
        self.write_copy(dest, src_offset, len, &code.data)?;
        Ok(Control::Advance(1))
    }

    /// RETURNDATACOPY(destOffset, offset, length) — EIP-211.
    ///
    /// **FOOTGUN de consenso:** a diferencia de CALLDATACOPY/CODECOPY, leer
    /// más allá del buffer NO se zero-padea: es `Halt`. El chequeo usa
    /// `offset + length` saturado, así que un `length == 0` con un offset
    /// fuera del buffer también haltea (semántica de revm y de la spec).
    fn returndatacopy_op(&mut self) -> Result<Control, Halt> {
        self.gas.consume(cost::VERYLOW)?;
        let dest_raw = self.stack.pop()?;
        let src_offset_raw = self.stack.pop()?;
        let len_raw = self.stack.pop()?;
        let len = usize::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        let src_offset = usize::try_from(src_offset_raw).unwrap_or(usize::MAX);
        if src_offset.saturating_add(len) > self.return_data.len() {
            return Err(Halt::OutOfOffset);
        }
        let source = self.return_data.clone();
        self.copy_to_memory(dest_raw, src_offset_raw, len_raw, &source)?;
        Ok(Control::Advance(1))
    }

    /// CALL/CALLCODE/DELEGATECALL/STATICCALL — el opcode resuelve la tabla de
    /// contexto y TODO el gas; el executor solo abre el frame.
    ///
    /// Orden de cobro (verificado contra revm, que cobra la memoria antes de los
    /// fijos; el total y las rutas de fallo son idénticos porque el 63/64 se
    /// calcula sobre el `remaining` posterior a todos ellos):
    /// 1. access del target (EIP-2929: cold 2600 / warm 100)
    /// 2. `G_callvalue` (9000) si CALL/CALLCODE con `value > 0`
    /// 3. expansión de memoria (ventana de args y de retorno)
    /// 4. `G_newaccount` (25000) solo si CALL con `value > 0` a cuenta muerta
    /// 5. EIP-7702: `+100` si el target está delegado, `+2500` más si la
    ///    dirección DELEGADA está fría
    /// 6. `min(pedido, remaining − ⌊remaining/64⌋)` (EIP-150), cobrado
    /// 7. `+2300` de stipend al sub-frame si mueve value (gratis para el caller)
    fn call_op(&mut self, host: &mut dyn Host, kind: CallKind) -> Result<Control, Halt> {
        // Yellow Paper: µ_s[0]=gas, µ_s[1]=address, [µ_s[2]=value], luego las
        // dos ventanas de memoria.
        let requested_gas = self.stack.pop()?;
        let code_address = address_from_word(self.stack.pop()?);
        let value = if kind.takes_value_argument() {
            self.stack.pop()?
        } else {
            U256::ZERO
        };
        let moves_value = kind.takes_value_argument() && !value.is_zero();
        // EIP-214: mover value desde un contexto estático es halt. Solo CALL
        // (CALLCODE transfiere a sí mismo: revm no lo gatea).
        if self.context.is_static && kind == CallKind::Call && moves_value {
            return Err(Halt::StateChangeDuringStaticCall);
        }
        let in_offset_raw = self.stack.pop()?;
        let in_len_raw = self.stack.pop()?;
        let out_offset_raw = self.stack.pop()?;
        let out_len_raw = self.stack.pop()?;

        // (1) access del target.
        self.charge_account_access(host.is_account_cold(code_address))?;
        // (2) surcharge por mover value.
        if moves_value {
            self.gas.consume(self.costs.call_value)?;
        }
        // (3) las dos ventanas de memoria. Recién con todo esto pagado se lee la
        // cuenta: lo que sigue depende de lo que haya en ella.
        let (in_offset, in_len) = self.memory_window(in_offset_raw, in_len_raw)?;
        let (out_offset, out_len) = self.memory_window(out_offset_raw, out_len_raw)?;
        let target_account = host.load_account(code_address);
        // (4) creación de cuenta: SOLO CALL, solo con value, solo si está
        // muerta (EIP-161: inexistente o vacía). Desde Amsterdam es gas de
        // estado y se cobra después de todo el de ejecución (paso 5).
        let is_amsterdam = self.spec.is_enabled(Spec::Amsterdam);
        let creates_account = kind == CallKind::Call && moves_value && target_account.data.is_empty;
        if creates_account && !is_amsterdam {
            self.gas.consume(cost::NEW_ACCOUNT)?;
        }
        // (5) EIP-7702: resolver la delegación es un acceso a cuenta PROPIO,
        // cobrado ADEMÁS del de `code_address`, al precio que le toque a la
        // dirección delegada (revm: `load_account_delegated`). Una
        // cuenta vacía nunca tiene designator, así que el early-return de revm
        // para `is_empty` no cambia nada acá.
        if let Some(delegated) = host.load_delegated_account(code_address) {
            self.charge_account_access(delegated.is_cold)?;
            // Pagado el acceso, la cuenta delegada se lee aunque la call no
            // llegue a abrir su frame (EIP-7928).
            if is_amsterdam {
                host.load_account(delegated.data);
            }
        }
        if creates_account && is_amsterdam {
            self.charge_new_account()?;
        }
        // (6) EIP-150.
        let forwarded = u64::try_from(requested_gas)
            .unwrap_or(u64::MAX)
            .min(max_forwardable(self.gas.remaining()));
        self.gas.consume(forwarded)?;
        // (7) el stipend se SUMA al hijo; no se le cobra al caller.
        let stipend = if moves_value { cost::CALL_STIPEND } else { 0 };
        let gas_limit = forwarded.saturating_add(stipend);

        let input = self.lend_input(in_offset, in_len)?;
        self.return_window = (out_offset, out_len);
        self.return_data = Bytes::new();
        let state_gas = self.state_gas.drain();
        Ok(Control::Call(Box::new(self.call_inputs(
            kind,
            code_address,
            value,
            input,
            gas_limit,
            state_gas,
        ))))
    }

    /// CREATE (0xF0) / CREATE2 (0xF5, EIP-1014).
    ///
    /// Orden de cobro **verificado contra revm**
    /// (`instructions/contract.rs::create`):
    /// 1. gate de static ANTES de tocar el stack (EIP-214).
    /// 2. pop `value, offset, len` (el `salt` de CREATE2 se popea DESPUÉS).
    /// 3. **solo si `len != 0`**: EIP-3860 (`len` sobre el tope del fork ⇒ halt)
    ///    → `2·⌈len/32⌉` → expansión de memoria → copia del initcode. Con
    ///    `len == 0` el offset ni se valida ni cobra (regla de RETURN/REVERT).
    /// 4. `G_create` (32000); CREATE2 popea `salt` y cobra `32000 + 6·⌈len/32⌉`
    ///    (el hash del initcode que deriva la dirección).
    /// 5. `min(remaining, remaining − ⌊remaining/64⌋)` (EIP-150), cobrado.
    ///    **Sin stipend**: CREATE no tiene equivalente al 2300 de CALL.
    ///
    /// Hasta Osaka **NO se cobra `NEW_ACCOUNT`**: los 32000 de `G_create` ya incluyen crear
    /// la cuenta (el Yellow Paper los separa de `G_newaccount`, que es de
    /// CALL-con-value y SELFDESTRUCT).
    fn create_op(&mut self, host: &mut dyn Host, is_create2: bool) -> Result<Control, Halt> {
        if self.context.is_static {
            return Err(Halt::StateChangeDuringStaticCall);
        }
        let value = self.stack.pop()?;
        let offset_raw = self.stack.pop()?;
        let len_raw = self.stack.pop()?;
        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;

        let init_code = if len == 0 {
            Bytes::new()
        } else {
            // EIP-3860: el tope se chequea ANTES de cobrar por palabra — y,
            // como el costo, **no existe antes de Shanghai**.
            if exceeds_initcode_limit(len, self.spec) {
                return Err(Halt::CreateInitCodeSizeLimit);
            }
            let words = len.div_ceil(32);
            let initcode_cost = words
                // EIP-3860 (Shanghai): el costo por palabra de initcode NO
                // existe antes de Shanghai. Cobrarlo en Paris no cambia ningún
                // resultado — solo el gas — y por eso pasó desapercibido: es la
                // clase de bug que un fixture de solo-resultado no ve.
                .checked_mul(if self.spec.is_enabled(Spec::Shanghai) {
                    cost::INITCODE_WORD
                } else {
                    0
                })
                .ok_or(Halt::OutOfGas)?;
            self.gas.consume(initcode_cost)?;
            let offset = word_offset(offset_raw)?;
            self.memory.expand(offset, len, &mut self.gas)?;
            Bytes::copy_from_slice(self.memory.slice(offset, len)?)
        };

        let is_amsterdam = self.spec.is_enabled(Spec::Amsterdam);
        let kind = if is_create2 {
            let salt = self.stack.pop()?;
            let hash_cost = len
                .div_ceil(32)
                .checked_mul(cost::KECCAK256_WORD)
                .ok_or(Halt::OutOfGas)?;
            self.gas.consume(self.costs.create)?;
            self.gas.consume(hash_cost)?;
            CreateKind::Create2 { salt }
        } else {
            self.gas.consume(self.costs.create)?;
            CreateKind::Create
        };

        // El buffer de returndata se limpia ya: si la creación no llega a
        // ejecutarse (depth/fondos/colisión), el frame no debe seguir viendo el
        // output de una call anterior.
        self.return_data = Bytes::new();
        // EIP-8037: la cuenta nueva se paga ANTES de separar el gas del hijo, y
        // solo si la creación va a ejecutarse.
        let address = if is_amsterdam {
            let target = if self.context.depth < CALL_DEPTH_LIMIT {
                host.create_target(self.context.address, kind, &init_code, value)
            } else {
                None
            };
            let Some(target) = target else {
                self.stack.push(U256::ZERO)?;
                return Ok(Control::Advance(1));
            };
            if target.is_empty {
                self.charge_new_account()?;
            }
            Some(target.address)
        } else {
            None
        };

        let gas_limit = max_forwardable(self.gas.remaining());
        self.gas.consume(gas_limit)?;
        Ok(Control::Create(Box::new(CreateInputs {
            creator: self.context.address,
            kind,
            value,
            init_code,
            gas_limit,
            state_gas: self.state_gas.drain(),
            address,
            is_static: self.context.is_static,
        })))
    }

    /// SELFDESTRUCT (0xFF) — EIP-6780 (Cancun+) + EIP-2929 + EIP-3529.
    ///
    /// Orden verificado contra revm (`instructions/host.rs::selfdestruct` +
    /// `gas_params::selfdestruct_cost`):
    /// 1. gate de static ANTES de popear (EIP-214).
    /// 2. base `G_selfdestruct` (5000) — en revm es el `static_gas` del opcode.
    /// 3. pop del `beneficiary` y `+2600` si estaba frío. **A diferencia de
    ///    BALANCE/EXTCODE\*, warm no cobra nada extra** sobre los 5000.
    /// 4. efecto en el host (transfer + marca 6780).
    /// 5. `+G_newaccount` (25000) si la cuenta tenía balance Y el beneficiary
    ///    estaba muerto (EIP-161) ANTES del transfer.
    /// 6. **Sin refund**: EIP-3529 (London) lo eliminó; el fork target es
    ///    Prague.
    ///
    /// Termina el frame como un STOP (output vacío).
    fn selfdestruct_op(&mut self, host: &mut dyn Host) -> Result<Control, Halt> {
        if self.context.is_static {
            return Err(Halt::StateChangeDuringStaticCall);
        }
        self.gas.consume(cost::SELFDESTRUCT)?;
        let beneficiary = address_from_word(self.stack.pop()?);
        if host.is_account_cold(beneficiary) {
            self.gas.consume(self.costs.selfdestruct_cold)?;
        }
        let load = host.selfdestruct(self.context.address, beneficiary);
        let SelfDestructResult {
            had_value,
            target_exists,
            previously_destroyed: _,
        } = load.data;
        let is_amsterdam = self.spec.is_enabled(Spec::Amsterdam);
        let creates_account = had_value && !target_exists;
        if creates_account && !is_amsterdam {
            self.gas.consume(cost::NEW_ACCOUNT)?;
        }
        if creates_account && is_amsterdam {
            self.gas.consume(amsterdam::ACCOUNT_WRITE)?;
            self.state_gas
                .charge(&mut self.gas, amsterdam::STATE_NEW_ACCOUNT)?;
        }
        Ok(Control::Stop)
    }

    /// Tabla de contexto de las calls, en un solo lugar: quién es `ADDRESS`,
    /// quién `CALLER`, qué `CALLVALUE` ve el sub-frame y qué se transfiere.
    fn call_inputs(
        &self,
        kind: CallKind,
        code_address: Address,
        value: U256,
        input: Bytes,
        gas_limit: u64,
        state_gas: u64,
    ) -> CallInputs {
        let (target, caller, apparent_value, is_static) = match kind {
            // Contexto y storage del target; caller = quien ejecuta.
            CallKind::Call => (
                code_address,
                self.context.address,
                value,
                self.context.is_static,
            ),
            // Código del target, storage PROPIO.
            CallKind::CallCode => (
                self.context.address,
                self.context.address,
                value,
                self.context.is_static,
            ),
            // Caller y value HEREDADOS del frame actual.
            CallKind::DelegateCall => (
                self.context.address,
                self.context.caller,
                self.context.value,
                self.context.is_static,
            ),
            // Como CALL con value 0, y `is_static` para TODA la sub-ejecución.
            CallKind::StaticCall => (code_address, self.context.address, U256::ZERO, true),
        };
        CallInputs {
            kind,
            code_address,
            target,
            caller,
            transfer_value: if kind.takes_value_argument() {
                value
            } else {
                U256::ZERO
            },
            value: apparent_value,
            input,
            gas_limit,
            state_gas,
            is_static,
        }
    }

    /// Pop ya hecho: expande `[offset, offset+len)` cobrando el delta. Con
    /// `len == 0` el offset no toca memoria (no se valida ni cobra) — misma
    /// regla que RETURN/REVERT.
    fn memory_window(&mut self, offset_raw: U256, len_raw: U256) -> Result<(u64, u64), Halt> {
        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        let offset = if len == 0 {
            0
        } else {
            word_offset(offset_raw)?
        };
        self.memory.expand(offset, len, &mut self.gas)?;
        Ok((offset, len))
    }

    /// Cuerpo común de CALLDATACOPY/CODECOPY: gas `3·palabras` (base `G_verylow`
    /// ya cobrado por el caller) + expansión, y copia zero-padded a memoria.
    /// Opcode unario: cobra `cost`, saca 1 palabra y empuja el resultado.
    fn unary_op(&mut self, cost: u64, op: impl FnOnce(U256) -> U256) -> Result<Control, Halt> {
        self.gas.consume(cost)?;
        let a = self.stack.pop()?;
        self.stack.push(op(a))?;
        Ok(Control::Advance(1))
    }

    /// Opcode binario. **El orden importa**: `a` es el tope del stack y se
    /// pasa primero (`a OP b`, con `b` debajo) — invertirlo divergiría en todo
    /// lo no conmutativo (SUB, DIV, MOD, los shifts).
    fn binary_op(
        &mut self,
        cost: u64,
        op: impl FnOnce(U256, U256) -> U256,
    ) -> Result<Control, Halt> {
        self.gas.consume(cost)?;
        let a = self.stack.pop()?;
        let b = self.stack.pop()?;
        self.stack.push(op(a, b))?;
        Ok(Control::Advance(1))
    }

    /// Opcode ternario (ADDMOD/MULMOD): `op(a, b, n)` con `n` el más profundo.
    fn ternary_op(
        &mut self,
        cost: u64,
        op: impl FnOnce(U256, U256, U256) -> U256,
    ) -> Result<Control, Halt> {
        self.gas.consume(cost)?;
        let a = self.stack.pop()?;
        let b = self.stack.pop()?;
        let n = self.stack.pop()?;
        self.stack.push(op(a, b, n))?;
        Ok(Control::Advance(1))
    }

    /// `EXP` (0x0A) — gas dinámico: `G_exp + G_expbyte · bytes(exponente)`,
    /// con `bytes` contando solo los bytes NO-CERO de la izquierda (un
    /// exponente 0 cuesta solo la base). EIP-160 fijó `G_expbyte` en 50.
    ///
    /// El gas se cobra ANTES de exponenciar: un exponente enorme tiene que
    /// morir de OOG, no hacernos calcular.
    fn exp_op(&mut self) -> Result<Control, Halt> {
        self.gas.consume(cost::EXP)?;
        let base = self.stack.pop()?;
        let exponent = self.stack.pop()?;
        let exponent_bytes = u64::try_from(exponent.byte_len()).map_err(|_| Halt::OutOfGas)?;
        let dynamic = exponent_bytes
            .checked_mul(cost::EXP_BYTE)
            .ok_or(Halt::OutOfGas)?;
        self.gas.consume(dynamic)?;
        self.stack.push(base.wrapping_pow(exponent))?;
        Ok(Control::Advance(1))
    }

    /// `MCOPY` (0x5E, EIP-5656) — copia memoria→memoria.
    ///
    /// Dos trampas propias, ninguna compartida con los otros `*COPY`:
    /// 1. **Los rangos pueden solaparse** y la semántica es `memmove`. Acá se
    ///    resuelve copiando el origen a un buffer intermedio antes de escribir.
    /// 2. **La expansión cubre los DOS rangos**, no solo el destino: leer más
    ///    allá del final de la memoria la expande igual (y se paga).
    fn mcopy_op(&mut self) -> Result<Control, Halt> {
        self.gas.consume(cost::VERYLOW)?;
        let dest_raw = self.stack.pop()?;
        let src_raw = self.stack.pop()?;
        let len_raw = self.stack.pop()?;

        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        let words = len.div_ceil(32);
        let copy_cost = words.checked_mul(cost::COPY).ok_or(Halt::OutOfGas)?;
        self.gas.consume(copy_cost)?;
        // Largo cero: no toca memoria NI la expande, aunque los offsets sean
        // absurdos (mismo criterio que los otros *COPY).
        if len == 0 {
            return Ok(Control::Advance(1));
        }

        let dest = word_offset(dest_raw)?;
        let src = word_offset(src_raw)?;
        self.memory.expand(src, len, &mut self.gas)?;
        self.memory.expand(dest, len, &mut self.gas)?;

        let source = self.memory.slice(src, len)?.to_vec();
        self.memory.write_padded(dest, &source, 0, len)?;
        Ok(Control::Advance(1))
    }

    fn copy_to_memory(
        &mut self,
        dest_raw: U256,
        src_offset_raw: U256,
        len_raw: U256,
        source: &[u8],
    ) -> Result<(), Halt> {
        let (dest, len) = self.charge_copy(dest_raw, len_raw)?;
        self.write_copy(dest, src_offset_raw, len, source)
    }

    /// La mitad que cobra de un *COPY: palabras copiadas y expansión de memoria.
    /// Devuelve `(destino, largo)`; con largo cero el destino no se valida.
    fn charge_copy(&mut self, dest_raw: U256, len_raw: U256) -> Result<(u64, u64), Halt> {
        let len = u64::try_from(len_raw).map_err(|_| Halt::OutOfGas)?;
        let words = len.div_ceil(32);
        let copy_cost = words.checked_mul(cost::COPY).ok_or(Halt::OutOfGas)?;
        self.gas.consume(copy_cost)?;
        if len == 0 {
            return Ok((0, 0));
        }
        let dest = word_offset(dest_raw)?;
        self.memory.expand(dest, len, &mut self.gas)?;
        Ok((dest, len))
    }

    /// La mitad que copia, sobre memoria ya pagada con [`Self::charge_copy`].
    fn write_copy(
        &mut self,
        dest: u64,
        src_offset_raw: U256,
        len: u64,
        source: &[u8],
    ) -> Result<(), Halt> {
        let src_offset = usize::try_from(src_offset_raw).unwrap_or(usize::MAX);
        self.memory.write_padded(dest, source, src_offset, len)
    }

    /// Semántica de Halt: consume TODO el gas de ejecución. El de estado vuelve
    /// primero a su bolsa (EIP-8037): lo que había desbordado se pierde con el
    /// resto, el reservorio no.
    pub fn halt(&mut self, reason: Halt) -> InterpreterOutcome {
        self.state_gas.roll_back(&mut self.gas);
        self.gas.consume_all();
        InterpreterOutcome::Halt {
            reason,
            gas_used: self.gas.used(),
        }
    }
}

/// Una dirección como palabra de stack: 20 bytes big-endian right-aligned.
fn word_from_address(addr: Address) -> U256 {
    U256::from_be_slice(addr.as_slice())
}

/// Una palabra de stack como dirección (BALANCE/EXTCODE*): los 160 bits bajos
/// (spec: los altos se truncan, no se valida que sean cero).
fn address_from_word(word: U256) -> Address {
    let bytes = word.to_be_bytes::<32>();
    let mut addr_bytes = [0u8; 20];
    // `bytes` tiene 32 elementos: el slice `[12..32]` siempre entra.
    if let Some(low) = bytes.get(12..32) {
        addr_bytes.copy_from_slice(low);
    }
    Address::new(addr_bytes)
}

/// EXTCODEHASH: cuenta vacía (EIP-161) o inexistente ⇒ 0 (footgun clásico:
/// NUNCA `keccak("")`); si no, su `code_hash` (EOA no-vacía ⇒
/// `KECCAK256_EMPTY`, contrato ⇒ el hash real — ambos ya vienen así en
/// `AccountLoad` desde el `Host`).
fn extcodehash_word(account: &AccountLoad) -> U256 {
    if account.is_empty {
        U256::ZERO
    } else {
        word_from_b256(account.code_hash)
    }
}

/// Un hash de 32 bytes como palabra de stack (PREVRANDAO/BLOCKHASH/BLOBHASH).
fn word_from_b256(hash: B256) -> U256 {
    U256::from_be_slice(hash.as_slice())
}

/// BLOCKHASH: fuera de la ventana `[number-256, number-1]` ⇒ 0 SIN consultar
/// al host (protocolo, no fallo de lectura). EIP-2935 no cambia el opcode.
fn block_hash_word(host: &mut dyn Host, number_raw: U256) -> U256 {
    let current = host.env().number;
    let Ok(number) = u64::try_from(number_raw) else {
        return U256::ZERO;
    };
    let in_window = number < current && current.saturating_sub(number) <= BLOCKHASH_WINDOW;
    if !in_window {
        return U256::ZERO;
    }
    word_from_b256(host.block_hash(number))
}

/// BLOBHASH: `tx.blob_hashes[index]` o 0 si el índice no entra en `usize` o
/// está fuera de rango (incl. tx no-blob ⇒ lista vacía).
fn blob_hash_word(host: &mut dyn Host, index_raw: U256) -> U256 {
    let Ok(index) = usize::try_from(index_raw) else {
        return U256::ZERO;
    };
    host.tx()
        .blob_hashes
        .get(index)
        .map_or(U256::ZERO, |hash| word_from_b256(*hash))
}

/// Una longitud (`usize`) como palabra de stack. Un valor que no entra en u64
/// se satura (en la práctica inalcanzable: la memoria/código están acotados por
/// gas mucho antes).
fn len_as_word(len: usize) -> U256 {
    U256::from(u64::try_from(len).unwrap_or(u64::MAX))
}

/// Offset de memoria desde el stack. Un offset que no entra en u64 es
/// impagable (el costo de expansión desborda) ⇒ OOG.
fn word_offset(raw: U256) -> Result<u64, Halt> {
    u64::try_from(raw).map_err(|_| Halt::OutOfGas)
}

/// La palabra booleana de la EVM: 1 o 0. No hay tipo bool en el stack.
fn bool_word(value: bool) -> U256 {
    if value { U256::from(1u64) } else { U256::ZERO }
}

/// Desplazamiento de SHL/SHR/SAR como `usize`. `None` = no entra, o sea que
/// es astronómicamente mayor que 256 ⇒ el caller aplica la saturación que
/// corresponda a SU opcode (0 para los lógicos; 0 o −1 para SAR).
fn shift_amount(raw: U256) -> Option<usize> {
    usize::try_from(raw).ok()
}

/// Refund de SSTORE (EIP-3529), literal a la spec (números calculados a mano
/// en los tests, no derivados de este código).
fn sstore_refund(
    host: &mut dyn Host,
    slot: SStoreResult,
    clears: i64,
    set_undo: i64,
    reset_undo: i64,
) {
    let SStoreResult {
        original,
        current,
        new,
    } = slot;
    if current == original {
        // Primer cambio del slot en esta tx: se libera un `original != 0`.
        if current != new && !original.is_zero() && new.is_zero() {
            host.refund(clears);
        }
        return;
    }
    // Slot "dirty": ya se tocó antes en esta misma tx.
    if !original.is_zero() {
        if current.is_zero() {
            host.refund(-clears);
        }
        if new.is_zero() {
            host.refund(clears);
        }
    }
    if new == original {
        if original.is_zero() {
            host.refund(set_undo);
        } else {
            host.refund(reset_undo);
        }
    }
}

/// Valida un destino de salto: debe entrar en usize Y ser un `JUMPDEST` en
/// posición de opcode. Todo lo demás es `Halt::InvalidJump` (fail-closed).
fn validate_jump(bytecode: &Bytecode, dest_raw: U256) -> Result<usize, Halt> {
    let dest = usize::try_from(dest_raw).map_err(|_| Halt::InvalidJump)?;
    if !bytecode.is_valid_jumpdest(dest) {
        return Err(Halt::InvalidJump);
    }
    Ok(dest)
}

/// Fork de activación de cada opcode posterior a Paris. `None` = existe desde
/// antes del scope de este motor.
///
/// Es **la única** tabla de activación de opcodes: el dispatch la consulta y
/// nadie más decide. Agregar un opcode nuevo sin su fork es un olvido visible
/// acá, no un gating disperso por el `match`.
const fn activation_fork(opcode: u8) -> Option<Spec> {
    match opcode {
        // EIP-3855.
        opcode::PUSH0 => Some(Spec::Shanghai),
        // EIP-1153 (transient storage), EIP-5656 (MCOPY), EIP-4844
        // (BLOBHASH) y EIP-7516 (BLOBBASEFEE): los cuatro entran en Cancun.
        opcode::TLOAD | opcode::TSTORE | opcode::MCOPY | opcode::BLOBHASH | opcode::BLOBBASEFEE => {
            Some(Spec::Cancun)
        }
        // EIP-7939.
        opcode::CLZ => Some(Spec::Osaka),
        // EIP-7843 (SLOTNUM) y EIP-8024 (DUPN, SWAPN, EXCHANGE).
        opcode::SLOTNUM | opcode::DUPN | opcode::SWAPN | opcode::EXCHANGE => Some(Spec::Amsterdam),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn interpreter_at_start(code: &[u8]) -> Interpreter {
        // Fork target del motor: estos tests son de decodificación de
        // inmediatos, no de gating.
        Interpreter::for_code(Bytes::copy_from_slice(code), 0, Spec::Prague)
    }

    #[test]
    fn push_immediates_read_full_width() {
        // PUSH2 0x12 0x34 → 0x1234.
        let interpreter = interpreter_at_start(&[0x61, 0x12, 0x34]);
        assert_eq!(interpreter.read_push_immediates(2), U256::from(0x1234u64));
    }

    #[test]
    fn truncated_push_immediates_zero_pad_low_bytes() {
        // PUSH2 con un solo byte disponible: el byte leído es el ALTO del par
        // (spec: los bytes faltantes tras el fin del código son cero).
        let interpreter = interpreter_at_start(&[0x61, 0x12]);
        assert_eq!(interpreter.read_push_immediates(2), U256::from(0x1200u64));
    }

    #[test]
    fn push_with_no_immediates_available_reads_zero() {
        // PUSH32 como último byte del código: valor = 0.
        let interpreter = interpreter_at_start(&[0x7F]);
        assert_eq!(interpreter.read_push_immediates(32), U256::ZERO);
    }
}
