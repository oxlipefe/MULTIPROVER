//! Lo que las txs de un bloque reusan entre sí. Nada de esto cambia un
//! resultado: es trabajo y memoria que no se vuelven a pagar.

use alloc::vec::Vec;

use repo_b_interpreter::buffers::FrameBuffers;

use crate::code_cache::CodeCache;

/// Lo que los buffers libres retienen como mucho de una tx a la siguiente.
///
/// Hay a lo sumo uno por nivel de profundidad, y cada uno crece solo hasta lo
/// que un frame de ese nivel pagó. Con txs de 2^24 de gas no se llega: doce que
/// expanden la memoria cada una en niveles distintos, para que nada se reuse,
/// retienen 62 MB. Sí podría una tx sin tope de gas.
///
/// Soltarlos solo ayuda donde liberar devuelve la memoria. En un guest cuyo
/// allocator nunca libera es peor que retener: lo soltado no vuelve, y la tx
/// siguiente reserva otra vez lo mismo. Ahí esto no acota nada; lo que acota es el
/// gas.
const MAX_RETAINED_BYTES: usize = 256 * 1024 * 1024;

/// Las pilas y memorias de los frames que ya terminaron.
///
/// El último en volver es el primero en salir: los frames se anidan, así que
/// cada nivel de profundidad recibe siempre los suyos, y hay tantos como la
/// mayor profundidad alcanzada, no como calls.
#[derive(Debug, Default)]
pub(crate) struct BufferPool {
    free: Vec<FrameBuffers>,
    retained_bytes: usize,
    /// Cuántas veces no había ninguno libre: lo que los tests cuentan.
    #[cfg(test)]
    pub(crate) misses: usize,
}

impl BufferPool {
    pub(crate) fn take(&mut self) -> FrameBuffers {
        let Some(buffers) = self.free.pop() else {
            #[cfg(test)]
            {
                self.misses = self.misses.saturating_add(1);
            }
            return FrameBuffers::default();
        };
        self.retained_bytes = self.retained_bytes.saturating_sub(buffers.reserved_bytes());
        buffers
    }

    pub(crate) fn put(&mut self, buffers: FrameBuffers) {
        self.retained_bytes = self.retained_bytes.saturating_add(buffers.reserved_bytes());
        self.free.push(buffers);
    }

    /// Cuántos hay libres ahora.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.free.len()
    }

    fn trim(&mut self) {
        if self.retained_bytes > MAX_RETAINED_BYTES {
            *self = Self::default();
        }
    }
}

/// Una copia arranca vacía: los buffers no llevan información.
impl Clone for BufferPool {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Vive con el bloque; cada tx y cada system call lo toma prestado.
#[derive(Debug, Clone, Default)]
pub(crate) struct Scratch {
    pub(crate) code: CodeCache,
    pub(crate) buffers: BufferPool,
}

impl Scratch {
    /// Cierra una tx: suelta lo que haya pasado de su tope.
    pub(crate) fn trim(&mut self) {
        self.code.trim();
        self.buffers.trim();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use repo_b_common::primitives::{Address, B256, Bytes, U256};
    use repo_b_interpreter::interpreter::Interpreter;
    use repo_b_interpreter::{StateGas, gas::Gas};

    use crate::error::StateError;
    use crate::journal::Journal;
    use crate::state::State;
    use crate::types::{AccountInfo, CodeMetadata, Spec};

    /// Los buffers de un frame que expandió la memoria hasta `end` (en KiB).
    fn used(kib: u16, state: &dyn State) -> FrameBuffers {
        let end = u32::from(kib) * 1024;
        let [_, a, b, c] = end.to_be_bytes();
        let code = alloc::vec![0x5F, 0x62, a, b, c, 0x52, 0x00];
        let mut interpreter = Interpreter::for_code(Bytes::from(code), u64::MAX, Spec::Prague);
        interpreter.set_meter(Gas::new(u64::MAX), StateGas::default());
        let _ = interpreter.run(&mut Journal::new(state, Spec::Prague));
        interpreter.into_buffers()
    }

    #[derive(Debug, Clone)]
    struct Nothing;

    impl State for Nothing {
        fn account(&self, _: Address) -> Result<Option<AccountInfo>, StateError> {
            Ok(None)
        }
        fn storage(&self, _: Address, _: U256) -> Result<U256, StateError> {
            Ok(U256::ZERO)
        }
        fn code(&self, _: B256) -> Result<Bytes, StateError> {
            Ok(Bytes::new())
        }
        fn code_metadata(&self, _: B256) -> Result<CodeMetadata, StateError> {
            Ok(CodeMetadata::Regular)
        }
        fn block_hash(&self, _: u64) -> Result<B256, StateError> {
            Ok(B256::ZERO)
        }
    }

    #[test]
    fn the_last_buffers_in_are_the_first_out_and_the_count_follows() {
        let mut pool = BufferPool::default();
        let (small, big) = (used(1, &Nothing), used(64, &Nothing));
        let (small_bytes, big_bytes) = (small.reserved_bytes(), big.reserved_bytes());
        assert!(big_bytes > small_bytes);
        pool.put(small);
        pool.put(big);
        assert_eq!(pool.retained_bytes, small_bytes + big_bytes);
        assert_eq!(pool.take().reserved_bytes(), big_bytes);
        assert_eq!(pool.retained_bytes, small_bytes);
        assert_eq!(pool.take().reserved_bytes(), small_bytes);
        assert_eq!((pool.retained_bytes, pool.misses), (0, 0));
        assert_eq!(pool.take().reserved_bytes(), 0);
        assert_eq!(pool.misses, 1);
    }

    #[test]
    fn trim_drops_the_buffers_only_past_the_limit() {
        let mut pool = BufferPool::default();
        pool.put(used(64, &Nothing));
        pool.trim();
        assert_eq!(pool.len(), 1);
        pool.retained_bytes = MAX_RETAINED_BYTES;
        pool.trim();
        assert_eq!(pool.len(), 1);
        pool.retained_bytes = MAX_RETAINED_BYTES + 1;
        pool.trim();
        assert_eq!((pool.len(), pool.retained_bytes), (0, 0));
    }
}
