//! Los buffers de un frame —pila y memoria— como algo que sobrevive al frame.
//!
//! El protocolo cobra lo que un frame usa, no lo que reserva: abrir uno sobre
//! una dirección caliente cuesta 100 de gas y su pila puede crecer hasta 1 024
//! palabras. Sobre un allocator que no libera, reservarla de nuevo en cada call
//! agota la memoria mucho antes que el gas.

use core::mem::size_of;

use repo_b_common::primitives::U256;

use crate::memory::Memory;
use crate::stack::Stack;

/// La pila y la memoria que dejó un frame terminado, para el que sigue.
///
/// Opaco a propósito: lo que quedó escrito adentro es de otro frame. La única
/// salida es `Interpreter::with_buffers`, que los vacía.
#[derive(Debug, Default)]
pub struct FrameBuffers {
    stack: Stack,
    memory: Memory,
}

impl FrameBuffers {
    pub(crate) fn new(stack: Stack, memory: Memory) -> Self {
        Self { stack, memory }
    }

    /// Vacíos y con su capacidad. No recorre nada: la memoria se pone en cero
    /// recién al expandirla, que es lo que el gas paga.
    pub(crate) fn into_empty(mut self) -> (Stack, Memory) {
        self.stack.clear();
        self.memory.clear();
        (self.stack, self.memory)
    }

    /// Lo que tienen reservado, en bytes.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.stack
            .capacity()
            .saturating_mul(size_of::<U256>())
            .saturating_add(self.memory.capacity())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gas::Gas;

    #[test]
    fn emptied_buffers_keep_their_room_and_none_of_their_content() {
        let mut stack = Stack::new();
        let mut memory = Memory::new();
        let mut gas = Gas::new(1_000);
        for _ in 0..100 {
            assert_eq!(stack.push(U256::MAX), Ok(()));
        }
        assert_eq!(memory.expand(0, 320, &mut gas), Ok(()));
        for offset in (0..320).step_by(32) {
            assert_eq!(memory.store_word(offset, U256::MAX), Ok(()));
        }
        let used = FrameBuffers::new(stack, memory);
        let reserved = used.reserved_bytes();
        assert!(reserved >= 100 * 32 + 320);

        let (stack, mut memory) = used.into_empty();

        assert!(stack.is_empty() && memory.is_empty());
        // Expandir de nuevo cuesta lo mismo y se lee en cero.
        let mut gas = Gas::new(1_000);
        assert_eq!(memory.expand(0, 320, &mut gas), Ok(()));
        assert_eq!(gas.used(), 30);
        assert_eq!(memory.slice(0, 320), Ok(&[0u8; 320][..]));
        assert_eq!(FrameBuffers::new(stack, memory).reserved_bytes(), reserved);
    }
}
