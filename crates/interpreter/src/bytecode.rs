//! Bytecode analizado: bitmap de destinos de salto válidos, en una sola
//! pasada. Un `0x5B` dentro de los inmediatos de un PUSH **no** es un
//! `JUMPDEST` válido (regla de consenso). Determinista: un bit por byte de
//! código, sin `HashMap`.

use alloc::vec;

use repo_b_common::primitives::Bytes;

use crate::opcode;

/// Bytes de código que cubre cada byte del bitmap.
const PCS_PER_BYTE: usize = 8;

/// Un código **junto con** su análisis. Los dos campos son privados y salen de
/// la misma llamada a [`Self::analyze`]: no hay forma de validar un salto con
/// los destinos de otro código.
///
/// Clonarlo comparte los dos buffers, no los copia. De eso depende que abrir un
/// frame no cueste memoria proporcional al tamaño del contrato.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bytecode {
    code: Bytes,
    /// Bit `pc % 8` del byte `pc / 8`: ¿`pc` es un `JUMPDEST` válido?
    jumpdests: Bytes,
}

impl Bytecode {
    /// Analiza `code` marcando los `JUMPDEST` que están en posición de opcode
    /// (saltando los inmediatos de cada PUSH). El bytecode es input hostil:
    /// no se asume bien formado; un PUSH truncado al final simplemente agota
    /// el cursor.
    pub fn analyze(code: Bytes) -> Self {
        let mut jumpdests = vec![0u8; code.len().div_ceil(PCS_PER_BYTE)];
        let mut pc = 0usize;
        while let Some(&op) = code.get(pc) {
            if op == opcode::JUMPDEST
                && let Some(slot) = jumpdests.get_mut(pc / PCS_PER_BYTE)
            {
                *slot |= bit(pc);
            }
            pc = pc
                .saturating_add(1)
                .saturating_add(opcode::push_immediate_len(op));
        }
        Self {
            code,
            jumpdests: Bytes::from(jumpdests),
        }
    }

    pub fn code(&self) -> &[u8] {
        &self.code
    }

    /// El código como buffer compartido, para clonarlo sin copiar.
    pub fn bytes(&self) -> &Bytes {
        &self.code
    }

    /// Este análisis sobre otro buffer con **los mismos bytes**. `None` si
    /// difieren en algo: el análisis de un código no dice nada de otro.
    pub fn rebased(&self, code: &Bytes) -> Option<Self> {
        (self.code == *code).then(|| Self {
            code: code.clone(),
            jumpdests: self.jumpdests.clone(),
        })
    }

    pub fn len(&self) -> usize {
        self.code.len()
    }

    pub fn is_empty(&self) -> bool {
        self.code.is_empty()
    }

    /// ¿`pc` es un destino de salto válido? Fuera de rango = inválido
    /// (fail-closed): los bits que sobran del último byte nunca se marcan.
    pub fn is_valid_jumpdest(&self, pc: usize) -> bool {
        self.jumpdests
            .get(pc / PCS_PER_BYTE)
            .is_some_and(|slot| slot & bit(pc) != 0)
    }
}

/// La máscara de `pc` dentro de su byte del bitmap. El corrimiento es menor que
/// 8 por el módulo.
const fn bit(pc: usize) -> u8 {
    1 << (pc % PCS_PER_BYTE)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn bytecode(bytes: &[u8]) -> Bytecode {
        Bytecode::analyze(Bytes::copy_from_slice(bytes))
    }

    #[test]
    fn jumpdest_in_opcode_position_is_valid() {
        let code = bytecode(&[opcode::JUMPDEST, opcode::STOP]);
        assert!(code.is_valid_jumpdest(0));
        assert!(!code.is_valid_jumpdest(1));
    }

    #[test]
    fn jumpdest_inside_push_immediates_is_invalid() {
        // PUSH1 0x5B: el 0x5B en pc=1 es dato, no opcode.
        let code = bytecode(&[opcode::PUSH1, opcode::JUMPDEST, opcode::STOP]);
        assert!(!code.is_valid_jumpdest(1));
    }

    #[test]
    fn jumpdest_after_push32_immediates_is_valid() {
        let mut raw = vec![0x7F]; // PUSH32
        raw.extend([opcode::JUMPDEST; 32]); // 32 inmediatos-señuelo
        raw.push(opcode::JUMPDEST); // pc=33: opcode real
        let code = bytecode(&raw);
        for pc in 1..=32 {
            assert!(!code.is_valid_jumpdest(pc), "pc={pc} es inmediato");
        }
        assert!(code.is_valid_jumpdest(33));
    }

    #[test]
    fn truncated_push_at_end_does_not_panic_or_mark() {
        // PUSH32 con un solo byte de inmediato: cursor agotado, sin panic.
        let code = bytecode(&[0x7F, opcode::JUMPDEST]);
        assert!(!code.is_valid_jumpdest(1));
    }

    #[test]
    fn out_of_range_pc_is_never_valid() {
        let code = bytecode(&[opcode::JUMPDEST]);
        assert!(!code.is_valid_jumpdest(1));
        assert!(!code.is_valid_jumpdest(usize::MAX));
        let empty = bytecode(&[]);
        assert!(!empty.is_valid_jumpdest(0));
    }

    /// El análisis de referencia: un `bool` por byte de código. Más caro en
    /// memoria y trivial de leer, que es lo que se le pide a un oráculo.
    fn reference_jumpdests(code: &[u8]) -> Vec<bool> {
        let mut jumpdests = vec![false; code.len()];
        let mut pc = 0usize;
        while pc < code.len() {
            let op = code[pc];
            jumpdests[pc] = op == opcode::JUMPDEST;
            let immediates = match op {
                0x60..=0x7F => usize::from(op - 0x5F),
                _ => 0,
            };
            pc += 1 + immediates;
        }
        jumpdests
    }

    #[track_caller]
    fn assert_matches_reference(code: &[u8]) {
        let analyzed = bytecode(code);
        let reference = reference_jumpdests(code);
        // Más allá del final también: ahí están los bits de relleno del bitmap.
        for pc in 0..code.len() + 2 * PCS_PER_BYTE {
            assert_eq!(
                analyzed.is_valid_jumpdest(pc),
                reference.get(pc).copied().unwrap_or(false),
                "pc={pc} de {code:02x?}"
            );
        }
    }

    /// Todos los códigos de hasta 5 opcodes sobre el alfabeto que decide el
    /// análisis: JUMPDEST, los bordes del rango de PUSH y los opcodes vecinos.
    #[test]
    fn the_bitmap_matches_the_reference_on_every_short_program() {
        const ALPHABET: [u8; 9] = [0x00, 0x5A, 0x5B, 0x5F, 0x60, 0x61, 0x62, 0x7F, 0x80];
        for len in 0..=5u32 {
            for mut n in 0..ALPHABET.len().pow(len) {
                let mut code = Vec::new();
                for _ in 0..len {
                    code.push(ALPHABET[n % ALPHABET.len()]);
                    n /= ALPHABET.len();
                }
                assert_matches_reference(&code);
            }
        }
    }

    /// Códigos pseudoaleatorios (generador fijo: el test es reproducible), con
    /// JUMPDEST y PUSH sobrerrepresentados y largos que no son múltiplo de 8.
    #[test]
    fn the_bitmap_matches_the_reference_on_pseudorandom_programs() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed.to_le_bytes()
        };
        for len in 0..2_000usize {
            let code: Vec<u8> = (0..len)
                .map(|_| match next() {
                    [0..=95, ..] => opcode::JUMPDEST,
                    [96..=127, b, ..] => 0x60 + (b & 0x1F),
                    [_, b, ..] => b,
                })
                .collect();
            assert_matches_reference(&code);
        }
    }

    /// Los 256 opcodes, cada uno seguido de 40 JUMPDEST: fija cuántos bytes se
    /// come cada uno.
    #[test]
    fn the_bitmap_matches_the_reference_after_every_opcode() {
        for op in 0..=u8::MAX {
            let mut code = vec![op];
            code.extend([opcode::JUMPDEST; 40]);
            assert_matches_reference(&code);
        }
    }

    /// Un frame más sobre el mismo contrato no reserva ni el código ni el
    /// bitmap de nuevo.
    #[test]
    fn cloning_shares_the_analysis() {
        let original = bytecode(&[opcode::JUMPDEST; 100]);
        let clone = original.clone();
        assert_eq!(clone.code.as_ptr(), original.code.as_ptr());
        assert_eq!(clone.jumpdests.as_ptr(), original.jumpdests.as_ptr());
        assert_eq!(original.jumpdests.len(), 13);
    }
}
