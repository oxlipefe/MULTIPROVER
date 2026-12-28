//! Análisis de saltos compartido entre frames: cada código se recorre una vez
//! por bloque, no una vez por llamada.
//!
//! Abrir un frame sobre una dirección caliente cuesta 100 de gas sea cual sea el
//! tamaño del contrato. Si el análisis se rehace en cada frame, una tx elige
//! cuánta memoria y cuánto cómputo gasta el prover por esos 100.
//!
//! **El hash es un índice, no una prueba.** Un destino de salto equivocado es
//! una divergencia de consenso, y este módulo no sabe si el `State` verificó el
//! hash de lo que sirve. Por eso el código se sigue pidiendo al `State` en cada
//! llamada, y un análisis guardado se usa solo si se hizo sobre esos mismos
//! bytes. Lo que se ahorra es el análisis, nunca la lectura.
//!
//! **Lo acota el gas.** Dentro de una tx, un código nuevo entra pagando un
//! acceso frío (EIP-2929), y no se descarta nada: descartar a mitad de camino
//! dejaría que un ciclo de llamadas calientes rehiciera el análisis cada vez.
//! Entre txs los accesos vuelven a ser fríos, así que ahí sí se puede tirar lo
//! guardado, y se tira si pasó de [`MAX_RETAINED_BYTES`].

use alloc::collections::BTreeMap;

use repo_b_common::primitives::{B256, Bytes, KECCAK256_EMPTY, keccak256};
use repo_b_interpreter::Bytecode;

/// Lo que se conserva como mucho de una tx a la siguiente. Holgado para un
/// bloque real y acotado para uno hostil: sobre un `State` que lee de disco, el
/// código guardado acá no lo está reteniendo nadie más.
const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;

/// Lo que pesa una entrada además del código: clave, punteros y su parte del
/// nodo del árbol. Sin esto, muchos códigos diminutos no contarían.
const ENTRY_OVERHEAD_BYTES: usize = 256;

/// Los códigos ya analizados, por hash. `BTreeMap`: orden determinista.
#[derive(Debug, Clone, Default)]
pub(crate) struct CodeCache {
    analyzed: BTreeMap<B256, Bytecode>,
    retained_bytes: usize,
    /// Cuántas veces se recorrió un código: lo que los tests cuentan.
    #[cfg(test)]
    pub(crate) analyses: usize,
}

impl CodeCache {
    /// El análisis de `code`, que el `State` sirvió bajo `code_hash`.
    pub(crate) fn analyzed(&mut self, code_hash: B256, code: Bytes) -> Bytecode {
        if code.is_empty() {
            // Nada que analizar. También es lo que se lee cuando el `State`
            // falla, y eso no puede quedar guardado bajo un hash ajeno.
            return Bytecode::default();
        }
        if let Some(known) = self.analyzed.get_mut(&code_hash) {
            if is_same_buffer(known.bytes(), &code) {
                return known.clone();
            }
            if let Some(rebased) = known.rebased(&code) {
                // Mismos bytes en otro buffer: quedarse con el nuevo hace que la
                // próxima comparación sea de punteros.
                *known = rebased;
                return known.clone();
            }
        }
        #[cfg(test)]
        {
            self.analyses = self.analyses.saturating_add(1);
        }
        let bytecode = Bytecode::analyze(code);
        self.retained_bytes = self.retained_bytes.saturating_add(weight(&bytecode));
        if let Some(replaced) = self.analyzed.insert(code_hash, bytecode.clone()) {
            self.retained_bytes = self.retained_bytes.saturating_sub(weight(&replaced));
        }
        bytecode
    }

    /// Cierra una tx: si lo guardado pasó del tope, se tira todo.
    pub(crate) fn trim(&mut self) {
        if self.retained_bytes > MAX_RETAINED_BYTES {
            *self = Self::default();
        }
    }
}

/// El código que una cuenta estrenó dentro de la tx, con lo que se deriva de él.
/// El hash se calcula la primera vez que alguien lo pide y queda guardado: cada
/// call a la cuenta lo mira, y hashear cuesta por byte lo que la call no cobra.
#[derive(Debug, Clone)]
pub(crate) struct DepositedCode {
    bytecode: Bytecode,
    hash: Option<B256>,
}

impl DepositedCode {
    pub(crate) fn new(code: Bytes) -> Self {
        Self {
            bytecode: Bytecode::analyze(code),
            hash: None,
        }
    }

    pub(crate) fn bytecode(&self) -> &Bytecode {
        &self.bytecode
    }

    pub(crate) fn hash(&mut self) -> B256 {
        if self.bytecode.is_empty() {
            return KECCAK256_EMPTY;
        }
        *self
            .hash
            .get_or_insert_with(|| keccak256(self.bytecode.code()))
    }
}

/// ¿Los dos son el mismo buffer? Alcanza para saber que tienen los mismos bytes:
/// son inmutables, y los dos están vivos, así que la dirección no se reusó.
fn is_same_buffer(a: &Bytes, b: &Bytes) -> bool {
    a.as_ptr() == b.as_ptr() && a.len() == b.len()
}

/// Lo que retiene una entrada: el código, su bitmap (un bit por byte) y el nodo.
fn weight(bytecode: &Bytecode) -> usize {
    let len = bytecode.len();
    len.saturating_add(len / 8)
        .saturating_add(ENTRY_OVERHEAD_BYTES)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use repo_b_interpreter::opcode;

    use super::*;

    const HASH: B256 = B256::new([0x11; 32]);
    const OTHER_HASH: B256 = B256::new([0x22; 32]);

    /// En `pc = 1` hay un destino de salto.
    const WITH_JUMPDEST: [u8; 3] = [opcode::STOP, opcode::JUMPDEST, opcode::STOP];
    /// Mismo largo y mismo `0x5B` en `pc = 1`, pero acá es el inmediato de un PUSH1.
    const WITHOUT_JUMPDEST: [u8; 3] = [opcode::PUSH1, opcode::JUMPDEST, opcode::STOP];

    fn bytes(code: &[u8]) -> Bytes {
        Bytes::copy_from_slice(code)
    }

    #[test]
    fn a_known_code_is_not_analyzed_again() {
        let mut cache = CodeCache::default();
        let code = bytes(&WITH_JUMPDEST);
        let first = cache.analyzed(HASH, code.clone());
        for _ in 0..10 {
            assert_eq!(cache.analyzed(HASH, code.clone()), first);
        }
        assert_eq!(cache.analyses, 1);
        assert!(first.is_valid_jumpdest(1));
    }

    /// La propiedad de consenso: aunque el `State` sirva dos códigos distintos
    /// bajo el mismo hash, cada uno salta con SUS destinos.
    #[test]
    fn the_jumpdests_are_always_those_of_the_served_code() {
        let mut cache = CodeCache::default();
        for _ in 0..2 {
            let with = cache.analyzed(HASH, bytes(&WITH_JUMPDEST));
            assert_eq!(with, Bytecode::analyze(bytes(&WITH_JUMPDEST)));
            let without = cache.analyzed(HASH, bytes(&WITHOUT_JUMPDEST));
            assert_eq!(without, Bytecode::analyze(bytes(&WITHOUT_JUMPDEST)));
        }
        assert_eq!(cache.analyses, 4);
        // Reemplazar una entrada no suma: queda una sola.
        assert_eq!(cache.retained_bytes, 3 + ENTRY_OVERHEAD_BYTES);
    }

    /// Un prefijo del código guardado empieza en la misma dirección de memoria:
    /// el largo también cuenta.
    #[test]
    fn a_prefix_of_the_same_buffer_is_another_code() {
        let mut cache = CodeCache::default();
        let code = bytes(&WITH_JUMPDEST);
        cache.analyzed(HASH, code.clone());
        let prefix = cache.analyzed(HASH, code.slice(0..1));
        assert_eq!(prefix.len(), 1);
        assert!(!prefix.is_valid_jumpdest(1));
    }

    #[test]
    fn the_same_bytes_in_another_buffer_reuse_the_analysis() {
        let mut cache = CodeCache::default();
        cache.analyzed(HASH, bytes(&WITH_JUMPDEST));
        let copy = bytes(&WITH_JUMPDEST);
        let reused = cache.analyzed(HASH, copy.clone());
        assert_eq!(cache.analyses, 1);
        assert!(reused.is_valid_jumpdest(1));
        // Se queda con el buffer nuevo, que es el que el `State` sirve ahora.
        let stored = cache.analyzed.get(&HASH).map(Bytecode::bytes);
        assert!(stored.is_some_and(|stored| is_same_buffer(stored, &copy)));
    }

    /// Una lectura fallida se contesta con código vacío: no puede pisar ni
    /// ocupar la entrada de un hash.
    #[test]
    fn empty_code_is_never_stored() {
        let mut cache = CodeCache::default();
        assert!(cache.analyzed(HASH, Bytes::new()).is_empty());
        assert!(cache.analyzed.is_empty());
        cache.analyzed(HASH, bytes(&WITH_JUMPDEST));
        assert!(cache.analyzed(HASH, Bytes::new()).is_empty());
        assert_eq!(cache.analyses, 1);
        assert_eq!(cache.analyzed.len(), 1);
    }

    #[test]
    fn between_txs_the_cache_is_dropped_only_above_its_limit() {
        let mut cache = CodeCache::default();
        let code: Vec<u8> = vec![opcode::STOP; MAX_RETAINED_BYTES / 2];
        cache.analyzed(HASH, bytes(&code));
        cache.trim();
        assert_eq!(cache.analyzed.len(), 1);
        cache.analyzed(OTHER_HASH, bytes(&code));
        assert_eq!(cache.analyzed.len(), 2, "dentro de la tx no se descarta");
        cache.trim();
        assert!(cache.analyzed.is_empty());
        assert_eq!(cache.retained_bytes, 0);
    }

    #[test]
    fn the_hash_of_a_deposited_code_is_kept() {
        let mut deposited = DepositedCode::new(bytes(&WITH_JUMPDEST));
        assert_eq!(deposited.hash, None);
        assert_eq!(deposited.hash(), keccak256(WITH_JUMPDEST));
        assert_eq!(deposited.hash, Some(keccak256(WITH_JUMPDEST)));
        assert_eq!(deposited.hash(), keccak256(WITH_JUMPDEST));
        assert_eq!(DepositedCode::new(Bytes::new()).hash(), KECCAK256_EMPTY);
    }

    /// Muchos códigos de un byte también llegan al tope.
    #[test]
    fn tiny_codes_count_towards_the_limit() {
        let mut cache = CodeCache::default();
        cache.analyzed(HASH, bytes(&[opcode::STOP]));
        assert!(cache.retained_bytes > ENTRY_OVERHEAD_BYTES);
    }
}
