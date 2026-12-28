//! El único punto por el que un nodo del witness pasa de bytes a trie, para leer y
//! para recomputar el root.
//!
//! **Un hash correcto no alcanza.** Que los bytes hasheen a lo que el padre declara
//! prueba que son ésos, no que sean un nodo de un trie bien formado: un estado
//! armado a mano puede enlazar cualquier cosa. Acá se rechaza lo que ningún trie de
//! claves de 32 bytes contiene, con lo que se ve en el propio nodo y su profundidad.
//!
//! **También es lo que impide abortar.** `alloy-trie` y `nybbles` afirman que un
//! camino entra en 64 nibbles, así que uno más largo se corta antes de llamarlos. Y
//! como todo nodo que sale de acá respeta lo que le queda a la clave, juntar el
//! camino de dos nodos encadenados tampoco puede pasarse.

use alloc::format;

use alloy_rlp::{Decodable, EMPTY_LIST_CODE, Header};
use alloy_trie::nodes::{RlpNode, TrieNode};
use repo_b_evm::error::StateError;

/// Nibbles de una clave: todas son un hash de 32 bytes.
const KEY_NIBBLES: usize = 64;

/// Un nodo más corto que un hash viaja embebido en su padre.
const HASH_BYTES: usize = 32;

/// La cabecera RLP de un camino de 33 bytes: el de los marcadores y 32 de nibbles.
const PATH_OF_33_BYTES: u8 = 0x80 + 33;
/// La última cabecera RLP de una cadena de bytes.
const LAST_STRING_HEADER: u8 = 0xbf;
/// En el primer byte de un camino: la cantidad de nibbles es impar, y el primero
/// viaja en ese mismo byte.
const ODD_PATH_FLAG: u8 = 0x10;

/// Cómo llegó el padre hasta el nodo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reached {
    ByHash,
    Embedded,
}

/// Decodifica el nodo que está `depth` nibbles debajo de la raíz.
///
/// # Errors
/// Los bytes no son un nodo, o ese nodo no puede estar ahí.
pub(crate) fn decode(raw: &[u8], depth: usize, reached: Reached) -> Result<TrieNode, StateError> {
    // La raíz es la única que se referencia por hash mida lo que mida.
    if reached == Reached::ByHash && depth > 0 && raw.len() < HASH_BYTES {
        return malformed("un nodo que entra en su padre está referenciado por hash");
    }
    if !path_fits_a_key(raw) {
        return malformed("el camino de un nodo mide más que una clave");
    }
    let mut rest = raw;
    let node = TrieNode::decode(&mut rest)
        .map_err(|e| StateError::Database(format!("nodo de trie ilegible: {e}")))?;
    if !rest.is_empty() {
        return malformed("sobran bytes detrás de un nodo");
    }
    // Lo que falta de la clave a esta altura.
    let Some(left) = KEY_NIBBLES.checked_sub(depth) else {
        return malformed("un nodo más abajo que el largo de una clave");
    };
    match defect(&node, depth, left) {
        Some(what) => malformed(what),
        None => Ok(node),
    }
}

/// Lo que un nodo no puede ser a esa altura, con `left` nibbles de clave por delante.
fn defect(node: &TrieNode, depth: usize, left: usize) -> Option<&'static str> {
    match node {
        TrieNode::EmptyRoot => (depth > 0).then_some("un hijo vacío que ocupa lugar"),
        TrieNode::Leaf(leaf) => {
            (leaf.key.len() != left).then_some("una hoja que no termina donde termina la clave")
        }
        TrieNode::Extension(ext) => {
            if ext.key.is_empty() || ext.key.len() >= left {
                Some("una extensión vacía, o que no deja lugar para su hijo")
            } else if !is_child_reference(&ext.child) {
                Some("el hijo de una extensión no es una referencia")
            } else {
                None
            }
        }
        TrieNode::Branch(branch) => {
            if left == 0 {
                Some("un branch donde termina la clave")
            } else if branch.stack.len() < 2 {
                Some("un branch con menos de dos hijos")
            } else if !branch.stack.iter().all(is_child_reference) {
                Some("el hijo de un branch no es una referencia")
            } else {
                None
            }
        }
    }
}

/// El nodo del que cuelga una extensión tiene que ser un branch: con cualquier otro,
/// los dos caminos serían uno solo.
///
/// # Errors
/// No lo es.
pub(crate) fn require_branch(node: &TrieNode) -> Result<(), StateError> {
    if matches!(node, TrieNode::Branch(_)) {
        Ok(())
    } else {
        malformed("el hijo de una extensión no es un branch")
    }
}

/// ¿Es un hash, o una lista más corta que un hash?
fn is_child_reference(child: &RlpNode) -> bool {
    child.is_hash()
        || (child.len() < HASH_BYTES && child.first().is_some_and(|b| *b >= EMPTY_LIST_CODE))
}

/// ¿El camino de una hoja o una extensión entra en 64 nibbles? Mira solo la cabecera
/// de su primer campo. En un branch ese campo es una referencia a un hijo, que nunca
/// llega a los 33 bytes, así que también pasa.
fn path_fits_a_key(raw: &[u8]) -> bool {
    let mut payload = raw;
    // Lo que no es una lista lo rechaza el decoder, sin mirar ningún camino.
    if !Header::decode(&mut payload).is_ok_and(|header| header.list) {
        return true;
    }
    match payload {
        [PATH_OF_33_BYTES, first, ..] => first & ODD_PATH_FLAG == 0,
        [header, ..] => !(PATH_OF_33_BYTES..=LAST_STRING_HEADER).contains(header),
        [] => true,
    }
}

fn malformed<T>(what: &str) -> Result<T, StateError> {
    Err(StateError::Database(format!(
        "nodo de trie mal formado: {what}"
    )))
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec;
    use alloc::vec::Vec;

    use alloy_rlp::Encodable;
    use alloy_trie::Nibbles;
    use repo_b_common::primitives::{B256, Bytes, keccak256};
    use repo_b_common::witness::ExecutionWitness;
    use repo_b_evm::state::State;

    use super::*;
    use crate::WitnessState;
    use crate::sparse::update_root;

    /// Una referencia por hash: 33 bytes con su cabecera.
    const HASH_CHILD: [u8; 33] = {
        let mut child = [0x11; 33];
        child[0] = 0xa0;
        child
    };
    const NO_CHILD: &[u8] = &[0x80];
    /// Más larga que un hash: una hoja con este valor nunca viaja embebida.
    const VALUE: [u8; 40] = [7; 40];

    fn list(items: &[&[u8]]) -> Vec<u8> {
        let payload = items.concat();
        let mut out = Vec::new();
        Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend(payload);
        out
    }

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        bytes.encode(&mut out);
        out
    }

    /// El camino en su forma compacta, mida lo que mida: todo ceros.
    fn path(nibbles: usize, leaf: bool) -> Vec<u8> {
        let odd = nibbles % 2 == 1;
        let marker = u8::from(leaf) * 0x20 + u8::from(odd) * ODD_PATH_FLAG;
        let mut bytes = vec![marker];
        bytes.resize(1 + nibbles / 2, 0);
        string(&bytes)
    }

    fn leaf(nibbles: usize) -> Vec<u8> {
        list(&[&path(nibbles, true), &string(&VALUE)])
    }

    fn extension(nibbles: usize, child: &[u8]) -> Vec<u8> {
        list(&[&path(nibbles, false), child])
    }

    /// Un branch con estos hijos en las primeras posiciones.
    fn branch(children: &[&[u8]]) -> Vec<u8> {
        let mut items = vec![NO_CHILD; 17];
        for (slot, child) in items.iter_mut().zip(children) {
            *slot = child;
        }
        list(&items)
    }

    fn hash_reference(node: &[u8]) -> Vec<u8> {
        string(keccak256(node).as_slice())
    }

    #[track_caller]
    fn refused(raw: &[u8], depth: usize, why: &str) {
        match decode(raw, depth, Reached::ByHash) {
            Err(StateError::Database(message)) => {
                assert!(message.contains(why), "por otra razón: {message}");
            }
            other => panic!("tiene que rechazarse: {other:?}"),
        }
    }

    #[test]
    fn a_leaf_ends_exactly_where_the_key_does() {
        for depth in 0..=KEY_NIBBLES {
            let left = KEY_NIBBLES - depth;
            assert!(decode(&leaf(left), depth, Reached::ByHash).is_ok());
            if left > 0 {
                refused(&leaf(left - 1), depth, "una hoja que no termina");
            }
            if left < KEY_NIBBLES {
                refused(&leaf(left + 1), depth, "una hoja que no termina");
            }
        }
    }

    /// Más de 64 nibbles es lo que las dependencias no aceptan: se corta antes.
    #[test]
    fn a_path_longer_than_a_key_is_refused_before_decoding() {
        for nibbles in KEY_NIBBLES + 1..KEY_NIBBLES + 300 {
            refused(&leaf(nibbles), 0, "mide más que una clave");
            refused(
                &extension(nibbles, &HASH_CHILD),
                0,
                "mide más que una clave",
            );
        }
    }

    #[test]
    fn an_extension_has_a_path_and_leaves_room_for_its_child() {
        assert!(decode(&extension(1, &HASH_CHILD), 0, Reached::ByHash).is_ok());
        assert!(decode(&extension(63, &HASH_CHILD), 0, Reached::ByHash).is_ok());
        assert!(decode(&extension(3, &HASH_CHILD), 60, Reached::ByHash).is_ok());
        for (nibbles, depth) in [(0, 0), (64, 0), (4, 60), (1, 63)] {
            refused(&extension(nibbles, &HASH_CHILD), depth, "no deja lugar");
        }
    }

    #[test]
    fn a_branch_has_two_children_above_the_end_of_the_key() {
        let two = branch(&[&HASH_CHILD, &HASH_CHILD]);
        assert!(decode(&two, 0, Reached::ByHash).is_ok());
        assert!(decode(&two, 63, Reached::ByHash).is_ok());
        refused(&two, 64, "donde termina la clave");
        refused(&two, 65, "más abajo que el largo");
        refused(&branch(&[&HASH_CHILD]), 0, "menos de dos hijos");
        // Sin hijos mide 18 bytes: por hash solo puede ser la raíz.
        refused(&branch(&[]), 0, "menos de dos hijos");
    }

    /// Un hijo es un hash o una lista de menos de 32 bytes: ni una cadena de otro
    /// largo ni un nodo que tendría que ir por hash.
    #[test]
    fn a_child_is_a_hash_or_a_short_list() {
        let short = list(&[&path(2, true), &[7]]);
        let longest = list(&[&string(&[0x20; 29])]);
        let too_long = list(&[&string(&[0x20; 30])]);
        assert_eq!((longest.len(), too_long.len()), (31, 32));
        for child in [&short, &longest] {
            assert!(decode(&branch(&[child, &HASH_CHILD]), 0, Reached::ByHash).is_ok());
            assert!(decode(&extension(40, child), 0, Reached::ByHash).is_ok());
        }
        for child in [&[7][..], &string(&[1; 31]), &too_long] {
            refused(&branch(&[child, &HASH_CHILD]), 0, "no es una referencia");
            refused(&extension(40, child), 0, "no es una referencia");
        }
    }

    #[test]
    fn only_the_root_is_reached_by_hash_when_it_is_short() {
        let short = list(&[&path(60, true), &[7]]);
        let shorter = list(&[&path(6, true), &[7]]);
        assert!(short.len() >= HASH_BYTES && shorter.len() < HASH_BYTES);
        assert!(decode(&short, 4, Reached::ByHash).is_ok());
        assert!(decode(&shorter, 58, Reached::Embedded).is_ok());
        refused(&shorter, 58, "referenciado por hash");
        assert!(decode(NO_CHILD, 0, Reached::ByHash).is_ok());
        assert!(decode(NO_CHILD, 1, Reached::Embedded).is_err());
    }

    #[test]
    fn a_node_has_nothing_behind_it() {
        let mut raw = leaf(64);
        raw.push(0);
        refused(&raw, 0, "sobran bytes");
    }

    /// Cualquier byte de un nodo, con cualquier valor y a cualquier altura: un nodo o
    /// un error, nunca un aborto.
    #[test]
    fn no_single_byte_makes_the_decoder_abort() {
        let nodes = [
            leaf(64),
            leaf(63),
            extension(63, &HASH_CHILD),
            extension(62, &HASH_CHILD),
            branch(&[&HASH_CHILD, &HASH_CHILD]),
        ];
        for node in nodes {
            for at in 0..node.len() {
                for value in 0..=u8::MAX {
                    let mut raw = node.clone();
                    raw[at] = value;
                    for depth in [0, 1, 63, 64, 65] {
                        let _ = decode(&raw, depth, Reached::ByHash);
                    }
                }
            }
        }
    }

    /// Una cuenta cuyo camino empieza con este nibble.
    fn address_under(nibble: u8) -> repo_b_common::primitives::Address {
        (0u8..=u8::MAX)
            .map(repo_b_common::primitives::Address::repeat_byte)
            .find(|address| keccak256(address)[0] >> 4 == nibble)
            .unwrap_or_else(|| panic!("alguna de 256 direcciones cae en {nibble}"))
    }

    /// Leer pasa por la validación con la profundidad de cada nodo.
    #[test]
    fn reading_through_a_malformed_node_is_an_error() {
        let read = |child: &[u8]| {
            let root = branch(&[&hash_reference(child), &HASH_CHILD]);
            let state = vec![Bytes::from(root.clone()), Bytes::copy_from_slice(child)];
            let witness = ExecutionWitness {
                state,
                ..ExecutionWitness::default()
            };
            WitnessState::new(&witness, keccak256(&root)).account(address_under(0))
        };
        // Bien formada y con otro camino: ausencia probada.
        assert!(matches!(read(&leaf(63)), Ok(None)));
        for wrong in [leaf(62), leaf(64), leaf(65), extension(64, &HASH_CHILD)] {
            assert!(read(&wrong).is_err());
        }
    }

    /// Debajo de una extensión solo hay un branch, al leer y al recomputar.
    #[test]
    fn an_extension_leads_to_a_branch() {
        let key = Nibbles::unpack(B256::ZERO);
        let update = [(key, Some(VALUE.to_vec()))];
        let root_over = |child: &[u8]| {
            let root = extension(10, &hash_reference(child));
            let nodes: BTreeMap<B256, Bytes> = [root.as_slice(), child]
                .into_iter()
                .map(|node| (keccak256(node), Bytes::copy_from_slice(node)))
                .collect();
            update_root(&nodes, keccak256(&root), &update)
        };
        let deep = leaf(53);
        assert!(root_over(&branch(&[&HASH_CHILD, &HASH_CHILD])).is_err());
        assert!(root_over(&branch(&[NO_CHILD, &HASH_CHILD, &hash_reference(&deep)])).is_ok());
        let Err(StateError::Database(message)) = root_over(&leaf(54)) else {
            panic!("una hoja debajo de una extensión tiene que rechazarse");
        };
        assert!(message.contains("no es un branch"), "{message}");

        // Leer una cuenta que no está por debajo: la hoja sola probaría su ausencia.
        let read_under = |child: &[u8]| {
            let root = extension(1, &hash_reference(child));
            let witness = ExecutionWitness {
                state: vec![Bytes::from(root.clone()), Bytes::copy_from_slice(child)],
                ..ExecutionWitness::default()
            };
            WitnessState::new(&witness, keccak256(&root)).account(address_under(0))
        };
        let Err(StateError::Database(message)) = read_under(&leaf(63)) else {
            panic!("leer a través de una hoja debajo de una extensión tiene que rechazarse");
        };
        assert!(message.contains("no es un branch"), "{message}");
    }

    /// Borrar funde al hermano que queda con el branch. Si su camino no es el que le
    /// toca, es un error y no un camino más largo que una clave.
    #[test]
    fn a_collapse_onto_a_node_of_another_depth_is_an_error() {
        let root_after = |sibling: &[u8]| {
            let deleted = leaf(63);
            let root = branch(&[&hash_reference(&deleted), &hash_reference(sibling)]);
            let nodes: BTreeMap<B256, Bytes> = [root.as_slice(), &deleted, sibling]
                .into_iter()
                .map(|node| (keccak256(node), Bytes::copy_from_slice(node)))
                .collect();
            let key = Nibbles::unpack(B256::ZERO);
            update_root(&nodes, keccak256(&root), &[(key, None)])
        };
        assert!(root_after(&leaf(63)).is_ok());
        for wrong in [leaf(64), leaf(62), extension(63, &HASH_CHILD)] {
            assert!(root_after(&wrong).is_err());
        }
    }
}
