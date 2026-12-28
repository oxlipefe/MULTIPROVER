//! El único punto por el que un nodo del witness pasa de bytes a trie, para leer y
//! para recomputar el root.
//!
//! **Un hash correcto no alcanza.** Que los bytes hasheen a lo que el padre declara
//! prueba que son ésos, no que sean un nodo de un trie bien formado: un estado
//! armado a mano puede enlazar cualquier cosa. Acá se rechaza lo que ningún trie de
//! claves de 32 bytes contiene, con lo que se ve en el propio nodo y su profundidad.
//!
//! **Un nodo decodificado mira los bytes del witness, no los copia.** Leer un slot
//! pasa por decenas de nodos, y el allocator de un guest puede no liberar nunca: lo
//! que reserve cada paso se acumula por todo el bloque.
//!
//! **Ningún input aborta.** `nybbles` afirma que un camino entra en 64 nibbles, así
//! que uno más largo se corta antes de llamarlo. Y como todo nodo que sale de acá
//! respeta lo que le queda a la clave, juntar el camino de dos nodos encadenados
//! tampoco puede pasarse.

use alloc::format;

use alloy_rlp::{EMPTY_LIST_CODE, EMPTY_STRING_CODE, Error, Header};
use alloy_trie::Nibbles;
use alloy_trie::nodes::{ExtensionNode, LeafNode};
use repo_b_common::primitives::B256;
use repo_b_evm::error::StateError;

/// Nibbles de una clave: todas son un hash de 32 bytes.
pub(crate) const KEY_NIBBLES: usize = 64;

/// Un nodo más corto que un hash viaja embebido en su padre.
const HASH_BYTES: usize = 32;

/// La cabecera RLP de un hash.
const HASH_HEADER: u8 = EMPTY_STRING_CODE + 32;

/// Hijos de un branch.
const BRANCH_CHILDREN: usize = 16;

/// Cómo llegó el padre hasta el nodo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reached {
    ByHash,
    Embedded,
}

/// La referencia a un hijo tal como está en su padre: un hash con su cabecera, o el
/// hijo entero si entra.
pub(crate) type Reference<'a> = &'a [u8];

/// Un nodo bien formado, sobre los bytes del witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Node<'a> {
    EmptyRoot,
    Leaf {
        key: Nibbles,
        value: &'a [u8],
    },
    Extension {
        key: Nibbles,
        child: Reference<'a>,
    },
    /// Un hijo que no está es una referencia vacía.
    Branch([Reference<'a>; BRANCH_CHILDREN]),
}

/// El hash al que apunta una referencia, o `None` si el hijo viaja en ella.
pub(crate) fn hash_of(child: Reference<'_>) -> Option<B256> {
    match child.split_first() {
        Some((&HASH_HEADER, hash)) => B256::try_from(hash).ok(),
        _ => None,
    }
}

/// Decodifica el nodo que está `depth` nibbles debajo de la raíz.
///
/// # Errors
/// Los bytes no son un nodo, o ese nodo no puede estar ahí.
pub(crate) fn decode(raw: &[u8], depth: usize, reached: Reached) -> Result<Node<'_>, StateError> {
    // La raíz es la única que se referencia por hash mida lo que mida.
    if reached == Reached::ByHash && depth > 0 && raw.len() < HASH_BYTES {
        return malformed("un nodo que entra en su padre está referenciado por hash");
    }
    let mut rest = raw;
    let header = Header::decode(&mut rest).map_err(unreadable)?;
    let Some((payload, [])) = rest.split_at_checked(header.payload_length) else {
        return malformed("sobran bytes detrás de un nodo");
    };
    // Lo que falta de la clave a esta altura.
    let Some(left) = KEY_NIBBLES.checked_sub(depth) else {
        return malformed("un nodo más abajo que el largo de una clave");
    };
    if !header.list {
        return match (payload.is_empty(), depth) {
            (true, 0) => Ok(Node::EmptyRoot),
            (true, _) => malformed("un hijo vacío que ocupa lugar"),
            (false, _) => malformed("no es una lista"),
        };
    }
    // Una hoja o una extensión tienen dos campos; un branch, un valor detrás de sus
    // hijos.
    let mut items = [&[][..]; BRANCH_CHILDREN];
    let mut count = 0usize;
    let mut last = &[][..];
    let mut payload = payload;
    while !payload.is_empty() {
        last = next_item(&mut payload)?;
        if let Some(slot) = items.get_mut(count) {
            *slot = last;
        }
        count = count.saturating_add(1);
    }
    match (count, items) {
        (2, [path, second, ..]) => short_node(path, second, left),
        (17, children) => branch(children, last, left),
        _ => malformed("la cantidad de campos no es la de un nodo"),
    }
}

/// El campo que sigue, entero y con su cabecera.
///
/// Va siempre integrado en el bucle que lo usa: se llama diecisiete veces por branch, y
/// como llamada aparte leer un slot profundo cuesta un 40 % más.
#[inline(always)]
fn next_item<'a>(payload: &mut &'a [u8]) -> Result<&'a [u8], StateError> {
    let start = *payload;
    // Lo que traen casi todos los campos de un branch.
    if let [HASH_HEADER, ..] = start
        && let Some((item, rest)) = start.split_at_checked(HASH_BYTES.saturating_add(1))
    {
        *payload = rest;
        return Ok(item);
    }
    let mut rest = start;
    let header = Header::decode(&mut rest).map_err(unreadable)?;
    let header_bytes = start.len().saturating_sub(rest.len());
    match start.split_at_checked(header_bytes.saturating_add(header.payload_length)) {
        Some((item, rest)) => {
            *payload = rest;
            Ok(item)
        }
        None => malformed("un campo más largo que su nodo"),
    }
}

fn branch<'a>(
    mut children: [Reference<'a>; BRANCH_CHILDREN],
    value: &[u8],
    left: usize,
) -> Result<Node<'a>, StateError> {
    if left == 0 {
        return malformed("un branch donde termina la clave");
    }
    if value != [EMPTY_STRING_CODE] {
        return Err(unreadable(Error::Custom(
            "branch node values are not supported",
        )));
    }
    let mut present = 0usize;
    for child in &mut children {
        if *child == [EMPTY_STRING_CODE] {
            *child = &[];
        } else if is_child_reference(child) {
            if is_list(child) {
                check_embedded(child)?;
            }
            present = present.saturating_add(1);
        } else if child.len() > HASH_BYTES.saturating_add(1) {
            return Err(unreadable(Error::Custom("RLP node too large")));
        } else {
            return malformed("el hijo de un branch no es una referencia");
        }
    }
    if present < 2 {
        return malformed("un branch con menos de dos hijos");
    }
    Ok(Node::Branch(children))
}

/// Una hoja o una extensión, según el marcador de su camino.
fn short_node<'a>(path: &[u8], second: &'a [u8], left: usize) -> Result<Node<'a>, StateError> {
    let mut path = path;
    let path = Header::decode_bytes(&mut path, false).map_err(unreadable)?;
    let Some((first, packed)) = path.split_first() else {
        return malformed("un camino sin marcador");
    };
    let marker = first & 0xf0;
    let is_odd = matches!(marker, LeafNode::ODD_FLAG | ExtensionNode::ODD_FLAG);
    let nibbles = packed
        .len()
        .saturating_mul(2)
        .saturating_add(usize::from(is_odd));
    if nibbles > KEY_NIBBLES {
        return malformed("el camino de un nodo mide más que una clave");
    }
    let mut key = Nibbles::unpack(packed);
    if is_odd {
        key = Nibbles::from_nibbles([first & 0x0f]).join(&key);
    }
    match marker {
        LeafNode::EVEN_FLAG | LeafNode::ODD_FLAG => {
            let mut value = second;
            let value = Header::decode_bytes(&mut value, false).map_err(unreadable)?;
            if nibbles != left {
                return malformed("una hoja que no termina donde termina la clave");
            }
            Ok(Node::Leaf { key, value })
        }
        ExtensionNode::EVEN_FLAG | ExtensionNode::ODD_FLAG => {
            if nibbles == 0 || nibbles >= left {
                return malformed("una extensión vacía, o que no deja lugar para su hijo");
            }
            if !is_child_reference(second) {
                return malformed("el hijo de una extensión no es una referencia");
            }
            if is_list(second) {
                check_embedded(second)?;
            }
            Ok(Node::Extension { key, child: second })
        }
        _ => malformed("un camino con un marcador desconocido"),
    }
}

/// El nodo del que cuelga una extensión tiene que ser un branch: con cualquier otro,
/// los dos caminos serían uno solo.
///
/// # Errors
/// No lo es.
pub(crate) fn require_branch<'a>(
    node: &Node<'a>,
) -> Result<[Reference<'a>; BRANCH_CHILDREN], StateError> {
    match node {
        Node::Branch(children) => Ok(*children),
        _ => malformed("el hijo de una extensión no es un branch"),
    }
}

/// El RLP de un hijo embebido, a cualquier hondura: es parte de los bytes de su padre,
/// y si está roto no se puede leer ninguno de los dos. Que sea un nodo se mira recién
/// al llegar a él.
///
/// Mide menos que un hash, y cada nivel gasta al menos un byte: eso acota la
/// recursión.
fn check_embedded(child: Reference<'_>) -> Result<(), StateError> {
    let mut rest = child;
    let mut payload = Header::decode_bytes(&mut rest, true).map_err(unreadable)?;
    while !payload.is_empty() {
        let item = next_item(&mut payload)?;
        if is_list(item) {
            check_embedded(item)?;
        }
    }
    Ok(())
}

fn is_list(item: &[u8]) -> bool {
    matches!(item, [EMPTY_LIST_CODE..=u8::MAX, ..])
}

/// ¿Es un hash, o una lista más corta que un hash?
fn is_child_reference(child: &[u8]) -> bool {
    match child {
        [HASH_HEADER, hash @ ..] => hash.len() == HASH_BYTES,
        [first, ..] => child.len() < HASH_BYTES && *first >= EMPTY_LIST_CODE,
        [] => false,
    }
}

fn unreadable(error: Error) -> StateError {
    StateError::Database(format!("nodo de trie ilegible: {error}"))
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

    use alloy_rlp::{Decodable, Encodable};
    use alloy_trie::nodes::{RlpNode, TrieNode};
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
        let marker = u8::from(leaf) * 0x20 + u8::from(odd) * 0x10;
        let mut bytes = vec![marker];
        bytes.resize(1 + nibbles / 2, 0);
        string(&bytes)
    }

    /// El camino de una extensión con estos nibbles.
    fn compact(nibbles: &[u8]) -> Vec<u8> {
        let (first, rest) = match nibbles.split_first() {
            Some((first, rest)) if nibbles.len() % 2 == 1 => (0x10 + first, rest),
            _ => (0, nibbles),
        };
        let mut bytes = vec![first];
        bytes.extend(rest.chunks(2).map(|pair| pair[0] * 16 + pair[1]));
        bytes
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

    /// Una fila de campos RLP de menos de 56 bytes, a mano y sin la dependencia que usa
    /// el decoder: la forma larga nunca es la que toca.
    fn is_sound_rlp(items: &[u8]) -> bool {
        let (first, rest) = match items {
            [] => return true,
            [first, rest @ ..] => (*first, rest),
        };
        let (length, is_list) = match first {
            0..=0x7f => (0, false),
            0x80..=0xb7 => (first - 0x80, false),
            0xc0..=0xf7 => (first - 0xc0, true),
            _ => return false,
        };
        let Some((inner, rest)) = rest.split_at_checked(usize::from(length)) else {
            return false;
        };
        let is_inner_sound = if is_list {
            is_sound_rlp(inner)
        } else {
            first != 0x81 || inner[0] >= 0x80
        };
        is_inner_sound && is_sound_rlp(rest)
    }

    /// El mismo nodo según `alloy-trie`, con las reglas que a su decoder le faltan
    /// escritas aparte: el oráculo del decoder de este módulo.
    fn by_alloy(raw: &[u8], depth: usize) -> Option<TrieNode> {
        // Con un camino que no entra en una clave, aborta.
        let mut payload = raw;
        if Header::decode(&mut payload).ok()?.list {
            let is_too_long = match payload {
                [0xa1, first, ..] => first & 0x10 != 0,
                [header, ..] => (0xa1..=0xbf).contains(header),
                [] => false,
            };
            if is_too_long {
                return None;
            }
        }
        let mut rest = raw;
        let node = TrieNode::decode(&mut rest).ok()?;
        let left = KEY_NIBBLES.checked_sub(depth)?;
        // Una lista de 33 bytes mide lo mismo que la referencia a un hash y no lo es.
        let is_reference = |child: &RlpNode| match child.len() {
            33 => child[0] == 0xa0,
            len => len < HASH_BYTES && child[0] >= EMPTY_LIST_CODE && is_sound_rlp(child),
        };
        let is_sound = match &node {
            TrieNode::EmptyRoot => depth == 0,
            TrieNode::Leaf(leaf) => leaf.key.len() == left,
            TrieNode::Extension(ext) => {
                (1..left).contains(&ext.key.len()) && is_reference(&ext.child)
            }
            TrieNode::Branch(branch) => {
                left > 0 && branch.stack.len() >= 2 && branch.stack.iter().all(is_reference)
            }
        };
        let is_short_by_hash = depth > 0 && raw.len() < HASH_BYTES;
        (rest.is_empty() && is_sound && !is_short_by_hash).then_some(node)
    }

    /// Un nodo de `alloy-trie` contra el nuestro: el mismo, campo por campo.
    fn is_same(node: &Node<'_>, other: &TrieNode) -> bool {
        match (node, other) {
            (Node::EmptyRoot, TrieNode::EmptyRoot) => true,
            (Node::Leaf { key, value }, TrieNode::Leaf(leaf)) => {
                *key == leaf.key && *value == leaf.value.as_slice()
            }
            (Node::Extension { key, child }, TrieNode::Extension(ext)) => {
                *key == ext.key && *child == ext.child.as_slice()
            }
            (Node::Branch(children), TrieNode::Branch(branch)) => {
                let mut stack = branch.stack.iter();
                (0u8..).zip(children).all(|(nibble, child)| {
                    if branch.state_mask.is_bit_set(nibble) {
                        stack.next().is_some_and(|other| other.as_slice() == *child)
                    } else {
                        child.is_empty()
                    }
                })
            }
            _ => false,
        }
    }

    /// Cualquier byte de un nodo, con cualquier valor y a cualquier altura, y también
    /// cortado ahí: el mismo nodo o el mismo rechazo que el oráculo, nunca un aborto.
    #[test]
    fn every_single_byte_gives_the_verdict_of_the_oracle() {
        let small = list(&[&path(2, true), &[7]]);
        let mut with_value = branch(&[&HASH_CHILD, &HASH_CHILD]);
        with_value.pop();
        with_value.push(7);
        let nodes = [
            leaf(64),
            leaf(63),
            list(&[&path(60, true), &[7]]),
            extension(63, &HASH_CHILD),
            extension(62, &HASH_CHILD),
            extension(4, &small),
            branch(&[&HASH_CHILD, &HASH_CHILD]),
            branch(&[NO_CHILD, &small, &HASH_CHILD, &[0xc0]]),
            with_value,
        ];
        let mut accepted = 0u32;
        let mut check = |raw: &[u8]| {
            for depth in [0, 1, 2, 4, 60, 63, 64, 65] {
                let ours = decode(raw, depth, Reached::ByHash).ok();
                let other = by_alloy(raw, depth);
                let is_equal = match (&ours, &other) {
                    (Some(ours), Some(other)) => is_same(ours, other),
                    (None, None) => true,
                    _ => false,
                };
                assert!(is_equal, "{raw:02x?} a {depth}: {ours:?} y {other:?}");
                accepted += u32::from(ours.is_some());
            }
        };
        for node in nodes {
            check(&node);
            for at in 0..node.len() {
                check(&node[..at]);
                for value in 0..=u8::MAX {
                    let mut raw = node.clone();
                    raw[at] = value;
                    check(&raw);
                }
            }
        }
        assert!(accepted > 100_000, "el corpus casi no tiene nodos válidos");
    }

    /// Dos campos o diecisiete: con cualquier otra cantidad no es un nodo.
    #[test]
    fn a_node_has_two_or_seventeen_fields() {
        for count in (0..=20).filter(|count| ![2, 17].contains(count)) {
            let mut items = vec![NO_CHILD; count];
            for child in items.iter_mut().take(2) {
                *child = &HASH_CHILD;
            }
            refused(&list(&items), 0, "la cantidad de campos");
        }
    }

    /// El camino de una extensión que no es el que se busca prueba la ausencia, sin
    /// mirar lo que cuelga de ella.
    #[test]
    fn reading_beside_an_extension_proves_the_absence() {
        let root = extension(1, &HASH_CHILD);
        let witness = ExecutionWitness {
            state: vec![Bytes::from(root.clone())],
            ..ExecutionWitness::default()
        };
        let state = WitnessState::new(&witness, keccak256(&root));
        assert!(matches!(state.account(address_under(1)), Ok(None)));
        assert!(state.account(address_under(0)).is_err());
    }

    /// Una lista de 33 bytes mide lo mismo que la referencia a un hash.
    #[test]
    fn a_list_as_long_as_a_hash_reference_is_not_one() {
        let long = list(&[&string(&[0x20; 31])]);
        assert_eq!(long.len(), HASH_CHILD.len());
        refused(&branch(&[&long, &HASH_CHILD]), 0, "no es una referencia");
        refused(&extension(40, &long), 0, "no es una referencia");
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

    /// Partir una extensión no cambia qué tiene que colgar de ella: si una clave cae
    /// adentro, abajo hay un branch, se parta donde se parta y venga lo de afuera
    /// antes o después. Si ninguna cae adentro, el hijo no se mira ni se pide.
    #[test]
    fn a_split_extension_still_leads_to_a_branch() {
        let key = |nibbles: &[u8]| {
            let mut all = [0u8; KEY_NIBBLES];
            all[..nibbles.len()].copy_from_slice(nibbles);
            Nibbles::from_nibbles(all)
        };
        let insert = || Some(VALUE.to_vec());
        for segment in [&[5u8][..], &[5, 5], &[5, 5, 5]] {
            let compact = compact(segment);
            let end = segment.len();
            // Una hoja que está donde le toca, y una extensión también.
            let under = [
                leaf(KEY_NIBBLES - end),
                extension(2, &HASH_CHILD),
                branch(&[
                    &HASH_CHILD,
                    &hash_reference(&leaf(KEY_NIBBLES - end - 1)),
                    &HASH_CHILD,
                ]),
            ];
            for (at, child) in under.iter().enumerate() {
                let is_branch = at == 2;
                let root = list(&[&string(&compact), &hash_reference(child)]);
                let nodes = |all: &[&[u8]]| -> BTreeMap<B256, Bytes> {
                    all.iter()
                        .map(|node| (keccak256(node), Bytes::copy_from_slice(node)))
                        .collect()
                };
                let deep = leaf(KEY_NIBBLES - end - 1);
                let all = nodes(&[&root, child, &deep]);
                for split_at in 0..end {
                    for aside in [4u8, 6] {
                        let mut outside = segment[..split_at].to_vec();
                        outside.push(aside);
                        let outside = (key(&outside), insert());
                        // Sin nada adentro, el hijo puede hasta faltar.
                        let alone = [outside.clone()];
                        assert!(update_root(&nodes(&[&root]), keccak256(&root), &alone).is_ok());

                        let mut inside = segment.to_vec();
                        inside.push(1);
                        for value in [insert(), None] {
                            let updates = [outside.clone(), (key(&inside), value)];
                            match update_root(&all, keccak256(&root), &updates) {
                                Ok(_) => assert!(is_branch, "{segment:?} partida en {split_at}"),
                                Err(StateError::Database(message)) => {
                                    assert!(!is_branch, "{message}");
                                    assert!(message.contains("no es un branch"), "{message}");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Un hijo embebido es parte de los bytes de su padre: si su RLP está roto, a
    /// cualquier hondura, el padre no se puede leer. Que sea un nodo, en cambio, solo
    /// se sabe al llegar a él.
    #[test]
    fn a_broken_embedded_child_breaks_its_parent() {
        let broken: [&[u8]; 8] = [
            // Un byte que se codifica a sí mismo, con cabecera.
            &[0xc2, 0x81, 0x05],
            // Un campo más largo que su lista, de cadena y de lista.
            &[0xc2, 0x83, 0x05],
            &[0xc2, 0xc5, 0x05],
            // El largo en forma larga para lo que entra en la corta, o con ceros.
            &[0xc3, 0xb8, 0x01, 0x05],
            &[0xc3, 0xf8, 0x01, 0x05],
            &[0xc4, 0xb9, 0x00, 0x01, 0x05],
            // La misma lista rota, un nivel y dos más abajo.
            &[0xc3, 0xc2, 0x81, 0x05],
            &[0xc5, 0x05, 0xc3, 0xc2, 0x81, 0x05],
        ];
        for child in broken {
            let raw = branch(&[&HASH_CHILD, &HASH_CHILD, child]);
            assert!(decode(&raw, 0, Reached::ByHash).is_err(), "{child:02x?}");
            let raw = extension(40, child);
            assert!(decode(&raw, 0, Reached::ByHash).is_err(), "{child:02x?}");
        }
        let deepest = (0..30).fold(vec![0xc0], |inner, _| list(&[&inner]));
        assert_eq!(deepest.len(), 31);
        let sound: [&[u8]; 4] = [
            &[0xc0],
            &[0xc3, 0x01, 0x02, 0x03],
            &[0xc4, 0xc2, 0x81, 0x80, 0x05],
            &deepest,
        ];
        for child in sound {
            let raw = branch(&[&HASH_CHILD, &HASH_CHILD, child]);
            assert!(decode(&raw, 0, Reached::ByHash).is_ok(), "{child:02x?}");
            let raw = extension(40, child);
            assert!(decode(&raw, 0, Reached::ByHash).is_ok(), "{child:02x?}");
        }
    }
}
