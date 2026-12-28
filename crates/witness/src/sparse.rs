//! El trie **disperso**: el espejo de `WitnessState`, que en vez de leer
//! **escribe**.
//!
//! `WitnessState` camina el trie desde el pre-root y verifica cada lectura.
//! Esto hace el camino de vuelta: aplica los cambios a los caminos probados y
//! **re-hashea hacia arriba** hasta un root nuevo. Sin esto el guest ejecuta
//! pero no puede producir la afirmación que una prueba atesta — *"ejecutar B
//! sobre el pre-root R da el post-root R'"* — y entonces no hay nada que probar.
//!
//! **La propiedad que lo hace posible:** un subárbol que nadie tocó no cambia,
//! así que su hash tampoco. Por eso la recursión, cuando se queda sin
//! actualizaciones para un subárbol, **devuelve la referencia tal cual y no lo
//! resuelve** — es lo que permite recomputar el root sin tener el trie entero.
//! Y es también por qué el witness alcanza: solo hacen falta los nodos de los
//! caminos que se tocaron.
//!
//! **Dónde eso deja de ser cierto, y es la trampa del módulo.** Borrar puede
//! cambiar la FORMA del trie: cuando un branch se queda con un solo hijo, hay
//! que **colapsarlo** en una extensión o una hoja, y para eso hay que resolver
//! **el hermano que quedó** — que puede no estar en ningún camino tocado. Ahí
//! el witness que alcanzaba para leer no alcanza para escribir, y este módulo
//! **falla cerrado** en vez de inventar. Servir un nodo que no está es
//! exactamente cómo un guest produciría un root que nadie pidió.
//!
//! **Todas las claves miden 64 nibbles** (son `keccak256` de 32 bytes), lo que
//! elimina de raíz varios casos del MPT general: ninguna clave es prefijo de
//! otra, y ningún branch lleva valor propio.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::vec::Vec;

use alloy_rlp::{EMPTY_STRING_CODE, Header};
use alloy_trie::nodes::{ExtensionNodeRef, LeafNodeRef, RlpNode};
use alloy_trie::{EMPTY_ROOT_HASH, Nibbles};
use repo_b_common::primitives::{B256, Bytes, keccak256};
use repo_b_evm::error::StateError;

use crate::node::{self, Node, Reached, Reference};

/// Una actualización: el camino completo (64 nibbles) y el valor RLP nuevo, o
/// `None` para borrar.
pub type Update = (Nibbles, Option<Vec<u8>>);

/// Un subárbol **antes** de aplicarle cambios.
///
/// Los que no son `Ref` salen de partir una hoja o una extensión: **no están en el
/// witness**, y buscarlos ahí sería pedir un nodo que nunca existió. Lo que cuelga de
/// ellos sí es del trie original.
#[derive(Clone, Copy)]
enum Old<'a> {
    Empty,
    /// Una referencia del trie original, sin resolver.
    Ref(Reference<'a>),
    /// Lo que colgaba de una extensión que se partió justo encima: si se lo resuelve,
    /// tiene que ser un branch, igual que con la extensión entera.
    BelowExtension(Reference<'a>),
    Leaf {
        key: Nibbles,
        value: &'a [u8],
    },
    Extension {
        key: Nibbles,
        child: Reference<'a>,
    },
}

/// Un subárbol con los cambios ya aplicados.
///
/// La hoja y la extensión conservan su forma porque pueden fundirse con lo que tengan
/// arriba. Un branch no se funde con nada: alcanza con su referencia.
enum New<'a> {
    Empty,
    /// Nadie lo tocó: la referencia de siempre, y puede no estar en el witness.
    Untouched(Reference<'a>),
    Leaf {
        key: Nibbles,
        value: &'a [u8],
    },
    Extension {
        key: Nibbles,
        child: RlpNode,
    },
    Branch(RlpNode),
}

/// Aplica `updates` al trie de `root` y devuelve el root nuevo.
///
/// `nodes` es la bolsa del witness, indexada por el hash que **este lado**
/// calcula: un nodo corrompido entra bajo otro hash y deja de encontrarse, así
/// que la verificación es estructural igual que en la lectura.
///
/// # Errors
/// `Err` si el witness no tiene un nodo que hace falta resolver, o si un nodo
/// es ilegible. **Nunca** se completa un camino con un nodo inventado.
pub fn update_root(
    nodes: &BTreeMap<B256, Bytes>,
    root: B256,
    updates: &[Update],
) -> Result<B256, StateError> {
    let root_reference = RlpNode::word_rlp(&root);
    let old = if root == EMPTY_ROOT_HASH {
        Old::Empty
    } else {
        Old::Ref(&root_reference)
    };
    // Orden determinista y agrupable por nibble: la recursión asume que las
    // actualizaciones de un subárbol vienen juntas.
    let mut sorted: Vec<&Update> = updates.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    // Un camino de otro largo o repetido no caería en ningún subárbol, y se perdería
    // en silencio.
    let is_misplaced = sorted
        .iter()
        .any(|(path, _)| path.len() != node::KEY_NIBBLES)
        || sorted
            .windows(2)
            .any(|pair| matches!(pair, [a, b] if a.0 == b.0));
    if is_misplaced {
        return Err(StateError::Database(
            "una actualización del trie con el camino repetido o de otro largo".into(),
        ));
    }

    let mut trie = Sparse {
        nodes,
        buffer: Vec::new(),
    };
    let new = trie.build(old, 0, &sorted)?;
    Ok(match trie.reference(new)? {
        None => EMPTY_ROOT_HASH,
        // Un root de menos de 32 bytes no se inlinea en nadie: se hashea.
        Some(reference) => node::hash_of(&reference).unwrap_or_else(|| keccak256(&reference)),
    })
}

struct Sparse<'a> {
    nodes: &'a BTreeMap<B256, Bytes>,
    /// Donde se codifica cada nodo nuevo antes de hashearlo.
    buffer: Vec<u8>,
}

impl<'a> Sparse<'a> {
    /// Resuelve una referencia a su nodo. Un hijo puede venir por hash (se
    /// busca en el witness) o embebido (los nodos de menos de 32 bytes viajan
    /// dentro del padre).
    /// `depth` va en el mensaje de error a propósito: cuando el witness no
    /// alcanza, saber a qué altura del trie se cortó es la diferencia entre un
    /// diagnóstico y una adivinanza.
    fn resolve_at(&self, r: Reference<'a>, depth: usize) -> Result<Node<'a>, StateError> {
        match node::hash_of(r) {
            Some(hash) => match self.nodes.get(&hash) {
                Some(raw) => node::decode(raw, depth, Reached::ByHash),
                None => Err(StateError::Database(format!(
                    "el witness no tiene el nodo {hash} (profundidad {depth}), y hace falta para recomputar el root"
                ))),
            },
            None => node::decode(r, depth, Reached::Embedded),
        }
    }

    /// El corazón: reconstruye el subárbol `old`, que está a profundidad `depth`,
    /// aplicándole `ups`: ordenadas, y todas con el camino que lleva hasta él.
    fn build(
        &mut self,
        old: Old<'a>,
        depth: usize,
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let old = match old {
            // **Sin actualizaciones, el subárbol no cambia y NO se resuelve.** Es la
            // propiedad que hace que un witness de los caminos tocados alcance.
            Old::Ref(r) | Old::BelowExtension(r) if ups.is_empty() => return Ok(New::Untouched(r)),
            Old::BelowExtension(r) => return self.build_below_extension(depth, r, ups),
            Old::Ref(r) => match self.resolve_at(r, depth)? {
                Node::EmptyRoot => Old::Empty,
                Node::Leaf { key, value } => Old::Leaf { key, value },
                Node::Extension { key, child } => Old::Extension { key, child },
                Node::Branch(children) => return self.build_branch(depth, children, ups),
            },
            other => other,
        };
        match old {
            Old::Empty | Old::Ref(_) | Old::BelowExtension(_) => match ups {
                [] => Ok(New::Empty),
                [(path, value)] => Ok(value.as_ref().map_or(New::Empty, |value| New::Leaf {
                    key: path.slice(depth..),
                    value,
                })),
                _ => self.assemble(depth, &[Old::Empty; 16], ups),
            },
            Old::Leaf { key, value } => self.build_leaf(depth, key, value, ups),
            Old::Extension { key, child } => self.build_extension(depth, key, child, ups),
        }
    }

    fn build_leaf(
        &mut self,
        depth: usize,
        key: Nibbles,
        value: &'a [u8],
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let is_replaced = ups.iter().any(|(path, _)| path.slice(depth..) == key);
        if is_replaced {
            return self.build(Old::Empty, depth, ups);
        }
        // Lo que se borra no es esta hoja: no está.
        if ups.iter().all(|(_, value)| value.is_none()) {
            return Ok(New::Leaf { key, value });
        }
        // Queda la hoja y algo más: se separan en algún nibble.
        self.split(depth, key, |key| Old::Leaf { key, value }, ups)
    }

    fn build_extension(
        &mut self,
        depth: usize,
        key: Nibbles,
        child: Reference<'a>,
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let end = depth.saturating_add(key.len());
        let is_inside = |up: &&Update| up.0.len() >= end && up.0.slice(depth..end) == key;
        // Las que caen adentro vienen juntas: las ordena ese mismo prefijo.
        let first = ups.iter().position(is_inside).unwrap_or(ups.len());
        let (before, rest) = ups.split_at(first);
        let inside = rest.iter().take_while(|up| is_inside(up)).count();
        let (inside, after) = rest.split_at(inside);

        // **Borrar lo que no está no cambia nada, ni pide ningún nodo.** Solo algo
        // que se inserta afuera parte la extensión.
        let is_split = before.iter().chain(after).any(|(_, value)| value.is_some());
        if !is_split {
            if inside.is_empty() {
                let child = reference_of(child)?;
                return Ok(New::Extension { key, child });
            }
            // Todo cae adentro del hijo: solo se recursa y se vuelve a armar.
            let new = self.build_below_extension(end, child, inside)?;
            return self.prepend(&key, end, new);
        }

        // La parte vieja baja un nivel, y para eso NO hace falta resolver a su hijo:
        // alcanza con acortarle la clave o, si medía un nibble, poner al hijo directo.
        let shorter = |key: Nibbles| {
            if key.is_empty() {
                Old::BelowExtension(child)
            } else {
                Old::Extension { key, child }
            }
        };
        self.split(depth, key, shorter, ups)
    }

    /// El hijo de una extensión, que está a profundidad `depth` y al que alguna
    /// actualización le toca.
    fn build_below_extension(
        &mut self,
        depth: usize,
        child: Reference<'a>,
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let children = node::require_branch(&self.resolve_at(child, depth)?)?;
        self.build_branch(depth, children, ups)
    }

    /// Un branch donde estaba un nodo con camino propio: `below` dice qué queda de él
    /// con un nibble menos.
    fn split(
        &mut self,
        depth: usize,
        key: Nibbles,
        below: impl FnOnce(Nibbles) -> Old<'a>,
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let mut children = [Old::Empty; 16];
        if let Some(slot) = key.first().and_then(|n| children.get_mut(usize::from(n))) {
            *slot = below(key.slice(1..));
        }
        self.assemble(depth, &children, ups)
    }

    fn build_branch(
        &mut self,
        depth: usize,
        children: [Reference<'a>; 16],
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let children = children.map(|child| {
            if child.is_empty() {
                Old::Empty
            } else {
                Old::Ref(child)
            }
        });
        self.assemble(depth, &children, ups)
    }

    /// Recursa en los 16 hijos, y decide la forma del resultado.
    fn assemble(
        &mut self,
        depth: usize,
        children: &[Old<'a>; 16],
        ups: &[&'a Update],
    ) -> Result<New<'a>, StateError> {
        let below = depth.saturating_add(1);
        let mut references: [Option<RlpNode>; 16] = [const { None }; 16];
        // El primero que queda conserva su forma hasta que aparece otro.
        let mut alone: Option<(u8, New<'a>)> = None;
        let mut count = 0usize;
        let mut pending = ups;
        for (nibble, (child, slot)) in (0u8..).zip(children.iter().zip(&mut references)) {
            let mine = pending
                .iter()
                .take_while(|(path, _)| path.get(depth) == Some(nibble))
                .count();
            let (mine, rest) = pending.split_at(mine);
            pending = rest;
            let new = self.build(*child, below, mine)?;
            if matches!(new, New::Empty) {
                continue;
            }
            count = count.saturating_add(1);
            if count == 1 {
                alone = Some((nibble, new));
            } else {
                *slot = self.reference(new)?;
            }
        }
        match alone {
            None => Ok(New::Empty),
            // **El colapso.** Un branch con un solo hijo no existe en el MPT:
            // se funde con él. Acá es donde un witness que alcanzaba para leer
            // puede no alcanzar para escribir — si el hermano que quedó no se
            // tocó, hay que resolverlo igual.
            Some((nibble, only)) if count == 1 => {
                self.prepend(&Nibbles::from_nibbles([nibble]), below, only)
            }
            Some((nibble, first)) => {
                let first = self.reference(first)?;
                if let Some(slot) = references.get_mut(usize::from(nibble)) {
                    *slot = first;
                }
                Ok(New::Branch(self.branch(&references)))
            }
        }
    }

    /// Le antepone `key` a un subárbol que está a profundidad `depth`: extensión
    /// nueva, o fusión si el subárbol ya empieza con un camino. Para saberlo, uno que
    /// nadie tocó se resuelve.
    fn prepend(
        &mut self,
        key: &Nibbles,
        depth: usize,
        below: New<'a>,
    ) -> Result<New<'a>, StateError> {
        let below = match below {
            New::Untouched(r) => match self.resolve_at(r, depth)? {
                Node::EmptyRoot => New::Empty,
                Node::Leaf { key, value } => New::Leaf { key, value },
                Node::Extension { key, child } => New::Extension {
                    key,
                    child: reference_of(child)?,
                },
                Node::Branch(_) => New::Branch(reference_of(r)?),
            },
            other => other,
        };
        Ok(match below {
            New::Empty | New::Untouched(_) => New::Empty,
            New::Leaf { key: rest, value } => New::Leaf {
                key: key.join(&rest),
                value,
            },
            New::Extension { key: rest, child } => New::Extension {
                key: key.join(&rest),
                child,
            },
            New::Branch(child) => New::Extension { key: *key, child },
        })
    }

    /// La referencia con la que un padre apunta a `new`, o `None` si no quedó nada.
    fn reference(&mut self, new: New<'a>) -> Result<Option<RlpNode>, StateError> {
        self.buffer.clear();
        Ok(Some(match new {
            New::Empty => return Ok(None),
            New::Untouched(r) => reference_of(r)?,
            New::Branch(r) => r,
            New::Leaf { key, value } => LeafNodeRef::new(&key, value).rlp(&mut self.buffer),
            New::Extension { key, child } => {
                ExtensionNodeRef::new(&key, &child).rlp(&mut self.buffer)
            }
        }))
    }

    /// La referencia a un branch con estos hijos.
    fn branch(&mut self, children: &[Option<RlpNode>; 16]) -> RlpNode {
        let encoded = |child: &Option<RlpNode>| child.as_ref().map_or(1, |child| child.len());
        let children_bytes = children.iter().map(encoded).fold(0, usize::saturating_add);
        self.buffer.clear();
        Header {
            list: true,
            payload_length: children_bytes.saturating_add(1),
        }
        .encode(&mut self.buffer);
        for child in children {
            match child {
                Some(child) => self.buffer.extend_from_slice(child),
                None => self.buffer.push(EMPTY_STRING_CODE),
            }
        }
        // El valor de un branch: con claves de largo fijo no hay.
        self.buffer.push(EMPTY_STRING_CODE);
        RlpNode::from_rlp(&self.buffer)
    }
}

/// Una referencia del witness, propia. Una de un nodo ya validado siempre entra.
fn reference_of(r: Reference<'_>) -> Result<RlpNode, StateError> {
    RlpNode::from_raw(r).ok_or_else(|| {
        StateError::Database("la referencia a un nodo es más larga que un hash".into())
    })
}
