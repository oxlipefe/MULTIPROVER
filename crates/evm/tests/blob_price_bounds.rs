//! El precio del blob gas (`fake_exponential` de EIP-4844) frente al tamaño
//! de `excess_blob_gas`.
//!
//! La especificación usa enteros sin límite: el precio es `e^(excess / fracción)`
//! y siempre existe. El motor lo calcula en `u128` con aritmética verificada, y
//! el producto intermedio `término * excess` se pasa de `2^128` mucho antes de
//! que el precio mismo se acerque. Ese punto se mide acá. Los umbrales salen de
//! evaluar la fórmula de EIP-4844 con enteros de precisión arbitraria
//! (`bc`), no del motor: en cada uno, el máximo del producto intermedio está
//! apenas por debajo de `2^128` en el último excedente que anda y apenas por
//! encima en el primero que falla.
//!
//! El camino público que lo alcanza es `excess_blob_gas` (Osaka en adelante
//! consulta el precio del padre cada vez que `padre.excess + padre.used >=
//! target`). Con `parent_base_fee = 0` la reserva de EIP-7918 nunca se activa,
//! así que el resultado es `excess - target` si hay precio y error si no.

use repo_b_evm::blob::{GAS_PER_BLOB, excess_blob_gas};
use repo_b_evm::types::Spec;

/// `(fork, fracción, último excedente con precio, primero sin precio, target en blobs, máximo en blobs)`.
///
/// El precio exacto (spec) en el último excedente que anda, para que el umbral
/// no se lea como un número suelto:
/// Osaka 4 513 889 219 352 594 568 141 843 · BPO1 1 639 590 286 194 272 925 348 618 ·
/// BPO2/Amsterdam 842 347 843 178 737 651 736 932. Los tres caben en `u128`
/// (máx. 3,4·10^38) con 14 órdenes de magnitud de sobra.
const THRESHOLDS: [(Spec, u64, u64, u64, u64, u64); 4] = [
    (Spec::Osaka, 5_007_716, 284_284_038, 284_284_039, 6, 9),
    (Spec::Bpo1, 8_346_193, 465_354_415, 465_354_416, 10, 15),
    (Spec::Bpo2, 11_684_671, 643_714_134, 643_714_135, 14, 21),
    (
        Spec::Amsterdam,
        11_684_671,
        643_714_134,
        643_714_135,
        14,
        21,
    ),
];

fn derive(excess: u64, spec: Spec) -> Result<u64, String> {
    excess_blob_gas(excess, 0, 0, spec).map_err(|e| e.to_string())
}

fn target_gas(blobs: u64) -> u64 {
    blobs * GAS_PER_BLOB
}

#[test]
fn the_price_is_available_up_to_the_last_excess_the_intermediate_product_allows() {
    for (spec, _, last_ok, _, target, _) in THRESHOLDS {
        assert_eq!(
            derive(last_ok, spec),
            Ok(last_ok - target_gas(target)),
            "{spec:?}"
        );
        // Y bien lejos de ahí, por la mitad: el borde no depende de que el
        // precio sea chico sino de cuánto vale el producto intermedio.
        assert_eq!(
            derive(last_ok / 2, spec),
            Ok(last_ok / 2 - target_gas(target)),
            "{spec:?}"
        );
    }
}

/// El motor falla CERRADO en el primer excedente cuyo producto intermedio se
/// pasa de `2^128`: error interno, no un precio envuelto ni un pánico. La spec,
/// en cambio, tiene precio ahí (ver el test ignorado de abajo).
#[test]
fn the_first_excess_past_the_intermediate_limit_fails_closed() {
    for (spec, _, _, first_err, _, _) in THRESHOLDS {
        let Err(err) = derive(first_err, spec) else {
            panic!("{spec:?}: el umbral medido tiene que fallar");
        };
        assert!(err.contains("overflow"), "{spec:?}: {err}");
        // Más arriba sigue fallando: no es una ventana.
        assert!(derive(first_err + GAS_PER_BLOB, spec).is_err(), "{spec:?}");
        assert!(derive(u64::MAX / 2, spec).is_err(), "{spec:?}");
    }
}

/// Alcanzabilidad: bloques llenos de blobs, uno tras otro, sin pagar nada
/// (`base_fee = 0`). Cada uno suma `max − target` blobs de excedente. Cuenta
/// cuántos hijos se pueden derivar antes de que el motor no pueda calcular el
/// precio del padre. Aritmética a mano:
/// `ceil(primer_error / (max − target)·131072)` padres sin error.
#[test]
fn a_chain_of_full_blob_blocks_reaches_the_limit_in_a_few_hundred_blocks() {
    for (spec, _, _, first_err, target, max) in THRESHOLDS {
        let step = (max - target) * GAS_PER_BLOB;
        let expected_ok = first_err.div_ceil(step);
        let mut excess = 0u64;
        let mut derived = 0u64;
        while let Ok(next) = excess_blob_gas(excess, max * GAS_PER_BLOB, 0, spec) {
            excess = next;
            derived += 1;
            assert!(derived < 10_000, "{spec:?}: no debía andar tanto");
        }
        assert_eq!(derived, expected_ok, "{spec:?}");
    }
    // Amsterdam: 7 blobs por bloque, 917 504 de gas; 702 bloques llenos
    // (unas 2,3 horas a 12 s) llevan el excedente a 644 087 808, que ya no tiene precio.
    assert_eq!(643_714_135_u64.div_ceil(7 * GAS_PER_BLOB), 702);
}

/// La especificación acepta estos bloques: el precio existe (en el primer
/// excedente que el motor rechaza vale 842 347 915 264 926 749 766 498 wei por
/// unidad de blob gas en BPO2/Amsterdam) y `excess_blob_gas` del hijo es
/// `excess − target`. El motor devuelve error interno, o sea rechaza un bloque
/// válido de una cadena cuyo génesis (o historia) ya traiga ese excedente.
/// Ignorado hasta que el motor calcule el precio con el ancho que la spec exige.
#[test]
#[ignore = "el motor rechaza un excedente que la especificación admite"]
fn the_specification_prices_the_excess_where_the_engine_gives_up() {
    for (spec, _, _, first_err, target, _) in THRESHOLDS {
        assert_eq!(
            derive(first_err, spec),
            Ok(first_err - target_gas(target)),
            "{spec:?}"
        );
    }
}
