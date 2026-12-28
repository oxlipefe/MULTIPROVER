//! El precio del blob gas (`fake_exponential` de EIP-4844) frente al tamaño
//! de `excess_blob_gas`.
//!
//! La especificación usa enteros sin límite: el precio es `e^(excess / fracción)`
//! y siempre existe. El motor lo entrega en `u128`, así que el único límite es
//! que el precio mismo quepa: hasta el último excedente cuyo precio es menor que
//! `2^128` hay precio exacto, y desde el siguiente hay error. Los umbrales salen
//! de evaluar la fórmula de EIP-4844 con enteros de precisión arbitraria (Python
//! y `bc`), no del motor.
//!
//! El camino público que lo alcanza es `excess_blob_gas` (Osaka en adelante
//! consulta el precio del padre cada vez que `padre.excess + padre.used >=
//! target`). Con `parent_base_fee = 0` la reserva de EIP-7918 nunca se activa,
//! así que el resultado es `excess - target` si hay precio y error si no. El
//! valor exacto del precio se compara en los tests del propio módulo.

use repo_b_evm::blob::{GAS_PER_BLOB, excess_blob_gas};
use repo_b_evm::types::Spec;

struct Threshold {
    spec: Spec,
    /// Último excedente cuyo precio es menor que `2^128`.
    last_priced: u64,
    /// Primer excedente cuyo producto intermedio `término * excess` no cabe en
    /// `u128`, aunque su precio quepa con 14 órdenes de magnitud de sobra.
    wide_product: u64,
    target_blobs: u64,
    max_blobs: u64,
}

const THRESHOLDS: [Threshold; 4] = [
    Threshold {
        spec: Spec::Osaka,
        last_priced: 444_298_780,
        wide_product: 284_284_039,
        target_blobs: 6,
        max_blobs: 9,
    },
    Threshold {
        spec: Spec::Bpo1,
        last_priced: 740_497_938,
        wide_product: 465_354_416,
        target_blobs: 10,
        max_blobs: 15,
    },
    Threshold {
        spec: Spec::Bpo2,
        last_priced: 1_036_697_185,
        wide_product: 643_714_135,
        target_blobs: 14,
        max_blobs: 21,
    },
    Threshold {
        spec: Spec::Amsterdam,
        last_priced: 1_036_697_185,
        wide_product: 643_714_135,
        target_blobs: 14,
        max_blobs: 21,
    },
];

fn derive(excess: u64, spec: Spec) -> Result<u64, String> {
    excess_blob_gas(excess, 0, 0, spec).map_err(|e| e.to_string())
}

#[test]
fn every_excess_whose_price_fits_has_a_child() {
    for t in THRESHOLDS {
        let target_gas = t.target_blobs * GAS_PER_BLOB;
        for excess in [
            t.wide_product - 1,
            t.wide_product,
            t.last_priced - GAS_PER_BLOB,
            t.last_priced,
        ] {
            assert_eq!(
                derive(excess, t.spec),
                Ok(excess - target_gas),
                "{:?} {excess}",
                t.spec
            );
        }
    }
}

/// Error interno, no un precio envuelto ni un pánico; y no es una ventana:
/// sigue fallando hasta el máximo del campo del header.
#[test]
fn an_excess_whose_price_does_not_fit_fails_closed() {
    for t in THRESHOLDS {
        for excess in [
            t.last_priced + 1,
            t.last_priced + GAS_PER_BLOB,
            2 * t.last_priced,
            u64::MAX / 2,
            u64::MAX,
        ] {
            let Err(err) = derive(excess, t.spec) else {
                panic!("{:?} {excess}: no debía tener precio", t.spec);
            };
            assert!(err.contains("overflow"), "{:?} {excess}: {err}", t.spec);
        }
    }
}

/// Alcanzabilidad: bloques llenos de blobs, uno tras otro, sin pagar nada
/// (`base_fee = 0`). Cada uno suma `max − target` blobs de excedente. Cuenta
/// cuántos hijos se pueden derivar antes de que el precio del padre no quepa.
#[test]
fn a_chain_of_full_blob_blocks_runs_until_the_price_itself_does_not_fit() {
    for t in THRESHOLDS {
        let mut excess = 0u64;
        let mut derived = 0u64;
        while let Ok(next) = excess_blob_gas(excess, t.max_blobs * GAS_PER_BLOB, 0, t.spec) {
            excess = next;
            derived += 1;
            assert!(derived < 10_000, "{:?}: no debía andar tanto", t.spec);
        }
        // `ceil((last_priced + 1) / ((max − target) · 131 072))`, que da lo
        // mismo en los tres schedules porque la fracción escala con el paso.
        assert_eq!(derived, 1_130, "{:?}", t.spec);
    }
}
