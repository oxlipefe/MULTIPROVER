//! Reglas de fork en UN solo lugar.
//!
//! Vive en `common` —y no en `evm`— porque **el intérprete también las
//! necesita** y solo depende de este crate: el gating de opcodes (EIP-3855,
//! EIP-1153, EIP-5656, EIP-4844, EIP-7516) y el costo por palabra de initcode
//! (EIP-3860) son decisiones del intérprete, no del executor.
//!
//! Una sola definición para los tres crates: dos enums de fork en paralelo es
//! exactamente la clase de duplicación que produce divergencias silenciosas.

/// Los forks en scope, en orden de activación. El piso es **Paris** (el motor
/// es post-Merge-first); `is_enabled` compara por ese orden.
///
/// **Sin `Default` a propósito.** Un fork plausible por omisión haría que un
/// motor mal construido conteste la regla de consenso equivocada en silencio,
/// que es justo lo que este repo no acepta: el fork se pasa explícito o no se
/// compila.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Spec {
    Paris,
    Shanghai,
    Cancun,
    Prague,
    Osaka,
    /// EIP-7892 — fork de solo parámetros de blob: todo lo demás es Osaka.
    Bpo1,
    /// EIP-7892 — segundo fork de solo parámetros de blob sobre Osaka.
    Bpo2,
    /// Glamsterdam (meta EIP-7773). Va detrás de BPO2 porque la sucede en
    /// mainnet y hereda su schedule de blobs: `is_enabled(Bpo2)` es cierto acá.
    Amsterdam,
}

impl Spec {
    /// ¿Este fork incluye a `target`? (`>=` sobre el orden de activación.)
    pub fn is_enabled(&self, target: Spec) -> bool {
        *self >= target
    }
}

/// La revisión de una especificación: el tag de `ethereum/execution-specs` y su
/// commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpecRevision {
    pub tag: &'static str,
    pub commit: &'static str,
    /// Los EIPs que el fork declara en esa revisión, en orden.
    pub eips: &'static [u16],
}

/// **Qué es "Amsterdam" en este motor.** Que mainnet tenga fecha para el fork
/// ([`crate::chainspec::MAINNET_AMSTERDAM_TIMESTAMP`]) no fija su definición: lo que
/// se ejecuta bajo [`Spec::Amsterdam`] vale para esta revisión, y no para lo que una
/// red active si la definición cambia antes.
pub const AMSTERDAM_REVISION: SpecRevision = SpecRevision {
    tag: "tests@v21.0.3",
    commit: "391d8a05d5cb182542ac7e7330c858b6ee03f990",
    eips: &[
        2780, 7708, 7778, 7843, 7928, 7954, 7976, 7981, 7997, 8024, 8037, 8038, 8246, 8282,
    ],
};
