//! Precompiles básicas: ECRECOVER, SHA256, RIPEMD160,
//! IDENTITY. suma MODEXP. suma
//! BN254 (ADD/MUL/PAIRING). suma BLAKE2F.
//! suma KZG point evaluation. suma
//! BLS12-381 (EIP-2537) — con esto, TODO el rango reservado `0x01..=0x11`
//! queda implementado, sin huecos.
//!
//! **No es un opcode.** Un precompile corre SÍNCRONAMENTE contra
//! `(input, gas_limit)` y no toca el `Journal` ni el frame stack — eso lo
//! decide el CALLER (`frames.rs::open_frame`/la apertura del frame raíz), que
//! ya transfirió el `value` y sabe cómo traducir el resultado a lo que ve el
//! caller. Esta separación es deliberada: los mismos 4 precompiles se pueden
//! testear con inputs/gas puros, sin journal ni checkpoint de por medio.
//!
//! Verificado contra el source real de `revm-precompile` =34.0.0 vendoreado
//! (`secp256k1.rs`/`secp256k1/k256.rs`/`hash.rs`/`identity.rs`,
//! `utilities.rs::calc_linear_cost`) — no reconstrucción de memoria.

use alloc::vec::Vec;

use repo_b_common::crypto::{
    BLS12_FP_LEN, BLS12_FP2_LEN, BLS12_G1_COMPRESSED_LEN, BLS12_G1_LEN, BLS12_G2_LEN,
    BLS12_SCALAR_LEN as BLS12_SCALAR_BYTES, BN254_G1_LEN, BN254_G2_LEN, BN254_SCALAR_LEN, Crypto,
};
use repo_b_common::primitives::{Address, Bytes, U256, keccak256};

use crate::crypto::Active;
use crate::types::Spec;

/// Identificadores de dispatch de los precompiles implementados.
///
/// **No son la dirección**: son la clave interna con la que `run` despacha.
/// La dirección sale de `PRECOMPILES`, y de ahí sale este `id` — nunca al
/// revés. Derivar el `id` de `addr[19]` es exactamente lo que impide
/// representar `P256VERIFY` (ver `precompile_address`).
pub(crate) const ECRECOVER: u8 = 0x01;
pub(crate) const SHA256: u8 = 0x02;
pub(crate) const RIPEMD160: u8 = 0x03;
pub(crate) const IDENTITY: u8 = 0x04;
/// MODEXP. `aurora-engine-modexp` es el eslabón de peor pedigrí de auditoría
/// del set (bignum a mano de un solo equipo), por eso llegó aislado.
pub(crate) const MODEXP: u8 = 0x05;
/// BN254. Primer slice de este repo
/// que usa criptografía de curvas elípticas de pairing (`arkworks`).
pub(crate) const BN254_ADD: u8 = 0x06;
pub(crate) const BN254_MUL: u8 = 0x07;
pub(crate) const BN254_PAIRING: u8 = 0x08;
/// BLAKE2F. Sin dependencia externa: la
/// función de compresión se porta directo del source de `revm-precompile`
/// (aritmética nativa de `u64`, nada que un crate resuelva mejor).
pub(crate) const BLAKE2F: u8 = 0x09;
/// KZG point evaluation. Primera
/// dependencia nueva (`ark-bls12-381`, curva distinta de BN254).
pub(crate) const KZG_POINT_EVALUATION: u8 = 0x0a;
/// BLS12-381. Reusa `ark-bls12-381` de
/// (misma curva, sin dependencia nueva). Con esto, `0x01..=0x11`
/// (TODO el rango reservado) queda implementado.
pub(crate) const BLS12_G1_ADD: u8 = 0x0b;
pub(crate) const BLS12_G1_MSM: u8 = 0x0c;
pub(crate) const BLS12_G2_ADD: u8 = 0x0d;
pub(crate) const BLS12_G2_MSM: u8 = 0x0e;
pub(crate) const BLS12_PAIRING: u8 = 0x0f;
pub(crate) const BLS12_MAP_FP_TO_G1: u8 = 0x10;
pub(crate) const BLS12_MAP_FP2_TO_G2: u8 = 0x11;
/// P256VERIFY (EIP-7951, Osaka). **El `id` `0x12` no es su dirección y acá se
/// nota más que en ningún otro**: la dirección es `0x0000…0100`, que no entra
/// en un `u8`. Es el primer precompile en el que las dos numeraciones se
/// separan de verdad, que es justamente lo que el doc de arriba anticipaba.
pub(crate) const P256VERIFY: u8 = 0x12;
/// Dirección completa de 20 bytes a partir de su sufijo de dos bytes.
///
/// Toma `u16` y no `u8` **a propósito, y no es estética**: el rango de
/// precompiles de mainnet ya **no es contiguo**. `P256VERIFY` (EIP-7951,
/// `Final`, activo en mainnet desde 2025-12-03) vive en `0x0000…0100` — 238
/// direcciones vacías después de la última BLS. Este motor targetea Prague y
/// no lo implementa, pero una tabla indexada por el ÚLTIMO byte **no podría
/// representarlo** (su último byte es `0x00` y el byte 18 es `0x01`), y
/// cambiar la forma después es cambiar consenso con el motor ya en uso.
const fn precompile_address(suffix: u16) -> [u8; 20] {
    let mut bytes = [0u8; 20];
    bytes[18] = (suffix >> 8) as u8;
    bytes[19] = (suffix & 0xff) as u8;
    bytes
}

/// El set de precompiles, por fork de activación: `(dirección, id, desde)`.
///
/// Es un **set de direcciones completas, no un rango**. Así lo modelan los dos
/// oráculos —`revm::precompile::Precompiles::contains` (lookup por `Address`)
/// y `go-ethereum::PrecompiledContractsPrague` (mapa por `common.Address`)— y
/// la forma importa: ver `precompile_address`.
///
/// El scope de este motor arranca en **Paris**, así que todo lo activado antes
/// (Frontier `0x01..=0x04`, Byzantium `0x05..=0x08`, Istanbul `0x09`) figura
/// como `Paris`: siempre activo. Las fronteras reales en scope son tres:
/// Cancun (KZG), Prague (BLS12-381) y Osaka (P256VERIFY).
///
/// Slice `const`, recorrido en orden de declaración: sin `HashMap`, sin orden
/// de iteración observable, sin `alloc` — el guest RISC-V no tolera ninguna de
/// las tres.
const PRECOMPILES: &[([u8; 20], u8, Spec)] = &[
    (precompile_address(0x01), ECRECOVER, Spec::Paris),
    (precompile_address(0x02), SHA256, Spec::Paris),
    (precompile_address(0x03), RIPEMD160, Spec::Paris),
    (precompile_address(0x04), IDENTITY, Spec::Paris),
    (precompile_address(0x05), MODEXP, Spec::Paris),
    (precompile_address(0x06), BN254_ADD, Spec::Paris),
    (precompile_address(0x07), BN254_MUL, Spec::Paris),
    (precompile_address(0x08), BN254_PAIRING, Spec::Paris),
    (precompile_address(0x09), BLAKE2F, Spec::Paris),
    // EIP-4844 (Cancun).
    (precompile_address(0x0a), KZG_POINT_EVALUATION, Spec::Cancun),
    // EIP-2537 (Prague).
    (precompile_address(0x0b), BLS12_G1_ADD, Spec::Prague),
    (precompile_address(0x0c), BLS12_G1_MSM, Spec::Prague),
    (precompile_address(0x0d), BLS12_G2_ADD, Spec::Prague),
    (precompile_address(0x0e), BLS12_G2_MSM, Spec::Prague),
    (precompile_address(0x0f), BLS12_PAIRING, Spec::Prague),
    (precompile_address(0x10), BLS12_MAP_FP_TO_G1, Spec::Prague),
    (precompile_address(0x11), BLS12_MAP_FP2_TO_G2, Spec::Prague),
    // EIP-7951 (Osaka). **Acá el set deja de ser contiguo**: 238 direcciones
    // vacías después de la última BLS. Una tabla indexada por el último byte
    // no podría representarla, y por eso nunca fue una.
    (precompile_address(0x0100), P256VERIFY, Spec::Osaka),
];

/// ¿`address` es un precompile **en este fork**? `Some(id)` listo para `run`.
///
/// Reemplaza al par `is_precompile`/`precompile_id`, que eran dos funciones
/// obligadas a coincidir byte a byte — y esa obligación ya produjo dead code
/// una vez. Una sola función: existencia y dispatch salen de la misma tabla,
/// así que no pueden desincronizarse.
///
/// Las tres puertas del motor (`frames::open_frame`, el frame raíz de
/// `execution::prepare` y `Journal::prewarm_tx`) consumen ESTA función o
/// `active_addresses`. Si el prewarm y el dispatch pudieran discrepar, el bug
/// que este slice cierra volvería por la ventana.
pub(crate) fn precompile_for(address: Address, spec: Spec) -> Option<u8> {
    let id = PRECOMPILES
        .iter()
        .find(|(candidate, _, _)| candidate.as_slice() == address.as_slice())
        .filter(|(_, _, activated_in)| spec.is_enabled(*activated_in))
        .map(|(_, id, _)| *id);
    #[cfg(feature = "observe-precompiles")]
    if let Some(id) = id {
        observe::anotar(id);
    }
    id
}

/// **Quién pregunta qué precompile se resolvió, y por qué vive acá.**
///
/// El corte del nivel 3 del gate escalonado es una REGLA —*entra todo caso
/// cuya ejecución toca una precompile criptográfica*— y una regla sobre lo que
/// el motor EJECUTA solo la puede contestar el motor. La alternativa era
/// buscar la dirección en el JSON del caso, que mide otra cosa: una dirección
/// puede aparecer en el pre-state y no llamarse nunca, y un caso puede llamar
/// a una precompile desde bytecode que ningún grep ve.
///
/// `precompile_for` es el único chokepoint —las tres puertas del motor pasan
/// por acá— así que anotarlo acá no puede quedarse corto.
///
/// **Detrás de una feature que el guest NO activa.** Es estado global mutable
/// en el motor: no cambia ningún resultado (nadie lo lee para decidir nada),
/// pero un `static` en el camino caliente del guest sería una instrucción que
/// se paga en cada prueba y una dependencia de `core::sync::atomic` que no
/// hace falta. Con la feature apagada, este módulo no existe.
#[cfg(feature = "observe-precompiles")]
pub mod observe {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// Un bit por `id` de precompile (`0x01..=0x11`), o sea que un `u32`
    /// alcanza y sobra. Bitmask y no contador: la pregunta del corte es
    /// *"¿tocó alguna?"*, no *"¿cuántas veces?"*.
    static RESUELTAS: AtomicU32 = AtomicU32::new(0);

    /// Anota que se resolvió el precompile `id`. Lo llama `precompile_for`.
    pub fn anotar(id: u8) {
        // `checked_shl` y no `<<`: un `id` fuera de rango desbordaría el
        // corrimiento. Si algún día apareciera uno, se pierde el bit — nunca
        // se anota el bit equivocado.
        if let Some(bit) = 1u32.checked_shl(u32::from(id)) {
            RESUELTAS.fetch_or(bit, Ordering::Relaxed);
        }
    }

    /// Vacía el registro y devuelve lo anotado desde el último vaciado.
    ///
    /// Devuelve al vaciar (en vez de tener `reset` y `leer` por separado) para
    /// que no exista la forma de leer sin vaciar: dos casos consecutivos que
    /// compartan el registro le atribuirían al segundo lo que tocó el primero.
    pub fn tomar() -> u32 {
        RESUELTAS.swap(0, Ordering::Relaxed)
    }
}

/// Las direcciones de precompile activas en `spec`, en orden de declaración.
///
/// Existe para `Journal::prewarm_tx` (EIP-2929): el accessed set de la tx
/// arranca warm **solo** con las precompiles que existen en este fork. Una
/// dirección que todavía no es precompile tiene que costar cold (2600) — es la
/// mitad del bug que el post-state no muestra si solo mirás el output.
pub(crate) fn active_addresses(spec: Spec) -> impl Iterator<Item = Address> {
    PRECOMPILES
        .iter()
        .filter(move |(_, _, activated_in)| spec.is_enabled(*activated_in))
        .map(|(bytes, _, _)| Address::new(*bytes))
}

const ECRECOVER_GAS: u64 = 3_000;
const SHA256_BASE_GAS: u64 = 60;
const SHA256_WORD_GAS: u64 = 12;
const RIPEMD160_BASE_GAS: u64 = 600;
const RIPEMD160_WORD_GAS: u64 = 120;
const IDENTITY_BASE_GAS: u64 = 15;
const IDENTITY_WORD_GAS: u64 = 3;

/// Tamaño del input right-padded de ECRECOVER: 32 (hash) + 32 (`v`) + 32
/// (`r`) + 32 (`s`).
const ECRECOVER_INPUT_LEN: usize = 128;

/// EIP-7951 (Osaka). RIP-7212 —la versión de L2 de la que este precompile
/// desciende— cobraba 3 450; el EIP que lo lleva a mainnet lo **dobla**.
const P256VERIFY_GAS: u64 = 6_900;
/// `h ‖ r ‖ s ‖ qx ‖ qy`, 32 bytes cada uno. **Largo EXACTO, sin right-pad**:
/// a diferencia de ECRECOVER, un input más corto o más largo no se completa ni
/// se trunca — falla.
const P256VERIFY_INPUT_LEN: usize = 160;
/// Largo de cada uno de los cinco campos.
const P256_WORD_LEN: usize = 32;
/// El orden del grupo de P-256 (`n`). `r` y `s` tienen que estar en `(0, n)`.
const P256_N: U256 = U256::from_limbs([
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
]);
/// El primo del campo base de P-256 (`p`). `qx` y `qy` tienen que ser menores.
const P256_P: U256 = U256::from_limbs([
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
]);

/// EIP-2565 (Berlin..Prague): piso 200, divisor 3 y multiplicador 8 por cada
/// palabra del exponente más allá de la primera.
const MODEXP_BERLIN_MIN_GAS: u64 = 200;
const MODEXP_GAS_DIVISOR: u64 = 3;
const MODEXP_BERLIN_ITERATION_MULTIPLIER: u64 = 8;
/// EIP-7883 (Osaka): piso 500, sin divisor, multiplicador 16, complejidad
/// mínima 16 para operandos de hasta 32 bytes y el doble de `words²` arriba.
const MODEXP_OSAKA_MIN_GAS: u64 = 500;
const MODEXP_OSAKA_ITERATION_MULTIPLIER: u64 = 16;
const MODEXP_OSAKA_MIN_COMPLEXITY: u64 = 16;
const MODEXP_OSAKA_COMPLEXITY_FACTOR: u64 = 2;
/// EIP-7823 (Osaka): cada largo declarado vale a lo sumo 1024 bytes, inclusive.
const MODEXP_OSAKA_MAX_LEN: u64 = 1_024;
/// `<length_of_BASE> <length_of_EXPONENT> <length_of_MODULUS>`, 32 bytes
/// big-endian cada uno (EIP-198).
const MODEXP_HEADER_LEN: usize = 96;

/// EIP-1108 (Istanbul) — el repricing vigente para Cancun+Prague. NO usar
/// las constantes de Byzantium, 3-13x más caras y que este repo nunca
/// activa.
const BN254_ADD_GAS: u64 = 150;
const BN254_MUL_GAS: u64 = 6_000;
const BN254_PAIRING_BASE_GAS: u64 = 45_000;
const BN254_PAIRING_PER_POINT_GAS: u64 = 34_000;

/// Largo de un `Fq` (elemento del campo base) codificado big-endian.
const FQ_LEN: usize = 32;
/// Largo de un punto G1 sin comprimir: dos `Fq` (`x`, `y`).
const G1_LEN: usize = 2 * FQ_LEN;
/// Largo de un `Fq2` sin comprimir: dos `Fq`.
const FQ2_LEN: usize = 2 * FQ_LEN;
/// Largo de un punto G2 sin comprimir: dos `Fq2` (`x`, `y`).
const G2_LEN: usize = 2 * FQ2_LEN;
/// ADD toma dos puntos G1.
const BN254_ADD_INPUT_LEN: usize = 2 * G1_LEN;
/// MUL toma un punto G1 y un escalar de 32 bytes.
const BN254_MUL_INPUT_LEN: usize = G1_LEN + 32;
/// Cada par de PAIRING es un G1 (64) + un G2 (128).
const BN254_PAIR_ELEMENT_LEN: usize = G1_LEN + G2_LEN;

/// Resultado de correr un precompile con éxito: gas efectivamente cobrado
/// (`<= gas_limit`, YA verificado) y el output.
pub(crate) struct Output {
    pub gas_used: u64,
    pub data: Bytes,
}

/// Corre el precompile `id` (el caller YA validó que está en
/// `ECRECOVER..=LAST_IMPLEMENTED`, ver `frames::precompile_id`).
///
/// `Err(())` = sin gas suficiente: el ÚNICO modo de fallo compartido por los
/// cuatro — el caller lo trata como el OOG normal de cualquier
/// sub-frame, no como un caso especial. ECRECOVER tiene ADEMÁS un modo de
/// fallo propio (firma inválida) que **no** es un `Err` acá: es un `Ok` con
/// output vacío.
pub(crate) fn run_with_spec(
    id: u8,
    input: &[u8],
    gas_limit: u64,
    spec: Spec,
) -> Result<Output, ()> {
    match id {
        ECRECOVER => ecrecover(input, gas_limit),
        SHA256 => hash_precompile(input, gas_limit, SHA256_BASE_GAS, SHA256_WORD_GAS, sha256),
        RIPEMD160 => hash_precompile(
            input,
            gas_limit,
            RIPEMD160_BASE_GAS,
            RIPEMD160_WORD_GAS,
            ripemd160,
        ),
        IDENTITY => identity(input, gas_limit),
        MODEXP => modexp(input, gas_limit, spec),
        BN254_ADD => bn254_add(input, gas_limit),
        BN254_MUL => bn254_mul(input, gas_limit),
        BN254_PAIRING => bn254_pairing(input, gas_limit),
        BLAKE2F => blake2f(input, gas_limit),
        KZG_POINT_EVALUATION => kzg_point_evaluation(input, gas_limit),
        BLS12_G1_ADD => bls12_g1_add(input, gas_limit),
        BLS12_G1_MSM => bls12_g1_msm(input, gas_limit),
        BLS12_G2_ADD => bls12_g2_add(input, gas_limit),
        BLS12_G2_MSM => bls12_g2_msm(input, gas_limit),
        BLS12_PAIRING => bls12_pairing(input, gas_limit),
        BLS12_MAP_FP_TO_G1 => bls12_map_fp_to_g1(input, gas_limit),
        BLS12_MAP_FP2_TO_G2 => bls12_map_fp2_to_g2(input, gas_limit),
        P256VERIFY => p256verify(input, gas_limit),
        _ => Err(()), // inalcanzable: el caller ya filtró el rango.
    }
}

/// Compatibilidad de tests pre-Osaka: todos los vectores históricos de este
/// módulo fijan la fórmula Berlin/Prague. Producción no puede llamar esta
/// variante sin fork: solo existe bajo `cfg(test)`.
#[cfg(test)]
fn run(id: u8, input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    run_with_spec(id, input, gas_limit, Spec::Prague)
}

/// `60 + 12·⌈len/32⌉` (SHA256) / `600 + 120·⌈len/32⌉` (RIPEMD160) /
/// `15 + 3·⌈len/32⌉` (IDENTITY) — misma fórmula lineal, verificada contra
/// `calc_linear_cost` de revm. `checked_*` explícito: un `len` que no entra
/// en `u64` o un costo que desborda son fail-closed (tratados como OOG, nunca
/// wrapping) — inalcanzable en la práctica (el gas de memoria del CALL que
/// arma el input ya lo habría agotado mucho antes).
fn linear_cost(len: usize, base: u64, per_word: u64) -> Option<u64> {
    let len = u64::try_from(len).ok()?;
    let words = len.checked_add(31)?.checked_div(32)?;
    words.checked_mul(per_word)?.checked_add(base)
}

fn hash_precompile(
    input: &[u8],
    gas_limit: u64,
    base: u64,
    per_word: u64,
    digest: fn(&[u8]) -> Bytes,
) -> Result<Output, ()> {
    let gas_used = linear_cost(input.len(), base, per_word).ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }
    Ok(Output {
        gas_used,
        data: digest(input),
    })
}

fn sha256(input: &[u8]) -> Bytes {
    Bytes::copy_from_slice(&Active::sha256(input))
}

/// RIPEMD160 produce 20 bytes; la EVM los quiere left-padded a 32 (12 bytes
/// de cero + los 20 del hash) — mismo layout que revm (`hash.rs`: escribe el
/// digest directo en `output[12..]`, dejando el resto en el cero con el que
/// arrancó el buffer).
fn ripemd160(input: &[u8]) -> Bytes {
    let mut output = [0u8; 32];
    output[12..].copy_from_slice(&Active::ripemd160(input));
    Bytes::copy_from_slice(&output)
}

fn identity(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    let gas_used = linear_cost(input.len(), IDENTITY_BASE_GAS, IDENTITY_WORD_GAS).ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }
    Ok(Output {
        gas_used,
        data: Bytes::copy_from_slice(input),
    })
}

/// ECRECOVER (`0x01`). Costo FLAT — a diferencia de los otros
/// tres, no depende de `len(input)`.
///
/// Semántica de fallo (verificada contra `secp256k1.rs`/
/// `secp256k1/k256.rs` de revm-precompile =34.0.0): la ÚNICA `Err` es sin gas
/// suficiente. Cualquier firma inválida —`v` fuera de `{27,28}`, `r`/`s` en 0
/// o `>= n` (rechazados por `Signature::from_slice`, que exige el rango
/// `1..n`), o una recuperación que matemáticamente no da un punto en la curva
/// (`recover_from_prehash` con un `r` que no decomprime)— es un CALL
/// EXITOSO con el gas cobrado igual y el output VACÍO, nunca un halt.
///
/// **Corrección sobre la reconstrucción del spec (verificada contra el
/// source, no asumida): "s" alto NO se rechaza.** `k256`
/// (`ecdsa::Signature::normalize_s`) normaliza cualquier `s` alto a su
/// complemento `n - s` y flipea el bit de paridad de `v` — la EIP-2 de "low
/// s" es una regla de VALIDACIÓN DE TX (`Transaction.sender`, fuera de este
/// slice), no del precompile. Una firma de `s` alto recupera la MISMA
/// dirección que su contraparte de `s` bajo (malleability clásica de
/// secp256k1) — ver el fixture `ecrecover.json`.
fn ecrecover(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if ECRECOVER_GAS > gas_limit {
        return Err(());
    }
    let padded = right_pad(input, ECRECOVER_INPUT_LEN);
    let empty = || {
        Ok(Output {
            gas_used: ECRECOVER_GAS,
            data: Bytes::new(),
        })
    };
    // `v`: entero big-endian de 32 bytes, válido solo si vale 27 o 28.
    let Some(v_byte) = padded.get(63).copied() else {
        return empty();
    };
    if !padded[32..63].iter().all(|byte| *byte == 0) || !matches!(v_byte, 27 | 28) {
        return empty();
    }
    let recid_byte = v_byte - 27;

    let Some(address) = recover_address(&padded[64..128], recid_byte, &padded[0..32]) else {
        return empty();
    };
    Ok(Output {
        gas_used: ECRECOVER_GAS,
        data: address,
    })
}

/// `None` = firma inválida en cualquiera de sus formas (rango de `r`/`s`,
/// `RecoveryId` inválido — inalcanzable acá porque `recid_byte` ya viene de
/// `{0,1}` tras el `v` normalizado, o recuperación que no da un punto
/// válido). El caller lo traduce a "éxito con output vacío" (§4).
fn recover_address(sig_bytes: &[u8], recid_byte: u8, msg: &[u8]) -> Option<Bytes> {
    let signature: [u8; 64] = sig_bytes.try_into().ok()?;
    let message: [u8; 32] = msg.try_into().ok()?;
    let public_key = Active::secp256k1_ecrecover(&message, &signature, recid_byte).ok()?;
    // Layout de revm (`secp256k1/k256.rs`): keccak256 de los 64 bytes de
    // punto sin comprimir, los primeros 12 bytes del hash se ponen en cero y
    // el resto queda como los 20 bytes de la dirección, left-padded a 32.
    // El keccak es del motor: eso es Ethereum, no secp256k1.
    let mut hash = keccak256(public_key);
    hash.0[..12].fill(0);
    Some(Bytes::copy_from_slice(hash.as_slice()))
}

/// P256VERIFY (`0x0100`, EIP-7951): verificación ECDSA sobre secp256r1.
///
/// **"MUST NOT revert under any circumstances"**: mientras alcance el gas, el
/// CALL siempre sale exitoso. Una verificación que no cierra —o un input que
/// ni siquiera es un candidato— es un **éxito con output vacío y los 6 900
/// cobrados igual**, la misma forma que ECRECOVER. El único `Err(())` es no
/// tener gas, que el caller traduce al OOG normal de cualquier sub-frame.
///
/// # Dónde vive cada regla, y por qué esa repartición
///
/// El largo exacto, los rangos de `r`/`s` y que las coordenadas sean elementos
/// del campo son **política de EIP** y se chequean acá, antes de llamar al
/// seam. La matemática —punto en la curva, punto al infinito, la verificación
/// misma— es del seam.
///
/// Contra el provider de referencia esa repartición es **redundante**: `p256`
/// rechaza por su cuenta un `r` fuera de rango o una coordenada `>= p`, así
/// que sacar estos chequeos no cambiaría un solo resultado. Existen igual
/// porque la regla tiene que ser **una sola y del motor** para los N
/// providers: un acelerador decide su propia política de decodificación
/// adentro, y ahí la redundancia deja de serlo. Los pinean tests propios, que
/// es lo que corresponde a una regla que el corpus no puede ver.
///
/// # Sin low-s
///
/// EIP-7951 **no** tiene regla de `s` bajo: una firma de `s` alto verifica. El
/// `normalize_s` de secp256k1 no tiene contraparte acá, y meterlo sería
/// rechazar firmas que el protocolo acepta.
fn p256verify(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if P256VERIFY_GAS > gas_limit {
        return Err(());
    }
    let failed = || {
        Ok(Output {
            gas_used: P256VERIFY_GAS,
            data: Bytes::new(),
        })
    };

    if input.len() != P256VERIFY_INPUT_LEN {
        return failed();
    }
    // Los cinco campos salen de un input de largo ya verificado, así que cada
    // `try_into` es infalible por construcción; un `else` fail-closed en vez de
    // un `unwrap` mantiene el módulo sin un solo panic alcanzable.
    let (Ok(message_hash), Ok(r), Ok(s), Ok(qx), Ok(qy)) = (
        <[u8; P256_WORD_LEN]>::try_from(&input[0..32]),
        <[u8; P256_WORD_LEN]>::try_from(&input[32..64]),
        <[u8; P256_WORD_LEN]>::try_from(&input[64..96]),
        <[u8; P256_WORD_LEN]>::try_from(&input[96..128]),
        <[u8; P256_WORD_LEN]>::try_from(&input[128..160]),
    ) else {
        return failed();
    };

    if !is_p256_scalar(&r) || !is_p256_scalar(&s) {
        return failed();
    }
    if !is_p256_field_element(&qx) || !is_p256_field_element(&qy) {
        return failed();
    }

    // Todo lo que no sea un `Ok(true)` es "no verificó": un provider que no
    // pueda hacer la operación no puede producir un éxito.
    if Active::secp256r1_verify(&message_hash, &r, &s, &qx, &qy) == Ok(true) {
        let mut word = [0u8; 32];
        word[31] = 1;
        Ok(Output {
            gas_used: P256VERIFY_GAS,
            data: Bytes::copy_from_slice(&word),
        })
    } else {
        failed()
    }
}

/// `0 < valor < n`: el rango que EIP-7951 le exige a `r` y a `s`. Los dos
/// bordes cuentan — `0` y `n` son rechazos, y `n` es el que un `<=` mal puesto
/// dejaría pasar.
fn is_p256_scalar(bytes: &[u8; P256_WORD_LEN]) -> bool {
    let value = U256::from_be_bytes(*bytes);
    !value.is_zero() && value < P256_N
}

/// `valor < p`: lo que EIP-7951 le exige a `qx` y a `qy`. **Cero sí es un
/// elemento del campo válido** y no se rechaza acá: `(0, 0)` lo rechaza la
/// curva, que es de quien es esa regla.
fn is_p256_field_element(bytes: &[u8; P256_WORD_LEN]) -> bool {
    U256::from_be_bytes(*bytes) < P256_P
}

/// Right-pad con ceros hasta `len` (ECRECOVER siempre lee una ventana fija de
/// 128 bytes, con o sin suficiente input — mismo `right_pad` de revm). Si
/// `input` es más largo que `len`, se trunca (no es el caso de ECRECOVER,
/// pero MODEXP lo reusa para tallar el header de 96 bytes exactos de un
/// input arbitrariamente largo).
fn right_pad(input: &[u8], len: usize) -> Vec<u8> {
    let mut out = alloc::vec![0u8; len];
    let n = input.len().min(len);
    out[..n].copy_from_slice(&input[..n]);
    out
}

/// MODEXP (`0x05`, EIP-198, repriced por EIP-2565/Berlin — el repricing
/// vigente para Cancun+Prague, NO Osaka). Verificado contra el source real de
/// `revm-precompile` =34.0.0 vendoreado (`modexp.rs::{berlin_run,
/// berlin_gas_calc, calculate_iteration_count, run_inner}`) — no
/// reconstrucción de memoria.
///
/// A diferencia de ECRECOVER, bajo Berlin MODEXP NO tiene un
/// modo "éxito con output vacío" propio del algoritmo: cualquier terna
/// `(base, exponente, módulo)` bien formada produce un resultado real y
/// consume gas real. El ÚNICO `Err(())` es "no se puede correr" — sin gas
/// suficiente (incluido el caso de un `base_len`/`mod_len` declarado que no
/// entra en `usize`, que revm modela con su propio halt reason pero que acá
/// comparte el mismo `Err(())` del resto del módulo, mismo criterio que 012).
fn modexp(input: &[u8], gas_limit: u64, spec: Spec) -> Result<Output, ()> {
    let min_gas = if spec.is_enabled(Spec::Osaka) {
        MODEXP_OSAKA_MIN_GAS
    } else {
        MODEXP_BERLIN_MIN_GAS
    };
    if min_gas > gas_limit {
        return Err(());
    }

    // Header: 3 longitudes de 32 bytes big-endian. `right_pad` tolera un
    // input más corto (o más largo) que 96 bytes.
    let header = right_pad(input, MODEXP_HEADER_LEN);
    let base_len_word = u256_at(&header, 0);
    let exp_len_word = u256_at(&header, 32);
    let mod_len_word = u256_at(&header, 64);

    // EIP-7823 (Osaka): los tres largos tienen un borde INCLUSIVO de 1024
    // bytes. Se chequea todavía en U256, antes de cualquier cast, para que un
    // header hostil enorme no pueda truncarse ni tomar una ruta distinta.
    if spec.is_enabled(Spec::Osaka) {
        let limit = U256::from(MODEXP_OSAKA_MAX_LEN);
        if base_len_word > limit || exp_len_word > limit || mod_len_word > limit {
            return Err(());
        }
    }

    // `base_len`/`mod_len` gobiernan cuánto se asigna más abajo: si el valor
    // declarado no entra en `usize`, fail-closed explícito (NUNCA wrapping o
    // truncar en silencio). `exp_len` en cambio satura a `usize::MAX` —igual
    // que revm— porque no gobierna ninguna asignación por sí solo (ver nota
    // de seguridad debajo del atajo base_len==0&&mod_len==0): un `exp_len`
    // absurdo siempre termina rechazado por el chequeo de gas.
    let base_len = usize::try_from(base_len_word).map_err(|_| ())?;
    let mod_len = usize::try_from(mod_len_word).map_err(|_| ())?;
    let exp_len = usize::try_from(exp_len_word).unwrap_or(usize::MAX);

    let body = input.get(MODEXP_HEADER_LEN..).unwrap_or(&[]);
    let exp_highp = modexp_exp_highp(body, base_len, exp_len);

    let gas_used = modexp_gas(base_len, exp_len, mod_len, exp_highp, spec);
    if gas_used > gas_limit {
        return Err(());
    }

    // Atajo de revm: módulo Y base vacíos ⇒ éxito inmediato con output
    // vacío, el gas YA calculado se cobra igual. Corre ANTES de tallar/
    // asignar el input real — es la guarda que hace inalcanzable el caso
    // patológico de un `exp_len` saturado a `usize::MAX` con un
    // `right_pad(body, total_len)` de ese tamaño: solo llega acá si
    // `max(base_len, mod_len) == 0`, y en ese caso `multiplication_
    // complexity` (gobernada por `max_len`) es CERO, así que CUALQUIER
    // `exp_len` (por más absurdo que sea) da el piso de gas del fork —
    // el único escenario donde un `exp_len` no acotado podría sobrevivir el
    // chequeo de gas de arriba, y es EXACTAMENTE el que este atajo
    // intercepta antes de asignar nada proporcional a `exp_len`.
    if base_len == 0 && mod_len == 0 {
        return Ok(Output {
            gas_used,
            data: Bytes::new(),
        });
    }

    let total_len = base_len.saturating_add(exp_len).saturating_add(mod_len);
    let padded = right_pad(body, total_len);
    let (base, rest) = padded.split_at(base_len);
    let (exponent, modulus) = rest.split_at(exp_len);
    debug_assert_eq!(modulus.len(), mod_len);

    let output = Active::modexp(base, exponent, modulus);
    Ok(Output {
        gas_used,
        data: left_pad_modexp_output(&output, mod_len),
    })
}

/// Lee una palabra de 32 bytes big-endian en `bytes[offset..offset+32]`,
/// cero si `bytes` no llega hasta ahí (fail-closed vía `get`, sin indexar
/// crudo — `bytes` siempre tiene exactamente `MODEXP_HEADER_LEN` acá, pero la
/// función no depende de esa invariante para ser segura).
fn u256_at(bytes: &[u8], offset: usize) -> U256 {
    let mut word = [0u8; 32];
    if let Some(slice) = bytes.get(offset..offset.saturating_add(32)) {
        word.copy_from_slice(slice);
    }
    U256::from_be_bytes(word)
}

/// `ADJUSTED_EXPONENT_LENGTH` de EIP-2565: los primeros `min(exp_len, 32)`
/// bytes REALES del exponente (offset `base_len` en `body`, right-pad si
/// falta), reinterpretados como el entero de 32 bytes que resulta de
/// left-pad-earlos — NO un right-pad ingenuo. Si `exp_len < 32`, esto
/// reconstruye el valor exacto del exponente (que cabe entero en esos
/// bytes); si `exp_len >= 32`, son los 32 bytes más significativos, usados
/// solo para estimar el costo (no el valor real completo).
fn modexp_exp_highp(body: &[u8], base_len: usize, exp_len: usize) -> U256 {
    let window_len = exp_len.min(32);
    // Bytes REALES disponibles en la ventana `[base_len, base_len+window_len)`
    // — clampeados a `body.len()` en ambos extremos (fail-closed vía `min`,
    // sin indexar crudo): si `body` no llega tan lejos, el resto de la
    // ventana queda implícitamente en cero (right-pad).
    let available_start = base_len.min(body.len());
    let available_end = body.len().min(base_len.saturating_add(window_len));
    let available = &body[available_start..available_end];

    let mut padded = [0u8; 32];
    // Left-pad de la ventana (right-padded) a 32 bytes: los bytes reales van
    // al FINAL del buffer, dejando el resto (incluida la cola right-padded
    // de la ventana) en cero.
    let dest_start = padded.len().saturating_sub(window_len);
    padded[dest_start..dest_start.saturating_add(available.len())].copy_from_slice(available);
    U256::from_be_bytes(padded)
}

/// Gas de MODEXP: EIP-2565 (Berlin..Prague) `max(200, complexity ·
/// iteration_count / 3)` y EIP-7883 (Osaka) `max(500, complexity ·
/// iteration_count)`. Todo el producto intermedio corre en `U256` (igual que
/// revm) para no desbordar `u64` con un `max_len`/`iteration_count`
/// adversarial, y el resultado se satura de vuelta a `u64` al final: un input
/// patológico da un costo enorme (rechazado por el chequeo de gas del caller),
/// nunca un panic ni un wrapping silencioso.
fn modexp_gas(base_len: usize, exp_len: usize, mod_len: usize, exp_highp: U256, spec: Spec) -> u64 {
    let is_osaka = spec.is_enabled(Spec::Osaka);
    let max_len = u64::try_from(base_len.max(mod_len)).unwrap_or(u64::MAX);
    // `ceil(max_len/8)`: fail-closed (satura a un `words` enorme) ante el
    // overflow inalcanzable de `max_len + 7` cuando `max_len` ya está cerca
    // de `u64::MAX` — un `words` enorme solo empuja el gas hacia arriba,
    // nunca hacia abajo.
    let words = max_len.saturating_add(7) / 8;
    // `words < 2^64` ⇒ `words² < 2^128`, el factor 2 de Osaka deja `< 2^129`
    // e `iteration_count < 2^64` acota el producto final por debajo de 2^193:
    // ningún `checked_mul` puede fallar en `U256`. Si alguno fallara igual,
    // se satura a `U256::MAX`, que solo puede encarecer la llamada.
    let words_squared = U256::from(words)
        .checked_mul(U256::from(words))
        .unwrap_or(U256::MAX);
    let multiplication_complexity = if !is_osaka {
        words_squared
    } else if max_len <= 32 {
        U256::from(MODEXP_OSAKA_MIN_COMPLEXITY)
    } else {
        U256::from(MODEXP_OSAKA_COMPLEXITY_FACTOR)
            .checked_mul(words_squared)
            .unwrap_or(U256::MAX)
    };

    let exp_len = u64::try_from(exp_len).unwrap_or(u64::MAX);
    let iteration_multiplier = if is_osaka {
        MODEXP_OSAKA_ITERATION_MULTIPLIER
    } else {
        MODEXP_BERLIN_ITERATION_MULTIPLIER
    };
    let iteration_count = modexp_iteration_count(exp_len, exp_highp, iteration_multiplier);

    let product = multiplication_complexity
        .checked_mul(U256::from(iteration_count))
        .unwrap_or(U256::MAX);
    // Osaka elimina el divisor; antes es la constante 3, nunca cero.
    let gas = if is_osaka {
        product
    } else {
        product / U256::from(MODEXP_GAS_DIVISOR)
    };
    let gas: u64 = gas.saturating_to();
    gas.max(if is_osaka {
        MODEXP_OSAKA_MIN_GAS
    } else {
        MODEXP_BERLIN_MIN_GAS
    })
}

/// `calculate_iteration_count` de EIP-2565, verificado contra revm.
fn modexp_iteration_count(exp_len: u64, exp_highp: U256, multiplier: u64) -> u64 {
    let bit_len = exp_highp.bit_len() as u64;
    let count = if exp_len <= 32 && exp_highp.is_zero() {
        0
    } else if exp_len <= 32 {
        // `exp_highp != 0` en esta rama (la rama de arriba ya cubrió el
        // cero) ⇒ `bit_len >= 1`, la resta nunca desborda — `saturating_sub`
        // igual, por si el invariante alguna vez deja de sostenerse.
        bit_len.saturating_sub(1)
    } else {
        multiplier
            .saturating_mul(exp_len.saturating_sub(32))
            .saturating_add(bit_len.max(1).saturating_sub(1))
    };
    count.max(1)
}

/// Left-pad del resultado de `aurora_engine_modexp::modexp` a EXACTAMENTE
/// `mod_len` bytes (el resultado de un módulo nunca excede su propio largo
/// en bytes, pero el `min`/`saturating_sub` de acá no depende de esa
/// invariante para ser seguro).
fn left_pad_modexp_output(output: &[u8], mod_len: usize) -> Bytes {
    let n = output.len().min(mod_len);
    let mut result = alloc::vec![0u8; mod_len];
    result[mod_len.saturating_sub(n)..].copy_from_slice(&output[output.len().saturating_sub(n)..]);
    Bytes::from(result)
}

/// BN254 ADD/MUL/PAIRING. A diferencia de
/// ECRECOVER/MODEXP, esta familia SÍ tiene fallos propios del algoritmo (un
/// punto que no es miembro válido del campo, que no está en la curva o que
/// no está en el subgrupo correcto) — verificado contra
/// `revm-precompile::interface.rs::PrecompileHalt`/`call_eth_precompile`:
/// CUALQUIER variante de `PrecompileHalt` (`OutOfGas` incluido) se traduce
/// al MISMO `PrecompileOutput::halt`, sin distinción de tratamiento — el
/// `Err(())` único y compartido de este módulo sigue siendo el
/// modelo correcto, no hace falta un segundo tipo de fallo.
///
/// Backend real: `arkworks` (`ark-bn254`/`ark-ec`/`ark-ff`/`ark-serialize`),
/// el MISMO que el `revm` pineado acá activa sin el feature `bn` (research
/// de, re-confirmado en el de este task).
/// Verificado línea a línea contra `revm-precompile-34.0.0/src/bn254/
/// arkworks.rs` — no reconstrucción de memoria.
/// ADD (`0x06`). Costo FLAT.
fn bn254_add(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if BN254_ADD_GAS > gas_limit {
        return Err(());
    }
    let padded = right_pad(input, BN254_ADD_INPUT_LEN);
    let p1: [u8; BN254_G1_LEN] = padded[..G1_LEN].try_into().map_err(|_| ())?;
    let p2: [u8; BN254_G1_LEN] = padded[G1_LEN..].try_into().map_err(|_| ())?;
    Ok(Output {
        gas_used: BN254_ADD_GAS,
        data: Bytes::copy_from_slice(&Active::bn254_g1_add(&p1, &p2)?),
    })
}

/// MUL (`0x07`). Costo FLAT.
fn bn254_mul(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if BN254_MUL_GAS > gas_limit {
        return Err(());
    }
    let padded = right_pad(input, BN254_MUL_INPUT_LEN);
    let point: [u8; BN254_G1_LEN] = padded[..G1_LEN].try_into().map_err(|_| ())?;
    let scalar: [u8; BN254_SCALAR_LEN] = padded[G1_LEN..G1_LEN + BN254_SCALAR_LEN]
        .try_into()
        .map_err(|_| ())?;
    Ok(Output {
        gas_used: BN254_MUL_GAS,
        data: Bytes::copy_from_slice(&Active::bn254_g1_mul(&point, &scalar)?),
    })
}

/// PAIRING (`0x08`). Gas `45000 + 34000·k` con `k = ⌊len/192⌋`:
/// el gas se calcula con la división ENTERA incluso si `len` no es
/// múltiplo exacto — el chequeo de gas corre ANTES que el chequeo de largo
/// exacto, mismo orden que `run_pair` de revm). Sin right-pad: el input se
/// parte en bloques de 192 bytes exactos.
///
/// Input vacío ⇒ éxito, `true` (— **a diferencia de
/// EIP-2537/BLS12-381, que rechaza el input vacío; no generalizar**).
/// Un par con G1 o G2 al infinito se SALTEA del cómputo real; si todos los
/// pares terminan salteados (o el input era vacío), el resultado es `true`
/// por vacuidad.
fn bn254_pairing(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    let num_pairs = input.len() / BN254_PAIR_ELEMENT_LEN;
    let num_pairs_u64 = u64::try_from(num_pairs).map_err(|_| ())?;
    let gas_used = BN254_PAIRING_BASE_GAS
        .checked_add(
            BN254_PAIRING_PER_POINT_GAS
                .checked_mul(num_pairs_u64)
                .ok_or(())?,
        )
        .ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }
    if !input.len().is_multiple_of(BN254_PAIR_ELEMENT_LEN) {
        return Err(());
    }

    // Los pares se pasan COMPLETOS al seam, incluidos los que tienen un punto
    // al infinito: el salteo de esos pares es del cómputo (`e(∞, Q) = 1`), no
    // de la validación, y filtrarlos de este lado dejaría puntos inválidos sin
    // validar.
    let mut pairs = Vec::with_capacity(num_pairs);
    for index in 0..num_pairs {
        let start = index.saturating_mul(BN254_PAIR_ELEMENT_LEN);
        let g1: [u8; BN254_G1_LEN] = input[start..start + G1_LEN].try_into().map_err(|_| ())?;
        let g2: [u8; BN254_G2_LEN] = input[start + G1_LEN..start + BN254_PAIR_ELEMENT_LEN]
            .try_into()
            .map_err(|_| ())?;
        pairs.push((g1, g2));
    }

    let holds = Active::bn254_pairing_check(&pairs)?;
    let mut data = [0u8; 32];
    if holds {
        data[31] = 1;
    }
    Ok(Output {
        gas_used,
        data: Bytes::copy_from_slice(&data),
    })
}

/// `<4 bytes rounds><64 bytes h><128 bytes m><8 bytes t_0><8 bytes t_1><1 byte f>`
/// (EIP-152). Sin dependencia externa: la función de compresión de BLAKE2b
/// se porta de `revm-precompile-34.0.0/src/blake2.rs::algo` (rama PORTABLE
/// únicamente — la rama `avx2` no aplica a `no_std`/RISC-V).
const BLAKE2F_INPUT_LEN: usize = 213;
/// `F_ROUND` de revm: el único precompile hasta ahora sin piso ni costo
/// flat — `rounds == 0` cuesta `0` y tiene éxito.
const BLAKE2F_ROUND_GAS: u64 = 1;

/// BLAKE2F (`0x09`). A diferencia de TODOS los precompiles anteriores
/// (ECRECOVER/SHA256/RIPEMD160/IDENTITY/MODEXP/BN254, que toleran un input
/// más corto que lo declarado vía right-pad), el largo tiene que ser
/// EXACTAMENTE 213 bytes — verificado ANTES del gas. `h`/
/// `m`/`t_0`/`t_1` son LITTLE-ENDIAN (al revés de la convención big-endian
/// de todos los precompiles anteriores); `rounds` es la ÚNICA excepción,
/// big-endian, verificado contra `blake2.rs::run`.
fn blake2f(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if input.len() != BLAKE2F_INPUT_LEN {
        return Err(());
    }

    let rounds = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    let gas_used = u64::from(rounds).checked_mul(BLAKE2F_ROUND_GAS).ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }

    let f = match input[212] {
        0 => false,
        1 => true,
        _ => return Err(()),
    };

    let mut h = [0u64; 8];
    for (word, chunk) in h.iter_mut().zip(input[4..68].chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().unwrap_or([0u8; 8]));
    }

    let mut m = [0u64; 16];
    for (word, chunk) in m.iter_mut().zip(input[68..196].chunks_exact(8)) {
        *word = u64::from_le_bytes(chunk.try_into().unwrap_or([0u8; 8]));
    }

    let t_0 = u64::from_le_bytes(input[196..204].try_into().unwrap_or([0u8; 8]));
    let t_1 = u64::from_le_bytes(input[204..212].try_into().unwrap_or([0u8; 8]));

    blake2b::compress(rounds, &mut h, &m, [t_0, t_1], f);

    let mut data = [0u8; 64];
    for (chunk, word) in data.chunks_exact_mut(8).zip(h.iter()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Ok(Output {
        gas_used,
        data: Bytes::copy_from_slice(&data),
    })
}

/// Puerto directo de `revm-precompile-34.0.0/src/blake2.rs::algo` (rama
/// PORTABLE). No es una reimplementación: los nombres, el orden y la
/// aritmética son los mismos, solo cambia dónde vive el código — es
/// criptografía verificada, no se re-deriva (mismo principio de "no rolear
/// cripto propia" aplicado a copiar en vez de reescribir).
mod blake2b {
    /// RFC 7693 §2.7.
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];

    #[allow(clippy::many_single_char_names)]
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        let mut va = v[a];
        let mut vb = v[b];
        let mut vc = v[c];
        let mut vd = v[d];

        va = va.wrapping_add(vb).wrapping_add(x);
        vd = (vd ^ va).rotate_right(32);
        vc = vc.wrapping_add(vd);
        vb = (vb ^ vc).rotate_right(24);

        va = va.wrapping_add(vb).wrapping_add(y);
        vd = (vd ^ va).rotate_right(16);
        vc = vc.wrapping_add(vd);
        vb = (vb ^ vc).rotate_right(63);

        v[a] = va;
        v[b] = vb;
        v[c] = vc;
        v[d] = vd;
    }

    fn round(v: &mut [u64; 16], m: &[u64; 16], r: usize) {
        let s = &SIGMA[r % 10];
        g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);

        g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }

    /// `t`: `[t_0, t_1]` (offset counter). `f`: bandera de último bloque.
    pub(super) fn compress(rounds: u32, h: &mut [u64; 8], m: &[u64; 16], t: [u64; 2], f: bool) {
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);

        v[12] ^= t[0];
        v[13] ^= t[1];
        if f {
            v[14] = !v[14];
        }
        for i in 0..rounds as usize {
            round(&mut v, m, i);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// `<versioned_hash 32><z 32><y 32><commitment 48><proof 48>` (EIP-4844).
/// EXACTO, sin right-pad (mismo criterio estricto que
/// BLAKE2F). `z`/`y` son escalares big-endian — al revés de la trampa
/// little-endian de BLAKE2F, verificar contra el source, no
/// asumir consistencia entre slices.
const KZG_INPUT_LEN: usize = 192;
/// Costo FLAT — el más simple de los seis precompiles
/// en este eje: ni por bytes (SHA256/RIPEMD160) ni por rounds (BLAKE2F) ni
/// por puntos (BN254 PAIRING).
const KZG_GAS: u64 = 50_000;
/// `VERSIONED_HASH_VERSION_KZG` de EIP-4844.
const KZG_VERSIONED_HASH_VERSION: u8 = 0x01;

/// `[τ]₂` de la ceremonia KZG de Ethereum (`trusted_setup_4096.json`,
/// `g2_monomial_1`) — punto PÚBLICO, no un secreto. Copiado byte a byte de
/// `revm-precompile-34.0.0/src/bls12_381_const.rs::
/// TRUSTED_SETUP_TAU_G2_BYTES` (/`Leer antes`; generado con
/// Python `bytes.fromhex(...)` para evitar un error de transcripción a
/// mano en un array de 96 bytes).
#[rustfmt::skip]
const KZG_TRUSTED_SETUP_TAU_G2_BYTES: [u8; 96] = [
    0xb5, 0xbf, 0xd7, 0xdd, 0x8c, 0xde, 0xb1, 0x28, 0x84, 0x3b, 0xc2, 0x87,
    0x23, 0x0a, 0xf3, 0x89, 0x26, 0x18, 0x70, 0x75, 0xcb, 0xfb, 0xef, 0xa8,
    0x10, 0x09, 0xa2, 0xce, 0x61, 0x5a, 0xc5, 0x3d, 0x29, 0x14, 0xe5, 0x87,
    0x0c, 0xb4, 0x52, 0xd2, 0xaf, 0xaa, 0xab, 0x24, 0xf3, 0x49, 0x9f, 0x72,
    0x18, 0x5c, 0xbf, 0xee, 0x53, 0x49, 0x27, 0x14, 0x73, 0x44, 0x29, 0xb7,
    0xb3, 0x86, 0x08, 0xe2, 0x39, 0x26, 0xc9, 0x11, 0xcc, 0xec, 0xea, 0xc9,
    0xa3, 0x68, 0x51, 0x47, 0x7b, 0xa4, 0xc6, 0x0b, 0x08, 0x70, 0x41, 0xde,
    0x62, 0x10, 0x00, 0xed, 0xc9, 0x8e, 0xda, 0xda, 0x20, 0xc1, 0xde, 0xf2,
];

/// `FIELD_ELEMENTS_PER_BLOB` (4096, u256 big-endian) ++ `BLS_MODULUS` (32
/// bytes big-endian) — el output de ÉXITO es CONSTANTE, no derivado del
/// cómputo. Copiado byte a byte de `RETURN_VALUE` en
/// `kzg_point_evaluation.rs`, mismo criterio de generación que
/// `KZG_TRUSTED_SETUP_TAU_G2_BYTES`.
#[rustfmt::skip]
const KZG_RETURN_VALUE: [u8; 64] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x73, 0xed, 0xa7, 0x53,
    0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x01,
];

/// KZG point evaluation (`0x0A`, EIP-4844). Verifica que `commitment`
/// evalúa a `y` en el punto `z` (formalmente: `p(z) = y` para el polinomio
/// comprometido por `commitment`), usando `proof` como testigo — vía el
/// pairing check de la Spec §5, puerto directo de
/// `kzg_point_evaluation/arkworks.rs::verify_kzg_proof` de revm.
///
/// A diferencia de BN254 (que reduce escalares fuera de rango módulo el
/// orden del grupo, `read_scalar`), `z`/`y` acá deben ser CANÓNICOS —
/// `read_scalar_canonical` de revm, portado como `read_canonical_scalar`.
fn kzg_point_evaluation(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if KZG_GAS > gas_limit {
        return Err(());
    }
    if input.len() != KZG_INPUT_LEN {
        return Err(());
    }

    let versioned_hash = &input[0..32];
    let z = &input[32..64];
    let y = &input[64..96];
    let commitment = &input[96..144];
    let proof = &input[144..192];

    if kzg_versioned_hash(commitment) != versioned_hash {
        return Err(());
    }

    let commitment_point = read_kzg_g1_compressed(commitment)?;
    let proof_point = read_kzg_g1_compressed(proof)?;
    let z_fr = read_canonical_scalar(z)?;
    let y_fr = read_canonical_scalar(y)?;

    if !verify_kzg_proof(&commitment_point, &z_fr, &y_fr, &proof_point)? {
        return Err(());
    }

    Ok(Output {
        gas_used: KZG_GAS,
        data: Bytes::copy_from_slice(&KZG_RETURN_VALUE),
    })
}

/// `VERSIONED_HASH_VERSION_KZG ++ sha256(commitment)[1..]` — mismo `sha256`
/// (`SHA256`, `0x02`), sin dependencia nueva para esto.
fn kzg_versioned_hash(commitment: &[u8]) -> [u8; 32] {
    let mut hash: [u8; 32] = sha256(commitment)[..].try_into().unwrap_or([0u8; 32]);
    hash[0] = KZG_VERSIONED_HASH_VERSION;
    hash
}

/// Parsea un punto G1 COMPRIMIDO (48 bytes) de BLS12-381. Input EXTERNO: la
/// descompresión del seam es CHECKED (valida curva + subgrupo).
fn read_kzg_g1_compressed(bytes: &[u8]) -> Result<[u8; BLS12_G1_LEN], ()> {
    let compressed: [u8; BLS12_G1_COMPRESSED_LEN] = bytes.try_into().map_err(|_| ())?;
    Active::bls12_g1_decompress(&compressed)
}

/// Lee un escalar de 32 bytes big-endian y rechaza representaciones NO
/// canónicas. A diferencia del escalar de MUL en BN254 (que tolera cualquier
/// valor porque no lo necesita canónico), EIP-4844 exige que `z`/`y` lo sean —
/// y **esa exigencia es del EIP**, así que vive de este lado: el seam solo
/// contesta la pregunta de campo.
fn read_canonical_scalar(bytes: &[u8]) -> Result<[u8; BLS12_SCALAR_BYTES], ()> {
    let scalar: [u8; BLS12_SCALAR_BYTES] = bytes.try_into().map_err(|_| ())?;
    if !Active::bls12_scalar_is_canonical(&scalar) {
        return Err(());
    }
    Ok(scalar)
}

/// El pairing check de la Spec §5: `e(P-y, -G₂) · e(proof, X-z) == 1`, con
/// `P-y = commitment - [y]G₁` y `X-z = [τ]₂ - [z]G₂`.
///
/// **La composición se queda del lado del motor y no cruza el seam**, aunque el
/// estándar C tenga un `zkvm_kzg_point_eval` que hace el chequeo entero: ese
/// símbolo se lleva puesto el trusted setup, que es un parámetro del protocolo
/// y no matemática. Cada resta de puntos se expresa como un MSM
/// de dos términos con el escalar negado, que es lo que el seam sí ofrece.
fn verify_kzg_proof(
    commitment: &[u8; BLS12_G1_LEN],
    z: &[u8; BLS12_SCALAR_BYTES],
    y: &[u8; BLS12_SCALAR_BYTES],
    proof: &[u8; BLS12_G1_LEN],
) -> Result<bool, ()> {
    let g1 = Active::bls12_g1_generator()?;
    let g2 = Active::bls12_g2_generator()?;
    let tau_g2 = Active::bls12_g2_decompress(&KZG_TRUSTED_SETUP_TAU_G2_BYTES)?;

    let mut one = [0u8; BLS12_SCALAR_BYTES];
    one[BLS12_SCALAR_BYTES - 1] = 1;

    // `commitment - [y]G₁`
    let p_minus_y = Active::bls12_g1_msm(
        &[(*commitment, one), (g1, Active::bls12_scalar_neg(y))],
        true,
    )?;
    // `[τ]₂ - [z]G₂`
    let x_minus_z =
        Active::bls12_g2_msm(&[(tau_g2, one), (g2, Active::bls12_scalar_neg(z))], true)?;
    // `-G₂`
    let neg_g2 = Active::bls12_g2_msm(&[(g2, Active::bls12_scalar_neg(&one))], true)?;

    Active::bls12_pairing_check(&[(p_minus_y, neg_g2), (*proof, x_minus_z)], true)
}

// ------------------------------------------------------------ BLS12-381

/// EIP-2537. Un `Fp` de 48 bytes se codifica
/// padded a 64 (16 bytes de cero + el valor big-endian) — "32-byte
/// aligned" según el EIP. Padding no-cero es un fallo INMEDIATO (§3),
/// verificado ANTES de intentar parsear el valor.
const BLS12_FP_LENGTH: usize = 48;
const BLS12_PADDED_FP_LENGTH: usize = 64;
const BLS12_FP_PAD_BY: usize = BLS12_PADDED_FP_LENGTH - BLS12_FP_LENGTH;
/// Un G1 son 2 `Fp` padded (x, y).
const BLS12_PADDED_G1_LENGTH: usize = 2 * BLS12_PADDED_FP_LENGTH;
/// Un `Fp2` son 2 `Fp` padded (c0, c1) — orden DIRECTO, sin la inversión
/// de BN254 (verificado contra `arkworks.rs::read_fp2`: `Fq2::new(
/// fp_1, fp_2)` sin intercambiar, al revés de la trampa de G2 en BN254).
const BLS12_PADDED_FP2_LENGTH: usize = 2 * BLS12_PADDED_FP_LENGTH;
/// Un G2 son 2 `Fp2` padded (x, y) = 4 `Fp` padded (`x_c0, x_c1, y_c0,
/// y_c1`).
const BLS12_PADDED_G2_LENGTH: usize = 2 * BLS12_PADDED_FP2_LENGTH;
const BLS12_SCALAR_LENGTH: usize = 32;

const BLS12_G1_ADD_INPUT_LEN: usize = 2 * BLS12_PADDED_G1_LENGTH;
const BLS12_G1_MSM_PAIR_LEN: usize = BLS12_PADDED_G1_LENGTH + BLS12_SCALAR_LENGTH;
const BLS12_G2_ADD_INPUT_LEN: usize = 2 * BLS12_PADDED_G2_LENGTH;
const BLS12_G2_MSM_PAIR_LEN: usize = BLS12_PADDED_G2_LENGTH + BLS12_SCALAR_LENGTH;
const BLS12_PAIRING_PAIR_LEN: usize = BLS12_PADDED_G1_LENGTH + BLS12_PADDED_G2_LENGTH;

const BLS12_G1_ADD_GAS: u64 = 375;
const BLS12_G2_ADD_GAS: u64 = 600;
const BLS12_G1_MSM_BASE_GAS: u64 = 12_000;
const BLS12_G2_MSM_BASE_GAS: u64 = 22_500;
const BLS12_MSM_MULTIPLIER: u64 = 1_000;
const BLS12_PAIRING_OFFSET_GAS: u64 = 37_700;
const BLS12_PAIRING_PER_PAIR_GAS: u64 = 32_600;
const BLS12_MAP_FP_TO_G1_GAS: u64 = 5_500;
const BLS12_MAP_FP2_TO_G2_GAS: u64 = 23_800;

/// Tabla de descuento de G1MSM (EIP-2537), copiada byte a byte (con
/// Python, `bls12_381_const.rs::DISCOUNT_TABLE_G1_MSM`) para evitar un
/// error de transcripción a mano en un array de 128 `u16`.
#[rustfmt::skip]
const BLS12_DISCOUNT_TABLE_G1_MSM: [u16; 128] = [
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677, 673, 669, 665,
    661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627, 625, 623, 621, 619, 617, 615,
    613, 611, 609, 608, 606, 604, 603, 601, 599, 598, 596, 595, 593, 592, 591, 589, 588, 586, 585,
    584, 582, 581, 580, 579, 577, 576, 575, 574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563,
    562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545,
    544, 543, 542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531, 530, 529,
    528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
];
/// Tabla de descuento de G2MSM (EIP-2537), mismo criterio.
#[rustfmt::skip]
const BLS12_DISCOUNT_TABLE_G2_MSM: [u16; 128] = [
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717, 711, 704, 699,
    693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646, 643, 640, 637, 634, 632, 629,
    627, 624, 622, 620, 618, 615, 613, 611, 609, 607, 606, 604, 602, 600, 598, 597, 595, 593, 592,
    590, 589, 587, 586, 584, 583, 582, 580, 579, 578, 576, 575, 574, 573, 571, 570, 569, 568, 567,
    566, 565, 563, 562, 561, 560, 559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548,
    547, 546, 545, 545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535, 534, 533,
    532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
];

/// `(k · discount[min(k-1, len-1)] · base) / MSM_MULTIPLIER` (EIP-2537).
/// `k==0` no debería llegar acá en la práctica (el caller
/// ya rechaza largo `0` antes de calcular `k`), manejado fail-safe de
/// todas formas.
fn bls12_msm_gas(k: usize, discount_table: &[u16; 128], base: u64) -> Option<u64> {
    if k == 0 {
        return Some(0);
    }
    let index = (k - 1).min(discount_table.len() - 1);
    let discount = u64::from(discount_table[index]);
    (k as u64)
        .checked_mul(discount)?
        .checked_mul(base)?
        .checked_div(BLS12_MSM_MULTIPLIER)
}

/// Saca el padding de EIP-2537 de un `Fp`: 64 bytes (16 de cero + 48 del
/// valor) → los 48 canónicos. **Padding no-cero es un fallo INMEDIATO**, antes
/// de intentar parsear el valor — y ese chequeo es semántica del EIP, así que
/// se queda de este lado del seam.
fn bls12_unpad_fp(bytes: &[u8]) -> Result<[u8; BLS12_FP_LEN], ()> {
    let (padding, value) = bytes.split_at(BLS12_FP_PAD_BY);
    if !padding.iter().all(|byte| *byte == 0) {
        return Err(());
    }
    value.try_into().map_err(|_| ())
}

/// Saca el padding de un G1: 128 bytes padded → 96 canónicos.
fn bls12_unpad_g1(bytes: &[u8]) -> Result<[u8; BLS12_G1_LEN], ()> {
    let mut out = [0u8; BLS12_G1_LEN];
    for index in 0..2 {
        let chunk = &bytes[index * BLS12_PADDED_FP_LENGTH..(index + 1) * BLS12_PADDED_FP_LENGTH];
        out[index * BLS12_FP_LEN..(index + 1) * BLS12_FP_LEN]
            .copy_from_slice(&bls12_unpad_fp(chunk)?);
    }
    Ok(out)
}

/// Saca el padding de un G2: 256 bytes padded → 192 canónicos, en el orden
/// `x.c0, x.c1, y.c0, y.c1` (directo, sin la inversión de BN254).
fn bls12_unpad_g2(bytes: &[u8]) -> Result<[u8; BLS12_G2_LEN], ()> {
    let mut out = [0u8; BLS12_G2_LEN];
    for index in 0..4 {
        let chunk = &bytes[index * BLS12_PADDED_FP_LENGTH..(index + 1) * BLS12_PADDED_FP_LENGTH];
        out[index * BLS12_FP_LEN..(index + 1) * BLS12_FP_LEN]
            .copy_from_slice(&bls12_unpad_fp(chunk)?);
    }
    Ok(out)
}

/// Pone el padding de EIP-2537 de vuelta: cada `Fp` canónico de 48 bytes sale
/// como 64 (16 ceros + el valor big-endian).
fn bls12_pad(canonical: &[u8]) -> Bytes {
    let count = canonical.len() / BLS12_FP_LEN;
    let mut out = alloc::vec![0u8; count * BLS12_PADDED_FP_LENGTH];
    for index in 0..count {
        let dest = index * BLS12_PADDED_FP_LENGTH + BLS12_FP_PAD_BY;
        out[dest..dest + BLS12_FP_LEN]
            .copy_from_slice(&canonical[index * BLS12_FP_LEN..(index + 1) * BLS12_FP_LEN]);
    }
    Bytes::copy_from_slice(&out)
}

/// G1ADD (`0x0b`). Costo FLAT. SIN chequeo de subgrupo (— la
/// suma es una operación de grupo bien definida en la curva completa,
/// EIP-2537 lo especifica así explícitamente).
fn bls12_g1_add(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if BLS12_G1_ADD_GAS > gas_limit {
        return Err(());
    }
    if input.len() != BLS12_G1_ADD_INPUT_LEN {
        return Err(());
    }
    // `false`: G1ADD valida curva pero NO subgrupo. La política es de EIP-2537
    // y viaja como argumento — el provider no la elige.
    let a = bls12_unpad_g1(&input[..BLS12_PADDED_G1_LENGTH])?;
    let b = bls12_unpad_g1(&input[BLS12_PADDED_G1_LENGTH..])?;
    Ok(Output {
        gas_used: BLS12_G1_ADD_GAS,
        data: bls12_pad(&Active::bls12_g1_add(&a, &b, false)?),
    })
}

/// G2ADD (`0x0d`). Análogo de `bls12_g1_add`.
fn bls12_g2_add(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if BLS12_G2_ADD_GAS > gas_limit {
        return Err(());
    }
    if input.len() != BLS12_G2_ADD_INPUT_LEN {
        return Err(());
    }
    let a = bls12_unpad_g2(&input[..BLS12_PADDED_G2_LENGTH])?;
    let b = bls12_unpad_g2(&input[BLS12_PADDED_G2_LENGTH..])?;
    Ok(Output {
        gas_used: BLS12_G2_ADD_GAS,
        data: bls12_pad(&Active::bls12_g2_add(&a, &b, false)?),
    })
}

/// G1MSM (`0x0c`). Gas por tabla de descuento. CON chequeo
/// de subgrupo. Orden: parsear+validar el punto PRIMERO
/// (subgrupo incluido), DESPUÉS mirar si el scalar es cero y saltear
/// solo la contribución a la suma — un scalar cero no
/// exime al punto de ser válido.
fn bls12_g1_msm(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    let len = input.len();
    if len == 0 || !len.is_multiple_of(BLS12_G1_MSM_PAIR_LEN) {
        return Err(());
    }
    let k = len / BLS12_G1_MSM_PAIR_LEN;
    let gas_used =
        bls12_msm_gas(k, &BLS12_DISCOUNT_TABLE_G1_MSM, BLS12_G1_MSM_BASE_GAS).ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }

    // Los pares se pasan COMPLETOS, con escalar cero incluido: el punto se
    // valida igual, y saltear su contribución a la suma es del provider.
    let mut pairs = Vec::with_capacity(k);
    for i in 0..k {
        let start = i * BLS12_G1_MSM_PAIR_LEN;
        let point = bls12_unpad_g1(&input[start..start + BLS12_PADDED_G1_LENGTH])?;
        let scalar: [u8; BLS12_SCALAR_BYTES] = input
            [start + BLS12_PADDED_G1_LENGTH..start + BLS12_G1_MSM_PAIR_LEN]
            .try_into()
            .map_err(|_| ())?;
        pairs.push((point, scalar));
    }

    Ok(Output {
        gas_used,
        data: bls12_pad(&Active::bls12_g1_msm(&pairs, true)?),
    })
}

/// G2MSM (`0x0e`). Análogo de `bls12_g1_msm`.
fn bls12_g2_msm(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    let len = input.len();
    if len == 0 || !len.is_multiple_of(BLS12_G2_MSM_PAIR_LEN) {
        return Err(());
    }
    let k = len / BLS12_G2_MSM_PAIR_LEN;
    let gas_used =
        bls12_msm_gas(k, &BLS12_DISCOUNT_TABLE_G2_MSM, BLS12_G2_MSM_BASE_GAS).ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }

    let mut pairs = Vec::with_capacity(k);
    for i in 0..k {
        let start = i * BLS12_G2_MSM_PAIR_LEN;
        let point = bls12_unpad_g2(&input[start..start + BLS12_PADDED_G2_LENGTH])?;
        let scalar: [u8; BLS12_SCALAR_BYTES] = input
            [start + BLS12_PADDED_G2_LENGTH..start + BLS12_G2_MSM_PAIR_LEN]
            .try_into()
            .map_err(|_| ())?;
        pairs.push((point, scalar));
    }

    Ok(Output {
        gas_used,
        data: bls12_pad(&Active::bls12_g2_msm(&pairs, true)?),
    })
}

/// PAIRING (`0x0f`). Gas `32600·k + 37700`. Input vacío es FALLO
/// explícito — AL REVÉS de BN254/PAIRING, que trata el vacío como éxito
/// vacuo; no generalizar entre las dos familias.
/// Filtro de puntos al infinito ANTES del chequeo de subgrupo (EIP-2537
/// §6): un par con G1 O G2 al infinito se SALTEA del cómputo real, pero
/// el punto NO-infinito del par (si existe) SÍ se valida igual (parseo +
/// subgrupo). Si todos los pares terminan salteados, el resultado es
/// `true` por vacuidad.
fn bls12_pairing(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    let len = input.len();
    if len == 0 || !len.is_multiple_of(BLS12_PAIRING_PAIR_LEN) {
        return Err(());
    }
    let k = len / BLS12_PAIRING_PAIR_LEN;
    let k_u64 = u64::try_from(k).map_err(|_| ())?;
    let gas_used = BLS12_PAIRING_PER_PAIR_GAS
        .checked_mul(k_u64)
        .and_then(|value| value.checked_add(BLS12_PAIRING_OFFSET_GAS))
        .ok_or(())?;
    if gas_used > gas_limit {
        return Err(());
    }

    // Igual que BN254: los pares van COMPLETOS. Acá el motor ya validaba los
    // puntos de un par salteado; pasarlos al seam conserva esa validación en
    // vez de perderla en un filtro de este lado.
    let mut pairs = Vec::with_capacity(k);
    for i in 0..k {
        let start = i * BLS12_PAIRING_PAIR_LEN;
        let g1 = bls12_unpad_g1(&input[start..start + BLS12_PADDED_G1_LENGTH])?;
        let g2 =
            bls12_unpad_g2(&input[start + BLS12_PADDED_G1_LENGTH..start + BLS12_PAIRING_PAIR_LEN])?;
        pairs.push((g1, g2));
    }

    let holds = Active::bls12_pairing_check(&pairs, true)?;
    let mut data = [0u8; 32];
    if holds {
        data[31] = 1;
    }
    Ok(Output {
        gas_used,
        data: Bytes::copy_from_slice(&data),
    })
}

/// MAP_FP_TO_G1 (`0x10`). Costo FLAT. El resultado YA está en el
/// subgrupo correcto por construcción (`clear_cofactor`) — no hay
/// chequeo de subgrupo que hacer: el input es un `Fp`
/// arbitrario, no un punto, no hay noción de "estar en curva" que
/// validar en el input.
fn bls12_map_fp_to_g1(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if BLS12_MAP_FP_TO_G1_GAS > gas_limit {
        return Err(());
    }
    if input.len() != BLS12_PADDED_FP_LENGTH {
        return Err(());
    }
    let fp = bls12_unpad_fp(input)?;
    Ok(Output {
        gas_used: BLS12_MAP_FP_TO_G1_GAS,
        data: bls12_pad(&Active::bls12_map_fp_to_g1(&fp)?),
    })
}

/// MAP_FP2_TO_G2 (`0x11`). Análogo de `bls12_map_fp_to_g1`.
fn bls12_map_fp2_to_g2(input: &[u8], gas_limit: u64) -> Result<Output, ()> {
    if BLS12_MAP_FP2_TO_G2_GAS > gas_limit {
        return Err(());
    }
    if input.len() != BLS12_PADDED_FP2_LENGTH {
        return Err(());
    }
    let mut fp2 = [0u8; BLS12_FP2_LEN];
    fp2[..BLS12_FP_LEN].copy_from_slice(&bls12_unpad_fp(&input[..BLS12_PADDED_FP_LENGTH])?);
    fp2[BLS12_FP_LEN..].copy_from_slice(&bls12_unpad_fp(&input[BLS12_PADDED_FP_LENGTH..])?);
    Ok(Output {
        gas_used: BLS12_MAP_FP2_TO_G2_GAS,
        data: bls12_pad(&Active::bls12_map_fp2_to_g2(&fp2)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;

    // ------------------------------------------------ set de precompiles por fork

    /// Los forks en scope, en orden de activación.
    const SPECS: [Spec; 6] = [
        Spec::Paris,
        Spec::Shanghai,
        Spec::Cancun,
        Spec::Prague,
        Spec::Osaka,
        Spec::Amsterdam,
    ];

    fn addr(suffix: u16) -> Address {
        Address::new(precompile_address(suffix))
    }

    #[test]
    fn precompiles_of_forks_before_paris_are_active_in_every_spec_in_scope() {
        // El scope del motor arranca en Paris: Frontier (0x01-0x04), Byzantium
        // (0x05-0x08) e Istanbul (0x09) ya están activas en el fork más viejo
        // que este motor conoce.
        for id in ECRECOVER..=BLAKE2F {
            for spec in SPECS {
                assert_eq!(
                    precompile_for(addr(u16::from(id)), spec),
                    Some(id),
                    "0x{id:02x} debería estar activa en {spec:?}"
                );
            }
        }
    }

    #[test]
    fn kzg_point_evaluation_activates_in_cancun_not_before() {
        let kzg = addr(u16::from(KZG_POINT_EVALUATION));
        assert_eq!(precompile_for(kzg, Spec::Paris), None);
        assert_eq!(precompile_for(kzg, Spec::Shanghai), None);
        assert_eq!(
            precompile_for(kzg, Spec::Cancun),
            Some(KZG_POINT_EVALUATION)
        );
        assert_eq!(
            precompile_for(kzg, Spec::Prague),
            Some(KZG_POINT_EVALUATION)
        );
    }

    #[test]
    fn bls12_381_activates_in_prague_not_before() {
        for id in BLS12_G1_ADD..=BLS12_MAP_FP2_TO_G2 {
            let address = addr(u16::from(id));
            for spec in [Spec::Paris, Spec::Shanghai, Spec::Cancun] {
                assert_eq!(
                    precompile_for(address, spec),
                    None,
                    "0x{id:02x} NO debería existir en {spec:?}"
                );
            }
            assert_eq!(precompile_for(address, Spec::Prague), Some(id));
        }
    }

    #[test]
    fn an_address_outside_the_set_is_never_a_precompile() {
        for spec in SPECS {
            assert_eq!(precompile_for(Address::ZERO, spec), None);
            // Justo después de la última BLS: cuenta vacía normal, en todo fork.
            assert_eq!(precompile_for(addr(0x12), spec), None);
            // Y la dirección que sigue a `P256VERIFY`, que no es de nadie en
            // ningún fork: el set no es un rango ni siquiera en su extremo
            // nuevo.
            assert_eq!(precompile_for(addr(0x0101), spec), None);
        }
    }

    /// La resolución mira la dirección COMPLETA, no el último byte.
    ///
    /// `0x0000…0101` termina en `0x01` igual que ECRECOVER: una tabla indexada
    /// por `addr[19]` la confundiría con un precompile. Es el test que fija la
    /// estructura, no un caso que el set de EF ejercite hoy.
    #[test]
    fn resolution_is_by_full_address_not_by_last_byte() {
        for spec in SPECS {
            assert_eq!(precompile_for(addr(0x0101), spec), None);
            assert_eq!(precompile_for(addr(0x0a0a), spec), None);

            let mut bytes = [0u8; 20];
            bytes[0] = 0x01;
            bytes[19] = ECRECOVER;
            assert_eq!(precompile_for(Address::new(bytes), spec), None);
        }
    }

    #[test]
    fn active_addresses_grows_monotonically_with_the_fork() {
        let counts: Vec<usize> = SPECS
            .iter()
            .map(|spec| active_addresses(*spec).count())
            .collect();
        // Paris = Shanghai = 9 (0x01..=0x09); Cancun suma KZG; Prague suma 7
        // BLS; Osaka suma `P256VERIFY` en `0x0100`; Amsterdam no suma ninguna.
        // El que crezca de más es tan bug como el que no crezca: cada dirección
        // de más arranca warm (EIP-2929) un fork antes de existir.
        assert_eq!(counts, alloc::vec![9, 9, 10, 17, 18, 18]);
    }

    /// Vector real de secp256k1: firma generada con `k256::ecdsa::SigningKey`
    /// sobre una clave privada fija (RFC6979 determinista — no un valor
    /// inventado a mano) en un generador standalone (offline, fuera de este
    /// crate `no_std` porque firmar no es algo que el motor necesite; solo
    /// recuperar). Verificado ahí mismo con un round-trip firmar→recuperar→
    /// misma dirección ANTES de copiar los bytes acá. Los MISMOS bytes están
    /// en `scripts/gen-precompile-basic-fixtures.py`, para que el fixture del
    /// diferencial vs revm ejercite exactamente esta firma.
    const MSG: [u8; 32] = hex32("c84960bf5f880448ea5fa2d25a2095f677fb4b11e026748e205594f9e77a4a79");
    const R: [u8; 32] = hex32("46072087b50b111047dbdd86dc58a4ac8d597693950eb2e2d37d733107b55dfd");
    const S_LOW: [u8; 32] =
        hex32("65c753fef8762f3662275adea6691bd2c623af4ebd14447ea503aa1af5b9bfe6");
    const V_LOW: u8 = 27;
    /// `n - S_LOW` (secp256k1 order) con `v` de paridad flipeada: la MISMA
    /// firma bajo malleability (BIP-62) — normaliza al par de arriba
    /// (verificado en el generador).
    const S_HIGH: [u8; 32] =
        hex32("9a38ac010789d0c99dd8a5215996e42bf48b2d97f2345bbd1aceb471da7c815b");
    const V_HIGH: u8 = 28;
    /// Dirección esperada (últimos 20 bytes de este hash de 32).
    const EXPECTED_ADDR: [u8; 32] =
        hex32("00000000000000000000000019e7e376e7c213b7e7e7e46cc70a5dd086daff2a");

    /// `r` para el que NINGUNA paridad decomprime a un punto de la curva
    /// (buscado por fuerza bruta en el generador desde `r=1`) — el caso
    /// "recuperación matemáticamente inválida", distinto de
    /// "v fuera de {27,28}" y de "r/s fuera de rango".
    const NO_POINT_MSG: [u8; 32] =
        hex32("428b06553b786f37d274e3940d822d5a59f0c5c9417289e8b3cb341083e2a3c1");
    const NO_POINT_R: [u8; 32] =
        hex32("0000000000000000000000000000000000000000000000000000000000000005");
    const NO_POINT_S: [u8; 32] =
        hex32("0101010101010101010101010101010101010101010101010101010101010101");

    /// Parseo hex sin dependencias (const, evaluado en compile-time): el
    /// input real de un precompile no pasa por acá, solo estos vectores fijos
    /// de test. `s` es un literal de 64 caracteres hex (32 bytes) — un largo
    /// distinto no compila (asegurado por el `assert!` interno).
    const fn hex32(s: &str) -> [u8; 32] {
        let bytes = s.as_bytes();
        assert!(
            bytes.len() == 64,
            "el vector de test debe tener 64 hex chars"
        );
        let mut out = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            out[i] = hex_byte(bytes[i * 2]) * 16 + hex_byte(bytes[i * 2 + 1]);
            i += 1;
        }
        out
    }

    const fn hex_byte(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("carácter hex inválido en un vector de test"),
        }
    }

    fn ecrecover_input(msg: [u8; 32], v: u8, r: [u8; 32], s: [u8; 32]) -> alloc::vec::Vec<u8> {
        let mut input = alloc::vec![0u8; 128];
        input[0..32].copy_from_slice(&msg);
        input[63] = v;
        input[64..96].copy_from_slice(&r);
        input[96..128].copy_from_slice(&s);
        input
    }

    #[track_caller]
    fn must_run(id: u8, input: &[u8], gas_limit: u64) -> Output {
        match run(id, input, gas_limit) {
            Ok(output) => output,
            Err(()) => panic!("run() no debería fallar acá (gas suficiente)"),
        }
    }

    #[track_caller]
    fn must_run_at(id: u8, input: &[u8], gas_limit: u64, spec: Spec) -> Output {
        match run_with_spec(id, input, gas_limit, spec) {
            Ok(output) => output,
            Err(()) => panic!("run_with_spec() no debería fallar acá"),
        }
    }

    /// `bls12_msm_gas` nunca da `None` para un `k`/tabla reales de este
    /// módulo (128 entradas, sin overflow posible) — el `match`/`panic!`
    /// evita `unwrap`/`expect` (`clippy::unwrap_used`/`expect_used`, ambos
    /// activos como warn a nivel workspace) incluso en tests.
    #[track_caller]
    fn must_msm_gas(k: usize, discount_table: &[u16; 128], base: u64) -> u64 {
        match bls12_msm_gas(k, discount_table, base) {
            Some(gas) => gas,
            None => panic!("bls12_msm_gas no debería dar None acá"),
        }
    }

    #[test]
    fn ecrecover_with_a_valid_signature_recovers_the_signer_address() {
        let input = ecrecover_input(MSG, V_LOW, R, S_LOW);
        let output = must_run(ECRECOVER, &input, ECRECOVER_GAS);
        assert_eq!(output.gas_used, ECRECOVER_GAS);
        assert_eq!(output.data.as_ref(), &EXPECTED_ADDR[..]);
    }

    /// Corrección sobre la reconstrucción del spec (ver doc de
    /// `ecrecover`): "s" alto NO se rechaza, recupera la MISMA dirección.
    #[test]
    fn ecrecover_with_a_high_s_signature_recovers_the_same_address_via_malleability() {
        let input = ecrecover_input(MSG, V_HIGH, R, S_HIGH);
        let output = must_run(ECRECOVER, &input, ECRECOVER_GAS);
        assert_eq!(output.data.as_ref(), &EXPECTED_ADDR[..]);
    }

    #[test]
    fn ecrecover_with_an_invalid_v_succeeds_with_empty_output() {
        let input = ecrecover_input(MSG, 5, R, S_LOW);
        let output = must_run(ECRECOVER, &input, ECRECOVER_GAS);
        assert_eq!(output.gas_used, ECRECOVER_GAS);
        assert!(output.data.is_empty());
    }

    #[test]
    fn ecrecover_with_a_signature_that_recovers_no_valid_point_succeeds_with_empty_output() {
        let input = ecrecover_input(NO_POINT_MSG, 27, NO_POINT_R, NO_POINT_S);
        let output = must_run(ECRECOVER, &input, ECRECOVER_GAS);
        assert!(output.data.is_empty());
    }

    #[test]
    fn ecrecover_out_of_gas_is_the_only_err() {
        let input = ecrecover_input(MSG, V_LOW, R, S_LOW);
        assert!(run(ECRECOVER, &input, ECRECOVER_GAS - 1).is_err());
    }

    #[test]
    fn sha256_of_empty_input_matches_the_known_digest() {
        let output = must_run(SHA256, &[], 1_000);
        assert_eq!(output.gas_used, SHA256_BASE_GAS);
        assert_eq!(
            output.data.as_ref(),
            &hex32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")[..]
        );
    }

    #[test]
    fn sha256_charges_a_full_word_for_one_byte_over_the_boundary() {
        // 33 bytes cruza el borde de una palabra de 32: ⌈33/32⌉ = 2.
        let output = must_run(SHA256, &[0u8; 33], 1_000);
        assert_eq!(output.gas_used, SHA256_BASE_GAS + 2 * SHA256_WORD_GAS);
    }

    #[test]
    fn ripemd160_left_pads_the_20_byte_digest_to_32() {
        let output = must_run(RIPEMD160, &[], 10_000);
        assert_eq!(output.gas_used, RIPEMD160_BASE_GAS);
        assert_eq!(output.data.len(), 32);
        assert!(output.data[..12].iter().all(|byte| *byte == 0));
        // digest RIPEMD160("") conocido.
        assert_eq!(
            &output.data[12..],
            &hex32("0000000000000000000000009c1185a5c5e9fc54612808977ee8f548b2258d31")[12..]
        );
    }

    #[test]
    fn identity_copies_the_input_byte_for_byte() {
        let input = [1u8, 2, 3, 4, 5];
        let output = must_run(IDENTITY, &input, 100);
        assert_eq!(output.gas_used, IDENTITY_BASE_GAS + IDENTITY_WORD_GAS);
        assert_eq!(output.data.as_ref(), &input[..]);
    }

    #[test]
    fn identity_out_of_gas() {
        assert!(run(IDENTITY, &[0u8; 64], 1).is_err());
    }

    // ------------------------------------------------------------- MODEXP

    /// Arma el input EIP-198: 3 headers de 32 bytes + base + exponente +
    /// módulo, sin padding adicional (la función bajo test es la que debe
    /// tolerar/rellenar lo que falte).
    fn modexp_input(base: &[u8], exp: &[u8], modulus: &[u8]) -> alloc::vec::Vec<u8> {
        let mut input = alloc::vec::Vec::new();
        input.extend_from_slice(&len_header(base.len()));
        input.extend_from_slice(&len_header(exp.len()));
        input.extend_from_slice(&len_header(modulus.len()));
        input.extend_from_slice(base);
        input.extend_from_slice(exp);
        input.extend_from_slice(modulus);
        input
    }

    fn len_header(len: usize) -> [u8; 32] {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&(len as u64).to_be_bytes());
        word
    }

    /// Parseo hex NO const (a diferencia de `hex32`): usado solo para
    /// vectores de largo variable (el exponente/módulo de 32 bytes de
    /// `eip198_example_1` sí podría ser `hex32`, pero se reusa `hex_byte`
    /// para no duplicar el parser).
    fn hex_vec(s: &str) -> alloc::vec::Vec<u8> {
        let bytes = s.as_bytes();
        assert!(bytes.len().is_multiple_of(2), "hex de longitud impar");
        (0..bytes.len())
            .step_by(2)
            .map(|i| hex_byte(bytes[i]) * 16 + hex_byte(bytes[i + 1]))
            .collect()
    }

    /// `3^2 mod 5 = 4`, verificado a mano (no contra revm): el caso más
    /// simple para confirmar el parseo del header y el atajo por el que NO
    /// pasa (ni `base_len==0`, ni `mod_len==0`). `max_len=1 ⇒
    /// multiplication_complexity=1`, `exp_highp=2 ⇒ iteration_count=1` ⇒
    /// `gas = max(200, 1·1/3=0) = 200` — el piso de EIP-2565 domina.
    #[test]
    fn modexp_computes_a_small_case_verified_by_hand() {
        let input = modexp_input(&[3], &[2], &[5]);
        let output = must_run(MODEXP, &input, 10_000);
        assert_eq!(output.gas_used, MODEXP_BERLIN_MIN_GAS);
        assert_eq!(output.data.as_ref(), &[4]);
    }

    /// Vector real de EIP-198 (el mismo que trae
    /// `revm-precompile-34.0.0/src/modexp.rs::tests::TESTS`, `eip198_
    /// example_1`): `3^E mod M = 1` con `E`/`M`
    /// de 32 bytes cada uno. Gas verificado a mano contra EIP-2565:
    /// `max_len=32 ⇒ words=4 ⇒ multiplication_complexity=16`; `exp_highp`
    /// tiene el bit más alto seteado (empieza en `0xff...`) ⇒ `bit_len=256
    /// ⇒ iteration_count=255`; `gas = max(200, 16·255/3=1360) = 1360`.
    #[test]
    fn modexp_matches_the_eip198_example_1_vector() {
        let exp = hex_vec("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e");
        let modulus = hex_vec("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        let input = modexp_input(&[3], &exp, &modulus);
        let output = must_run(MODEXP, &input, 10_000);
        assert_eq!(output.gas_used, 1_360);
        let mut expected = [0u8; 32];
        expected[31] = 1;
        assert_eq!(output.data.as_ref(), &expected[..]);
    }

    /// El atajo de `run_inner`: `base_len==0 && mod_len==0`
    /// ⇒ éxito inmediato con output vacío, SIN correr `aurora_engine_
    /// modexp::modexp` — el gas ya calculado (el piso, acá) se cobra igual.
    #[test]
    fn modexp_with_zero_base_and_zero_modulus_takes_the_shortcut() {
        let input = modexp_input(&[], &[2], &[]);
        let output = must_run(MODEXP, &input, 10_000);
        assert_eq!(output.gas_used, MODEXP_BERLIN_MIN_GAS);
        assert!(output.data.is_empty());
    }

    /// `mod_len==0` con `base_len>0` NO es el atajo de arriba (no cumple
    /// `base_len==0`): pasa por el camino normal, y `aurora_engine_modexp`
    /// da el mismo resultado (módulo cero ⇒ output vacío) por otra vía —
    /// confirma que ambos caminos coinciden.
    #[test]
    fn modexp_with_zero_modulus_and_nonzero_base_is_empty_via_the_normal_path() {
        let input = modexp_input(&[3], &[2], &[]);
        let output = must_run(MODEXP, &input, 10_000);
        assert_eq!(output.gas_used, MODEXP_BERLIN_MIN_GAS);
        assert!(output.data.is_empty());
    }

    #[test]
    fn modexp_out_of_gas_is_an_err() {
        let input = modexp_input(&[3], &[2], &[5]);
        assert!(run(MODEXP, &input, MODEXP_BERLIN_MIN_GAS - 1).is_err());
    }

    /// `base_len` declarado como un valor que NO entra en `usize` (acá,
    /// `2^248`): fail-closed explícito (`Err`), nunca un panic ni un
    /// wrapping — el caso que motiva `usize::try_from(..).map_err(|_| ())?`
    /// en vez de un cast crudo.
    #[test]
    fn modexp_with_a_base_length_that_does_not_fit_in_usize_is_rejected() {
        let mut huge = [0u8; 32];
        huge[0] = 1;
        let mut input = alloc::vec::Vec::new();
        input.extend_from_slice(&huge); // base_len ~ 2^248
        input.extend_from_slice(&[0u8; 32]); // exp_len = 0
        input.extend_from_slice(&[0u8; 32]); // mod_len = 0
        assert!(run(MODEXP, &input, 10_000).is_err());
    }

    /// El caso de seguridad central del slice: `exp_len`
    /// declarado como un valor que NO entra en `usize` (acá, `2^248`) satura
    /// a `usize::MAX` en vez de fallar (§3) — pero con `base_len==0 &&
    /// mod_len==0`, `multiplication_complexity` es CERO, así que el atajo de
    /// éxito-vacío intercepta el caso ANTES de que el executor intente
    /// tallar/asignar algo proporcional a `exp_len`. Si esta guardia
    /// estuviera mal ordenada, este test colgaría o abortaría por OOM en vez
    /// de terminar en microsegundos.
    #[test]
    fn modexp_with_an_unbounded_exponent_length_and_zero_base_and_modulus_stays_cheap_and_safe() {
        let mut huge = [0u8; 32];
        huge[0] = 1;
        let mut input = alloc::vec::Vec::new();
        input.extend_from_slice(&[0u8; 32]); // base_len = 0
        input.extend_from_slice(&huge); // exp_len ~ 2^248 (satura a usize::MAX)
        input.extend_from_slice(&[0u8; 32]); // mod_len = 0
        let output = must_run(MODEXP, &input, 10_000);
        assert_eq!(output.gas_used, MODEXP_BERLIN_MIN_GAS);
        assert!(output.data.is_empty());
    }

    #[test]
    fn modexp_is_repriced_only_from_osaka() {
        let small = modexp_input(&[3], &[2], &[5]);
        assert_eq!(
            must_run_at(MODEXP, &small, 10_000, Spec::Prague).gas_used,
            200
        );
        assert_eq!(
            must_run_at(MODEXP, &small, 10_000, Spec::Osaka).gas_used,
            500
        );

        let exp = hex_vec("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e");
        let modulus = hex_vec("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        let vector = modexp_input(&[3], &exp, &modulus);
        assert_eq!(
            must_run_at(MODEXP, &vector, 10_000, Spec::Prague).gas_used,
            1_360
        );
        assert_eq!(
            must_run_at(MODEXP, &vector, 10_000, Spec::Osaka).gas_used,
            4_080
        );
    }

    #[test]
    fn modexp_osaka_doubles_the_iteration_multiplier_for_exponents_over_32_bytes() {
        // exp_len = 33 con el primer byte en 1: los 32 bytes altos tienen
        // bit_len 249, así que iteration_count = mult·(33-32) + 248.
        // Osaka: complejidad mínima 16 · (16 + 248) = 4 224. Con el
        // multiplicador viejo (8) daría 16 · 256 = 4 096. Prague: complejidad
        // 1 · (8 + 248) / 3 = 85, por debajo del piso de 200.
        let mut exp = alloc::vec![0u8; 33];
        exp[0] = 1;
        let input = modexp_input(&[3], &exp, &[5]);
        assert_eq!(
            must_run_at(MODEXP, &input, 10_000, Spec::Osaka).gas_used,
            4_224
        );
        assert_eq!(
            must_run_at(MODEXP, &input, 10_000, Spec::Prague).gas_used,
            MODEXP_BERLIN_MIN_GAS
        );
    }

    #[test]
    fn modexp_osaka_accepts_1024_and_rejects_1025_for_each_length() {
        for index in 0..3 {
            let mut at_limit = alloc::vec![0u8; MODEXP_HEADER_LEN];
            at_limit[index * 32 + 24..index * 32 + 32].copy_from_slice(&1_024u64.to_be_bytes());
            assert!(
                run_with_spec(MODEXP, &at_limit, u64::MAX, Spec::Osaka).is_ok(),
                "el largo {index} de 1024 bytes debe ser válido"
            );

            let mut over = alloc::vec![0u8; MODEXP_HEADER_LEN];
            over[index * 32 + 24..index * 32 + 32].copy_from_slice(&1_025u64.to_be_bytes());
            assert!(
                run_with_spec(MODEXP, &over, u64::MAX, Spec::Osaka).is_err(),
                "el largo {index} de 1025 bytes debe fallar"
            );
            assert!(
                run_with_spec(MODEXP, &over, u64::MAX, Spec::Prague).is_ok(),
                "EIP-7823 no existe todavía en Prague"
            );
        }
    }

    // -------------------------------------------------------------- BN254

    /// Vector real de `revm-precompile-34.0.0/src/bn254.rs::tests::
    /// test_bn254_add` (primer caso) — NO inventado a mano.
    #[test]
    fn bn254_add_matches_the_revm_test_vector() {
        let input = hex_vec(
            "18b18acfb4c2c30276db5411368e7185b311dd124691610c5d3b74034e093dc9\
             063c909c4720840cb5134cb9f59fa749755796819658d32efc0d288198f37266\
             07c2b7f58a84bd6145f00c9c2bc0bb1a187f20ff2c92963a88019e7c6a014eed\
             06614e20c147e940f2d70da3f74c9a17df361706a4485c742bd6788478fa17d7",
        );
        let expected = hex_vec(
            "2243525c5efd4b9c3d3c45ac0ca3fe4dd85e830a4ce6b65fa1eeaee202839703\
             301d1d33be6da8e509df21cc35964723180eed7532537db9ae5e7d48f195c915",
        );
        let output = must_run(BN254_ADD, &input, BN254_ADD_GAS);
        assert_eq!(output.gas_used, BN254_ADD_GAS);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    #[test]
    fn bn254_add_of_two_points_at_infinity_stays_at_infinity() {
        let input = alloc::vec![0u8; BN254_ADD_INPUT_LEN];
        let output = must_run(BN254_ADD, &input, BN254_ADD_GAS);
        assert!(output.data.iter().all(|byte| *byte == 0));
    }

    /// Input vacío ⇒ `right_pad` lo trata como `(0,0)+(0,0)`, mismo
    /// resultado que el caso de arriba.
    #[test]
    fn bn254_add_with_no_input_is_the_point_at_infinity_plus_itself() {
        let output = must_run(BN254_ADD, &[], BN254_ADD_GAS);
        assert!(output.data.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn bn254_add_of_a_point_not_on_the_curve_fails() {
        let input = alloc::vec![0x11u8; BN254_ADD_INPUT_LEN];
        assert!(run(BN254_ADD, &input, BN254_ADD_GAS).is_err());
    }

    #[test]
    fn bn254_add_out_of_gas_is_an_err() {
        let input = alloc::vec![0u8; BN254_ADD_INPUT_LEN];
        assert!(run(BN254_ADD, &input, BN254_ADD_GAS - 1).is_err());
    }

    /// Vector real de `test_bn254_mul`.
    #[test]
    fn bn254_mul_matches_the_revm_test_vector() {
        let input = hex_vec(
            "2bd3e6d0f3b142924f5ca7b49ce5b9d54c4703d7ae5648e61d02268b1a0a9fb7\
             21611ce0a6af85915e2f1d70300909ce2e49dfad4a4619c8390cae66cefdb204\
             00000000000000000000000000000000000000000000000011138ce750fa15c2",
        );
        let expected = hex_vec(
            "070a8d6a982153cae4be29d434e8faef8a47b274a053f5a4ee2a6c9c13c31e5c\
             031b8ce914eba3a9ffb989f9cdd5b0f01943074bf4f0f315690ec3cec6981afc",
        );
        let output = must_run(BN254_MUL, &input, BN254_MUL_GAS);
        assert_eq!(output.gas_used, BN254_MUL_GAS);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    /// Punto al infinito por cualquier escalar: sigue siendo el punto al
    /// infinito (mismo principio que el "Zero multiplication test" de
    /// `test_bn254_mul`, con un escalar propio más simple de leer — el
    /// resultado no depende del valor del escalar cuando el punto ya es la
    /// identidad).
    #[test]
    fn bn254_mul_of_the_point_at_infinity_stays_at_infinity() {
        let mut input = alloc::vec![0u8; BN254_MUL_INPUT_LEN];
        input[BN254_MUL_INPUT_LEN - 1] = 2; // escalar = 2
        let output = must_run(BN254_MUL, &input, BN254_MUL_GAS);
        assert!(output.data.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn bn254_mul_of_a_point_not_on_the_curve_fails() {
        let mut input = alloc::vec![0x11u8; BN254_MUL_INPUT_LEN];
        input[BN254_MUL_INPUT_LEN - 1] = 0x0f;
        assert!(run(BN254_MUL, &input, BN254_MUL_GAS).is_err());
    }

    #[test]
    fn bn254_mul_out_of_gas_is_an_err() {
        let input = alloc::vec![0u8; BN254_MUL_INPUT_LEN];
        assert!(run(BN254_MUL, &input, BN254_MUL_GAS - 1).is_err());
    }

    /// Vector real de `test_bn254_pair` (2 pares, resultado `true`) — el
    /// mismo vector ejercita el orden invertido de `Fq2` en G2:
    /// sus dos componentes NO son simétricas, así que un left/right
    /// swap accidental daría un punto distinto (fail-closed por curva, o un
    /// resultado de pairing distinto).
    const PAIRING_TWO_TRUE_PAIRS: &str = "\
        1c76476f4def4bb94541d57ebba1193381ffa7aa76ada664dd31c16024c43f59\
        3034dd2920f673e204fee2811c678745fc819b55d3e9d294e45c9b03a76aef41\
        209dd15ebff5d46c4bd888e51a93cf99a7329636c63514396b4a452003a35bf7\
        04bf11ca01483bfa8b34b43561848d28905960114c8ac04049af4b6315a41678\
        2bb8324af6cfc93537a2ad1a445cfd0ca2a71acd7ac41fadbf933c2a51be344d\
        120a2a4cf30c1bf9845f20c6fe39e07ea2cce61f0c9bb048165fe5e4de877550\
        111e129f1cf1097710d41c4ac70fcdfa5ba2023c6ff1cbeac322de49d1b6df7c\
        2032c61a830e3c17286de9462bf242fca2883585b93870a73853face6a6bf411\
        198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2\
        1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed\
        090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b\
        12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa";

    #[test]
    fn bn254_pairing_matches_the_revm_test_vector() {
        let input = hex_vec(PAIRING_TWO_TRUE_PAIRS);
        let expected_gas = BN254_PAIRING_BASE_GAS + 2 * BN254_PAIRING_PER_POINT_GAS;
        let output = must_run(BN254_PAIRING, &input, expected_gas);
        assert_eq!(output.gas_used, expected_gas);
        assert_eq!(output.data[31], 1);
        assert!(output.data[..31].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn bn254_pairing_of_empty_input_is_true() {
        let output = must_run(BN254_PAIRING, &[], BN254_PAIRING_BASE_GAS);
        assert_eq!(output.gas_used, BN254_PAIRING_BASE_GAS);
        assert_eq!(output.data[31], 1);
    }

    /// G1 al infinito con un G2 real: el par se saltea, resultado `true`
    /// (vacuidad) — vector "point at infinity" de `test_bn254_pair`.
    #[test]
    fn bn254_pairing_with_a_g1_point_at_infinity_is_skipped_and_stays_true() {
        let input = hex_vec(
            "0000000000000000000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000000\
             209dd15ebff5d46c4bd888e51a93cf99a7329636c63514396b4a452003a35bf7\
             04bf11ca01483bfa8b34b43561848d28905960114c8ac04049af4b6315a41678\
             2bb8324af6cfc93537a2ad1a445cfd0ca2a71acd7ac41fadbf933c2a51be344d\
             120a2a4cf30c1bf9845f20c6fe39e07ea2cce61f0c9bb048165fe5e4de877550",
        );
        let output = must_run(
            BN254_PAIRING,
            &input,
            BN254_PAIRING_BASE_GAS + BN254_PAIRING_PER_POINT_GAS,
        );
        assert_eq!(output.data[31], 1);
    }

    #[test]
    fn bn254_pairing_of_a_point_not_on_the_curve_fails() {
        let input = alloc::vec![0x11u8; BN254_PAIR_ELEMENT_LEN];
        let gas = BN254_PAIRING_BASE_GAS + BN254_PAIRING_PER_POINT_GAS;
        assert!(run(BN254_PAIRING, &input, gas).is_err());
    }

    #[test]
    fn bn254_pairing_with_a_length_not_a_multiple_of_the_element_size_fails() {
        let input = alloc::vec![0x11u8; BN254_PAIR_ELEMENT_LEN - 32];
        assert!(run(BN254_PAIRING, &input, 1_000_000).is_err());
    }

    #[test]
    fn bn254_pairing_out_of_gas_is_an_err() {
        let input = hex_vec(PAIRING_TWO_TRUE_PAIRS);
        let required = BN254_PAIRING_BASE_GAS + 2 * BN254_PAIRING_PER_POINT_GAS;
        assert!(run(BN254_PAIRING, &input, required - 1).is_err());
    }

    // ------------------------------------------------------------ BLAKE2F

    /// Vector A del EIP-152 (el mismo `h0` que trae, casualmente,
    /// `revm-precompile-34.0.0/src/blake2.rs::tests::perfblake2`): `F(h0,
    /// "abc" padded, t=(3,0), f=true, rounds=12)` con
    /// `h0 = IV XOR (0x01010000|digest_len)` es EXACTAMENTE la inicialización
    /// estándar de BLAKE2b-512 para un mensaje de un solo bloque —
    /// verificado independientemente contra `hashlib.blake2b(b"abc",
    /// digest_size=64)` de Python (no contra este motor ni de memoria), ver
    /// el.
    #[test]
    fn blake2f_f_of_a_single_block_hash_matches_the_standard_blake2b_of_abc() {
        let input = hex_vec(
            "0000000c48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b61626300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000001",
        );
        let expected = hex_vec(
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        );
        let output = must_run(BLAKE2F, &input, 12);
        assert_eq!(output.gas_used, 12);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    /// `rounds=0` cuesta `0` de gas y tiene éxito — el único precompile
    /// hasta ahora sin piso ni costo flat. `h` propio (no
    /// IV), `t=(5,7)`, `f=false`: ejercita que el estado de entrada
    /// realmente se usa. Vector generado y verificado con una
    /// reimplementación independiente en Python (mismo algoritmo), no contra
    /// este motor.
    #[test]
    fn blake2f_zero_rounds_costs_zero_gas_and_uses_the_input_state() {
        let input = hex_vec(
            "000000000101010101010101020202020202020203030303030303030404040404040404050505050505050506060606060606060707070707070707080808080808080800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000500000000000000070000000000000000",
        );
        let expected = hex_vec(
            "08c9bcf367e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d482e6ad7f520e51186c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b",
        );
        let output = must_run(BLAKE2F, &input, 0);
        assert_eq!(output.gas_used, 0);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    #[test]
    fn blake2f_with_a_length_other_than_213_fails() {
        assert!(run(BLAKE2F, &[0u8; 212], 1_000_000).is_err());
        assert!(run(BLAKE2F, &[0u8; 214], 1_000_000).is_err());
        assert!(run(BLAKE2F, &[], 1_000_000).is_err());
    }

    #[test]
    fn blake2f_with_an_invalid_final_block_flag_fails() {
        let mut input = alloc::vec![0u8; BLAKE2F_INPUT_LEN];
        input[212] = 2;
        assert!(run(BLAKE2F, &input, 1_000_000).is_err());
    }

    #[test]
    fn blake2f_out_of_gas_is_an_err() {
        let mut input = alloc::vec![0u8; BLAKE2F_INPUT_LEN];
        // rounds = 10 (big-endian en los primeros 4 bytes).
        input[3] = 10;
        assert!(run(BLAKE2F, &input, 9).is_err());
        assert!(must_run(BLAKE2F, &input, 10).gas_used == 10);
    }

    // ---------------------------------------------------- KZG POINT-EVAL

    /// Vector real de `kzg_point_evaluation.rs::tests::basic_test`
    /// (`c-kzg-4844` upstream) — `commitment`/`z`/`y`/`proof` transcritos
    /// del source, `versioned_hash` calculado con `hashlib.sha256` de
    /// Python.
    #[test]
    fn kzg_point_evaluation_with_the_c_kzg_reference_vector_succeeds() {
        let input = hex_vec(
            "01e798154708fe7789429634053cbf9f99b619f9f084048927333fce637f549b73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff000000001522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e98f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c",
        );
        let expected = hex_vec(
            "000000000000000000000000000000000000000000000000000000000000100073eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
        );
        let output = must_run(KZG_POINT_EVALUATION, &input, KZG_GAS);
        assert_eq!(output.gas_used, KZG_GAS);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    /// El `versioned_hash` declarado no coincide con
    /// `sha256(commitment)` — mismo `commitment`/`z`/`y`/`proof` del vector
    /// de arriba, primer byte del `versioned_hash` mutado (sigue siendo
    /// `0x01` de versión válida, pero ya no hashea al mismo valor).
    #[test]
    fn kzg_point_evaluation_fails_when_the_versioned_hash_does_not_match_the_commitment() {
        let mut input = hex_vec(
            "01e798154708fe7789429634053cbf9f99b619f9f084048927333fce637f549b73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff000000001522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e98f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c",
        );
        input[1] ^= 0xff;
        assert!(run(KZG_POINT_EVALUATION, &input, KZG_GAS).is_err());
    }

    /// La prueba KZG no verifica contra el `commitment`/`z`/`y` declarados
    /// (`proof` mutado un byte, sigue siendo un punto G1 válido pero de otra
    /// prueba) — falla en el pairing check, no en el parseo
    /// (distingue esta clase del punto malformado de abajo aunque ambas
    /// colapsen al mismo `Err(())`).
    #[test]
    fn kzg_point_evaluation_fails_when_the_proof_does_not_verify() {
        let mut input = hex_vec(
            "01e798154708fe7789429634053cbf9f99b619f9f084048927333fce637f549b73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff000000001522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e98f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c",
        );
        // z: primer byte del campo `z` (offset 32) decrementado en 1
        // (0x73 → 0x72) — CANÓNICO por construcción (un byte líder menor,
        // mismo largo, es un valor estrictamente menor, nunca cruza el
        // módulo) a diferencia de mutar el byte final, que arriesga cruzar
        // `BLS_MODULUS` (el vector real usa `z = BLS_MODULUS - 1`, el
        // máximo canónico) y disparar el chequeo de canonicidad en vez del
        // pairing — no lo que este test quiere ejercitar.
        input[32] -= 1;
        assert!(run(KZG_POINT_EVALUATION, &input, KZG_GAS).is_err());
    }

    /// `z = BLS_MODULUS + (BLS_MODULUS - 1)` (`2p-1`, byte-representable en
    /// 32 bytes — `p` tiene 255 bits, `2p-1` cabe justo en 256 — pero FUERA
    /// del rango canónico `[0, p)`) — a diferencia de `read_scalar` de
    /// BN254 (que reduce cualquier valor módulo el orden porque MUL no lo
    /// necesita canónico), EIP-4844 exige que `z`/`y` sean canónicos.
    ///
    /// **Construcción deliberada, no `z = BLS_MODULUS` a secas:** `2p-1
    /// mod p == p-1`, exactamente el `z` REAL que usa el vector de
    /// `basic_test` — si el chequeo de canonicidad estuviera roto (mutation
    /// testing del), `Fr::from_be_bytes_mod_order`
    /// reduciría `2p-1` al `z` correcto y el pairing VERIFICARÍA (`y`/
    /// `commitment`/`proof` son los reales para ese `z`) — el test pasaría
    /// igual pero por la razón EQUIVOCADA. Con `z = BLS_MODULUS` (reduce a
    /// `0`, no al `z` real), el pairing fallaría de todas formas SIN que el
    /// chequeo de canonicidad hiciera nada — un test que no prueba lo que
    /// dice probar — el mismo patrón que un bug de fixture, pero en un unit
    /// test.
    #[test]
    fn kzg_point_evaluation_fails_when_z_is_not_a_canonical_scalar() {
        let mut input = hex_vec(
            "01e798154708fe7789429634053cbf9f99b619f9f084048927333fce637f549b73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff000000001522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e98f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c",
        );
        let non_canonical_z =
            hex_vec("e7db4ea6533afa906673b0101343b00aa77b4805fffcb7fdfffffffe00000001");
        input[32..64].copy_from_slice(&non_canonical_z);
        assert!(run(KZG_POINT_EVALUATION, &input, KZG_GAS).is_err());
    }

    #[test]
    fn kzg_point_evaluation_fails_on_a_length_other_than_192() {
        assert!(run(KZG_POINT_EVALUATION, &[0u8; 191], KZG_GAS).is_err());
        assert!(run(KZG_POINT_EVALUATION, &[0u8; 193], KZG_GAS).is_err());
        assert!(run(KZG_POINT_EVALUATION, &[], KZG_GAS).is_err());
    }

    #[test]
    fn kzg_point_evaluation_fails_when_the_commitment_is_not_a_valid_g1_point() {
        let mut input = alloc::vec![0u8; KZG_INPUT_LEN];
        // Byte de flags de compresión (bit alto seteado) + resto arbitrario:
        // no describe ningún punto real de la curva.
        input[96] = 0xff;
        for byte in &mut input[97..144] {
            *byte = 0x11;
        }
        assert!(run(KZG_POINT_EVALUATION, &input, KZG_GAS).is_err());
    }

    /// `commitment` es un punto REAL de la curva (`x=5`, `y` es la raíz
    /// cuadrada real de `x³+4` en `Fq`) pero FUERA del subgrupo de orden
    /// primo (el cofactor de G1 en BLS12-381 es ~76 bits — casi cualquier
    /// `x` válido cae fuera del subgrupo; generado offline con un
    /// mini-proyecto Cargo standalone que usa `ark-bls12-381` directo,
    /// mismo patrón que el vector de ECRECOVER de 012 — ver de
    /// 016 it.3). Distingue esta clase de `..._is_not_a_valid_g1_point`
    /// (bytes de flags inconsistentes, rechazado en la decompresión misma)
    /// — acá la decompresión SÍ produce un punto, el chequeo de subgrupo es
    /// lo único que lo rechaza (`deserialize_compressed` CHECKED,
    /// §4/`Prohibido`: nunca `_unchecked` para input externo).
    #[test]
    fn kzg_point_evaluation_fails_when_the_commitment_is_on_curve_but_off_subgroup() {
        let input = hex_vec(
            "0189c5f7d80c24e1f95b2f6fc04898fc2048cefa2bcdffc177fa05d446ca8b1b73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff000000001522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c",
        );
        assert!(run(KZG_POINT_EVALUATION, &input, KZG_GAS).is_err());
    }

    #[test]
    fn kzg_point_evaluation_out_of_gas_is_an_err() {
        let input = alloc::vec![0u8; KZG_INPUT_LEN];
        assert!(run(KZG_POINT_EVALUATION, &input, KZG_GAS - 1).is_err());
    }

    // -------------------------------------------------------- BLS12-381

    /// Generador de G1, padded — generado offline con un
    /// mini-proyecto Cargo standalone de `ark-bls12-381`
    /// (`G1Affine::generator()`), mismo patrón que el vector off-subgroup
    /// de 016.
    const BLS12_G1_GENERATOR: &str = "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
    const BLS12_G2_GENERATOR: &str = "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb80000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";
    /// `2·G1_GENERATOR`, verificado con el mismo mini-proyecto.
    const BLS12_G1_TWO_G: &str = "000000000000000000000000000000000572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e00000000000000000000000000000000166a9d8cabc673a322fda673779d8e3822ba3ecb8670e461f73bb9021d5fd76a4c56d9d4cd16bd1bba86881979749d28";
    const BLS12_G2_TWO_G: &str = "000000000000000000000000000000001638533957d540a9d2370f17cc7ed5863bc0b995b8825e0ee1ea1e1e4d00dbae81f14b0bf3611b78c952aacab827a053000000000000000000000000000000000a4edef9c1ed7f729f520e47730a124fd70662a904ba1074728114d1031e1572c6c886f6b57ec72a6178288c47c33577000000000000000000000000000000000468fb440d82b0630aeb8dca2b5256789a66da69bf91009cbfe6bd221e47aa8ae88dece9764bf3bd999d95d71e4c9899000000000000000000000000000000000f6d4552fa65dd2638b361543f887136a43253d9c66c411697003f7a13c308f5422e1aa0a59c8967acdefd8b6e36ccf3";
    /// `3·G1_GENERATOR` / `3·G2_GENERATOR` — usados para verificar MSM con
    /// `k>1` (`[G,G],[1,2]` debería dar lo mismo que `3·G`) de forma
    /// AUTO-VERIFICABLE, sin depender solo de que revm coincida.
    const BLS12_G1_THREE_G: &str = "0000000000000000000000000000000009ece308f9d1f0131765212deca99697b112d61f9be9a5f1f3780a51335b3ff981747a0b2ca2179b96d2c0c9024e522400000000000000000000000000000000032b80d3a6f5b09f8a84623389c5f80ca69a0cddabc3097f9d9c27310fd43be6e745256c634af45ca3473b0590ae30d1";
    const BLS12_G2_THREE_G: &str = "00000000000000000000000000000000122915c824a0857e2ee414a3dccb23ae691ae54329781315a0c75df1c04d6d7a50a030fc866f09d516020ef82324afae0000000000000000000000000000000009380275bbc8e5dcea7dc4dd7e0550ff2ac480905396eda55062650f8d251c96eb480673937cc6d9d6a44aaa56ca66dc000000000000000000000000000000000b21da7955969e61010c7a1abc1a6f0136961d1e3b20b1a7326ac738fef5c721479dfd948b52fdf2455e44813ecfd8920000000000000000000000000000000008f239ba329b3967fe48d718a36cfe5f62a7e42e0bf1c1ed714150a166bfbd6bcf6b3b58b975b9edea56d53f23a0e849";
    /// Punto REAL en la curva pero FUERA del subgrupo de orden primo
    /// (`x=5`, la raíz cuadrada real de `x³+4` en `Fq`) — mismo vector que
    /// 016 pero en formato sin comprimir `(x,y)` padded, no comprimido.
    const BLS12_G1_ON_CURVE_OFF_SUBGROUP: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000d3c6da1211ebe797bc0790f1e6e7d669b180a8e59196825506d2bb2185f53715df092c8a7ceb64843ea7df67dbad60d";
    const BLS12_G2_ON_CURVE_OFF_SUBGROUP: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018c6b864ae17dc9da64203ffefb966306425a7bc6aeb7c75247438372716284a4173830420cd476ba1a365b95bfcec3800000000000000000000000000000000172e93db764a8400a7d5071b6b6f5de0da2f0f4a063119abca014006b7c40a2cfe291a1924e65db0d6d0fcfbf3bf3d5c";

    fn bls12_scalar(n: u64) -> alloc::string::String {
        alloc::format!("{n:064x}")
    }

    #[test]
    fn bls12_g1_add_of_the_generator_with_itself_matches_two_g() {
        let input = hex_vec(&(BLS12_G1_GENERATOR.to_owned() + BLS12_G1_GENERATOR));
        let expected = hex_vec(BLS12_G1_TWO_G);
        let output = must_run(BLS12_G1_ADD, &input, BLS12_G1_ADD_GAS);
        assert_eq!(output.gas_used, BLS12_G1_ADD_GAS);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    #[test]
    fn bls12_g2_add_of_the_generator_with_itself_matches_two_g() {
        let input = hex_vec(&(BLS12_G2_GENERATOR.to_owned() + BLS12_G2_GENERATOR));
        let expected = hex_vec(BLS12_G2_TWO_G);
        let output = must_run(BLS12_G2_ADD, &input, BLS12_G2_ADD_GAS);
        assert_eq!(output.gas_used, BLS12_G2_ADD_GAS);
        assert_eq!(output.data.as_ref(), expected.as_slice());
    }

    /// `(0,0)+(0,0)` es el punto al infinito — SIN chequeo de subgrupo,
    /// así que el punto al infinito (que no está
    /// técnicamente "en curva" bajo la ecuación real) tiene que aceptarse
    /// igual por la convención especial de `(0,0)`.
    #[test]
    fn bls12_g1_add_of_two_points_at_infinity_stays_at_infinity() {
        let input = alloc::vec![0u8; BLS12_G1_ADD_INPUT_LEN];
        let output = must_run(BLS12_G1_ADD, &input, BLS12_G1_ADD_GAS);
        assert!(output.data.iter().all(|byte| *byte == 0));
    }

    #[test]
    fn bls12_g1_add_with_a_length_other_than_256_fails() {
        assert!(run(BLS12_G1_ADD, &[0u8; 255], BLS12_G1_ADD_GAS).is_err());
        assert!(run(BLS12_G1_ADD, &[0u8; 257], BLS12_G1_ADD_GAS).is_err());
    }

    #[test]
    fn bls12_g1_add_out_of_gas_is_an_err() {
        let input = alloc::vec![0u8; BLS12_G1_ADD_INPUT_LEN];
        assert!(run(BLS12_G1_ADD, &input, BLS12_G1_ADD_GAS - 1).is_err());
    }

    /// Un punto en curva pero FUERA de subgrupo tiene que ACEPTARSE en
    /// ADD aunque sería
    /// rechazado en MSM/PAIRING.
    #[test]
    fn bls12_g1_add_accepts_a_point_on_curve_but_off_subgroup() {
        let input = hex_vec(&(BLS12_G1_ON_CURVE_OFF_SUBGROUP.to_owned() + BLS12_G1_GENERATOR));
        assert!(run(BLS12_G1_ADD, &input, BLS12_G1_ADD_GAS).is_ok());
    }

    /// Vector real de `g1_msm.rs::bls_g1multiexp_g1_not_on_curve_but_in_subgroup`
    /// de revm-precompile — transcrito, no regenerado.
    #[test]
    fn bls12_g1_msm_with_a_point_not_on_curve_fails() {
        let input = hex_vec(
            "000000000000000000000000000000000a2833e497b38ee3ca5c62828bf4887a9f940c9e426c7890a759c20f248c23a7210d2432f4c98a514e524b5184a0ddac00000000000000000000000000000000150772d56bf9509469f9ebcd6e47570429fd31b0e262b66d512e245c38ec37255529f2271fd70066473e393a8bead0c30000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(run(BLS12_G1_MSM, &input, BLS12_G1_MSM_BASE_GAS).is_err());
    }

    /// `k=2`: `[G,G]·[1,2]` debería dar `3·G` — AUTO-VERIFICABLE (no solo
    /// "revm coincide"), ejercita la tabla de descuento con `k>1` (task
    /// 017 §9).
    #[test]
    fn bls12_g1_msm_with_two_pairs_matches_three_times_the_generator() {
        let input = hex_vec(
            &(BLS12_G1_GENERATOR.to_owned()
                + &bls12_scalar(1)
                + BLS12_G1_GENERATOR
                + &bls12_scalar(2)),
        );
        let gas = must_msm_gas(2, &BLS12_DISCOUNT_TABLE_G1_MSM, BLS12_G1_MSM_BASE_GAS);
        let output = must_run(BLS12_G1_MSM, &input, gas);
        assert_eq!(output.gas_used, gas);
        assert_eq!(output.data.as_ref(), hex_vec(BLS12_G1_THREE_G).as_slice());
    }

    /// Un scalar CERO se saltea del cómputo, pero el punto SÍ se valida —
    /// acá el punto es válido, así que el resultado es
    /// simplemente "el otro par" (`3·G`, ya que el par con scalar 0 no
    /// contribuye).
    #[test]
    fn bls12_g1_msm_skips_a_zero_scalar_pair_but_still_validates_its_point() {
        let input = hex_vec(
            &(BLS12_G1_GENERATOR.to_owned()
                + &bls12_scalar(3)
                + BLS12_G1_GENERATOR
                + &bls12_scalar(0)),
        );
        let gas = must_msm_gas(2, &BLS12_DISCOUNT_TABLE_G1_MSM, BLS12_G1_MSM_BASE_GAS);
        let output = must_run(BLS12_G1_MSM, &input, gas);
        assert_eq!(output.data.as_ref(), hex_vec(BLS12_G1_THREE_G).as_slice());
    }

    /// La prueba REAL de "el punto se valida aunque el scalar sea cero":
    /// un scalar cero multiplica por el punto al infinito
    /// de todas formas (`0·P = O`), así que saltear la CONTRIBUCIÓN a la
    /// suma es matemáticamente invisible — el test de arriba NO discrimina
    /// eso (confirmado con mutation testing, ver :
    /// remover el `continue` dio 0/38 en el set diferencial, un punto
    /// válido con scalar 0 da el mismo resultado con o sin el salteo). Lo
    /// que SÍ es observable es el ORDEN: `read_g1` corre ANTES de mirar el
    /// scalar (verificado contra `arkworks.rs::p1_msm_bytes`, comentario
    /// "Skip zero scalars after validating the point") — acá el punto es
    /// INVÁLIDO (fuera de curva) y el scalar es cero, así que si el
    /// código saltease la validación junto con la contribución, esto
    /// pasaría en vez de fallar.
    #[test]
    fn bls12_g1_msm_validates_an_invalid_point_even_with_a_zero_scalar() {
        let mut input = hex_vec(&(BLS12_G1_GENERATOR.to_owned() + &bls12_scalar(1)));
        input.extend(hex_vec(&("11".repeat(128) + &bls12_scalar(0))));
        let gas = must_msm_gas(2, &BLS12_DISCOUNT_TABLE_G1_MSM, BLS12_G1_MSM_BASE_GAS);
        assert!(run(BLS12_G1_MSM, &input, gas).is_err());
    }

    /// Un punto fuera de subgrupo (pero EN curva) tiene que RECHAZARSE en
    /// MSM.
    #[test]
    fn bls12_g1_msm_rejects_a_point_on_curve_but_off_subgroup() {
        let input = hex_vec(&(BLS12_G1_ON_CURVE_OFF_SUBGROUP.to_owned() + &bls12_scalar(1)));
        assert!(run(BLS12_G1_MSM, &input, BLS12_G1_MSM_BASE_GAS).is_err());
    }

    #[test]
    fn bls12_g1_msm_with_a_length_not_a_multiple_of_160_fails() {
        assert!(run(BLS12_G1_MSM, &[0u8; 159], BLS12_G1_MSM_BASE_GAS).is_err());
        assert!(run(BLS12_G1_MSM, &[], BLS12_G1_MSM_BASE_GAS).is_err());
    }

    #[test]
    fn bls12_g2_msm_with_two_pairs_matches_three_times_the_generator() {
        let input = hex_vec(
            &(BLS12_G2_GENERATOR.to_owned()
                + &bls12_scalar(1)
                + BLS12_G2_GENERATOR
                + &bls12_scalar(2)),
        );
        let gas = must_msm_gas(2, &BLS12_DISCOUNT_TABLE_G2_MSM, BLS12_G2_MSM_BASE_GAS);
        let output = must_run(BLS12_G2_MSM, &input, gas);
        assert_eq!(output.gas_used, gas);
        assert_eq!(output.data.as_ref(), hex_vec(BLS12_G2_THREE_G).as_slice());
    }

    #[test]
    fn bls12_g2_msm_rejects_a_point_on_curve_but_off_subgroup() {
        let input = hex_vec(&(BLS12_G2_ON_CURVE_OFF_SUBGROUP.to_owned() + &bls12_scalar(1)));
        assert!(run(BLS12_G2_MSM, &input, BLS12_G2_MSM_BASE_GAS).is_err());
    }

    /// PAIRING con input vacío es FALLO explícito — al revés de BN254.
    #[test]
    fn bls12_pairing_with_empty_input_fails() {
        assert!(run(BLS12_PAIRING, &[], BLS12_PAIRING_OFFSET_GAS).is_err());
    }

    /// Un par con el punto G1 al infinito se saltea del cómputo real; si
    /// es el único par, el resultado es `true` por vacuidad (EIP-2537
    /// §6) — mismo criterio que BN254, aplicado acá al FILTRO, no
    /// al input vacío completo (que sigue rechazado, ver el test de
    /// arriba).
    #[test]
    fn bls12_pairing_with_a_g1_point_at_infinity_is_skipped_and_stays_true() {
        let zero_g1 = "0".repeat(BLS12_PADDED_G1_LENGTH * 2);
        let input = hex_vec(&(zero_g1 + BLS12_G2_GENERATOR));
        let gas = BLS12_PAIRING_PER_PAIR_GAS + BLS12_PAIRING_OFFSET_GAS;
        let output = must_run(BLS12_PAIRING, &input, gas);
        assert_eq!(output.data[31], 1);
        assert!(output.data[..31].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn bls12_pairing_rejects_a_g1_point_on_curve_but_off_subgroup() {
        let input = hex_vec(&(BLS12_G1_ON_CURVE_OFF_SUBGROUP.to_owned() + BLS12_G2_GENERATOR));
        let gas = BLS12_PAIRING_PER_PAIR_GAS + BLS12_PAIRING_OFFSET_GAS;
        assert!(run(BLS12_PAIRING, &input, gas).is_err());
    }

    #[test]
    fn bls12_pairing_with_a_length_not_a_multiple_of_384_fails() {
        assert!(run(BLS12_PAIRING, &[0u8; 383], BLS12_PAIRING_OFFSET_GAS).is_err());
    }

    #[test]
    fn bls12_pairing_out_of_gas_is_an_err() {
        let input = hex_vec(&(BLS12_G1_GENERATOR.to_owned() + BLS12_G2_GENERATOR));
        let gas = BLS12_PAIRING_PER_PAIR_GAS + BLS12_PAIRING_OFFSET_GAS;
        assert!(run(BLS12_PAIRING, &input, gas - 1).is_err());
    }

    /// Vector real de `map_fp_to_g1.rs::sanity_test` de revm-precompile —
    /// `Fp` no canónico, transcrito, no regenerado.
    #[test]
    fn bls12_map_fp_to_g1_with_a_non_canonical_fp_fails() {
        let input = hex_vec(
            "000000000000000000000000000000006900000000000000636f6e7472616374595a603f343061cd305a03f40239f5ffff31818185c136bc2595f2aa18e08f17",
        );
        assert!(run(BLS12_MAP_FP_TO_G1, &input, BLS12_MAP_FP_TO_G1_GAS).is_err());
    }

    #[test]
    fn bls12_map_fp_to_g1_of_zero_succeeds() {
        let input = alloc::vec![0u8; BLS12_PADDED_FP_LENGTH];
        let output = must_run(BLS12_MAP_FP_TO_G1, &input, BLS12_MAP_FP_TO_G1_GAS);
        assert_eq!(output.gas_used, BLS12_MAP_FP_TO_G1_GAS);
        assert_eq!(output.data.len(), BLS12_PADDED_G1_LENGTH);
    }

    #[test]
    fn bls12_map_fp_to_g1_with_a_length_other_than_64_fails() {
        assert!(run(BLS12_MAP_FP_TO_G1, &[0u8; 63], BLS12_MAP_FP_TO_G1_GAS).is_err());
    }

    #[test]
    fn bls12_map_fp_to_g1_out_of_gas_is_an_err() {
        let input = alloc::vec![0u8; BLS12_PADDED_FP_LENGTH];
        assert!(run(BLS12_MAP_FP_TO_G1, &input, BLS12_MAP_FP_TO_G1_GAS - 1).is_err());
    }

    #[test]
    fn bls12_map_fp2_to_g2_of_zero_succeeds() {
        let input = alloc::vec![0u8; BLS12_PADDED_FP2_LENGTH];
        let output = must_run(BLS12_MAP_FP2_TO_G2, &input, BLS12_MAP_FP2_TO_G2_GAS);
        assert_eq!(output.gas_used, BLS12_MAP_FP2_TO_G2_GAS);
        assert_eq!(output.data.len(), BLS12_PADDED_G2_LENGTH);
    }

    #[test]
    fn bls12_map_fp2_to_g2_with_a_length_other_than_128_fails() {
        assert!(run(BLS12_MAP_FP2_TO_G2, &[0u8; 127], BLS12_MAP_FP2_TO_G2_GAS).is_err());
    }

    #[test]
    fn bls12_map_fp2_to_g2_out_of_gas_is_an_err() {
        let input = alloc::vec![0u8; BLS12_PADDED_FP2_LENGTH];
        assert!(run(BLS12_MAP_FP2_TO_G2, &input, BLS12_MAP_FP2_TO_G2_GAS - 1).is_err());
    }

    /// Padding no-cero en un `Fp` es fallo explícito, distinto de "largo
    /// incorrecto".
    #[test]
    fn bls12_g1_add_with_non_zero_padding_fails() {
        let mut input = hex_vec(&(BLS12_G1_GENERATOR.to_owned() + BLS12_G1_GENERATOR));
        input[0] = 0x01;
        assert!(run(BLS12_G1_ADD, &input, BLS12_G1_ADD_GAS).is_err());
    }

    // ------------------------------------------------- P256VERIFY (EIP-7951)

    /// El vector conocido-bueno del propio EIP-7951 (derivado de Wycheproof),
    /// 160 bytes: `h ‖ r ‖ s ‖ qx ‖ qy`.
    const P256_VALID: &str = concat!(
        "bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023",
        "2ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e18",
        "4cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd76",
        "2927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838",
        "c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e",
    );

    /// Un segundo vector válido, de la batería que `revm-precompile` usa para
    /// este mismo precompile (origen `daimo-eth/p256-verifier`). Dos fuentes
    /// independientes y no una: un solo vector no distingue "la curva está
    /// bien" de "el vector y el bug se cancelan".
    const P256_VALID_REVM: &str = concat!(
        "4cee90eb86eaa050036147a12d49004b6b9c72bd725d39d4785011fe190f0b4d",
        "a73bd4903f0ce3b639bbbf6e8e80d16931ff4bcf5993d58468e8fb19086e8cac",
        "36dbcd03009df8c59286b162af3bd7fcc0450c9aa81be5d10d312af6c66b1d60",
        "4aebd3099c618202fcfe16ae7770b0c49ab5eadf74b754204a3bb6060e44eff3",
        "7618b065f9832de4ca6ca971a7a1adc826d0f7c00181a5fb2ddf79ae00b4e10e",
    );

    /// La palabra que publica un éxito: 31 ceros y un `0x01`.
    fn p256_success_word() -> alloc::vec::Vec<u8> {
        let mut word = alloc::vec![0u8; 32];
        word[31] = 1;
        word
    }

    /// Reemplaza uno de los cinco campos de 32 bytes del input.
    fn p256_with_field(index: usize, value: [u8; 32]) -> alloc::vec::Vec<u8> {
        let mut input = hex_vec(P256_VALID);
        input[index * 32..(index + 1) * 32].copy_from_slice(&value);
        input
    }

    #[test]
    fn p256verify_accepts_the_vector_of_the_eip() {
        let input = hex_vec(P256_VALID);
        assert_eq!(input.len(), P256VERIFY_INPUT_LEN);
        let output = must_run(P256VERIFY, &input, P256VERIFY_GAS);
        assert_eq!(output.gas_used, P256VERIFY_GAS);
        assert_eq!(output.data.as_ref(), &p256_success_word()[..]);
    }

    #[test]
    fn p256verify_accepts_a_vector_from_the_second_source() {
        let input = hex_vec(P256_VALID_REVM);
        let output = must_run(P256VERIFY, &input, P256VERIFY_GAS);
        assert_eq!(output.data.as_ref(), &p256_success_word()[..]);
    }

    /// **`s` alto se ACEPTA.** EIP-7951 no tiene regla low-s, así que `(r, s)`
    /// y `(r, n - s)` —que son la misma firma vista desde los dos lados— tienen
    /// que verificar las dos.
    ///
    /// El `s` complementario se CALCULA y no se transcribe: un valor copiado a
    /// mano probaría que ese valor verifica, no que la regla no existe. El
    /// `assert` del medio es el que hace que el test no sea vacuo — obliga a
    /// que uno de los dos `s` esté efectivamente en la mitad alta.
    #[test]
    fn p256verify_accepts_a_high_s_because_there_is_no_low_s_rule() {
        let input = hex_vec(P256_VALID);
        let mut original = [0u8; 32];
        original.copy_from_slice(&input[64..96]);
        let complement = P256_N.wrapping_sub(U256::from_be_bytes(original));

        let half_n = P256_N.wrapping_shr(1);
        assert!(
            (U256::from_be_bytes(original) > half_n) != (complement > half_n),
            "uno de los dos `s` tiene que caer en la mitad alta, o el test no prueba nada"
        );

        let flipped = p256_with_field(2, complement.to_be_bytes::<32>());
        let output = must_run(P256VERIFY, &flipped, P256VERIFY_GAS);
        assert_eq!(
            output.data.as_ref(),
            &p256_success_word()[..],
            "un `s` alto verifica: rechazarlo sería importar la regla de EIP-2, que acá no rige"
        );
    }

    /// Largo EXACTO: ni un byte de menos ni uno de más, y **sin right-pad**.
    #[test]
    fn p256verify_rejects_any_length_other_than_160() {
        let valid = hex_vec(P256_VALID);
        for len in [0usize, 159, 161] {
            let mut input = valid.clone();
            input.resize(len, 0);
            let output = must_run(P256VERIFY, &input, P256VERIFY_GAS);
            assert_eq!(output.gas_used, P256VERIFY_GAS, "el gas se cobra igual");
            assert!(
                output.data.is_empty(),
                "un input de {len} bytes no puede verificar"
            );
        }
    }

    /// Los cuatro bordes de rango de EIP-7951, cada uno en su campo.
    #[test]
    fn p256verify_rejects_the_out_of_range_borders() {
        let zero = [0u8; 32];
        let n = P256_N.to_be_bytes::<32>();
        let p = P256_P.to_be_bytes::<32>();
        // (índice del campo, valor, por qué).
        let casos: [(usize, [u8; 32], &str); 6] = [
            (1, zero, "r = 0"),
            (1, n, "r = n"),
            (2, zero, "s = 0"),
            (2, n, "s = n"),
            (3, p, "qx = p"),
            (4, p, "qy = p"),
        ];
        for (index, value, motivo) in casos {
            let output = must_run(P256VERIFY, &p256_with_field(index, value), P256VERIFY_GAS);
            assert_eq!(output.gas_used, P256VERIFY_GAS);
            assert!(output.data.is_empty(), "{motivo} tiene que fallar");
        }
    }

    /// El punto al infinito, codificado como `(0, 0)` — el único modo que la
    /// codificación sin prefijo le deja. EIP-7951 lo nombra explícitamente.
    #[test]
    fn p256verify_rejects_the_point_at_infinity() {
        let mut input = p256_with_field(3, [0u8; 32]);
        input[128..160].copy_from_slice(&[0u8; 32]);
        let output = must_run(P256VERIFY, &input, P256VERIFY_GAS);
        assert!(output.data.is_empty());
    }

    /// Un punto cuyas coordenadas son elementos del campo válidos pero que no
    /// satisface la ecuación de la curva. **Esta es la regla que el motor
    /// delega al seam**, y por eso vale distinguirla de las de rango.
    #[test]
    fn p256verify_rejects_a_point_that_is_not_on_the_curve() {
        let mut qy = [0u8; 32];
        qy.copy_from_slice(&hex_vec(P256_VALID)[128..160]);
        qy[31] ^= 0x01;
        let output = must_run(P256VERIFY, &p256_with_field(4, qy), P256VERIFY_GAS);
        assert!(output.data.is_empty());
        // Y el seam contesta lo mismo por su cuenta: la que decide acá es la
        // curva, no un chequeo del motor.
        let input = hex_vec(P256_VALID);
        let (mut h, mut r, mut s, mut qx) = ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]);
        h.copy_from_slice(&input[0..32]);
        r.copy_from_slice(&input[32..64]);
        s.copy_from_slice(&input[64..96]);
        qx.copy_from_slice(&input[96..128]);
        assert_eq!(Active::secp256r1_verify(&h, &r, &s, &qx, &qy), Ok(false));
    }

    /// Un hash distinto con la misma firma: el modo de fallo que no es de
    /// formato ni de curva, sino de verificación.
    #[test]
    fn p256verify_rejects_a_signature_over_another_message() {
        let mut message = [0u8; 32];
        message.copy_from_slice(&hex_vec(P256_VALID)[0..32]);
        message[0] ^= 0x01;
        let output = must_run(P256VERIFY, &p256_with_field(0, message), P256VERIFY_GAS);
        assert!(output.data.is_empty());
    }

    /// El gas se chequea PRIMERO: un gas insuficiente es `Err` (el OOG normal
    /// de un sub-frame), nunca "éxito con output vacío".
    #[test]
    fn p256verify_charges_6900_and_is_out_of_gas_one_below() {
        let input = hex_vec(P256_VALID);
        assert_eq!(P256VERIFY_GAS, 6_900);
        assert!(run(P256VERIFY, &input, P256VERIFY_GAS - 1).is_err());
        assert_eq!(
            must_run(P256VERIFY, &input, P256VERIFY_GAS).gas_used,
            P256VERIFY_GAS
        );
        // Y sobrar gas no cambia lo cobrado.
        assert_eq!(
            must_run(P256VERIFY, &input, P256VERIFY_GAS + 1).gas_used,
            P256VERIFY_GAS
        );
    }

    /// **Los bordes de `n` y de `p`, pinchados directo.**
    ///
    /// Contra el provider de referencia estos dos chequeos son redundantes con
    /// lo que `p256` rechaza por su cuenta, así que ningún fixture del corpus
    /// los ve: si `P256_N` o `P256_P` estuvieran mal por exceso, el resultado
    /// del precompile no cambiaría. Este test es el único lugar donde esas dos
    /// constantes responden por sí mismas.
    #[test]
    fn the_p256_range_checks_land_exactly_on_n_and_on_p() {
        let be = |value: U256| value.to_be_bytes::<32>();
        assert!(!is_p256_scalar(&[0u8; 32]), "0 no es un escalar válido");
        assert!(is_p256_scalar(&be(U256::from(1u64))));
        assert!(is_p256_scalar(&be(P256_N.wrapping_sub(U256::from(1u64)))));
        assert!(!is_p256_scalar(&be(P256_N)), "n es el borde cerrado");
        assert!(!is_p256_scalar(&be(P256_N.wrapping_add(U256::from(1u64)))));

        assert!(
            is_p256_field_element(&[0u8; 32]),
            "0 SÍ es un elemento del campo"
        );
        assert!(is_p256_field_element(&be(
            P256_P.wrapping_sub(U256::from(1u64))
        )));
        assert!(!is_p256_field_element(&be(P256_P)));
        assert!(!is_p256_field_element(&[0xff; 32]));
    }

    /// Y la constante `n` se contrasta contra el rechazo de la librería, que
    /// la conoce por su lado: los dos tienen que decir que no al MISMO valor.
    /// Es lo más cerca que se puede estar de un oráculo sin importar `p256`
    /// fuera del provider.
    #[test]
    fn the_library_rejects_the_same_n_that_the_engine_rejects() {
        let input = hex_vec(P256_VALID);
        let (mut h, mut qx, mut qy) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        h.copy_from_slice(&input[0..32]);
        qx.copy_from_slice(&input[96..128]);
        qy.copy_from_slice(&input[128..160]);
        let n = P256_N.to_be_bytes::<32>();
        let just_below = P256_N.wrapping_sub(U256::from(1u64)).to_be_bytes::<32>();
        assert_eq!(
            Active::secp256r1_verify(&h, &n, &just_below, &qx, &qy),
            Ok(false),
            "`r = n` no puede verificar ni siquiera saltando el chequeo del motor"
        );
        assert_eq!(
            Active::secp256r1_verify(&h, &just_below, &n, &qx, &qy),
            Ok(false),
            "`s = n` tampoco"
        );
    }

    /// P256VERIFY existe en Osaka y **no antes**. `0x0100` es una cuenta vacía
    /// en Prague y en todo fork anterior.
    #[test]
    fn p256verify_activates_in_osaka_not_before() {
        let address = addr(0x0100);
        for spec in [Spec::Paris, Spec::Shanghai, Spec::Cancun, Spec::Prague] {
            assert_eq!(
                precompile_for(address, spec),
                None,
                "0x0100 NO debería existir en {spec:?}"
            );
        }
        assert_eq!(precompile_for(address, Spec::Osaka), Some(P256VERIFY));
    }
}
