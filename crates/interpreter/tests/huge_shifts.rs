//! EIP-145 con desplazamientos de cualquier tamaño, y las otras instrucciones
//! que toman un índice de bit o de byte.
//!
//! Un operando que no entra en 32 o en 64 bits está fuera de la palabra; no
//! equivale a su resto. El intérprete le pasa a `ruint` todo desplazamiento que
//! entre en `usize`, así que una versión de `ruint` que lo recorte a 32 bits
//! cambia el resultado de un bloque: con la 1.19.0, `1 SHL 2^32` da 1.
//!
//! El valor esperado se calcula bit por bit, sin desplazar ninguna palabra: un
//! oráculo que usara los desplazamientos de `ruint` se equivocaría igual.

use repo_b_common::primitives::{Bytes, U256};
use repo_b_common::spec::Spec;
use repo_b_interpreter::opcode::{
    BYTE, MLOAD, MSTORE, PUSH0, PUSH1, PUSH32, RETURN, SAR, SHL, SHR, SIGNEXTEND,
};
use repo_b_interpreter::{Halt, Interpreter, InterpreterOutcome};

mod support;
use support::{NoopHost, run_frame};

const GAS: u64 = 100_000;
const WORD_BITS: usize = 256;

fn run(code: Vec<u8>) -> InterpreterOutcome {
    run_frame(
        Interpreter::for_code(Bytes::from(code), GAS, Spec::Osaka),
        &mut NoopHost,
    )
}

/// `PUSH32 second; PUSH32 top; op`, y la palabra que queda.
fn word(op: u8, top: U256, second: U256) -> U256 {
    let mut code = vec![PUSH32];
    code.extend(second.to_be_bytes::<32>());
    code.push(PUSH32);
    code.extend(top.to_be_bytes::<32>());
    code.extend([op, PUSH0, MSTORE, PUSH1, 0x20, PUSH0, RETURN]);
    match run(code) {
        InterpreterOutcome::Success { output, .. } => U256::from_be_slice(&output),
        other => panic!("{op:#x} tenía que terminar en éxito, no {other:?}"),
    }
}

/// Los bits de una palabra, del más alto al más bajo.
fn bits(word: U256) -> [bool; WORD_BITS] {
    let bytes = word.to_be_bytes::<32>();
    std::array::from_fn(|i| bytes[i / 8] & (0x80 >> (i % 8)) != 0)
}

/// La palabra cuyo bit `i`, contado desde el más alto, es `bit(i)`.
fn from_bits(bit: impl Fn(usize) -> bool) -> U256 {
    let mut bytes = [0u8; 32];
    for i in (0..WORD_BITS).filter(|&i| bit(i)) {
        bytes[i / 8] |= 0x80 >> (i % 8);
    }
    U256::from_be_bytes(bytes)
}

fn power_of_two(exponent: usize) -> U256 {
    from_bits(|i| i + exponent + 1 == WORD_BITS)
}

fn expected(op: u8, top: U256, second: U256) -> U256 {
    let value = bits(second);
    let sign = value[0];
    // Todo lo que no es menor que 256 vale lo mismo que 256.
    let n = if top < U256::from(WORD_BITS) {
        usize::from(top.to_be_bytes::<32>()[31])
    } else {
        WORD_BITS
    };
    from_bits(|i| match op {
        SHL => value.get(i + n).copied().unwrap_or(false),
        SHR => i.checked_sub(n).is_some_and(|from| value[from]),
        SAR => i.checked_sub(n).map_or(sign, |from| value[from]),
        BYTE => n < 32 && i >= 248 && value[n * 8 + i - 248],
        SIGNEXTEND if n < 31 => value[i.max(248 - n * 8)],
        SIGNEXTEND => value[i],
        _ => unreachable!("sin valor esperado para {op:#x}"),
    })
}

/// Los bordes de la palabra, y los de cada ancho al que un desplazamiento se
/// podría recortar.
fn sizes() -> Vec<U256> {
    let mut sizes: Vec<U256> = [0u64, 1, 7, 8, 30, 31, 32, 63, 64, 65, 128, 255, 256, 257]
        .map(U256::from)
        .to_vec();
    for width in [16, 31, 32, 33, 63, 64, 65, 128, 255] {
        for more in [0u64, 1, 8, 30, 255] {
            sizes.push(power_of_two(width) + U256::from(more));
        }
    }
    sizes.push(U256::MAX);
    sizes
}

fn assert_not_cut_down(op: u8) {
    // Sin simetrías: un recorte a cualquier ancho deja otra palabra.
    let mixed = U256::from_be_bytes(std::array::from_fn::<u8, 32, _>(|i| {
        [0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c][i % 7]
    }));
    for size in sizes() {
        for value in [U256::from(1), power_of_two(255), mixed, !mixed, U256::MAX] {
            assert_eq!(
                word(op, size, value),
                expected(op, size, value),
                "op {op:#x} de {value:#x} con {size:#x}"
            );
        }
    }
}

#[test]
fn shl_of_any_size_is_not_cut_down() {
    assert_not_cut_down(SHL);
}

#[test]
fn shr_of_any_size_is_not_cut_down() {
    assert_not_cut_down(SHR);
}

#[test]
fn sar_of_any_size_is_not_cut_down() {
    assert_not_cut_down(SAR);
}

#[test]
fn byte_index_of_any_size_is_not_cut_down() {
    assert_not_cut_down(BYTE);
}

#[test]
fn signextend_index_of_any_size_is_not_cut_down() {
    assert_not_cut_down(SIGNEXTEND);
}

/// Un offset de memoria tampoco se recorta: cuesta más que cualquier gas.
#[test]
fn memory_offset_of_any_size_is_not_cut_down() {
    let huge = power_of_two(31);
    for offset in sizes().into_iter().filter(|size| *size >= huge) {
        let mut code = vec![PUSH32];
        code.extend(offset.to_be_bytes::<32>());
        code.push(MLOAD);
        assert_eq!(
            run(code),
            InterpreterOutcome::Halt {
                reason: Halt::OutOfGas,
                gas_used: GAS,
            },
            "offset {offset:#x}"
        );
    }
}
