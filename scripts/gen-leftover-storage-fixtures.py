#!/usr/bin/env python3
"""Genera cmd/conformance/fixtures/diff/create-collision/leftover-storage.json.

Crear sobre una direccion sin nonce ni codigo pero CON storage: no colisiona, y
la creacion arranca con el storage vacio. El oraculo es revm: `hash`/`logs` van en
cero a proposito (ver cmd/conformance/fixtures/diff/README.md).

    python3 scripts/gen-leftover-storage-fixtures.py
"""
import json
import os

SENDER = "0x" + "a0" * 20
MAIN = "0x" + "b0" * 20
COINBASE = "0x" + "c0" * 20
FORKS = ["Paris", "Shanghai", "Cancun", "Prague", "Osaka", "Amsterdam"]
OUT = os.path.join(
    os.path.dirname(__file__),
    "../cmd/conformance/fixtures/diff/create-collision/leftover-storage.json",
)

# ------------------------------------------------- keccak256 y direcciones

MASK = (1 << 64) - 1


def rol(value, shift):
    shift %= 64
    return ((value << shift) | (value >> (64 - shift))) & MASK


def permute(a):
    lfsr = 1
    for _ in range(24):
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ rol(c[(x + 1) % 5], 1)
            for y in range(5):
                a[x][y] ^= d
        x, y, current = 1, 0, a[1][0]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            current, a[x][y] = a[x][y], rol(current, (t + 1) * (t + 2) // 2)
        for y in range(5):
            row = [a[x][y] for x in range(5)]
            for x in range(5):
                a[x][y] = row[x] ^ (~row[(x + 1) % 5] & MASK & row[(x + 2) % 5])
        for j in range(7):
            if lfsr & 1:
                a[0][0] ^= 1 << ((1 << j) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)


def keccak256(data):
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += b"\x00" * (-len(padded) % rate)
    padded[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for start in range(0, len(padded), rate):
        for i in range(rate // 8):
            word = padded[start + 8 * i : start + 8 * i + 8]
            a[i % 5][i // 5] ^= int.from_bytes(word, "little")
        permute(a)
    return b"".join(a[i][0].to_bytes(8, "little") for i in range(4))


assert keccak256(b"").hex().startswith("c5d2460186f7233c")


def create_address(sender, nonce):
    """`keccak(rlp([sender, nonce]))[12:]`, para nonces de un byte."""
    assert nonce < 0x80
    rlp = b"\xd6\x94" + bytes.fromhex(sender[2:]) + bytes([nonce or 0x80])
    return "0x" + keccak256(rlp)[12:].hex()


def create2_address(sender, initcode):
    """Con salt cero."""
    parts = b"\xff" + bytes.fromhex(sender[2:]) + bytes(32)
    return "0x" + keccak256(parts + keccak256(bytes.fromhex(initcode)))[12:].hex()


# --------------------------------------------------------------- bytecode

# SLOAD(1) + 1 en el slot 10; el slot 2 con el valor que ya tenia; el 3 en cero.
# El 4 no se toca. Despliega un STOP.
TOUCH = "60015460010160" + "0a55" + "602b600255" + "6000600355"
DEPLOYS = TOUCH + "60016000f3"
REVERTS = TOUCH + "60006000fd"
TO_SELF = TOUCH + "30ff"


def creator(initcode, opcode):
    """MAIN: crea con el initcode dado y guarda `direccion + 1` en su slot 0."""
    size = len(initcode) // 2
    assert size <= 32
    code = "%02x" % (0x5F + size) + initcode + "600052"
    if opcode == "f5":
        code += "6000"
    code += "60%02x60%02x6000" % (size, 32 - size) + opcode
    return "0x" + code + "600101600055" + "00"


# --------------------------------------------------------------- fixtures


def account(nonce, balance, code="0x", storage=None):
    return {
        "nonce": hex(nonce),
        "balance": balance,
        "code": code,
        "storage": storage or {},
    }


def case(comment, target, balance="0x5", main=None, data="0x"):
    leftover = {"0x1": "0x2a", "0x2": "0x2b", "0x3": "0x2c", "0x4": "0x2d"}
    pre = {
        SENDER: account(0, "0x3635c9adc5dea00000"),
        target: account(0, balance, storage=leftover),
    }
    if main:
        pre[MAIN] = account(1, "0x0", main)
    zero = "0x" + "00" * 32
    post = {"indexes": {"data": 0, "gas": 0, "value": 0}, "hash": zero, "logs": zero}
    return {
        "_comment": comment,
        "env": {
            "currentCoinbase": COINBASE,
            "currentNumber": "0x01",
            "currentTimestamp": "0x03e8",
            "currentGasLimit": "0x01c9c380",
            "currentBaseFee": "0x0a",
            "currentRandom": zero,
            "currentExcessBlobGas": "0x00",
            "slotNumber": "0x01",
        },
        "config": {"chainid": "0x01"},
        "pre": pre,
        "transaction": {
            "sender": SENDER,
            "to": MAIN if main else "",
            "nonce": "0x00",
            "gasPrice": "0x0a",
            "data": [data],
            "gasLimit": ["0x2dc6c0"],
            "value": ["0x0"],
        },
        "post": {fork: [post] for fork in FORKS},
    }


CASES = {
    "a_create_transaction_over_leftover_storage_starts_empty": case(
        "La direccion tiene cuatro slots, ni nonce ni codigo ni saldo. La creacion "
        "sigue: slot 10 = 1 (el SLOAD del 1 dio cero), slot 2 = 0x2b (se cobro como "
        "escribir desde cero aunque ya valia eso) y nada mas: 1, 3 y 4 no estan.",
        create_address(SENDER, 0),
        balance="0x0",
        data="0x" + DEPLOYS,
    ),
    "a_create_over_leftover_storage_starts_empty": case(
        "Lo mismo por CREATE, con saldo previo: el saldo se conserva y el storage no.",
        create_address(MAIN, 1),
        main=creator(DEPLOYS, "f0"),
    ),
    "a_create2_over_leftover_storage_starts_empty": case(
        "Lo mismo por CREATE2.",
        create2_address(MAIN, DEPLOYS),
        main=creator(DEPLOYS, "f5"),
    ),
    "a_reverted_create2_leaves_the_leftover_storage": case(
        "El initcode escribe y revierte: la cuenta queda como estaba, con sus cuatro "
        "slots. Tiene saldo para que el post-state no la descarte por vacia.",
        create2_address(MAIN, REVERTS),
        main=creator(REVERTS, "f5"),
    ),
    "a_create2_over_leftover_storage_that_selfdestructs_takes_it_along": case(
        "El initcode se destruye hacia si mismo. Hasta Osaka no queda nada; desde "
        "Amsterdam (EIP-8246) queda el saldo, y el storage se borra igual.",
        create2_address(MAIN, TO_SELF),
        main=creator(TO_SELF, "f5"),
    ),
}

with open(OUT, "w", encoding="utf-8") as out:
    json.dump(CASES, out, indent=2, ensure_ascii=True)
    out.write("\n")
