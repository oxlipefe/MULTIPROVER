#!/usr/bin/env python3
"""Genera cmd/conformance/fixtures/diff/amsterdam-state-gas/*.json.

El gas de estado de Amsterdam (EIP-8037) cuando algo falla: de que bolsa salio,
a cual vuelve y que alcanza a pagar despues el que sigue corriendo. `hash`/`logs`
van en cero a proposito: el oraculo es revm y, con `scripts/spec-oracle.sh`, la
spec ejecutable (ver cmd/conformance/fixtures/diff/README.md).

    python3 scripts/gen-amsterdam-state-gas-fixtures.py
"""
import json
import os

SENDER = "0x" + "a0" * 20
C = "0x" + "c1" * 20
D = "0x" + "d1" * 20
E = "0x" + "e1" * 20
FRESH = "0x" + "77" * 20
EXISTING = "0x" + "88" * 20
COINBASE = "0x" + "c0" * 20
OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "../cmd/conformance/fixtures/diff/amsterdam-state-gas",
)

# Tope del gas de ejecucion de una tx (EIP-7825): lo que lo excede es reservorio.
CAP = 1 << 24
# 64 bytes de estado a 1530; 120 bytes; 23 bytes.
NEW_SLOT = 64 * 1530
NEW_ACCOUNT = 120 * 1530
NEW_DELEGATION = 23 * 1530

STOP, CREATE, CREATE2, CALL, DELEGATECALL = "00", "f0", "f5", "f1", "f4"
REVERT = "5f5ffd"
HALT = "fe"
ENDINGS = {"stops": STOP, "reverts": REVERT, "halts": HALT}


def push(value):
    raw = "%x" % value
    raw = raw.zfill(len(raw) + len(raw) % 2)
    return "%02x" % (0x5F + len(raw) // 2) + raw


def sstore(slot, value):
    return push(value) + push(slot) + "55"


def store_top(slot):
    return push(slot) + "55"


def store_gas(slot):
    """`GAS` al slot: lo unico del gas que un contrato puede ver."""
    return "5a" + store_top(slot)


def store_status(slot):
    """status + 1: un cero no se distinguiria de no haber corrido."""
    return push(1) + "01" + store_top(slot)


def call(target, gas, value=0, opcode=CALL):
    code = push(0) * 4
    if opcode == CALL:
        code += push(value)
    return code + "73" + target[2:] + push(gas) + opcode


def account(nonce, balance, code="", storage=None):
    return {
        "nonce": hex(nonce),
        "balance": hex(balance),
        "code": "0x" + code,
        "storage": storage or {},
    }


def case(comment, contracts, gas_limits, authorizations=None, to=C):
    zero = "0x" + "00" * 32
    pre = {SENDER: account(0, 10**21), EXISTING: account(0, 1)}
    pre.update(contracts)
    tx = {
        "sender": SENDER,
        "to": to,
        "nonce": "0x00",
        "data": ["0x"],
        "gasLimit": [hex(gas) for gas in gas_limits],
        "value": ["0x0"],
    }
    if authorizations is None:
        tx["gasPrice"] = "0x0a"
    else:
        tx["maxFeePerGas"] = "0x0a"
        tx["maxPriorityFeePerGas"] = "0x00"
        tx["authorizationList"] = authorizations
    return {
        "_comment": comment,
        "env": {
            "currentCoinbase": COINBASE,
            "currentNumber": "0x01",
            "currentTimestamp": "0x03e8",
            "currentGasLimit": hex(200_000_000),
            "currentBaseFee": "0x0a",
            "currentRandom": zero,
            "currentExcessBlobGas": "0x00",
            "slotNumber": "0x01",
        },
        "config": {"chainid": "0x01"},
        "pre": pre,
        "transaction": tx,
        "post": {
            "Amsterdam": [
                {
                    "indexes": {"data": 0, "gas": index, "value": 0},
                    "hash": zero,
                    "logs": zero,
                }
                for index in range(len(gas_limits))
            ]
        },
    }


# Sin reservorio; con uno que no llega a un slot, con uno justo, y con de sobra.
RESERVOIRS = [
    1_500_000,
    CAP,
    CAP + NEW_SLOT - 1,
    CAP + NEW_SLOT,
    CAP + 2 * NEW_SLOT + 1,
    CAP + 1_000_000,
]


# ------------------------------------------------------ el reservorio y GAS


def reservoir_cases():
    code = store_gas(0) + sstore(1, 1) + store_gas(2) + STOP
    yield "gas_does_not_show_the_reservoir", case(
        "GAS antes y despues de crear un slot. Con reservorio, los 97920 de "
        "estado no salen de `gas_left` y el contrato no los ve.",
        {C: account(1, 0, code)},
        RESERVOIRS,
    )
    # 0 -> 1 -> 0 en el mismo frame, y el gas que vuelve se vuelve a gastar.
    code = store_gas(0) + sstore(1, 1) + store_gas(2) + sstore(1, 0) + store_gas(3) + STOP
    yield "a_slot_set_and_cleared_gives_its_state_gas_back", case(
        "0 -> 1 -> 0: el gas de estado vuelve en el acto, primero a `gas_left` "
        "hasta lo que este frame saco de ahi, y el resto al reservorio.",
        {C: account(1, 0, code)},
        RESERVOIRS,
    )
    # El slot lo crea C y lo borra D por DELEGATECALL: el que devuelve no es el
    # que pago.
    for name, ending in ENDINGS.items():
        clear = sstore(1, 0) + ending
        code = (
            sstore(1, 1)
            + store_gas(2)
            + call(D, 200_000, opcode=DELEGATECALL)
            # Antes de crear otro slot: ese cobro taparia de que bolsa salio.
            + store_gas(4)
            + store_status(3)
            + sstore(5, 1)
            + STOP
        )
        yield f"a_child_clears_the_slot_of_its_parent_and_{name}", case(
            "C crea el slot, D lo borra por DELEGATECALL. Si D falla el slot "
            "sigue creado y su gas de estado, gastado.",
            {C: account(1, 0, code), D: account(1, 0, clear)},
            RESERVOIRS,
        )


# ------------------------------------------------------------- C -> D -> E


def chain_cases():
    for e_name, e_end in ENDINGS.items():
        for d_name, d_end in ENDINGS.items():
            contracts = {
                C: account(
                    1,
                    0,
                    call(D, 600_000)
                    + store_status(0)
                    + store_gas(1)
                    + sstore(2, 1)
                    + STOP,
                ),
                D: account(
                    1,
                    0,
                    sstore(0, 1) + call(E, 250_000) + store_status(1) + d_end,
                ),
                E: account(1, 0, sstore(0, 1) + e_end),
            }
            yield f"e_{e_name}_and_d_{d_name}", case(
                "C llama a D y D a E; D y E crean slots y terminan bien, con "
                "REVERT o con halt. C guarda el gas que le quedo y crea uno mas. "
                "Un REVERT devuelve lo que el subarbol saco de `gas_left`; un "
                "halt, solo lo que saco del reservorio.",
                contracts,
                [2_500_000] + RESERVOIRS[1:],
            )


# ----------------------------------------------------------- CREATE fallido


def create_cases():
    # Cada initcode crea un slot antes de terminar. `returns` despliega 32 ceros.
    initcodes = {
        "succeeds": sstore(0, 1) + push(32) + "5ff3",
        "reverts": sstore(0, 1) + REVERT,
        "halts": sstore(0, 1) + HALT,
        # Despliega un byte 0xEF: prohibido (EIP-3541), es un halt al depositar.
        "deposits_ef": sstore(0, 1) + "60ef5f53" + push(1) + "5ff3",
        # 65537 bytes: uno mas que el tope de codigo de Amsterdam (EIP-7954).
        "deposits_too_much": sstore(0, 1) + push(65_537) + "5ff3",
    }
    for name, initcode in initcodes.items():
        for opcode_name, opcode in (("create", CREATE), ("create2", CREATE2)):
            size = len(initcode) // 2
            assert size <= 32
            code = (
                push(int(initcode, 16))
                + "5f52"
                + ("5f" if opcode == CREATE2 else "")
                + push(size)
                + push(32 - size)
                + "5f"
                + opcode
                # La direccion no entra al slot: solo si nacio.
                + "1515"
                + store_status(0)
                + store_gas(1)
                + sstore(2, 1)
                + STOP
            )
            yield f"{opcode_name}_whose_initcode_{name}", case(
                "La cuenta nueva se paga antes de repartir el gas del hijo y se "
                "devuelve entera si no nace; el que crea sigue y escribe.",
                {C: account(1, 0, code)},
                [3_000_000]
                + [CAP, CAP + NEW_ACCOUNT - 1, CAP + NEW_ACCOUNT, CAP + 1_000_000],
            )
    # Sin fondos no se intenta: ni cuenta ni gas.
    code = "5f5f" + push(5) + CREATE + "1515" + store_status(0) + store_gas(1) + STOP
    yield "create_without_funds", case(
        "CREATE con mas value que balance: cero y sin cobrar la cuenta.",
        {C: account(1, 4, code)},
        [500_000, CAP + NEW_ACCOUNT],
    )


# ------------------------------------------------- EIP-7702 que se queda sin gas


def authorization(authority, nonce=0, address=D):
    return {
        "chainId": "0x01",
        "address": address,
        "nonce": hex(nonce),
        "authority": authority,
    }


def delegation_cases():
    # 12000 de base + 3000 del destino + 7816 por tupla declarada, y 9000 por la
    # primera escritura de cada cuenta que no sea el sender.
    one = 12_000 + 3_000 + 7_816
    two = one + 7_816
    fresh = 9_000 + NEW_ACCOUNT + NEW_DELEGATION
    existing = 9_000 + NEW_DELEGATION
    run_and_stop = {C: account(1, 0, STOP), D: account(1, 0, STOP)}
    yield "a_fresh_authority_runs_out_of_gas", case(
        "La cuenta nueva se cobra al aplicar la tupla. Sin gas la tx se incluye "
        "igual, haltea, y ni la delegacion ni el nonce del que autoriza quedan.",
        run_and_stop,
        [
            one,
            one + NEW_ACCOUNT - 1,
            one + NEW_ACCOUNT,
            one + NEW_ACCOUNT + 9_000,
            one + fresh - 1,
            one + fresh,
            CAP + 1,
            CAP + NEW_ACCOUNT + NEW_DELEGATION,
        ],
        [authorization(FRESH)],
    )
    yield "the_second_authorization_runs_out_of_gas", case(
        "Alcanza para la primera tupla y no para la segunda: se deshacen las dos.",
        run_and_stop,
        [
            two + existing,
            two + existing + NEW_ACCOUNT,
            two + existing + fresh - 1,
            two + existing + fresh,
        ],
        [authorization(EXISTING), authorization(FRESH)],
    )
    for name, ending in ENDINGS.items():
        yield f"a_delegation_survives_a_destination_that_{name}", case(
            "Ya aplicada, la delegacion queda aunque el destino falle, y su gas "
            "de estado no se devuelve.",
            {C: account(1, 0, sstore(0, 1) + ending), D: account(1, 0, STOP)},
            [1_000_000, CAP, CAP + NEW_ACCOUNT + NEW_DELEGATION, CAP + 1_000_000],
            [authorization(FRESH)],
        )
    yield "the_sender_authorizes_itself_and_runs_out_of_gas", case(
        "El nonce del sender ya subio por la tx y eso no se deshace; el que "
        "subia por la autorizacion, si.",
        run_and_stop,
        [one, one + NEW_DELEGATION - 1, one + NEW_DELEGATION],
        [authorization(SENDER, nonce=1)],
    )
    # El destino es la cuenta que se delega: se resuelve despues de aplicar, y
    # el acceso a la delegada se paga aparte.
    yield "the_destination_is_the_account_being_delegated", case(
        "El codigo de D corre en la cuenta recien delegada.",
        {D: account(1, 0, sstore(0, 1) + STOP)},
        [
            one + fresh,
            one + fresh + 2_999,
            one + fresh + 3_000,
            1_000_000,
            CAP + NEW_ACCOUNT + NEW_DELEGATION + NEW_SLOT,
        ],
        [authorization(FRESH)],
        to=FRESH,
    )
    # Con solo storage la cuenta tiene hoja en el trie: para la spec existe y no
    # paga la cuenta nueva.
    yield "an_authority_with_only_storage", case(
        "Nonce 0, balance 0, sin codigo y con un slot. La spec no le cobra la "
        "cuenta nueva: mira si la cuenta esta en el estado, no si esta vacia.",
        {
            **run_and_stop,
            FRESH: account(0, 0, "", {"0x0": "0x1"}),
        },
        [one + existing - 1, one + existing, one + fresh],
        [authorization(FRESH)],
    )


# ----------------------------------------------------------- SDIV y SMOD


def signed_division_cases():
    word = 1 << 256
    minimum = 1 << 255
    minus_one = word - 1
    # El borde sin resultado representable, y el mismo borde en cada ancho en que
    # un compilador podria partir la palabra.
    dividends = [minimum] + [word - (1 << bits) for bits in (31, 32, 63, 64, 127, 128)]
    for name, opcode in (("sdiv", "05"), ("smod", "07")):
        code = ""
        for slot, dividend in enumerate(dividends):
            code += push(minus_one) + push(dividend) + opcode + push(1) + "01" + store_top(slot)
        yield f"{name}_by_minus_one_at_every_width", case(
            "Negativo entre -1: MIN / -1 = MIN y el resto es siempre cero.",
            {C: account(1, 0, code + STOP)},
            [3_000_000],
        )
        # Los vecinos del borde, con las cuatro combinaciones de signos.
        code = ""
        slot = 0
        for dividend in (minimum, minimum + 1, minimum - 1):
            for divisor in (1, 2, 3, minus_one, minus_one - 1, minus_one - 2, minimum):
                code += push(divisor) + push(dividend) + opcode + store_top(slot)
                slot += 1
        yield f"{name}_next_to_the_minimum", case(
            "MIN, MIN + 1 y MAX entre divisores chicos de los dos signos y MIN.",
            {C: account(1, 0, code + STOP)},
            [5_000_000],
        )
        # 256 vueltas acumulando: el mismo opcode muchas veces en un bucle.
        # [acc, i] ; body: acc += OP(MIN, -1) ; i -= 1 ; si i != 0, otra vuelta
        body = (
            "5b"
            + "90"
            + push(minus_one)
            + push(minimum)
            + opcode
            + "01"
            + push(1)
            + "01"
            + "90"
            + push(1)
            + "90"
            + "03"
            + "80"
        )
        head = push(0) + push(255)
        loop = body + push(len(head) // 2) + "57"
        yield f"{name}_of_the_minimum_by_minus_one_in_a_loop", case(
            "El mismo borde 255 veces, acumulado con la cuenta de vueltas.",
            {C: account(1, 0, head + loop + "50" + store_top(0) + STOP)},
            [3_000_000],
        )


FILES = {
    "reservoir.json": reservoir_cases,
    "nested-failures.json": chain_cases,
    "failed-create.json": create_cases,
    "delegation-out-of-gas.json": delegation_cases,
    "signed-division.json": signed_division_cases,
}


def main():
    os.makedirs(OUT, exist_ok=True)
    total = 0
    for name, cases in FILES.items():
        tests = dict(cases())
        total += sum(len(test["post"]["Amsterdam"]) for test in tests.values())
        with open(os.path.join(OUT, name), "w") as out:
            json.dump(tests, out, indent=1)
            out.write("\n")
    print(f"{total} corridas en {len(FILES)} archivos")


if __name__ == "__main__":
    main()
