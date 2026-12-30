#!/usr/bin/env python3
"""Juzga los casos del diferencial con la spec ejecutable de Ethereum.

Lee el archivo de `conformance --spec-export`, corre cada caso por el `t8n` de
`ethereum/execution-specs` y compara el resultado con el de nuestro motor y con
el de revm: status, gas usado, output, logs, post-state y state root. Se corre
con `scripts/spec-oracle.sh`, que fija la versión de la spec.

Un caso que la spec no pudo correr es [FAIL], nunca acuerdo.

Dos piezas de la spec se envuelven, y ninguna es del EVM:

- la recuperación ECDSA del remitente y del `authority`: los casos los traen ya
  recuperados (en `r`), sin clave que los firme;
- la función que ejecuta la tx, para leer el error y el output: el resultado de
  `t8n` no los publica.

Lo que este juez NO mira:

- las validaciones de `recover_authority` (EIP-7702): `y_parity` en {0, 1}, `r`
  en rango y `s` bajo. Los casos no traen la firma de la autorización, solo si es
  válida, y eso lo decidió nuestro harness;
- la firma de una tx se juzga con las reglas de Amsterdam, sea cual sea el fork:
  sus casos no declaran ninguno;
- el state root de revm: se compara solo el nuestro. El post-state de revm llega
  sin cuentas vacías, así que una de más o de menos ahí no se ve;
- el output antes de Prague: la spec no lo expone;
- el motivo de un rechazo: se imprime, y el resumen los cuenta aparte.

Dos cosas más para leer un resultado:

- con un fork forzado, `--spec-export` fabrica lo que el caso no declara:
  `excess_blob_gas = 0`, y en Amsterdam `slot_number` = el número del bloque.
  Los tres lados reciben lo mismo, pero el bloque ya no es el del caso;
- `spec-oracle.sh` exige el clon sin cambios ni archivos sin trackear, pero no ve
  los que ignora el `.gitignore` de la spec (`__pycache__`, por ejemplo).
"""

import importlib
import json
import logging
import sys
from collections import Counter
from dataclasses import dataclass, fields
from io import StringIO

from ethereum.exceptions import EthereumException, InvalidSignatureError
from ethereum.forks.amsterdam import transactions as latest_transactions
from ethereum.state import Address
from ethereum_rlp import rlp
from ethereum_rlp.exceptions import DecodingError
from execution_testing.evm_tools import create_parser
from execution_testing.evm_tools.t8n import ForkCache
from execution_testing.evm_tools.t8n.cli import build_t8n_from_cli_options

# Un frame del EVM son varios de Python, y el límite del protocolo es 1024.
RECURSION_LIMIT = 100_000


@dataclass(frozen=True)
class Layout:
    """Qué expone la spec en un fork. `instrument` lo exige exacto."""

    call: str = "process_message_call"
    result: str = "MessageCallOutput"
    gas: str = "block_gas_used"
    has_output: bool = True
    has_authorizations: bool = True


BEFORE_PRAGUE = Layout(has_output=False, has_authorizations=False)
FORKS = {
    "paris": BEFORE_PRAGUE,
    "shanghai": BEFORE_PRAGUE,
    "cancun": BEFORE_PRAGUE,
    "prague": Layout(),
    "osaka": Layout(),
    "bpo1": Layout(),
    "bpo2": Layout(),
    # El gas del bloque pasa a tener dos dimensiones y deja de ser el que paga la tx.
    "amsterdam": Layout(
        call="process_top_level", result="TransactionOutput", gas="cumulative_gas_used"
    ),
}

SEEDS_SET = "fuzz-seeds"
SIGNATURE_SET = "tx-signature"
# Casos corridos por origen, medidos con `tests@v21.0.3`. El corpus solo crece:
# menos es haber dejado de medir algo.
FLOORS = {"diff": 594, "seeds": 84, "signature": 100}

outputs = []


def identity(value):
    return Address(int(value).to_bytes(20, "big"))


def injected_authority(authorization):
    if authorization.s == 0:
        raise InvalidSignatureError("el caso declara la firma inválida")
    return identity(authorization.r)


def capture(call):
    def wrapper(*args):
        output = call(*args)
        outputs.append(output)
        return output

    return wrapper


def check_layout(name, layout, fork, interpreter):
    """Falla si la spec no expone exactamente lo que dice la tabla."""
    result = {field.name for field in fields(getattr(interpreter, layout.result))}
    block = {field.name for field in fields(fork.vm.BlockOutput)}
    found = {
        "output": "return_data" in result,
        "gas": "cumulative_gas_used" if "cumulative_gas_used" in block else "block_gas_used",
        "authorizations": hasattr(fork, "SetCodeTransaction"),
    }
    expected = {
        "output": layout.has_output,
        "gas": layout.gas,
        "authorizations": layout.has_authorizations,
    }
    if found != expected or layout.gas not in block:
        raise RuntimeError(f"{name}: la spec expone {found} y la tabla dice {expected}")


def instrument():
    for name, layout in FORKS.items():
        fork = importlib.import_module(f"ethereum.forks.{name}.fork")
        interpreter = importlib.import_module(f"ethereum.forks.{name}.vm.interpreter")
        check_layout(name, layout, fork, interpreter)
        fork.recover_sender = lambda tx: identity(tx.r)
        setattr(fork, layout.call, capture(getattr(fork, layout.call)))
        if layout.has_authorizations:
            delegation = importlib.import_module(f"ethereum.forks.{name}.vm.eoa_delegation")
            delegation.recover_authority = injected_authority


def status_of(error):
    if error is None:
        return "Success"
    return "Revert" if type(error).__name__ == "Revert" else "Halt"


def number(value):
    return int(value, 16) if isinstance(value, str) else int(value)


def normalize_accounts(accounts):
    """Sin slots en cero ni cuentas vacías, como el diferencial."""
    out = {}
    for address, account in accounts.items():
        if account is None:
            continue
        entry = {
            "nonce": number(account.get("nonce", 0)),
            "balance": number(account.get("balance", 0)),
            "code": account.get("code", "0x"),
            "storage": {
                number(key): number(value)
                for key, value in account.get("storage", {}).items()
                if number(value)
            },
        }
        if entry["nonce"] or entry["balance"] or entry["code"] != "0x":
            out[address.lower()] = entry
    return out


def run_engine_case(case, cache):
    outputs.clear()
    options = create_parser().parse_args(
        ["t8n", "--state.fork", case["fork"], "--state.chainid", str(case["chainId"])]
        + ["--state-test"]
        + [f"--input.{name}=stdin" for name in ("alloc", "env", "txs")]
    )
    t8n = build_t8n_from_cli_options(options, StringIO(json.dumps(case["input"])), cache)
    result = t8n.run()
    rejected = result.result.rejected_transactions
    if rejected:
        assert not outputs, "la spec rechazó una tx que ya había ejecutado"
        return {"rejected": rejected[0].error}
    (output,) = outputs
    layout = FORKS[case["fork"].lower()]
    summary = {
        "status": status_of(output.error),
        "gasUsed": int(getattr(t8n._block_output, layout.gas)),
        "logs": [
            {
                "address": "0x" + bytes(log.address).hex(),
                "topics": ["0x" + bytes(topic).hex() for topic in log.topics],
                "data": "0x" + bytes(log.data).hex(),
            }
            for log in output.logs
        ],
        "post": normalize_accounts(
            result.alloc.materialize().model_dump(mode="json", by_alias=True)
        ),
        "stateRoot": "0x" + bytes(result.result.state_root).hex(),
    }
    if layout.has_output:
        summary["output"] = "0x" + bytes(output.return_data).hex()
    return summary


def run_signature_case(case):
    raw = bytes.fromhex(case["txbytes"][2:])
    try:
        if raw[:1] >= b"\xc0":
            tx = rlp.decode_to(latest_transactions.LegacyTransaction, raw)
        else:
            tx = latest_transactions.decode_transaction(raw)
        chain_id = latest_transactions.chain_id(tx)
        if chain_id is not None and int(chain_id) != case["chainId"]:
            return {"sender": None}
        sender = latest_transactions.recover_sender(tx)
    except (EthereumException, DecodingError):
        return {"sender": None}
    return {"sender": "0x" + bytes(sender).hex()}


def differences(side, engine, spec):
    """Los campos en que un motor se aparta de la spec. Vacío = acuerdo."""
    if "sender" in spec:
        left = (engine["sender"] or "").lower()
        return [] if left == (spec["sender"] or "") else [f"sender: {engine} | spec {spec}"]
    if "rejected" in engine or "rejected" in spec:
        if "rejected" in engine and "rejected" in spec:
            return []
        verdicts = [side.get("rejected", "ejecuta") for side in (engine, spec)]
        return [f"validez: {verdicts[0]} | spec {verdicts[1]}"]
    engine = dict(engine, post=normalize_accounts(engine["post"]))
    found = []
    for name, right in spec.items():
        if side == "revm" and name == "stateRoot":
            continue
        left = engine[name]
        if name == "logs":
            left = [dict(log, address=log["address"].lower()) for log in left]
        if left == right:
            continue
        if name == "post":
            for address in sorted(set(left) | set(right)):
                if left.get(address) != right.get(address):
                    found.append(f"{address}: {left.get(address)} | spec {right.get(address)}")
        else:
            found.append(f"{name}: {left} | spec {right}")
    return found


def origin(case):
    if case["set"] == SIGNATURE_SET:
        return "signature"
    return "seeds" if case["set"] == SEEDS_SET else "diff"


def judge_case(case, cache):
    """El resultado de la spec y las diferencias de cada motor. Lanza si no se pudo juzgar."""
    for side in ("ours", "revm"):
        if "internal" in case[side]:
            raise RuntimeError(f"{side} no pudo juzgar el caso: {case[side]['internal']}")
    spec = run_signature_case(case) if "txbytes" in case else run_engine_case(case, cache)
    return spec, {side: differences(side, case[side], spec) for side in ("ours", "revm")}


def judge(cases, forced_fork=None):
    """Juzga todos los casos. Devuelve los veredictos y los corridos por origen."""
    verdicts = Counter()
    ran = Counter()
    with ForkCache() as cache:
        for case in cases:
            label = f"{case['set']}/{case['id']} [{case.get('fork', 'firma')}]"
            try:
                if forced_fork and case.get("fork") != forced_fork:
                    raise RuntimeError(f"el caso no está forzado a {forced_fork}")
                spec, sides = judge_case(case, cache)
            except Exception as error:  # noqa: BLE001 - no correr es fallar
                verdicts["FAIL"] += 1
                print(f"[FAIL] {label}: no se juzgó: {type(error).__name__}: {error}")
                continue
            ran[origin(case)] += 1
            if "rejected" in spec:
                reason = case["ours"].get("rejected", "ejecuta")
                print(f"[RECHAZO] {label}: nuestro: {reason} | spec: {spec['rejected']}")
            wrong = [side for side, found in sides.items() if found]
            if wrong:
                verdict = "+".join(wrong) + "!=spec"
                print(f"[DIFF] {label}: {verdict}")
                for side in wrong:
                    for found in sides[side]:
                        print(f"        {side} {found}")
            else:
                rejected = "rejected" in spec or spec.get("sender", "") is None
                verdict = "SAME-RECHAZO" if rejected else "SAME"
            verdicts[verdict] += 1
    return verdicts, ran


def conclude(verdicts, ran, forced_fork=None):
    """El resumen y el código de salida."""
    floors = dict(FLOORS)
    if forced_fork:
        floors["signature"] = 0
    print(f"\ncorridos en la spec: {sum(ran.values())} {dict(sorted(ran.items()))}")
    print(f"acuerdos con resultado comparado: {verdicts['SAME']}")
    print(f"acuerdos en el rechazo, SIN comparar el motivo: {verdicts['SAME-RECHAZO']}")
    others = {name: count for name, count in sorted(verdicts.items()) if "SAME" not in name}
    print(f"desacuerdos y fallas: {others}")
    short = {name: ran[name] for name, floor in floors.items() if ran[name] < floor}
    if short:
        print(f"[FAIL] corridos por debajo del piso: {short}, piso {floors}")
    return 1 if others or short else 0


def setup():
    sys.setrecursionlimit(RECURSION_LIMIT)
    logging.disable(logging.WARNING)
    instrument()


def main(path, forced_fork=None):
    setup()
    with open(path, encoding="utf-8") as lines:
        verdicts, ran = judge(map(json.loads, lines), forced_fork)
    return conclude(verdicts, ran, forced_fork)


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
