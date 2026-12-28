#!/usr/bin/env python3
"""Juzga los casos del diferencial con la spec ejecutable de Ethereum.

Lee el archivo de `conformance --spec-export`, corre cada caso por el `t8n` de
`ethereum/execution-specs` y compara el resultado con el de nuestro motor y con
el de revm: status, gas usado, output, logs, post-state y state root. Se corre
con `scripts/spec-oracle.sh`, que fija la versión de la spec.

Un caso que la spec no pudo correr es [FAIL], nunca acuerdo.

Dos piezas de la spec se envuelven, y ninguna es del EVM:

- la recuperación ECDSA del remitente y del `authority`: los casos los traen ya
  recuperados (en `r`), sin clave que los firme. El set de firma sí usa la
  recuperación original;
- la función que ejecuta la tx, para leer el error y el output: el resultado de
  `t8n` no los publica.
"""

import importlib
import json
import logging
import sys
from collections import Counter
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
FORKS = ("paris", "shanghai", "cancun", "prague", "osaka", "bpo1", "bpo2", "amsterdam")
TOP_LEVEL_CALLS = ("process_message_call", "process_top_level")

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


def instrument():
    for name in FORKS:
        fork = importlib.import_module(f"ethereum.forks.{name}.fork")
        fork.recover_sender = lambda tx: identity(tx.r)
        wrapped = [call for call in TOP_LEVEL_CALLS if hasattr(fork, call)]
        assert len(wrapped) == 1, f"{name}: {wrapped}"
        setattr(fork, wrapped[0], capture(getattr(fork, wrapped[0])))
        if hasattr(fork, "SetCodeTransaction"):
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
    # Desde Amsterdam el gas del bloque (dos dimensiones) no es el que paga la tx.
    block = t8n._block_output
    gas_used = getattr(block, "cumulative_gas_used", block.block_gas_used)
    return {
        "status": status_of(output.error),
        "gasUsed": int(gas_used),
        # Antes de Prague la spec no expone el output.
        "output": "0x" + bytes(output.return_data).hex()
        if hasattr(output, "return_data")
        else None,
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


def differences(engine, spec):
    """Los campos en que un motor se aparta de la spec. Vacío = acuerdo."""
    if "sender" in spec:
        left = (engine["sender"] or "").lower()
        return [] if left == (spec["sender"] or "") else [f"sender: {engine} | spec {spec}"]
    if "internal" in engine:
        return [f"error interno: {engine['internal']}"]
    if "rejected" in engine or "rejected" in spec:
        if "rejected" in engine and "rejected" in spec:
            return []
        verdicts = [side.get("rejected", "ejecuta") for side in (engine, spec)]
        return [f"validez: {verdicts[0]} | spec {verdicts[1]}"]
    engine = dict(engine, post=normalize_accounts(engine["post"]))
    # revm no publica un root: su post llega ya normalizado.
    fields = [
        name
        for name in spec
        if not (name == "stateRoot" and name not in engine)
        and not (name == "output" and spec[name] is None)
    ]
    found = []
    for name in fields:
        left, right = engine[name], spec[name]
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


def main(path):
    sys.setrecursionlimit(RECURSION_LIMIT)
    logging.disable(logging.WARNING)
    instrument()
    verdicts = Counter()
    kinds = Counter()
    total = 0
    with ForkCache() as cache, open(path, encoding="utf-8") as cases:
        for line in cases:
            case = json.loads(line)
            total += 1
            label = f"{case['set']}/{case['id']} [{case.get('fork', 'firma')}]"
            try:
                if "txbytes" in case:
                    spec = run_signature_case(case)
                else:
                    spec = run_engine_case(case, cache)
                sides = {side: differences(case[side], spec) for side in ("ours", "revm")}
            except Exception as error:  # noqa: BLE001 - no correr es fallar
                verdicts["FAIL"] += 1
                print(f"[FAIL] {label}: la spec no lo corrió: {type(error).__name__}: {error}")
                continue
            kinds[spec.get("status") or ("Firma" if "sender" in spec else "Rechazada")] += 1
            if "rejected" in spec:
                # Un rechazo es acuerdo por el veredicto, no por el motivo: se
                # imprimen los dos para que se puedan leer.
                reason = case["ours"].get("rejected", "ejecuta")
                print(f"[RECHAZO] {label}: nuestro: {reason} | spec: {spec['rejected']}")
            wrong = [side for side, found in sides.items() if found]
            verdict = "+".join(wrong) + "!=spec" if wrong else "SAME"
            verdicts[verdict] += 1
            if wrong:
                print(f"[DIFF] {label}: {verdict}")
                for side in wrong:
                    for found in sides[side]:
                        print(f"        {side} {found}")
    print(f"\ncasos: {total}; corridos en la spec: {sum(kinds.values())}")
    print(f"resultado en la spec: {dict(sorted(kinds.items()))}")
    print(f"veredictos: {dict(sorted(verdicts.items()))}")
    if total == 0:
        print("[FAIL] un archivo sin casos no es acuerdo")
        return 1
    return 0 if set(verdicts) == {"SAME"} else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
