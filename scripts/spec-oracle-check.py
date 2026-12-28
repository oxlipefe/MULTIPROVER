#!/usr/bin/env python3
"""Comprueba que `spec-oracle.py` detecta: le da casos y tablas rotos a propósito.

Uso: spec-oracle-check.py <casos de `--spec-export`, sin fork forzado>
Lo corre `spec-oracle.sh` antes de juzgar: un juez que no falla no dice nada.
"""

import contextlib
import copy
import dataclasses
import importlib.util
import io
import json
import sys
from collections import Counter
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "spec_oracle", Path(__file__).with_name("spec-oracle.py")
)
oracle = importlib.util.module_from_spec(spec)
sys.modules["spec_oracle"] = oracle
spec.loader.exec_module(oracle)


def quiet(call, *args):
    with contextlib.redirect_stdout(io.StringIO()):
        return call(*args)


def expect(name, condition):
    if not condition:
        sys.exit(f"[FAIL] control de detección: {name}")
    print(f"[control] {name}")


def other_post(post):
    """El mismo post-state con un wei más en una cuenta."""
    address, account = next(iter(post.items()))
    balance = hex(int(account["balance"], 16) + 1)
    return {**post, address: {**account, "balance": balance}}


# Cada campo que se compara, cambiado solo.
EXTRA_LOG = {"address": "0x" + "11" * 20, "topics": [], "data": "0x"}
CHANGES = {
    "status": lambda status: "Halt" if status != "Halt" else "Success",
    "gasUsed": lambda gas: gas + 1,
    "output": lambda output: output + "00",
    "logs": lambda logs: [*logs, EXTRA_LOG],
    "post": other_post,
    "stateRoot": lambda root: "0x" + "00" * 32,
}


def rejects_layout(name, **change):
    """`check_layout` lanza si la tabla no describe la spec."""
    fork = importlib.import_module(f"ethereum.forks.{name}.fork")
    interpreter = importlib.import_module(f"ethereum.forks.{name}.vm.interpreter")
    layout = dataclasses.replace(oracle.FORKS[name], **change)
    try:
        oracle.check_layout(name, layout, fork, interpreter)
    except RuntimeError:
        return True
    return False


def main(path):
    with open(path, encoding="utf-8") as lines:
        cases = [json.loads(line) for line in lines]
    oracle.setup()

    rejected = next(case for case in cases if "rejected" in case["ours"])
    verdicts, _ = quiet(oracle.judge, [rejected])
    expect("un rechazo de los tres se cuenta aparte", verdicts == {"SAME-RECHAZO": 1})
    for side in ("ours", "revm"):
        broken = copy.deepcopy(rejected)
        broken[side] = {"internal": "db"}
        verdicts, ran = quiet(oracle.judge, [broken])
        expect(f"un error interno de {side} no es un rechazo", verdicts == {"FAIL": 1})
        expect(f"un error interno de {side} no cuenta como corrido", not ran)

    executed = next(
        case for case in cases if case.get("fork") == "Prague" and "status" in case["ours"]
    )
    verdicts, _ = quiet(oracle.judge, [executed])
    expect("un caso de Prague coincide", verdicts == {"SAME": 1})
    for side in ("ours", "revm"):
        for field, change in CHANGES.items():
            if field not in executed[side]:
                expect(f"solo falta el root de revm ({side}.{field})", field == "stateRoot")
                continue
            broken = copy.deepcopy(executed)
            broken[side][field] = change(broken[side][field])
            verdicts, _ = quiet(oracle.judge, [broken])
            expect(f"{side}: se ve otro {field}", verdicts == {f"{side}!=spec": 1})
        broken = dict(executed, **{side: {"rejected": "nonce"}})
        verdicts, _ = quiet(oracle.judge, [broken])
        expect(f"se ve que solo {side} rechaza", verdicts == {f"{side}!=spec": 1})
        broken = dict(rejected, **{side: executed[side]})
        verdicts, _ = quiet(oracle.judge, [broken])
        expect(f"se ve que solo {side} ejecuta", verdicts == {f"{side}!=spec": 1})
    expect("falta el output donde se lo espera", rejects_layout("cancun", has_output=True))
    expect("hay output donde no se lo espera", rejects_layout("prague", has_output=False))
    expect(
        "el gas de Amsterdam no es el del bloque",
        rejects_layout("amsterdam", gas="block_gas_used"),
    )
    expect(
        "el gas acumulado no existe en Osaka", rejects_layout("osaka", gas="cumulative_gas_used")
    )

    full = Counter(oracle.FLOORS)
    same = Counter({"SAME": sum(full.values())})
    expect("el corpus completo pasa el piso", quiet(oracle.conclude, same, full) == 0)
    for name in full:
        short = full - Counter({name: 1})
        expect(f"un caso menos de {name} falla", quiet(oracle.conclude, same, short) == 1)
    forced = Counter({**full, "signature": 0})
    expect("sin firmas falla", quiet(oracle.conclude, same, forced) == 1)
    expect("con fork forzado no se piden", quiet(oracle.conclude, same, forced, "Osaka") == 0)
    verdicts, _ = quiet(oracle.judge, [rejected], "Paris")
    expect("un caso sin forzar falla en la corrida forzada", verdicts == {"FAIL": 1})


if __name__ == "__main__":
    main(sys.argv[1])
