#!/usr/bin/env python3
"""Extrae a cmd/conformance/fixtures/spec-judged/ los casos que juzga la spec ejecutable.

    python3 scripts/pick-spec-judged-fixtures.py <fill de test_spec_judged.py> <fill de EIP-8483>

`cases.json` son casos propios (`test_spec_judged.py`). `next-fork-as-amsterdam.json` son
bloques validos de Bogota, el unico fork de ese commit con EIP-8483, con el nombre del fork
cambiado a Amsterdam: es lo que veria un motor que no sabe que el fork cambio.
"""
import json
import os
import sys

OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "../cmd/conformance/fixtures/spec-judged"
)
IDENTITY = "precompile_0x0000000000000000000000000000000000000004-"
OWN = [
    ("[fork_Osaka-", "-name_"),
    ("[fork_Amsterdam-", "-name_"),
    ("[fork_Osaka-", IDENTITY + "blockchain_test-how_CALL-behind_code]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_CALL-behind_code]"),
    ("[fork_Prague-", IDENTITY + "blockchain_test-how_CALL-behind_code]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_CALLCODE-behind_code]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_DELEGATECALL-behind_code]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_STATICCALL-behind_code]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_CALL-behind_self]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_tx_value-behind_code]"),
    ("[fork_Amsterdam-", IDENTITY + "blockchain_test-how_system-behind_precompile]"),
]
NEXT_FORK = [
    ("::test_bal_rejected_registration_verifier_access[", "BuilderPQRegistrationRequest-blockchain_test-case_empty_calldata]"),
    ("::test_bal_consolidation[", ""),
]


def load(root):
    for directory, _, names in sorted(os.walk(os.path.join(root, "blockchain_tests"))):
        for name in sorted(names):
            if name.endswith(".json"):
                with open(os.path.join(directory, name)) as raw:
                    yield from json.load(raw).items()


def pick(root, wanted):
    available = dict(load(root))
    picked = {}
    for first, second in wanted:
        found = {key: case for key, case in available.items() if first in key and second in key}
        if not found:
            sys.exit(f"ningun caso con {first!r} y {second!r}")
        picked.update(found)
    return picked


def as_amsterdam(case):
    case["network"] = case["config"]["network"] = "Amsterdam"
    schedule = case["config"]["blobSchedule"]
    schedule["Amsterdam"] = schedule.pop("Bogota")
    return case


def write(name, cases):
    with open(os.path.join(OUT, name), "w") as out:
        # Un caso por renglon.
        lines = [f"{json.dumps(key)}: {json.dumps(case)}" for key, case in sorted(cases.items())]
        out.write("{\n" + ",\n".join(lines) + "\n}\n")
    print(f"{name}: {len(cases)} casos")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    write("cases.json", pick(sys.argv[1], OWN))
    following = pick(sys.argv[2], NEXT_FORK)
    write("next-fork-as-amsterdam.json", {key: as_amsterdam(c) for key, c in following.items()})


if __name__ == "__main__":
    main()
