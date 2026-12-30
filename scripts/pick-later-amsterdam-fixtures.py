#!/usr/bin/env python3
"""Extrae a cmd/conformance/fixtures/amsterdam-after-v21.0.3/ los casos oficiales
de Amsterdam que `execution-specs` sumo despues del release que corre el gate.

Los casos salen tal cual de `fill` (ver el README de fixtures); aca solo se eligen
por nombre y se escriben ordenados.

    python3 scripts/pick-later-amsterdam-fixtures.py <salida de fill>...
"""
import json
import os
import sys

OUT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "../cmd/conformance/fixtures/amsterdam-after-v21.0.3",
)
# Lo que cada id tiene que contener, por formato. Un renglon sin casos es un error.
SELECTED = {
    "state_tests": [
        ("::test_sstore_restoration_refill_funds_same_basic_block[", ""),
        ("::test_call_value_new_account_charge_reduces_child_gas[", ""),
        ("::test_dupn_invalid_immediate_aborts[", "_0x5b]"),
        ("::test_swapn_invalid_immediate_aborts[", "_0x5b]"),
        ("::test_set_code_to_precompile[", "04-call_opcode_STATICCALL-state_test-precompile_with_"),
        (
            "::test_transaction_to_account_delegating_to_precompile[",
            "04-state_test-non_zero_value-delegation_set_in_tx-precompile_with_",
        ),
    ],
    "blockchain_tests": [
        ("::test_trailing_tx_admission_uses_pre_refund_gas[", "-exact_"),
        ("::test_trailing_tx_admission_uses_pre_refund_gas[", "-exceeds_"),
        ("::test_bal_failed_create_factory_nonce[", "_CREATE2-blockchain_test_from_state_test-insufficient"),
        ("::test_bal_failed_create_factory_nonce[", "_CREATE2-blockchain_test_from_state_test-invalid_code"),
        ("::test_set_code_to_precompile[", "04-call_opcode_CALL-blockchain_test_from_state_test-precompile_with_delegation"),
        ("::test_system_contract_delegated_to_empty_account[", "_BuilderExitRequest-"),
    ],
}


def cases(roots, kind):
    for root in roots:
        for directory, _, names in sorted(os.walk(os.path.join(root, kind, "for_amsterdam"))):
            for name in sorted(names):
                if name.endswith(".json"):
                    with open(os.path.join(directory, name)) as raw:
                        yield from json.load(raw).items()


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    os.makedirs(OUT, exist_ok=True)
    for kind, wanted in SELECTED.items():
        available = dict(cases(sys.argv[1:], kind))
        picked = {}
        for name, part in wanted:
            found = {key: case for key, case in available.items() if name in key and part in key}
            if not found:
                sys.exit(f"{kind}: ningun caso con {name!r} y {part!r}")
            picked.update(found)
        with open(os.path.join(OUT, f"{kind}.json"), "w") as out:
            json.dump(dict(sorted(picked.items())), out, indent=1)
            out.write("\n")
        print(f"{kind}: {len(picked)} casos")


if __name__ == "__main__":
    main()
