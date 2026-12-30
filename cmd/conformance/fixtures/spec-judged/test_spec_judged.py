"""
Cases of this repository, not official ones, judged by the executable spec.

Copy this file to `tests/amsterdam/spec_judged/` of `execution-specs`, next to an
empty `__init__.py`, and run `fill` on it: the fixture is what the spec computes.
"""

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Block,
    BlockchainTestFiller,
    Bytecode,
    Op,
    Transaction,
)

# The beacon roots contract: every block calls it before its transactions.
ROOTS = Address(0x000F3DF6D732807EF1319FB7B8BB8522D0BEAC02)
BEHIND = Address(0xBE000000000000000000000000000000000000BE)
NOT_FOLLOWED = Address(0xC0DE)

SYSTEM_CODES = {
    "gasprice": Op.SSTORE(1, Op.ADD(Op.GASPRICE, 1)) + Op.STOP,
    "origin": Op.SSTORE(1, Op.ORIGIN) + Op.STOP,
    "precompile_access": (
        Op.GAS
        + Op.POP(Op.BALANCE(1))
        + Op.GAS
        + Op.SWAP1
        + Op.SUB
        + Op.PUSH1(1)
        + Op.SSTORE
        + Op.STOP
    ),
    # The init code of the child is `PUSH1 0 SELFDESTRUCT`.
    "born_and_destroyed": Op.MSTORE(0, 0x6000FF << (29 * 8))
    + Op.SSTORE(1, Op.CREATE(0, 0, 3))
    + Op.STOP,
}


@pytest.mark.valid_from("Prague")
@pytest.mark.pre_alloc_mutable
@pytest.mark.parametrize("name", list(SYSTEM_CODES))
def test_system_call(
    blockchain_test: BlockchainTestFiller, pre: Alloc, name: str
) -> None:
    """What code sees inside a system call where no EIP says it."""
    pre[ROOTS] = Account(code=SYSTEM_CODES[name], nonce=1)
    blockchain_test(pre=pre, blocks=[Block()], post={})


def designator(target: Address) -> bytes:
    """Return the EIP-7702 delegation to `target`."""
    return b"\xef\x01\x00" + bytes(target)


BEHIND_CODES = {
    "code": Op.SSTORE(7, Op.ADD(Op.CALLDATASIZE, 1))
    + Op.MSTORE(0, 5)
    + Op.RETURN(0, 32),
    "nothing": None,
    "designator": designator(NOT_FOLLOWED),
    "revert": Op.REVERT(0, 0),
    "halt": Op.INVALID,
}


def caller(opcode: Op, precompile: Address) -> Bytecode:
    """Call the precompile and store everything the caller can see."""
    called = opcode(gas=300_000, address=precompile, args_size=64)
    return (
        Op.SSTORE(1, Op.ADD(1, called))
        + Op.SSTORE(2, Op.ADD(1, Op.RETURNDATASIZE))
        + Op.SSTORE(3, Op.GAS)
        + Op.STOP
    )


@pytest.mark.valid_from("Prague")
@pytest.mark.pre_alloc_mutable
@pytest.mark.with_all_precompiles
@pytest.mark.parametrize("behind", [*BEHIND_CODES, "precompile", "self"])
@pytest.mark.parametrize(
    "how",
    [
        "CALL",
        "CALLCODE",
        "DELEGATECALL",
        "STATICCALL",
        "tx",
        "tx_value",
        "system",
    ],
)
def test_delegated_precompile(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    precompile: Address,
    behind: str,
    how: str,
) -> None:
    """Reach a precompile whose own account holds a delegation."""
    target = BEHIND
    if behind == "precompile":
        target = Address(2)
    elif behind == "self":
        target = Address(precompile)
    elif BEHIND_CODES[behind] is not None:
        pre[BEHIND] = Account(code=BEHIND_CODES[behind], nonce=1)
    pre[precompile] = Account(code=designator(target), nonce=1)

    if how == "system":
        pre[ROOTS] = Account(code=caller(Op.CALL, precompile), nonce=1)
        blockchain_test(pre=pre, blocks=[Block()], post={})
        return
    if how.startswith("tx"):
        to = precompile
    else:
        code = caller(getattr(Op, how), precompile)
        to = pre.deploy_contract(code, balance=1)
    tx = Transaction(
        sender=pre.fund_eoa(),
        to=to,
        gas_limit=2_000_000,
        data=b"" if how == "tx" else b"\x01" * 70,
        value=1 if how == "tx_value" else 0,
    )
    blockchain_test(pre=pre, blocks=[Block(txs=[tx])], post={})
