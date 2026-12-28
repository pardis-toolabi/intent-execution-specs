"""Helpers for the intent contract tests."""

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytecode,
    Bytes,
    Op,
    StateTestFiller,
    Transaction,
    keccak256,
)

from .spec import Spec

CONTRACTS: Dict[str, Any] = json.loads(
    Path(
        os.environ.get(
            "INTENT_CONTRACTS", Path(__file__).parent / "contracts.json"
        )
    ).read_text()
)
"""
The compiled contracts. The environment variable lets the mutation test put
promises with a missing rule in their place.
"""

ALICE = Address(0xA11CE)
BOB = Address(0xB0B)
CAROL = Address(0xCA401)
VICTIM = Address(0x71C71)
MAX_UINT = 2**256 - 1

SUPPLY_SLOT, BALANCES, ALLOWANCES = 0, 1, 2
ETHER, ETHER_TOTAL, TOKENS, TOKENS_TOTAL = 0, 1, 2, 3

Word = int | bytes


def word(value: Word) -> bytes:
    """Encode a number, or left-pad an address, as one word."""
    if isinstance(value, bytes):
        return bytes(value).rjust(32, b"\0")
    return (value % 2**256).to_bytes(32, "big")


def hashed(data: bytes) -> int:
    """Return the keccak256 hash of `data` as a storage value."""
    return int.from_bytes(keccak256(data), "big")


def runtime(name: str, **immutables: Word) -> bytes:
    """
    Return the deployed code of the contract `name`. Immutables it does not
    use are ignored, so that similar contracts can share one setup.
    """
    contract = CONTRACTS[name]
    code = bytearray.fromhex(contract["runtime"])
    for immutable, places in contract["immutables"].items():
        for start in places:
            code[start : start + 32] = word(immutables[immutable])
    return bytes(code)


def initcode(name: str, *args: Word) -> bytes:
    """Return the creation code of `name` with its constructor arguments."""
    init = bytes.fromhex(CONTRACTS[name]["init"])
    return init + b"".join(word(arg) for arg in args)


def call_data(signature: str, *args: Word) -> bytes:
    """Encode a call whose arguments all have a fixed size."""
    selector = bytes(keccak256(signature.encode())[:4])
    return selector + b"".join(word(arg) for arg in args)


def settle(*payments: Tuple[Address, int]) -> bytes:
    """Encode a call to `settle`."""
    flat = [value for payment in payments for value in payment]
    return call_data("settle((address,uint256)[])", 32, len(payments), *flat)


def transfer(to: Address, amount: int) -> bytes:
    """Encode a call to `transfer`."""
    return call_data("transfer(address,uint256)", to, amount)


def upgrade(logic: Address) -> bytes:
    """Encode a call that installs `logic`."""
    return Spec.UPGRADE_MAGIC + bytes(logic)


def at(key: Address, base: int) -> int:
    """Return the slot of `mapping(address => ...)` at `base`."""
    return hashed(word(key) + word(base))


def allowance(owner: Address, spender: Address) -> int:
    """Return the slot of an allowance."""
    return at(spender, at(owner, ALLOWANCES))


# --- what a call came to -----------------------------------------------------


def error(reason: str) -> bytes:
    """Encode the revert data of `require(false, reason)`."""
    text = reason.encode()
    padded = text + bytes(-len(text) % 32)
    return call_data("Error(string)", 32, len(text)) + padded


def promise_broken(reason: bytes) -> bytes:
    """Encode the revert data of a call that a promise refused."""
    padded = reason + bytes(-len(reason) % 32)
    return call_data("PromiseBroken(bytes)", 32, len(reason)) + padded


def succeeded(output: bytes = b"", balance: int = 0) -> Account:
    """
    Expect a probe to have seen its call return `output`, and to hold
    `balance` after it.
    """
    return Account(storage={0: 1, 1: hashed(output)}, balance=balance)


def failed(output: bytes) -> Account:
    """Expect a probe to have seen its call revert with `output`."""
    return Account(storage={0: 0, 1: hashed(output)})


def refused(reason: str) -> Account:
    """Expect a probe to have seen the promise refuse for `reason`."""
    return failed(promise_broken(error(reason)))


HALTED = failed(b"")
"""A probe that saw its call halt, or revert without a reason."""

TRUE = word(1)
UNDERFLOW = call_data("Panic(uint256)", 0x11)


def probe_code(static: bool = False) -> Bytecode:
    """
    Return the code of a probe: a user that is a contract, so that it can
    write down how its call ended.

    Its input is the address to call followed by the data to send. It passes
    on its value, and half of its gas, since a call that halts leaves
    nothing. It accepts ether that comes without data.
    """
    opcode = Op.STATICCALL if static else Op.CALL
    value: Dict[str, Any] = {} if static else {"value": Op.CALLVALUE}
    size = Op.SUB(Op.CALLDATASIZE, 32)
    return (
        Op.CALLDATASIZE
        + Op.PUSH1(5)
        + Op.JUMPI
        + Op.STOP
        + Op.JUMPDEST
        + Op.CALLDATACOPY(0, 32, size)
        + Op.SSTORE(
            0,
            opcode(
                gas=Op.DIV(Op.GAS, 2),
                address=Op.CALLDATALOAD(0),
                args_size=size,
                **value,
            ),
        )
        + Op.RETURNDATACOPY(0, 0, Op.RETURNDATASIZE)
        + Op.SSTORE(1, Op.SHA3(0, Op.RETURNDATASIZE))
        + Op.STOP
    )


def deploy_probe(
    pre: Alloc, *, static: bool = False, balance: int = 0
) -> Address:
    """Deploy a probe."""
    return pre.deploy_contract(probe_code(static), balance=balance)


# --- hand-written logic ------------------------------------------------------


def write(data: bytes) -> Bytecode:
    """Return code that puts `data` at the start of memory."""
    code = Bytecode()
    for offset in range(0, len(data), 32):
        chunk = data[offset : offset + 32].ljust(32, b"\0")
        code += Op.MSTORE(offset, int.from_bytes(chunk, "big"))
    return code


def store(changes: Dict[int, int]) -> Bytecode:
    """Return code that writes to storage."""
    code = Bytecode()
    for slot, value in changes.items():
        code += Op.SSTORE(slot, value)
    return code


def make_call(
    to: Address, data: bytes = b"", *, opcode: Op = Op.CALL, value: int = 0
) -> Bytecode:
    """Return code that makes a call, whether or not it works."""
    arguments: Dict[str, Any] = {}
    if opcode == Op.CALL:
        arguments["value"] = value
    return write(data) + Op.POP(
        opcode(gas=Op.GAS, address=to, args_size=len(data), **arguments)
    )


# --- intent contracts --------------------------------------------------------


@dataclass
class IntentContract:
    """An intent contract in the pre-state, and what is expected of it."""

    address: Address
    promise: Address
    admin: Address
    logic: Address
    storage: Dict[int, int]
    balance: int = 0

    @property
    def code(self) -> bytes:
        """Return the code that names the current logic."""
        return intent_code(self.promise, self.admin, self.logic)

    def account(self, **overrides: Any) -> Account:
        """Return the account the contract is expected to be."""
        expected: Dict[str, Any] = {
            "code": self.code,
            "storage": dict(self.storage),
            "balance": self.balance,
        }
        return Account(**{**expected, **overrides})


def intent_code(promise: Address, admin: Address, logic: Address) -> bytes:
    """Return the code of an intent contract."""
    return Spec.MARKER + bytes(promise) + bytes(admin) + bytes(logic)


def deploy_intent(
    pre: Alloc,
    *,
    promise: str | bytes | Bytecode = "YesPromise",
    logic: str | bytes | Bytecode = "TokenLogic",
    admin: Address = ALICE,
    storage: Dict[int, int] | None = None,
    balance: int = 0,
    **immutables: Word,
) -> IntentContract:
    """
    Put an intent contract in the pre-state. Its promise and logic are given
    by name, or as code. Hostile logic is there as if a hacked admin had
    installed it.
    """
    addresses: List[Address] = []
    for code in (promise, logic):
        if isinstance(code, str):
            code = runtime(code, **immutables)
        addresses.append(pre.deploy_contract(code))
    storage = storage or {}
    address = pre.deploy_contract(
        intent_code(addresses[0], admin, addresses[1]),
        storage=dict(storage),  # type: ignore[arg-type]
        balance=balance,
    )
    return IntentContract(
        address, addresses[0], admin, addresses[1], storage, balance
    )


def deploy_token(
    pre: Alloc,
    balances: Dict[Address, int],
    *,
    allowances: Dict[Tuple[Address, Address], int] | None = None,
    logic: str | bytes | Bytecode = "TokenLogic",
    admin: Address = ALICE,
    **immutables: Any,
) -> IntentContract:
    """Put a token in the pre-state whose balances add up to its supply."""
    storage = {SUPPLY_SLOT: sum(balances.values())}
    storage |= {at(who, BALANCES): x for who, x in balances.items()}
    storage |= {allowance(*who): x for who, x in (allowances or {}).items()}
    return deploy_intent(
        pre,
        promise="TokenPromise",
        logic=logic,
        admin=admin,
        storage=storage,
        **immutables,
    )


@dataclass
class Call:
    """One transaction, in which `probe` calls `to`."""

    probe: Address
    to: Address | IntentContract
    data: bytes
    value: int = 0
    gas_limit: int = 5_000_000
    tx: Dict[str, Any] = field(default_factory=dict)

    def transaction(self, pre: Alloc) -> Transaction:
        """Return the transaction, sent by a fresh account."""
        to = (
            self.to.address if isinstance(self.to, IntentContract) else self.to
        )
        return Transaction(
            sender=pre.fund_eoa(),
            to=self.probe,
            data=Bytes(word(to) + self.data),
            value=self.value,
            gas_limit=self.gas_limit,
            **self.tx,
        )


def run_call(
    state_test: StateTestFiller,
    pre: Alloc,
    call: Call,
    post: Dict[Address, Account | None],
) -> None:
    """Run one call and check the state it leaves."""
    state_test(pre=pre, tx=call.transaction(pre), post=post)


def run_calls(
    blockchain_test: Any,
    pre: Alloc,
    calls: Sequence[Call],
    post: Dict[Address, Account | None],
) -> None:
    """Run several calls in one block and check the state they leave."""
    from execution_testing import Block

    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[call.transaction(pre) for call in calls])],
        post=post,
    )
