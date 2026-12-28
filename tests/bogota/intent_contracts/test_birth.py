"""
Tests for the birth of an intent contract. The first state has no state
before it to compare with, so it has to be healthy on its own.
"""

from typing import Dict

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytecode,
    Environment,
    Hash,
    Op,
    StateTestFiller,
    Transaction,
    compute_create2_address,
    compute_create_address,
    keccak256,
)

from tests.amsterdam.eip7997_deterministic_factory_contract.spec import (
    Spec as FactorySpec,
)

from .helpers import (
    ALICE,
    BALANCES,
    BOB,
    CAROL,
    MAX_UINT,
    SUPPLY_SLOT,
    VICTIM,
    allowance,
    at,
    deploy_token,
    initcode,
    intent_code,
    runtime,
    store,
    write,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = pytest.mark.valid_from("Bogota")

ENTRY_POINT = Address(0xAA)
"""The caller of a frame that nobody signed for."""


def returning(code: bytes, before: Bytecode | None = None) -> bytes:
    """Return initcode that returns `code`, after running `before`."""
    return bytes(
        (before or Bytecode()) + write(code) + Op.RETURN(0, len(code))
    )


def run_creation(
    state_test: StateTestFiller,
    pre: Alloc,
    init: bytes,
    expected: Account | None,
    value: int = 0,
) -> None:
    """Create a contract with a transaction and check what is there."""
    sender = pre.fund_eoa()
    created = compute_create_address(address=sender, nonce=0)
    state_test(
        pre=pre,
        post={created: expected or Account.NONEXISTENT},
        tx=Transaction(
            sender=sender, to=None, data=init, value=value, gas_limit=10**7
        ),
    )


@pytest.mark.parametrize(
    "case",
    ["honest", "permanent", "hidden_allowance", "with_ether"],
)
def test_token_birth(
    state_test: StateTestFiller, pre: Alloc, case: str
) -> None:
    """Create a token only if its logs account for everything in it."""
    promise = pre.deploy_contract(runtime("TokenPromise"))
    logic = pre.deploy_contract(runtime("TokenLogic"))
    admin = Address(0) if case == "permanent" else ALICE
    init = initcode(
        "TokenBirth",
        promise,
        admin,
        logic,
        BOB,
        1000,
        CAROL if case == "hidden_allowance" else 0,
    )
    healthy = case in ("honest", "permanent")
    run_creation(
        state_test,
        pre,
        init,
        Account(
            code=intent_code(promise, admin, logic),
            storage={SUPPLY_SLOT: 1000, at(BOB, BALANCES): 1000},
        )
        if healthy
        else None,
        value=int(case == "with_ether"),
    )


@pytest.mark.parametrize("twice", [False, True])
def test_a_holder_is_announced_once(
    state_test: StateTestFiller, pre: Alloc, twice: bool
) -> None:
    """
    Refuse to count a holder twice. The books would seem to have room for one
    more change, such as an allowance to rob somebody later.
    """
    promise = pre.deploy_contract(runtime("TokenPromise"))
    logic = pre.deploy_contract(runtime("TokenLogic"))
    code = intent_code(promise, ALICE, logic)
    second = BOB if twice else CAROL
    hidden = allowance(VICTIM, CAROL) if twice else at(CAROL, BALANCES)
    storage = {
        SUPPLY_SLOT: 20,
        at(BOB, BALANCES): 10,
        hidden: MAX_UINT if twice else 10,
    }
    event = keccak256(b"Transfer(address,address,uint256)")
    birth = store(storage) + Op.MSTORE(0, 10)
    for holder in (BOB, second):
        birth += Op.LOG3(0, 32, event, 0, holder)
    run_creation(
        state_test,
        pre,
        returning(code, before=birth),
        None if twice else Account(code=code, storage=storage),
    )


@pytest.mark.parametrize(
    "case",
    [
        "promise_without_code",
        "promise_is_a_precompile",
        "promise_is_an_intent_contract",
        "promise_is_a_delegated_account",
        "logic_without_code",
        "logic_is_an_intent_contract",
        "logic_is_a_delegated_account",
        "everybody_is_the_admin",
        "one_byte_short",
        "one_byte_long",
        "other_version",
    ],
)
def test_malformed_birth(
    state_test: StateTestFiller, pre: Alloc, case: str
) -> None:
    """Create nothing from code that does not name two ordinary contracts."""
    parts: Dict[str, Address] = {
        "promise": pre.deploy_contract(runtime("YesPromise")),
        "admin": ALICE,
        "logic": pre.deploy_contract(runtime("TokenLogic")),
    }
    part = case.split("_")[0]
    if case.endswith("without_code"):
        parts[part] = Address(0xDEAD)
    elif case.endswith("precompile"):
        parts[part] = Address(0x04)
    elif case.endswith("intent_contract"):
        parts[part] = deploy_token(pre, {}).address
    elif case.endswith("delegated_account"):
        parts[part] = pre.fund_eoa(delegation=parts[part])
    elif case == "everybody_is_the_admin":
        parts["admin"] = ENTRY_POINT
    code = intent_code(**parts)
    if case == "one_byte_short":
        code = code[:-1]
    elif case == "one_byte_long":
        code += b"\0"
    elif case == "other_version":
        code = b"\xef\x49\x01" + code[3:]
    run_creation(state_test, pre, returning(code), None)


@pytest.mark.parametrize(
    "act,allowed",
    [
        pytest.param(Op.SSTORE(1, 2), True, id="write"),
        pytest.param(Op.LOG0(0, 0), True, id="log"),
        pytest.param(
            Op.POP(Op.STATICCALL(gas=5000, address=0xBEEF)), True, id="look"
        ),
        pytest.param(
            Op.POP(Op.CALL(gas=5000, address=0xBEEF)), False, id="call"
        ),
        pytest.param(
            Op.POP(Op.DELEGATECALL(gas=5000, address=0xBEEF)),
            False,
            id="delegatecall",
        ),
        pytest.param(
            Op.POP(Op.CALLCODE(gas=5000, address=0xBEEF)),
            False,
            id="callcode",
        ),
        pytest.param(Op.POP(Op.CREATE(0, 0, 0)), False, id="create"),
        pytest.param(Op.POP(Op.CREATE2(0, 0, 0, 0)), False, id="create2"),
        pytest.param(Op.VOUCH(1, 1), False, id="vouch"),
    ],
)
def test_acts_before_birth(
    state_test: StateTestFiller, pre: Alloc, act: Bytecode, allowed: bool
) -> None:
    """
    Refuse initcode that acts as the contract, under a promise that accepts
    everything: an approval given now could be used later.
    """
    promise = pre.deploy_contract(runtime("YesPromise"))
    logic = pre.deploy_contract(runtime("TokenLogic"))
    code = intent_code(promise, ALICE, logic)
    run_creation(
        state_test,
        pre,
        returning(code, before=act),
        Account(code=code) if allowed else None,
    )


@pytest.mark.parametrize("promise", ["YesPromise", "NoPromise"])
@pytest.mark.parametrize("opcode", [Op.CREATE, Op.CREATE2])
def test_birth_in_a_contract(
    state_test: StateTestFiller, pre: Alloc, promise: str, opcode: Op
) -> None:
    """Create from a contract, which sees a refusal as a failed creation."""
    code = intent_code(
        pre.deploy_contract(runtime(promise)),
        ALICE,
        pre.deploy_contract(runtime("TokenLogic")),
    )
    init = returning(code)
    creator = pre.deploy_contract(
        Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
        + Op.SSTORE(0, opcode(value=0, offset=0, size=Op.CALLDATASIZE))
        + Op.STOP,
        storage={0: 1},
    )
    created = compute_create_address(
        address=creator, nonce=1, salt=0, initcode=init, opcode=opcode
    )
    accepted = promise == "YesPromise"
    state_test(
        pre=pre,
        post={
            creator: Account(storage={0: created if accepted else 0}),
            created: Account(code=code) if accepted else Account.NONEXISTENT,
        },
        tx=Transaction(
            sender=pre.fund_eoa(), to=creator, data=init, gas_limit=10**7
        ),
    )


def test_birth_in_the_standard_factory(
    state_test: StateTestFiller, pre: Alloc, env: Environment
) -> None:
    """Create at the same address on every chain, with the usual factory."""
    promise = pre.deploy_contract(runtime("TokenPromise"))
    logic = pre.deploy_contract(runtime("TokenLogic"))
    init = initcode("TokenBirth", promise, ALICE, logic, BOB, 1000, 0)
    salt = Hash(7)
    created = compute_create2_address(
        address=FactorySpec.FACTORY_ADDRESS, salt=salt, initcode=init
    )
    state_test(
        pre=pre,
        post={
            created: Account(
                code=intent_code(promise, ALICE, logic),
                storage={SUPPLY_SLOT: 1000, at(BOB, BALANCES): 1000},
            )
        },
        tx=Transaction(
            sender=pre.fund_eoa(),
            to=FactorySpec.FACTORY_ADDRESS,
            data=bytes(salt) + init,
            gas_limit=10**7,
        ),
    )


def test_ether_at_birth(state_test: StateTestFiller, pre: Alloc) -> None:
    """Start out with ether, if the promise has nothing against it."""
    promise = pre.deploy_contract(runtime("VaultPromise", TOKEN=0))
    logic = pre.deploy_contract(runtime("TokenLogic"))
    run_creation(
        state_test,
        pre,
        initcode("EmptyBirth", promise, ALICE, logic),
        Account(code=intent_code(promise, ALICE, logic), balance=5),
        value=5,
    )
