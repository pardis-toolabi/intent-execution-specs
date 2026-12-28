"""
Tests for the protocol's side of intent contracts: what the logic may do,
what the promise is shown, and that nothing gets past it.
"""

import hashlib
from typing import Any, List

import pytest
from eth_abi import encode
from execution_testing import (
    Account,
    Address,
    Alloc,
    BalAccountExpectation,
    BalStorageChange,
    BalStorageSlot,
    Block,
    BlockAccessListExpectation,
    BlockchainTestFiller,
    Bytecode,
    Conditional,
    Environment,
    Op,
    StateTestFiller,
    keccak256,
)

from .helpers import (
    HALTED,
    VICTIM,
    Call,
    call_data,
    deploy_intent,
    deploy_probe,
    deploy_token,
    failed,
    make_call,
    promise_broken,
    run_call,
    succeeded,
    word,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION, Spec

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = pytest.mark.valid_from("Bogota")

REFUSED_WITHOUT_REASON = failed(promise_broken(b""))
"""A probe whose call was refused by a promise that halted."""


# --- what the logic may do ---------------------------------------------------


@pytest.mark.parametrize("through_library", [False, True])
@pytest.mark.parametrize(
    "act",
    [
        pytest.param(Op.APPROVE(0, 0, 3), id="approve"),
        pytest.param(Op.VOUCH(1, 1), id="vouch"),
        pytest.param(Op.SETSELFDELEGATE(0xBAD), id="setselfdelegate"),
        pytest.param(Op.CREATE(0, 0, 0), id="create"),
        pytest.param(Op.CREATE2(0, 0, 0, 0), id="create2"),
        pytest.param(Op.CALLCODE(Op.GAS, 0, 0, 0, 0, 0, 0), id="callcode"),
        pytest.param(Op.SELFDESTRUCT(0xBAD), id="selfdestruct"),
    ],
)
def test_forbidden_instructions(
    state_test: StateTestFiller,
    pre: Alloc,
    act: Bytecode,
    through_library: bool,
) -> None:
    """
    Halt on instructions that act for the contract without leaving a call to
    judge, even under a promise that accepts everything.
    """
    logic = act + Op.STOP
    if through_library:
        library = pre.deploy_contract(logic)
        logic = (
            Op.SSTORE(5, Op.DELEGATECALL(gas=100_000, address=library))
            + Op.STOP
        )
    user = deploy_probe(pre)
    contract = deploy_intent(pre, logic=logic, storage={5: 7}, balance=10)
    if through_library:
        contract.storage = {5: 0}
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {
            user: succeeded() if through_library else HALTED,
            contract.address: contract.account(nonce=1),
        },
    )


@pytest.mark.parametrize("how", ["DELEGATECALL", "CALLCODE", "delegation"])
def test_not_a_library(
    state_test: StateTestFiller, pre: Alloc, how: str
) -> None:
    """Halt when the contract would work on another account's storage."""
    contract = deploy_intent(pre, logic=Op.SSTORE(5, 1) + Op.STOP)
    if how == "delegation":
        account = pre.fund_eoa(delegation=contract.address)
        user = deploy_probe(pre)
        run_call(
            state_test,
            pre,
            Call(user, Address(account), b""),
            {user: HALTED, account: Account(storage={})},
        )
        return
    opcode = getattr(Op, how)
    user = pre.deploy_contract(
        Op.SSTORE(0, opcode(gas=100_000, address=contract.address)) + Op.STOP,
        storage={0: 9},
    )
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {user: Account(storage={0: 0})},
    )


def test_not_a_library_for_other_intent_contracts(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Halt when the logic borrows the logic of another intent contract."""
    other = deploy_intent(pre, logic=Op.SSTORE(5, 1) + Op.STOP)
    user = deploy_probe(pre)
    contract = deploy_intent(
        pre,
        logic=Op.SSTORE(
            6,
            Op.ADD(1, Op.DELEGATECALL(gas=100_000, address=other.address)),
        )
        + Op.STOP,
    )
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {user: succeeded(), contract.address: Account(storage={6: 1})},
    )


# --- the lock ----------------------------------------------------------------

FORWARD = (
    Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
    + Op.MSTORE(
        0,
        Op.CALL(
            gas=Op.DIV(Op.GAS, 2),
            address=Op.CALLDATALOAD(0),
            args_offset=32,
            args_size=Op.SUB(Op.CALLDATASIZE, 32),
        ),
    )
    + Op.RETURN(0, 32)
)
"""
Code that calls the address its input starts with, sends the rest along, and
returns whether that succeeded.
"""

STATIC_FORWARD = (
    Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
    + Op.MSTORE(
        0,
        Op.STATICCALL(
            gas=Op.DIV(Op.GAS, 2),
            address=Op.CALLDATALOAD(0),
            args_offset=32,
            args_size=Op.SUB(Op.CALLDATASIZE, 32),
        ),
    )
    + Op.RETURN(0, 32)
)


@pytest.mark.parametrize("forward", [FORWARD, STATIC_FORWARD])
@pytest.mark.parametrize("via", ["itself", "a_contract", "a_neighbour"])
def test_reentry_is_locked(
    state_test: StateTestFiller, pre: Alloc, via: str, forward: Bytecode
) -> None:
    """
    Halt a call into a contract that is in the middle of one, directly, by a
    third party, or by another intent contract. Reading is locked as well,
    or outsiders would see balances that no promise has accepted.
    """
    user = deploy_probe(pre)
    contract = deploy_intent(pre, logic=forward)
    route: List[Address] = [contract.address]
    if via == "a_contract":
        route.insert(0, pre.deploy_contract(FORWARD))
    elif via == "a_neighbour":
        neighbour = deploy_intent(pre, logic=FORWARD)
        route.insert(0, neighbour.address)
    # The innermost call fails. Everyone further out sees a call that worked.
    answer = word(0) if via == "itself" else word(1)
    run_call(
        state_test,
        pre,
        Call(user, contract, b"".join(word(a) for a in route)),
        {user: succeeded(answer)},
    )


def test_lock_opens_again(state_test: StateTestFiller, pre: Alloc) -> None:
    """Allow two calls in a row in one transaction."""
    count = Op.SSTORE(5, Op.ADD(Op.SLOAD(5), 1)) + Op.STOP
    contract = deploy_intent(pre, logic=count)
    call = Op.CALL(gas=300_000, address=contract.address)
    user = pre.deploy_contract(
        Op.SSTORE(0, call) + Op.SSTORE(1, call) + Op.STOP
    )
    contract.storage = {5: 2}
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {
            user: Account(storage={0: 1, 1: 1}),
            contract.address: contract.account(),
        },
    )


# --- what the promise is shown -----------------------------------------------


@pytest.mark.parametrize("static", [False, True])
def test_what_the_promise_sees(
    state_test: StateTestFiller, pre: Alloc, static: bool
) -> None:
    """
    Compare every byte a promise is shown with the work of another encoder.

    The logic changes one slot, changes another and puts it back, logs, asks
    and calls an outsider, runs a library that fails, computes a hash, sends
    ether to a precompile, and returns something.
    """
    outsider = pre.deploy_contract(
        Op.MSTORE(0, Op.CALLDATASIZE) + Op.RETURN(0, 32)
    )
    failing = pre.deploy_contract(Op.LOG0(0, 5) + Op.REVERT(0, 0))
    logic = Bytecode()
    if not static:
        logic += (
            Op.SSTORE(9, 1)
            + Op.SSTORE(5, 8)
            + Op.SSTORE(6, 0)
            + Op.SSTORE(6, 7)
            + Op.MSTORE(0, 0x1234)
            + Op.LOG2(30, 2, 0xAAA, 0xBBB)
            + Op.POP(Op.CALL(50_000, outsider, 3, 31, 1, 0, 0))
            + Op.POP(Op.CALL(50_000, failing, 0, 0, 0, 0, 0))
            + Op.POP(Op.CALL(50_000, 0x02, 1, 0, 0, 0, 0))
        )
    logic += (
        Op.POP(Op.STATICCALL(50_000, outsider, 0, 33, 0, 0))
        + Op.POP(Op.DELEGATECALL(50_000, failing, 0, 0, 0, 0))
        + Op.POP(Op.STATICCALL(50_000, 0x02, 0, 32, 0, 0))
        + Op.MSTORE(0, 0x5678)
        + Op.RETURN(30, 2)
    )
    user = deploy_probe(pre, static=static)
    contract = deploy_intent(
        pre,
        promise="EchoPromise",
        logic=logic,
        storage={5: 7, 6: 7},
        balance=50,
    )
    data, value = b"what now?", 0 if static else 4
    env = Environment()

    diffs: List[Any] = [
        (word(5), word(7), word(8)),
        (word(9), word(0), word(1)),
    ]
    log: Any = (
        Spec.EFFECT_LOG,
        contract.address,
        0,
        True,
        b"\x12\x34",
        b"",
        [word(0xAAA), word(0xBBB)],
    )
    call: Any = (Spec.EFFECT_CALL, outsider, 3, True, b"\x34", word(1), [])
    failure: Any = (Spec.EFFECT_CALL, failing, 0, False, b"", b"", [])
    gift: Any = (
        Spec.EFFECT_CALL,
        Address(0x02),
        1,
        True,
        b"",
        hashlib.sha256(b"").digest(),
        [],
    )
    question: Any = (
        Spec.EFFECT_STATICCALL,
        outsider,
        0,
        True,
        bytes(33) if static else word(0x1234) + b"\0",
        word(33),
        [],
    )
    context = (
        contract.address,
        contract.admin,
        user,
        value,
        50,
        50 if static else 50 + 4 - 3 - 1,
        int(env.timestamp),
        int(env.number),
        Spec.MODE_CALL,
        static,
        data,
    )
    shown = keccak256(Spec.CHECK_SIGNATURE.encode())[:4] + encode(
        [Spec.CONTEXT_TYPE, Spec.DIFFS_TYPE, Spec.EFFECTS_TYPE, "bytes"],
        [
            context,
            [] if static else diffs,
            [question] if static else [log, call, failure, gift, question],
            b"\x56\x78",
        ],
    )
    state_test(
        env=env,
        pre=pre,
        tx=Call(user, contract, data, value=value).transaction(pre),
        post={
            user: failed(promise_broken(shown)).model_copy(
                update={"balance": value}
            ),
            contract.address: contract.account(),
        },
    )


@pytest.mark.parametrize("excess", [0, 1])
@pytest.mark.parametrize(
    "limit", ["diffs", "logs", "calls", "bytes", "bytes_undone"]
)
def test_limits(
    state_test: StateTestFiller, pre: Alloc, limit: str, excess: int
) -> None:
    """Allow exactly as much as the limits say, and not one more."""
    storage = {}
    logic = Bytecode()
    if limit == "diffs":
        count = Spec.MAX_DIFFS + excess
        storage = dict.fromkeys(range(count), 1)
        for slot in range(count):
            logic += Op.SSTORE(slot, 2)
    elif limit == "logs":
        logic += Op.LOG0(0, 0) * (Spec.MAX_EFFECTS + excess)
    elif limit == "calls":
        # One address has no code, the other only computes and is free.
        for address in (0x02, 0xBEEF):
            count = Spec.MAX_EFFECTS + excess
            logic += Op.POP(Op.STATICCALL(0, address, 0, 0, 0, 0)) * count
    elif limit == "bytes":
        logic += Op.LOG0(0, Spec.MAX_RECORDED_BYTES - 32)
        logic += Op.LOG0(0, 32 + excess)
    else:
        # Work that is undone still counts.
        library = pre.deploy_contract(
            Op.LOG0(0, Spec.MAX_RECORDED_BYTES) + Op.REVERT(0, 0)
        )
        logic += Op.POP(Op.DELEGATECALL(Op.GAS, library, 0, 0, 0, 0))
        logic += Op.LOG0(0, excess)
    contract = deploy_intent(pre, logic=logic + Op.STOP, storage=storage)
    if limit == "diffs" and not excess:
        contract.storage = dict.fromkeys(storage, 2)
    user = deploy_probe(pre)
    run_call(
        state_test,
        pre,
        Call(user, contract, b"", gas_limit=15_000_000),
        {
            user: HALTED if excess else succeeded(),
            contract.address: contract.account(),
        },
    )


# --- what the promise may do -------------------------------------------------

WRITE_YES = Op.MSTORE(
    0,
    int.from_bytes(keccak256(Spec.CHECK_SIGNATURE.encode())[:4], "big") << 224,
)
ACCEPT = WRITE_YES + Op.RETURN(0, 32)
"""Code of a promise that has seen enough."""


@pytest.mark.parametrize(
    "act,allowed",
    [
        pytest.param(Op.STATICCALL(5000, 0x02, 0, 32, 0, 32), True, id="sha"),
        pytest.param(Op.STATICCALL(5000, 0x04, 0, 32, 0, 32), True, id="copy"),
        pytest.param(
            Op.STATICCALL(5000, Spec.STATE_READ, 0, 32, 0, 64),
            True,
            id="state_read",
        ),
        pytest.param(
            Op.STATICCALL(5000, Spec.STATE_READ, 0, 31, 0, 64),
            False,
            id="malformed_state_read",
        ),
        pytest.param(
            Op.STATICCALL(50, Spec.STATE_READ, 0, 32, 0, 64),
            False,
            id="state_read_without_gas",
        ),
        pytest.param(
            Op.STATICCALL(5000, 0x01, 0, 128, 0, 32), False, id="ecrecover"
        ),
        pytest.param(
            Op.STATICCALL(5000, 0x05, 0, 0, 0, 0), False, id="modexp"
        ),
        pytest.param(
            Op.STATICCALL(99_000, 0x08, 0, 0, 0, 0), False, id="pairing"
        ),
        pytest.param(Op.STATICCALL(99_000, 0x0A, 0, 0, 0, 0), False, id="kzg"),
        pytest.param(Op.STATICCALL(9000, 0x100, 0, 0, 0, 0), False, id="p256"),
        pytest.param(
            Op.STATICCALL(5000, 0xBEEF, 0, 0, 0, 0), False, id="contract"
        ),
        pytest.param(Op.CALL(5000, 0x04, 0, 0, 0, 0, 0), False, id="call"),
        pytest.param(Op.SLOAD(0), False, id="sload"),
        pytest.param(Op.BALANCE(0xBEEF), False, id="balance"),
        pytest.param(Op.CALLER, False, id="caller"),
        pytest.param(Op.TIMESTAMP, False, id="timestamp"),
        pytest.param(Op.PREVRANDAO, False, id="randomness"),
        pytest.param(Op.SSTORE(0, 1) + Op.PUSH0, False, id="sstore"),
    ],
)
def test_promise_is_a_pure_judge(
    state_test: StateTestFiller, pre: Alloc, act: Bytecode, allowed: bool
) -> None:
    """
    Let a promise hash, copy, and read the state it judges, and nothing
    else. No signature, curve, or pairing is within its reach.
    """
    user = deploy_probe(pre)
    contract = deploy_intent(pre, promise=Op.POP(act) + ACCEPT, logic=Op.STOP)
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {user: succeeded() if allowed else REFUSED_WITHOUT_REASON},
    )


@pytest.mark.parametrize(
    "answer",
    [
        pytest.param(Op.STOP, id="nothing"),
        pytest.param(Op.MSTORE(0, 1) + Op.RETURN(0, 32), id="true"),
        pytest.param(WRITE_YES + Op.RETURN(0, 31), id="too_short"),
        pytest.param(WRITE_YES + Op.RETURN(0, 33), id="too_long"),
        pytest.param(
            WRITE_YES + Op.REVERT(0, 32),
            id="yes_but_reverted",
        ),
    ],
)
def test_only_a_clean_yes_accepts(
    state_test: StateTestFiller, pre: Alloc, answer: Bytecode
) -> None:
    """Refuse every answer but the one that means yes."""
    user = deploy_probe(pre)
    contract = deploy_intent(
        pre,
        promise=answer,
        logic=Op.SSTORE(5, 1) + Op.STOP,
        storage={5: 7},
    )
    tx = Call(user, contract, b"").transaction(pre)
    state_test(pre=pre, tx=tx, post={contract.address: contract.account()})


@pytest.mark.parametrize(
    "caller", ["a_contract", "the_logic", "the_logic_as_itself"]
)
def test_state_read_is_for_promises(
    state_test: StateTestFiller, pre: Alloc, caller: str
) -> None:
    """Halt for anyone who is not judging."""
    user = deploy_probe(pre)
    if caller == "a_contract":
        call = Call(user, Spec.STATE_READ, word(0))
        run_call(state_test, pre, call, {user: HALTED})
        return
    opcode = Op.STATICCALL if caller == "the_logic" else Op.DELEGATECALL
    contract = deploy_intent(
        pre,
        logic=Op.MSTORE(
            0, opcode(gas=5000, address=Spec.STATE_READ, args_size=32)
        )
        + Op.RETURN(0, 32),
    )
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {user: succeeded(word(0))},
    )


# --- gas and the block -------------------------------------------------------


@pytest.mark.parametrize(
    "promise,kept",
    [
        pytest.param("NoPromise", True, id="refused"),
        pytest.param(Op.INVALID, False, id="promise_halted"),
    ],
)
def test_gas_after_a_refusal(
    state_test: StateTestFiller, pre: Alloc, promise: Any, kept: bool
) -> None:
    """
    Give the caller the gas that a refused call did not use. A promise that
    halts has used all of it.
    """
    contract = deploy_intent(
        pre, promise=promise, logic=Op.SSTORE(5, 1) + Op.STOP
    )
    user = pre.deploy_contract(
        Op.SSTORE(0, Op.CALL(gas=2_000_000, address=contract.address))
        + Op.SSTORE(1, Op.GT(Op.GAS, 3_000_000))
        + Op.STOP,
        storage={0: 9},
    )
    run_call(
        state_test,
        pre,
        Call(user, contract, b"", gas_limit=4_500_000),
        {
            user: Account(storage={0: 0, 1: int(kept)}),
            contract.address: contract.account(),
        },
    )


def test_gas_for_what_the_promise_is_shown(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Charge three gas for each word that is copied for the promise."""
    contract = deploy_intent(pre, promise=ACCEPT, logic=Op.STOP)
    words = 100

    def call(size: int) -> Bytecode:
        return Op.POP(
            Op.CALL(gas=300_000, address=contract.address, args_size=size)
        )

    def cost(size: int) -> Bytecode:
        return Op.GAS + call(size) + Op.GAS + Op.SWAP1 + Op.SUB

    # The first call pays for the memory and warms up every address.
    longer = 32 + 32 * words
    difference = cost(longer) + cost(32) + Op.SWAP1 + Op.SUB
    user = pre.deploy_contract(
        call(longer) + difference + Op.PUSH0 + Op.SSTORE + Op.STOP
    )
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {user: Account(storage={0: 3 * words})},
    )


@pytest.mark.parametrize("accepted", [True, False])
def test_block_access_list(
    blockchain_test: BlockchainTestFiller, pre: Alloc, accepted: bool
) -> None:
    """
    List the promise, the logic, and every slot that was read, also when the
    call is refused. A refused write is listed as a read.
    """
    user = deploy_probe(pre)
    contract = deploy_intent(
        pre,
        promise="YesPromise" if accepted else "NoPromise",
        logic=Op.SSTORE(5, 8) + Op.STOP,
        storage={5: 7},
    )
    changes = [
        BalStorageSlot(
            slot=5,
            slot_changes=[
                BalStorageChange(block_access_index=1, post_value=8)
            ],
        )
    ]
    tx = Call(user, contract, b"").transaction(pre)
    blockchain_test(
        pre=pre,
        blocks=[
            Block(
                txs=[tx],
                expected_block_access_list=BlockAccessListExpectation(
                    account_expectations={
                        contract.address: BalAccountExpectation(
                            storage_changes=changes if accepted else [],
                            storage_reads=[] if accepted else [5],
                        ),
                        contract.promise: BalAccountExpectation.empty(),
                        contract.logic: BalAccountExpectation.empty(),
                        contract.admin: None,
                    }
                ),
            )
        ],
        post={
            contract.address: contract.account(
                storage={5: 8 if accepted else 7}
            )
        },
    )


def test_an_outside_fact(state_test: StateTestFiller, pre: Alloc) -> None:
    """
    Rely on a token balance that the logic looked up. The promise cannot
    call the token, but the protocol vouches for the answer.
    """
    token = deploy_token(pre, {VICTIM: 900})
    question = call_data("balanceOf(address)", VICTIM)
    ask = make_call(token.address, question, opcode=Op.STATICCALL)
    # Accept if the first effect's output is the balance: find the effects
    # behind the third offset, then the first one, then its output.
    effects = Op.ADD(4, Op.CALLDATALOAD(4 + 64))
    first = Op.ADD(Op.ADD(effects, 32), Op.CALLDATALOAD(Op.ADD(effects, 32)))
    output = Op.ADD(first, Op.CALLDATALOAD(Op.ADD(first, 5 * 32)))
    fact = Op.EQ(Op.CALLDATALOAD(Op.ADD(output, 32)), 900)
    promise = Conditional(
        condition=fact, if_true=ACCEPT, if_false=Op.REVERT(0, 0)
    )
    user = deploy_probe(pre)
    contract = deploy_intent(pre, promise=promise, logic=ask + Op.STOP)
    run_call(
        state_test,
        pre,
        Call(user, contract, b""),
        {user: succeeded()},
    )
