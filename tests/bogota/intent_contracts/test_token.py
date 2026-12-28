"""
Tests for the token: it is an ERC-20 like any other, and it stays one after
its admin was hacked.
"""

from typing import Dict

import pytest
from execution_testing import (
    Address,
    Alloc,
    Bytecode,
    Op,
    StateTestFiller,
    keccak256,
)

from .helpers import (
    BALANCES,
    BOB,
    CAROL,
    HALTED,
    MAX_UINT,
    TRUE,
    UNDERFLOW,
    VICTIM,
    Call,
    allowance,
    at,
    call_data,
    deploy_probe,
    deploy_token,
    error,
    failed,
    refused,
    run_call,
    runtime,
    settle,
    store,
    succeeded,
    transfer,
    word,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = pytest.mark.valid_from("Bogota")


@pytest.mark.parametrize(
    "amount",
    [
        pytest.param(30, id="some"),
        pytest.param(0, id="nothing"),
        pytest.param(100, id="everything"),
    ],
)
@pytest.mark.parametrize("to_self", [False, True])
def test_transfer(
    state_test: StateTestFiller, pre: Alloc, amount: int, to_self: bool
) -> None:
    """Move tokens to someone, or to oneself."""
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: 100, VICTIM: 900})
    if not to_self:
        token.storage[at(user, BALANCES)] = 100 - amount
        token.storage[at(BOB, BALANCES)] = amount
    run_call(
        state_test,
        pre,
        Call(user, token, transfer(user if to_self else BOB, amount)),
        {user: succeeded(TRUE), token.address: token.account()},
    )


def test_transfer_of_the_largest_supply(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Move every token there can be, without an overflow."""
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: MAX_UINT})
    token.storage[at(user, BALANCES)] = 0
    token.storage[at(BOB, BALANCES)] = MAX_UINT
    run_call(
        state_test,
        pre,
        Call(user, token, transfer(BOB, MAX_UINT)),
        {user: succeeded(TRUE), token.address: token.account()},
    )


@pytest.mark.parametrize("new", [0, 7, MAX_UINT])
@pytest.mark.parametrize("old", [0, 7])
def test_approve(
    state_test: StateTestFiller, pre: Alloc, old: int, new: int
) -> None:
    """Set an allowance, whatever it was before."""
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: 100}, allowances={(user, BOB): old})
    token.storage[allowance(user, BOB)] = new
    run_call(
        state_test,
        pre,
        Call(user, token, call_data("approve(address,uint256)", BOB, new)),
        {user: succeeded(TRUE), token.address: token.account()},
    )


@pytest.mark.parametrize(
    "allowed,left",
    [
        pytest.param(50, 30, id="limited"),
        pytest.param(20, 0, id="used_up"),
        pytest.param(MAX_UINT, MAX_UINT, id="unlimited"),
    ],
)
def test_transfer_from(
    state_test: StateTestFiller, pre: Alloc, allowed: int, left: int
) -> None:
    """Spend someone's allowance. An unlimited one does not shrink."""
    user = deploy_probe(pre)
    token = deploy_token(
        pre, {VICTIM: 900}, allowances={(VICTIM, user): allowed}
    )
    token.storage[at(VICTIM, BALANCES)] = 880
    token.storage[at(BOB, BALANCES)] = 20
    token.storage[allowance(VICTIM, user)] = left
    data = call_data("transferFrom(address,address,uint256)", VICTIM, BOB, 20)
    run_call(
        state_test,
        pre,
        Call(user, token, data),
        {user: succeeded(TRUE), token.address: token.account()},
    )


def text(value: str) -> bytes:
    """Encode a string that a function returns."""
    return word(32) + word(len(value)) + value.encode().ljust(32, b"\0")


@pytest.mark.parametrize("static", [False, True])
@pytest.mark.parametrize(
    "data,answer",
    [
        pytest.param(call_data("name()"), text("Intent Token"), id="name"),
        pytest.param(call_data("symbol()"), text("INTENT"), id="symbol"),
        pytest.param(call_data("decimals()"), word(18), id="decimals"),
        pytest.param(call_data("totalSupply()"), word(900), id="supply"),
        pytest.param(
            call_data("balanceOf(address)", VICTIM), word(900), id="balance"
        ),
        pytest.param(
            call_data("allowance(address,address)", VICTIM, BOB),
            word(7),
            id="allowance",
        ),
    ],
)
def test_views(
    state_test: StateTestFiller,
    pre: Alloc,
    data: bytes,
    answer: bytes,
    static: bool,
) -> None:
    """Answer questions, in a static call or not."""
    user = deploy_probe(pre, static=static)
    token = deploy_token(pre, {VICTIM: 900}, allowances={(VICTIM, BOB): 7})
    run_call(
        state_test, pre, Call(user, token, data), {user: succeeded(answer)}
    )


@pytest.mark.parametrize(
    "data,output",
    [
        pytest.param(transfer(BOB, 101), UNDERFLOW, id="more_than_owned"),
        pytest.param(
            call_data("transferFrom(address,address,uint256)", VICTIM, BOB, 1),
            UNDERFLOW,
            id="more_than_allowed",
        ),
        pytest.param(
            call_data("mint(address,uint256)", BOB, 1),
            b"",
            id="unknown_function",
        ),
        pytest.param(b"", b"", id="no_function"),
    ],
)
def test_honest_logic_fails(
    state_test: StateTestFiller, pre: Alloc, data: bytes, output: bytes
) -> None:
    """Pass on the failure of the logic. The promise is not even asked."""
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: 100, VICTIM: 900})
    run_call(
        state_test,
        pre,
        Call(user, token, data),
        {user: failed(output), token.address: token.account()},
    )


def test_ether_is_refused(state_test: StateTestFiller, pre: Alloc) -> None:
    """Refuse ether, which the token could never give back."""
    user = deploy_probe(pre)
    # Logic that accepts anything, so that only the promise is in the way.
    token = deploy_token(pre, {user: 100}, logic=Op.STOP)
    run_call(
        state_test,
        pre,
        Call(user, token, transfer(BOB, 0), value=1),
        {user: refused("ether"), token.address: token.account()},
    )


@pytest.mark.parametrize(
    "logic,reason",
    [
        pytest.param("Thief", "slot", id="rob_a_holder"),
        pytest.param("Minter", "slot", id="mint"),
        pytest.param("Liar", "slot", id="pretend"),
        pytest.param("Silent", "missing log", id="hide_the_log"),
        pytest.param("Stutter", "other effects", id="log_twice"),
        pytest.param("Backdoor", "other storage changed", id="allowance"),
        pytest.param("Outside", "other effects", id="approve_elsewhere"),
        pytest.param("Flash", "log", id="rob_and_put_back"),
    ],
)
def test_hostile_logic(
    state_test: StateTestFiller, pre: Alloc, logic: str, reason: str
) -> None:
    """
    Undo every theft. The logic here is what a hacked admin would install,
    and the thief is the one who calls it.
    """
    thief = deploy_probe(pre)
    other = pre.deploy_contract(runtime("TokenLogic"))
    token = deploy_token(
        pre,
        {thief: 100, VICTIM: 900},
        logic=logic,
        VICTIM=VICTIM,
        OTHER=other,
        OUTSIDER=other,
    )
    run_call(
        state_test,
        pre,
        Call(thief, token, transfer(BOB, 30)),
        {thief: refused(reason), token.address: token.account()},
    )


TRANSFER = keccak256(b"Transfer(address,address,uint256)")
APPROVAL = keccak256(b"Approval(address,address,uint256)")


def claim(amount: int, *topics: bytes) -> Bytecode:
    """Return code that logs `amount` under `topics` and returns true."""
    log = [Op.LOG0, Op.LOG1, Op.LOG2, Op.LOG3, Op.LOG4][len(topics)]
    numbers = [int.from_bytes(topic, "big") for topic in topics]
    return (
        Op.MSTORE(0, amount)
        + log(0, 32, *numbers)
        + Op.MSTORE(0, 1)
        + Op.RETURN(0, 32)
    )


@pytest.mark.parametrize(
    "wrong", [None, "event", "sender", "receiver", "amount", "extra_topic"]
)
def test_log_is_exact(
    state_test: StateTestFiller, pre: Alloc, wrong: str | None
) -> None:
    """Refuse a correct transfer whose log is wrong in any one part."""
    user = deploy_probe(pre)
    topics: Dict[str, bytes] = {
        "event": TRANSFER,
        "sender": user,
        "receiver": BOB,
    }
    if wrong in ("event", "sender", "receiver", "extra_topic"):
        topics[wrong] = CAROL
    amount = 31 if wrong == "amount" else 30
    changes = {at(user, BALANCES): 70, at(BOB, BALANCES): 30}
    logic = store(changes) + claim(amount, *topics.values())
    token = deploy_token(pre, {user: 100}, logic=logic)
    if wrong is None:
        token.storage |= changes
    run_call(
        state_test,
        pre,
        Call(user, token, transfer(BOB, 30)),
        {
            user: refused("log") if wrong else succeeded(TRUE),
            token.address: token.account(),
        },
    )


@pytest.mark.parametrize("to_self", [False, True])
def test_overdraft(
    state_test: StateTestFiller, pre: Alloc, to_self: bool
) -> None:
    """
    Refuse a transfer of more than there is, by logic that lets the balance
    wrap around, or that only claims to have moved tokens to their owner.
    """
    user = deploy_probe(pre)
    to = user if to_self else BOB
    changes = {at(user, BALANCES): 2**256 - 30, at(BOB, BALANCES): 130}
    logic = store({} if to_self else changes)
    logic += claim(130, TRANSFER, user, to)
    token = deploy_token(pre, {user: 100}, logic=logic)
    run_call(
        state_test,
        pre,
        Call(user, token, transfer(to, 130)),
        {user: refused("not enough"), token.address: token.account()},
    )


def test_approval_is_exact(state_test: StateTestFiller, pre: Alloc) -> None:
    """Refuse an allowance that is not the one the owner asked for."""
    user = deploy_probe(pre)
    logic = store({allowance(user, BOB): MAX_UINT})
    logic += claim(7, APPROVAL, user, BOB)
    token = deploy_token(pre, {user: 100}, logic=logic)
    run_call(
        state_test,
        pre,
        Call(user, token, call_data("approve(address,uint256)", BOB, 7)),
        {user: refused("slot"), token.address: token.account()},
    )


def test_hostile_logic_that_fails(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Broken logic stops the token and takes nothing. This is the harm a
    hacked admin can do.
    """
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: 100}, logic="Broken")
    run_call(
        state_test,
        pre,
        Call(user, token, transfer(BOB, 30)),
        {user: failed(error("bug")), token.address: token.account()},
    )


@pytest.mark.parametrize("static", [False, True])
def test_view_cannot_lie(
    state_test: StateTestFiller, pre: Alloc, static: bool
) -> None:
    """Refuse a balance that is not in storage, so nobody lends on it."""
    user = deploy_probe(pre, static=static)
    token = deploy_token(pre, {VICTIM: 900}, logic="Liar")
    run_call(
        state_test,
        pre,
        Call(user, token, call_data("balanceOf(address)", BOB)),
        {user: refused("return value")},
    )


SETTLED = {BOB: 10, CAROL: 20}


@pytest.mark.parametrize(
    "logic,payments,outcome",
    [
        pytest.param("SettleLogic", SETTLED, succeeded(), id="in_order"),
        pytest.param("SettleLogic", {}, succeeded(), id="nobody"),
        pytest.param(
            "SettleLogic",
            {CAROL: 20, BOB: 10},
            refused("order"),
            id="receivers_out_of_order",
        ),
        pytest.param(
            "Backwards", SETTLED, refused("log"), id="logs_out_of_order"
        ),
        pytest.param(
            "SettleLogic", {BOB: 101}, failed(UNDERFLOW), id="too_much"
        ),
        pytest.param("TokenLogic", SETTLED, HALTED, id="not_implemented"),
    ],
)
def test_settle(
    state_test: StateTestFiller,
    pre: Alloc,
    logic: str,
    payments: Dict[Address, int],
    outcome: object,
) -> None:
    """Pay several people at once, exactly as the call says."""
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: 100}, logic=logic)
    if outcome == succeeded():
        token.storage[at(user, BALANCES)] -= sum(payments.values())
        for to, amount in payments.items():
            token.storage[at(to, BALANCES)] = amount
    run_call(
        state_test,
        pre,
        Call(user, token, settle(*payments.items())),
        {user: outcome, token.address: token.account()},  # type: ignore[dict-item]
    )


def test_settle_with_oneself(state_test: StateTestFiller, pre: Alloc) -> None:
    """Refuse a payer among the receivers."""
    user = deploy_probe(pre)
    token = deploy_token(pre, {user: 100}, logic="SettleLogic")
    run_call(
        state_test,
        pre,
        Call(user, token, settle((user, 10))),
        {user: refused("order"), token.address: token.account()},
    )
