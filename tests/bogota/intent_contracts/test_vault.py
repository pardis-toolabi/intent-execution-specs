"""
Tests for the vault, which trades by whatever route its admin installed, and
can neither lose a user's funds nor overcharge them.
"""

from typing import Dict

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytecode,
    Op,
    StateTestFiller,
)

from .helpers import (
    ALICE,
    BALANCES,
    BOB,
    ETHER,
    ETHER_TOTAL,
    SUPPLY_SLOT,
    TOKENS,
    TOKENS_TOTAL,
    UNDERFLOW,
    VICTIM,
    Call,
    IntentContract,
    at,
    call_data,
    deploy_intent,
    deploy_probe,
    deploy_token,
    error,
    failed,
    make_call,
    refused,
    run_call,
    runtime,
    store,
    succeeded,
    transfer,
    word,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = [
    pytest.mark.valid_from("Bogota"),
    pytest.mark.pre_alloc_mutable,
]

RATE = 10
"""Tokens every pool pays for one wei."""

STOCK = 10**6
"""Tokens every pool starts out with."""

FORCED = 3
"""
Wei in the vault that belong to nobody, as anyone can force ether into any
account.
"""


TOKEN = Address(0x7070)
OTHER_TOKEN = Address(0x7071)
"""
The tokens know the vault and the pools, which know the tokens. Fixed
addresses break the circle.
"""


def deploy_vault(
    pre: Alloc,
    user: Address,
    logic: str | Bytecode,
    *,
    fee: int = 0,
    token_code: bytes | Bytecode | None = None,
    admin: Address = ALICE,
    balance: int = 100 + FORCED,
) -> IntentContract:
    """
    Put a vault in the pre-state that holds 40 wei and 200 tokens of `user`,
    and 60 wei and 700 tokens of a victim, with pools for each route.
    """
    direct = pre.deploy_contract(runtime("Pool", TOKEN=TOKEN, RATE=RATE))
    if isinstance(logic, str) and logic == "TwoStepRoute":
        first = pre.deploy_contract(runtime("Pool", TOKEN=OTHER_TOKEN, RATE=2))
        second = pre.deploy_contract(
            runtime("TokenPool", IN=OTHER_TOKEN, OUT=TOKEN, RATE=RATE // 2)
        )
        pre[OTHER_TOKEN] = Account(
            nonce=1,
            code=runtime("TokenLogic"),
            storage={at(first, BALANCES): STOCK},
        )
    else:
        first = direct
        second = pre.deploy_contract(runtime("Pool", TOKEN=TOKEN, RATE=RATE))

    vault = deploy_intent(
        pre,
        promise="VaultPromise",
        logic=logic,
        admin=admin,
        storage={
            at(user, ETHER): 40,
            at(VICTIM, ETHER): 60,
            ETHER_TOTAL: 100,
            at(user, TOKENS): 200,
            at(VICTIM, TOKENS): 700,
            TOKENS_TOTAL: 900,
        },
        balance=balance,
        TOKEN=TOKEN,
        ADMIN=ALICE,
        FEE=fee,
        POOL=direct,
        FIRST=first,
        SECOND=second,
        VICTIM=VICTIM,
        BORROWER=pre.deploy_contract(runtime("GiveBack")),
    )
    pre[TOKEN] = Account(
        nonce=1,
        code=token_code or runtime("TokenLogic"),
        storage={
            SUPPLY_SLOT: 900 + 3 * STOCK,
            at(vault.address, BALANCES): 900,
            **{at(p, BALANCES): STOCK for p in (direct, first, second)},
        },
    )
    return vault


def buy(max_ether: int, min_tokens: int) -> bytes:
    """Encode a call to `buy`."""
    return call_data("buy(uint256,uint256)", max_ether, min_tokens)


def book(
    vault: IntentContract,
    who: Address,
    *,
    ether: int = 0,
    tokens: int = 0,
    fee: int = 0,
) -> None:
    """Expect the vault to move this much for `who`, and a fee to the admin."""
    changes: Dict[int, int] = {
        at(who, ETHER): ether,
        ETHER_TOTAL: ether,
        at(who, TOKENS): tokens,
        TOKENS_TOTAL: tokens + fee,
        at(ALICE, TOKENS): fee,
    }
    for slot, change in changes.items():
        vault.storage[slot] = vault.storage.get(slot, 0) + change
    vault.balance += ether


@pytest.mark.parametrize("amount", [0, 5])
def test_deposit(state_test: StateTestFiller, pre: Alloc, amount: int) -> None:
    """Credit exactly the ether that came in."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, "DirectRoute")
    book(vault, user, ether=amount)
    run_call(
        state_test,
        pre,
        Call(user, vault, call_data("deposit()"), value=amount),
        {user: succeeded(), vault.address: vault.account()},
    )


@pytest.mark.parametrize("amount", [0, 30, 40])
def test_withdraw(
    state_test: StateTestFiller, pre: Alloc, amount: int
) -> None:
    """Pay out up to everything the user has."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, "DirectRoute")
    book(vault, user, ether=-amount)
    run_call(
        state_test,
        pre,
        Call(user, vault, call_data("withdraw(uint256)", amount)),
        {user: succeeded(balance=amount), vault.address: vault.account()},
    )


@pytest.mark.parametrize("amount", [0, 30, 200])
def test_withdraw_token(
    state_test: StateTestFiller, pre: Alloc, amount: int
) -> None:
    """Pay out tokens."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, "DirectRoute")
    book(vault, user, tokens=-amount)
    run_call(
        state_test,
        pre,
        Call(user, vault, call_data("withdrawToken(uint256)", amount)),
        {user: succeeded(), vault.address: vault.account()},
    )


@pytest.mark.parametrize(
    "function,answer", [("etherOf(address)", 60), ("tokensOf(address)", 700)]
)
def test_views(
    state_test: StateTestFiller, pre: Alloc, function: str, answer: int
) -> None:
    """Answer what a user holds."""
    user = deploy_probe(pre, static=True)
    vault = deploy_vault(pre, user, "DirectRoute")
    run_call(
        state_test,
        pre,
        Call(user, vault, call_data(function, VICTIM)),
        {user: succeeded(word(answer))},
    )


@pytest.mark.parametrize(
    "logic", ["DirectRoute", "TwoStepRoute", "SplitRoute"]
)
def test_buy_by_any_route(
    state_test: StateTestFiller, pre: Alloc, logic: str
) -> None:
    """Accept three very different routes under one promise."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, logic)
    book(vault, user, ether=-20, tokens=200)
    run_call(
        state_test,
        pre,
        Call(user, vault, buy(20, 200)),
        {user: succeeded(), vault.address: vault.account()},
    )


def test_buy_a_token_that_keeps_a_promise_too(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Trade a token that is itself an intent contract. Each promise judges its
    own contract, one inside the other.
    """
    user = deploy_probe(pre)
    token_code = deploy_token(pre, {}).code
    vault = deploy_vault(pre, user, "DirectRoute", token_code=token_code)
    book(vault, user, ether=-20, tokens=200)
    run_call(
        state_test,
        pre,
        Call(user, vault, buy(20, 200)),
        {user: succeeded(), vault.address: vault.account()},
    )


@pytest.mark.parametrize(
    "fee,minimum,reason",
    [
        pytest.param(5, 199, None, id="half_a_percent"),
        pytest.param(10, 198, None, id="one_percent"),
        pytest.param(15, 0, "fee", id="one_and_a_half_percent"),
        pytest.param(50, 0, "fee", id="five_percent"),
        pytest.param(10, 199, "too few tokens", id="below_the_minimum"),
    ],
)
def test_fee(
    state_test: StateTestFiller,
    pre: Alloc,
    fee: int,
    minimum: int,
    reason: str | None,
) -> None:
    """Let the admin's logic take at most one percent of what it buys."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, "DirectRoute", fee=fee)
    if reason is None:
        kept = 200 * fee // 1000
        book(vault, user, ether=-20, tokens=200 - kept, fee=kept)
    run_call(
        state_test,
        pre,
        Call(user, vault, buy(20, minimum)),
        {
            user: succeeded() if reason is None else refused(reason),
            vault.address: vault.account(),
        },
    )


WITHDRAW = call_data("withdraw(uint256)", 30)
WITHDRAW_TOKEN = call_data("withdrawToken(uint256)", 30)


@pytest.mark.parametrize(
    "logic,data,value,reason",
    [
        pytest.param("VaultThief", WITHDRAW, 0, "call", id="take_ether"),
        pytest.param(
            "VaultThief", WITHDRAW_TOKEN, 0, "call", id="take_tokens"
        ),
        pytest.param(
            "ApproveTokens",
            buy(20, 200),
            0,
            "touched the token",
            id="approve_the_tokens",
        ),
        pytest.param(
            "FakeReads",
            buy(20, 10**6),
            0,
            "balance not read",
            id="make_up_the_balance",
        ),
        pytest.param(
            "LateRead",
            buy(20, 0),
            0,
            "balance not read",
            id="read_the_balance_late",
        ),
        pytest.param(
            "SpendOthers", buy(20, 200), 0, "slot", id="spend_the_victims"
        ),
        pytest.param(
            "Overspend", buy(20, 200), 0, "paid too much", id="overspend"
        ),
        pytest.param(
            "Underreport", buy(20, 0), 0, "slot", id="keep_half_quiet"
        ),
        pytest.param(
            "DirectRoute", buy(20, 201), 0, "too few tokens", id="bad_rate"
        ),
    ],
)
def test_hostile_logic(
    state_test: StateTestFiller,
    pre: Alloc,
    logic: str,
    data: bytes,
    value: int,
    reason: str,
) -> None:
    """Undo every way to cheat, each for its own reason."""
    thief = deploy_probe(pre)
    vault = deploy_vault(pre, thief, logic)
    run_call(
        state_test,
        pre,
        Call(thief, vault, data, value=value),
        {thief: refused(reason), vault.address: vault.account()},
    )


@pytest.mark.parametrize(
    "logic,data,value,output",
    [
        pytest.param(
            "DirectRoute",
            call_data("withdraw(uint256)", 41),
            0,
            UNDERFLOW,
            id="more_than_owned",
        ),
        pytest.param(
            # The lock keeps the ether from coming back, so the loan cannot
            # even close.
            "SecretLoan",
            call_data("deposit()"),
            5,
            error("refund"),
            id="secret_loan",
        ),
        pytest.param("Broken", WITHDRAW, 0, error("bug"), id="broken"),
    ],
)
def test_logic_that_fails(
    state_test: StateTestFiller,
    pre: Alloc,
    logic: str,
    data: bytes,
    value: int,
    output: bytes,
) -> None:
    """Lose nothing when the logic fails on its own."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, logic)
    run_call(
        state_test,
        pre,
        Call(user, vault, data, value=value),
        {user: failed(output), vault.address: vault.account()},
    )


def test_a_lying_token_cannot_reach_the_ether(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Trade a token that makes up its balances. The promise can only repeat
    what the token says, so the buyer gets tokens that do not exist. They
    paid with their own ether, and nobody else is touched.
    """
    user = deploy_probe(pre)
    liar = runtime("LyingToken")
    vault = deploy_vault(pre, user, "DirectRoute", token_code=liar)
    book(vault, user, ether=-20, tokens=20)
    run_call(
        state_test,
        pre,
        Call(user, vault, buy(20, 0)),
        {user: succeeded(), vault.address: vault.account()},
    )


# --- one thing wrong at a time -----------------------------------------------

ANSWER_NO = Op.RETURN(0, 32)
REVERT_WITH_YES = Op.MSTORE(0, 1) + Op.REVERT(0, 32)


@pytest.mark.parametrize(
    "case,reason",
    [
        ("exact", None),
        ("missing", "missing call"),
        ("to_somebody_else", "call"),
        ("static", "call"),
        ("reverted", "call"),
        ("answered_no", "call"),
    ],
)
def test_token_payment_is_exact(
    state_test: StateTestFiller, pre: Alloc, case: str, reason: str | None
) -> None:
    """Refuse to book a withdrawal of tokens that did not arrive."""
    user = deploy_probe(pre)
    payment = make_call(TOKEN, transfer(user, 30))
    token_code: bytes | Bytecode | None = None
    if case == "missing":
        payment = Bytecode()
    elif case == "to_somebody_else":
        payment = make_call(TOKEN, transfer(BOB, 30))
    elif case == "static":
        payment = make_call(TOKEN, transfer(user, 30), opcode=Op.STATICCALL)
        token_code = runtime("LyingToken")
    elif case == "reverted":
        token_code = REVERT_WITH_YES
    elif case == "answered_no":
        token_code = ANSWER_NO
    books = store({at(user, TOKENS): 170, TOKENS_TOTAL: 870})
    vault = deploy_vault(
        pre, user, books + payment + Op.STOP, token_code=token_code
    )
    if reason is None:
        book(vault, user, tokens=-30)
    run_call(
        state_test,
        pre,
        Call(user, vault, WITHDRAW_TOKEN),
        {
            user: refused(reason) if reason else succeeded(),
            vault.address: vault.account(),
        },
    )


def test_ether_goes_to_its_owner(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Refuse a withdrawal that pays somebody else."""
    user = deploy_probe(pre)
    logic = store({at(user, ETHER): 10, ETHER_TOTAL: 70})
    logic += make_call(BOB, value=30) + Op.STOP
    vault = deploy_vault(pre, user, logic)
    run_call(
        state_test,
        pre,
        Call(user, vault, WITHDRAW),
        {user: refused("call"), vault.address: vault.account()},
    )


@pytest.mark.parametrize(
    "case,reason",
    [
        ("exact", None),
        ("logs", "log"),
        ("asks_with_a_call", "balance not read"),
        ("asks_about_somebody_else", "balance not read"),
        ("asks_another_token", "balance not read"),
        ("cannot_ask", "balance not read"),
        ("loses_tokens", "tokens missing"),
        ("robs_the_admin", "admin pays"),
    ],
)
def test_trade_is_exact(
    state_test: StateTestFiller, pre: Alloc, case: str, reason: str | None
) -> None:
    """
    Refuse a trade that is wrong in any one part.

    Asking a wrong question first makes the 900 tokens of the vault look like
    they were bought just now, and the logic books them for the thief.
    """
    thief = deploy_probe(pre)
    admin = VICTIM if case == "robs_the_admin" else ALICE
    # The code of the logic does not depend on where the vault is deployed.
    question = call_data("balanceOf(address)")
    ask = Op.MSTORE(0, int.from_bytes(question.ljust(32, b"\0"), "big"))
    ask += Op.MSTORE(4, Op.ADDRESS)
    read = ask + Op.POP(Op.STATICCALL(Op.GAS, TOKEN, 0, 36, 0, 0))
    first, between = read, Bytecode()
    loot = store({at(thief, TOKENS): 1100, TOKENS_TOTAL: 1800})
    token_code: bytes | Bytecode | None = None
    if case == "logs":
        between = Op.LOG0(0, 0)
    elif case == "asks_with_a_call":
        first = ask + Op.POP(Op.CALL(Op.GAS, TOKEN, 0, 0, 36, 0, 0))
    elif case == "asks_about_somebody_else":
        first = loot + make_call(
            TOKEN,
            call_data("balanceOf(address)", BOB),
            opcode=Op.STATICCALL,
        )
    elif case == "asks_another_token":
        other = pre.deploy_contract(runtime("TokenLogic"))
        first = loot + ask
        first += Op.POP(Op.STATICCALL(Op.GAS, other, 0, 36, 0, 0))
    elif case == "cannot_ask":
        token_code = REVERT_WITH_YES
    elif case == "loses_tokens":
        # A token whose balance follows the ether that the trade spends.
        token_code = Op.MSTORE(0, Op.BALANCE(Op.CALLDATALOAD(4)))
        token_code += Op.RETURN(0, 32)
        between = make_call(BOB, value=20)
    elif case == "robs_the_admin":
        between = store({at(VICTIM, TOKENS): 600, at(thief, TOKENS): 300})
    vault = deploy_vault(
        pre,
        thief,
        first + between + read + Op.STOP,
        token_code=token_code,
        admin=admin,
    )
    run_call(
        state_test,
        pre,
        Call(thief, vault, buy(20, 0)),
        {
            thief: refused(reason) if reason else succeeded(),
            vault.address: vault.account(),
        },
    )


def test_ether_is_only_for_deposits(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Refuse ether that no account in the vault would be credited for."""
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, Op.STOP)
    run_call(
        state_test,
        pre,
        Call(user, vault, call_data("withdraw(uint256)", 0), value=1),
        {user: refused("ether"), vault.address: vault.account()},
    )


def test_vault_that_cannot_pay_everyone(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Refuse to go on with less ether than the vault owes. No accepted call
    leads here, so the promise states it as a last line of defense.
    """
    user = deploy_probe(pre)
    vault = deploy_vault(pre, user, "DirectRoute", balance=90)
    run_call(
        state_test,
        pre,
        Call(user, vault, call_data("deposit()"), value=5),
        {user: refused("ether missing"), vault.address: vault.account()},
    )
