"""
Tests for upgrades: only the admin can install new logic, and no logic gets
past the promise.
"""

from typing import Any

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    BalAccountExpectation,
    BalCodeChange,
    Block,
    BlockAccessListExpectation,
    BlockchainTestFiller,
    Op,
    StateTestFiller,
    TransactionLog,
    TransactionReceipt,
    keccak256,
)

from .helpers import (
    ALICE,
    BALANCES,
    BOB,
    CAROL,
    HALTED,
    VICTIM,
    Call,
    allowance,
    at,
    call_data,
    deploy_intent,
    deploy_probe,
    deploy_token,
    error,
    failed,
    promise_broken,
    refused,
    run_call,
    run_calls,
    runtime,
    settle,
    succeeded,
    transfer,
    upgrade,
    word,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION, Spec

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = pytest.mark.valid_from("Bogota")


def test_upgrade_adds_a_function(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """Fail to settle, install logic that can, and settle, in one block."""
    admin, early, user = (deploy_probe(pre) for _ in range(3))
    token = deploy_token(pre, {early: 50, user: 100}, admin=admin)
    new = pre.deploy_contract(runtime("SettleLogic"))
    calls = [
        Call(early, token, settle((BOB, 10), (CAROL, 20))),
        Call(admin, token, upgrade(new)),
        Call(user, token, settle((BOB, 10), (CAROL, 20))),
    ]
    token.logic = new
    token.storage |= {
        at(user, BALANCES): 70,
        at(BOB, BALANCES): 10,
        at(CAROL, BALANCES): 20,
    }
    run_calls(
        blockchain_test,
        pre,
        calls,
        {
            early: HALTED,
            admin: succeeded(),
            user: succeeded(),
            token.address: token.account(),
        },
    )


def test_upgrade_repairs_a_vault(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """Freeze under broken logic, lose nothing, and pay out once repaired."""
    admin, early, user = (deploy_probe(pre) for _ in range(3))
    setup = {"TOKEN": 0, "ADMIN": 0, "FEE": 0, "POOL": 0}
    vault = deploy_intent(
        pre,
        promise="VaultPromise",
        logic="Broken",
        admin=admin,
        storage={at(early, 0): 40, at(user, 0): 60, 1: 100},
        balance=100,
        **setup,
    )
    new = pre.deploy_contract(runtime("DirectRoute", **setup))
    withdraw = call_data("withdraw(uint256)", 60)
    calls = [
        Call(early, vault, withdraw),
        Call(admin, vault, upgrade(new)),
        Call(user, vault, withdraw),
    ]
    vault.logic, vault.balance = new, 40
    vault.storage |= {at(user, 0): 0, 1: 40}
    run_calls(
        blockchain_test,
        pre,
        calls,
        {
            early: failed(error("bug")),
            admin: succeeded(),
            user: succeeded(balance=60),
            vault.address: vault.account(),
        },
    )


@pytest.mark.parametrize(
    "logic,outcome",
    [
        ("Thief", refused("slot")),
        ("Backdoor", refused("other storage changed")),
        ("Minter", refused("slot")),
        ("Broken", failed(error("bug"))),
    ],
)
def test_upgrade_in_front_of_a_call(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    logic: str,
    outcome: Account,
) -> None:
    """
    Swap the logic right before a user's transfer. The call still means what
    it says or nothing at all, so there is nothing to win by ordering them.
    """
    admin, user = deploy_probe(pre), deploy_probe(pre)
    token = deploy_token(pre, {user: 100, VICTIM: 900}, admin=admin)
    new = pre.deploy_contract(runtime(logic, VICTIM=VICTIM))
    calls = [
        Call(admin, token, upgrade(new)),
        Call(user, token, transfer(BOB, 30)),
    ]
    token.logic = new
    run_calls(
        blockchain_test,
        pre,
        calls,
        {
            admin: succeeded(),
            user: outcome,
            token.address: token.account(),
        },
    )


@pytest.mark.parametrize(
    "case",
    [
        "stranger",
        "stranger_who_is_a_holder",
        "with_value",
        "too_short",
        "too_long",
        "no_address",
        "nobody",
        "precompile",
        "intent_contract",
        "delegated_account",
    ],
)
def test_upgrade_halts(
    state_test: StateTestFiller, pre: Alloc, case: str
) -> None:
    """Change nothing, for any call that is not exactly an upgrade."""
    caller = deploy_probe(pre)
    is_admin = not case.startswith("stranger")
    token = deploy_token(
        pre,
        {caller if case == "stranger_who_is_a_holder" else VICTIM: 1000},
        admin=caller if is_admin else ALICE,
    )
    data = upgrade(pre.deploy_contract(runtime("SettleLogic")))
    if case == "too_short":
        data = data[:-1]
    elif case == "too_long":
        data += b"\0"
    elif case == "no_address":
        data = Spec.UPGRADE_MAGIC
    elif case == "nobody":
        data = upgrade(Address(0xDEAD))
    elif case == "precompile":
        data = upgrade(Address(0x04))
    elif case == "intent_contract":
        data = upgrade(token.address)
    elif case == "delegated_account":
        delegate = pre.deploy_contract(runtime("SettleLogic"))
        data = upgrade(pre.fund_eoa(delegation=delegate))
    run_call(
        state_test,
        pre,
        Call(caller, token, data, value=int(case == "with_value")),
        {caller: HALTED, token.address: token.account()},
    )


def test_upgrade_in_a_static_call(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Halt an upgrade by the admin that must not change state."""
    admin = deploy_probe(pre, static=True)
    token = deploy_token(pre, {VICTIM: 1000}, admin=admin)
    new = pre.deploy_contract(runtime("SettleLogic"))
    run_call(
        state_test,
        pre,
        Call(admin, token, upgrade(new)),
        {admin: HALTED, token.address: token.account()},
    )


@pytest.mark.pre_alloc_mutable
def test_logic_cannot_upgrade_itself(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Halt an upgrade by the contract's own logic, even when the contract is
    its own admin: the contract is locked while its logic runs.
    """
    address = Address(0x7070)
    user = deploy_probe(pre)
    new = pre.deploy_contract(Op.STOP)
    message = upgrade(new)
    logic = (
        Op.MSTORE(0, int.from_bytes(message.ljust(32, b"\0"), "big"))
        + Op.SSTORE(
            5,
            Op.ADD(
                1,
                Op.CALL(gas=50_000, address=address, args_size=len(message)),
            ),
        )
        + Op.STOP
    )
    contract = deploy_intent(pre, logic=logic, admin=address)
    pre[address] = contract.account(nonce=1)
    run_call(
        state_test,
        pre,
        Call(user, address, b""),
        {user: succeeded(), address: contract.account(storage={5: 1})},
    )


def test_permanent_contract(state_test: StateTestFiller, pre: Alloc) -> None:
    """Refuse the admin, if the promise says that there are no upgrades."""
    admin = deploy_probe(pre)
    contract = deploy_intent(pre, promise="PermanentPromise", admin=admin)
    new = pre.deploy_contract(runtime("SettleLogic"))
    run_call(
        state_test,
        pre,
        Call(admin, contract, upgrade(new)),
        {admin: refused("permanent"), contract.address: contract.account()},
    )


@pytest.mark.parametrize("accepted", [True, False])
def test_upgrade_on_the_record(
    blockchain_test: BlockchainTestFiller, pre: Alloc, accepted: bool
) -> None:
    """
    Announce new logic with a log, and list the new code in the block access
    list. A refused upgrade leaves a trace in neither.
    """
    admin = deploy_probe(pre)
    contract = deploy_intent(
        pre,
        promise="YesPromise" if accepted else "NoPromise",
        admin=admin,
    )
    old, new = contract.logic, pre.deploy_contract(runtime("SettleLogic"))
    logs = []
    changes = []
    if accepted:
        contract.logic = new
        changes = [BalCodeChange(block_access_index=1, new_code=contract.code)]
        logs = [
            TransactionLog(
                address=contract.address,
                topics=[
                    keccak256(b"LogicChanged(address,address)"),
                    word(old),
                    word(new),
                ],
                data=b"",
            )
        ]
    tx = Call(admin, contract, upgrade(new)).transaction(pre)
    tx.expected_receipt = TransactionReceipt(logs=logs)
    blockchain_test(
        pre=pre,
        blocks=[
            Block(
                txs=[tx],
                expected_block_access_list=BlockAccessListExpectation(
                    account_expectations={
                        contract.address: BalAccountExpectation(
                            code_changes=changes, storage_changes=[]
                        ),
                        contract.promise: BalAccountExpectation.empty(),
                        new: BalAccountExpectation.empty(),
                        # An upgrade runs no logic, so it reads none.
                        old: None,
                    }
                ),
            )
        ],
        post={
            admin: succeeded()
            if accepted
            else failed(promise_broken(word(0))),
            contract.address: contract.account(),
        },
    )


def test_new_logic_is_live_at_once(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Use new logic in the very next call of the same transaction."""
    new = pre.deploy_contract(Op.SSTORE(5, 7) + Op.STOP)
    admin = pre.deploy_contract(
        Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
        + Op.SSTORE(
            0,
            Op.CALL(
                gas=200_000,
                address=Op.CALLDATALOAD(0),
                args_offset=32,
                args_size=28,
            ),
        )
        + Op.SSTORE(1, Op.CALL(gas=200_000, address=Op.CALLDATALOAD(0)))
        + Op.STOP
    )
    contract = deploy_intent(pre, logic=Op.STOP, admin=admin)
    call = Call(admin, contract, upgrade(new))
    contract.logic = new
    contract.storage = {5: 7}
    run_call(
        state_test,
        pre,
        call,
        {
            admin: Account(storage={0: 1, 1: 1}),
            contract.address: contract.account(),
        },
    )


def test_what_an_upgrade_cannot_carry_over(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Keep an allowance that hostile logic tried to plant from surviving until
    good logic is back.
    """
    admin, thief, late = (deploy_probe(pre) for _ in range(3))
    token = deploy_token(
        pre,
        {thief: 100, VICTIM: 900},
        admin=admin,
        logic="Backdoor",
        VICTIM=VICTIM,
    )
    good = pre.deploy_contract(runtime("TokenLogic"))
    calls: Any = [
        Call(thief, token, transfer(BOB, 30)),
        Call(admin, token, upgrade(good)),
        Call(
            late,
            token,
            call_data("allowance(address,address)", VICTIM, thief),
        ),
    ]
    token.logic = good
    assert allowance(VICTIM, thief) not in token.storage
    run_calls(
        blockchain_test,
        pre,
        calls,
        {
            thief: refused("other storage changed"),
            admin: succeeded(),
            late: succeeded(word(0)),
            token.address: token.account(),
        },
    )
