"""
Tests for intent contracts under frame transactions, where an account's code
can approve transactions. The admin of an intent contract, or whoever stole
their key, chooses that code. It must not speak for the contract.
"""

from typing import Any, List

import pytest
from execution_testing import (
    EOA,
    Account,
    Alloc,
    Block,
    BlockchainTestFiller,
    Frame,
    FrameFlag,
    Hash,
    LeanSphincsKey,
    Op,
    StateTestFiller,
    Transaction,
    TransactionException,
)

from ..eip7851_code_controlled_delegation.test_keyed_accounts import (
    key_words,
    keyed_account,
    set_key_data,
)
from ..eip8141_frame_transactions.spec import Spec as FrameSpec
from .helpers import (
    BALANCES,
    BOB,
    CAROL,
    VICTIM,
    at,
    deploy_intent,
    deploy_token,
    runtime,
    settle,
    transfer,
    upgrade,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = pytest.mark.valid_from("Bogota")

INVALID = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
KEY = LeanSphincsKey(1)
ETHER = 10**18


def post_quantum_account(pre: Alloc) -> EOA:
    """Return an account whose only key is a leanSPHINCS key."""
    return keyed_account(pre, key_words(FrameSpec.LEANSPHINCS_VERIFIER, KEY))


def signed_by_key(*body: Frame) -> List[Frame]:
    """Return the frames of a transaction that the key approves."""
    return [Frame.proof(KEY), Frame.verify(gas_limit=60_000), *body]


def act(target: Any, data: bytes = b"", **overrides: Any) -> Frame:
    """Return a frame in which the sender calls `target`."""
    limits = {"gas_limit": 400_000, "state_gas_limit": 500_000}
    return Frame.sender(target=target, data=data, **{**limits, **overrides})


@pytest.mark.parametrize("logic", ["TokenLogic", "Thief"])
def test_post_quantum_user(
    state_test: StateTestFiller, pre: Alloc, logic: str
) -> None:
    """
    Use the token with a leanSPHINCS key. The promise knows people by their
    address, so nothing about it changes with the kind of signature.
    """
    sender = post_quantum_account(pre)
    token = deploy_token(
        pre, {sender: 100, VICTIM: 900}, logic=logic, VICTIM=VICTIM
    )
    if logic == "TokenLogic":
        token.storage |= {at(sender, BALANCES): 70, at(BOB, BALANCES): 30}
    state_test(
        pre=pre,
        post={token.address: token.account()},
        tx=Transaction(
            sender=sender,
            frames=signed_by_key(act(token.address, transfer(BOB, 30))),
        ),
    )


def test_post_quantum_admin(state_test: StateTestFiller, pre: Alloc) -> None:
    """Install logic with a leanSPHINCS key, and use it in the next frame."""
    admin = post_quantum_account(pre)
    token = deploy_token(pre, {admin: 100}, admin=admin)
    token.logic = pre.deploy_contract(runtime("SettleLogic"))
    token_after = {at(admin, BALANCES): 90, at(BOB, BALANCES): 10}
    account = token.account(storage=token.storage | token_after)
    state_test(
        pre=pre,
        post={token.address: account},
        tx=Transaction(
            sender=admin,
            frames=signed_by_key(
                act(token.address, upgrade(token.logic)),
                act(token.address, settle((BOB, 10))),
            ),
        ),
    )


@pytest.mark.exception_test
def test_moving_to_a_post_quantum_key(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Replace a holder's ECDSA key by a leanSPHINCS key. The tokens stay where
    they are, the new key moves them, and the old one no longer can.
    """
    holder = pre.fund_eoa()
    token = deploy_token(pre, {holder: 100})
    set_key = Transaction(
        sender=holder,
        frames=[
            Frame.proof(holder),
            Frame.proof(KEY),
            Frame.verify(gas_limit=60_000),
            act(None, set_key_data(FrameSpec.LEANSPHINCS_VERIFIER, KEY)),
        ],
    )
    new_key = Transaction(
        sender=holder,
        frames=signed_by_key(act(token.address, transfer(BOB, 30))),
    )
    old_key = Transaction(
        sender=holder,
        frames=[
            Frame.proof(holder),
            Frame.verify(gas_limit=60_000),
            act(token.address, transfer(CAROL, 70)),
        ],
        error=INVALID,
    )
    token.storage |= {at(holder, BALANCES): 70, at(BOB, BALANCES): 30}
    blockchain_test(
        pre=pre,
        blocks=[
            Block(txs=[set_key]),
            Block(txs=[new_key]),
            Block(txs=[old_key], exception=INVALID),
        ],
        post={token.address: token.account()},
    )


@pytest.mark.parametrize("works", [True, False])
def test_upgrade_with_a_trial_run(
    state_test: StateTestFiller, pre: Alloc, works: bool
) -> None:
    """
    Install logic and try it out in one atomic batch. If the trial fails, the
    upgrade never happened. This is how an honest admin avoids mistakes.
    """
    admin = post_quantum_account(pre)
    token = deploy_token(pre, {admin: 100}, admin=admin)
    new = pre.deploy_contract(runtime("SettleLogic" if works else "Broken"))
    if works:
        token.logic = new
        token.storage |= {at(admin, BALANCES): 99, at(BOB, BALANCES): 1}
    state_test(
        pre=pre,
        post={token.address: token.account()},
        tx=Transaction(
            sender=admin,
            frames=signed_by_key(
                *Frame.batch(
                    act(token.address, upgrade(new)),
                    act(token.address, transfer(BOB, 1)),
                )
            ),
        ),
    )


def test_accepted_call_in_a_failed_batch(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """Undo a call the promise accepted, when its batch fails later on."""
    sender = post_quantum_account(pre)
    token = deploy_token(pre, {sender: 100})
    failing = pre.deploy_contract(Op.REVERT(0, 0))
    state_test(
        pre=pre,
        post={token.address: token.account()},
        tx=Transaction(
            sender=sender,
            frames=signed_by_key(
                *Frame.batch(
                    act(token.address, transfer(BOB, 30)), act(failing)
                )
            ),
        ),
    )


def test_unsigned_frame_cannot_upgrade(
    state_test: StateTestFiller, pre: Alloc
) -> None:
    """
    Halt an upgrade from a frame whose caller is the entry point, which is
    nobody in particular. Birth refuses it as an admin.
    """
    sender = post_quantum_account(pre)
    token = deploy_token(pre, {VICTIM: 100})
    new = pre.deploy_contract(runtime("Thief", VICTIM=VICTIM))
    state_test(
        pre=pre,
        post={token.address: token.account()},
        tx=Transaction(
            sender=sender,
            frames=signed_by_key(
                Frame.default(
                    target=token.address,
                    data=upgrade(new),
                    gas_limit=400_000,
                    state_gas_limit=500_000,
                )
            ),
        ),
    )


# --- three holes that frame transactions would open --------------------------


@pytest.mark.exception_test
@pytest.mark.parametrize("scope", [2, 3])
def test_logic_cannot_send_as_the_contract(
    blockchain_test: BlockchainTestFiller, pre: Alloc, scope: int
) -> None:
    """
    Refuse a transaction from the contract itself, approved by its logic. It
    would take everything the contract holds elsewhere.
    """
    contract = deploy_intent(pre, logic=Op.APPROVE(0, 0, scope), balance=ETHER)
    elsewhere = pre.deploy_contract(
        runtime("TokenLogic"),
        storage={at(contract.address, BALANCES): 500},
    )
    tx = Transaction(
        sender=EOA(address=contract.address, nonce=1),
        frames=[
            Frame.verify(gas_limit=100_000, flags=FrameFlag(scope)),
            act(elsewhere, transfer(BOB, 500)),
        ],
        error=INVALID,
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx], exception=INVALID)],
        post={
            contract.address: contract.account(),
            elsewhere: Account(storage={at(contract.address, BALANCES): 500}),
        },
    )


@pytest.mark.exception_test
def test_logic_cannot_make_the_contract_pay(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """Refuse a stranger's transaction that names the contract as payer."""
    contract = deploy_intent(pre, logic=Op.APPROVE(0, 0, 1), balance=ETHER)
    tx = Transaction(
        sender=post_quantum_account(pre),
        frames=[
            Frame.proof(KEY),
            Frame.verify(gas_limit=60_000, flags=FrameFlag.APPROVE_EXECUTION),
            Frame.default(
                target=contract.address,
                gas_limit=100_000,
                flags=FrameFlag.APPROVE_PAYMENT,
            ),
        ],
        error=INVALID,
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx], exception=INVALID)],
        post={contract.address: contract.account()},
    )


@pytest.mark.exception_test
def test_intent_contract_is_not_a_verifier(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Refuse a proof frame whose verifier is an intent contract, or an upgrade
    could make every forged signature valid.
    """
    verifier = deploy_intent(pre, logic=Op.STOP)
    target = pre.deploy_contract(Op.SSTORE(1, 1) + Op.STOP)
    tx = Transaction(
        sender=post_quantum_account(pre),
        frames=[
            Frame.proof(KEY),
            Frame.proof(
                key=Hash(7),
                proof=b"",
                target=verifier.address,
                gas_limit=100_000,
            ),
            Frame.verify(gas_limit=60_000),
            act(target),
        ],
        error=INVALID,
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx], exception=INVALID)],
        post={target: Account(storage={})},
    )
