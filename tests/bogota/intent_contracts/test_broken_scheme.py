"""
Tests for the day a signature scheme breaks: what a thief can do to a user's
wallet, and to a contract whose admin uses one.

The broken scheme is a verifier that accepts everything.
"""

from dataclasses import dataclass
from typing import Dict, List

import pytest
from execution_testing import (
    EOA,
    Account,
    Address,
    Alloc,
    Block,
    BlockchainTestFiller,
    DelegationDesignation,
    Frame,
    Hash,
    LeanSphincsKey,
    Op,
    Storage,
    Transaction,
    TransactionException,
    keccak256,
)

from ..eip8141_frame_transactions.spec import Spec as FrameSpec
from .helpers import (
    BALANCES,
    BOB,
    TRUE,
    VICTIM,
    Call,
    at,
    deploy_probe,
    deploy_token,
    refused,
    runtime,
    succeeded,
    transfer,
    upgrade,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION
from .wallet import NEXT, NOW, opening, two_hash_wallet

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = pytest.mark.valid_from("Bogota")

INVALID = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
KEY = LeanSphincsKey(1)
"""The next key. It is hash-based, like the commitment that hides it."""

LATER = Hash(keccak256(b"the key after that"))


@dataclass
class Wallet:
    """A wallet whose key in use belongs to the broken scheme."""

    account: EOA
    broken_verifier: Address
    now: bytes
    next: bytes

    @classmethod
    def deploy(cls, pre: Alloc) -> "Wallet":
        """Put the wallet in the pre-state."""
        verifier = pre.deploy_contract(Op.STOP)
        now = opening(verifier, Hash(5), 32, 11)
        after = opening(FrameSpec.LEANSPHINCS_VERIFIER, bytes(KEY), 40, 22)
        account = pre.fund_eoa(
            delegation=pre.deploy_contract(two_hash_wallet()),
            delegation_designation=DelegationDesignation.ECDSA_DISABLED,
            storage=Storage(
                {NOW: keccak256(now), NEXT: keccak256(after)}  # type: ignore[dict-item]
            ),
        )
        return cls(account, verifier, now, after)

    @property
    def at_rest(self) -> Dict[int, Hash]:
        """Return the storage before the wallet moves on."""
        return {NOW: keccak256(self.now), NEXT: keccak256(self.next)}

    @property
    def moved(self) -> Dict[int, Hash]:
        """Return the storage once it has."""
        return {NOW: keccak256(self.next), NEXT: LATER}

    def forged(self, *body: Frame) -> List[Frame]:
        """Return the frames of a thief who can forge the key in use."""
        return [
            Frame.proof(
                key=Hash(5),
                proof=b"",
                target=self.broken_verifier,
                gas_limit=20_000,
            ),
            Frame.verify(data=self.now, gas_limit=70_000),
            *body,
        ]

    def owned(self, *body: Frame) -> List[Frame]:
        """Return the frames of the owner, who holds the next key."""
        return [
            Frame.proof(KEY),
            Frame.verify(data=self.next, gas_limit=70_000),
            *body,
        ]

    def move(self, later: Hash = LATER) -> Frame:
        """Return the frame that moves the wallet on."""
        return act(None, self.next + later)


def act(target: Address | None, data: bytes = b"") -> Frame:
    """Return a frame in which the wallet calls `target`, or itself."""
    return Frame.sender(
        target=target, data=data, gas_limit=400_000, state_gas_limit=500_000
    )


def test_thief_can_spend(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Show the limit of the wallet: until the owner moves on, whoever breaks
    the scheme in use can act for them.
    """
    wallet = Wallet.deploy(pre)
    target = pre.deploy_contract(Op.SSTORE(1, 1) + Op.STOP)
    tx = Transaction(sender=wallet.account, frames=wallet.forged(act(target)))
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx])],
        post={target: Account(storage={1: 1})},
    )


def test_thief_cannot_take_over(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Refuse to move on without the next key's signature, even for a thief who
    knows that key and its salt.
    """
    wallet = Wallet.deploy(pre)
    tx = Transaction(
        sender=wallet.account, frames=wallet.forged(wallet.move())
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx])],
        post={wallet.account: Account(storage=wallet.at_rest)},
    )


@pytest.mark.exception_test
def test_owner_moves_on(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """Move on with the next key, after which the broken one is worthless."""
    wallet = Wallet.deploy(pre)
    target = pre.deploy_contract(Op.SSTORE(1, 1) + Op.STOP)
    move = Transaction(
        sender=wallet.account, frames=wallet.owned(wallet.move())
    )
    late = Transaction(
        sender=wallet.account,
        frames=wallet.forged(act(target)),
        error=INVALID,
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[move]), Block(txs=[late], exception=INVALID)],
        post={
            wallet.account: Account(storage=wallet.moved),
            target: Account(storage={}),
        },
    )


@pytest.mark.parametrize(
    "swapped",
    [False, pytest.param(True, marks=pytest.mark.exception_test)],
)
def test_move_cannot_be_changed_in_flight(
    blockchain_test: BlockchainTestFiller, pre: Alloc, swapped: bool
) -> None:
    """
    Refuse a move whose new hash was swapped after it was signed. The
    signature covers the data of every frame.
    """
    wallet = Wallet.deploy(pre)
    signed = Transaction(
        sender=wallet.account, frames=wallet.owned(wallet.move())
    ).with_signature_and_sender()
    assert signed.frames is not None
    # Without a signer, so that the framework does not sign it again.
    proof = signed.frames[0].model_copy(update={"signed_by": None})
    later = Hash(keccak256(b"a key of the thief")) if swapped else LATER
    error = INVALID if swapped else None
    sent = Transaction(
        sender=wallet.account,
        nonce=signed.nonce,
        frames=[proof, *wallet.owned(wallet.move(later))[1:]],
        error=error,
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[sent], exception=error)],
        post={
            wallet.account: Account(
                storage=wallet.at_rest if swapped else wallet.moved
            )
        },
    )


def test_payment_to_the_wallet(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """Accept ether from anyone."""
    wallet = Wallet.deploy(pre)
    user = deploy_probe(pre)
    tx = Call(user, Address(wallet.account), b"", value=5).transaction(pre)
    blockchain_test(
        pre=pre, blocks=[Block(txs=[tx])], post={user: succeeded()}
    )


@pytest.mark.exception_test
def test_hacked_admin(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """
    Follow a token through the worst day of its admin.

    The scheme of the admin's key breaks. A thief installs logic that robs a
    holder and calls it, and the promise refuses. The admin moves on to the
    next key and installs good logic in the same transaction. The thief is
    locked out, and the holder has every token and can move them.
    """
    wallet = Wallet.deploy(pre)
    thief, holder = deploy_probe(pre), deploy_probe(pre)
    token = deploy_token(
        pre, {thief: 100, holder: 900}, admin=Address(wallet.account)
    )
    good = token.logic
    evil = pre.deploy_contract(runtime("Thief", VICTIM=holder))

    hack = Transaction(
        sender=wallet.account,
        frames=wallet.forged(act(token.address, upgrade(evil))),
    )
    theft = Call(thief, token, transfer(BOB, 30)).transaction(pre)
    rescue = Transaction(
        sender=wallet.account,
        frames=wallet.owned(wallet.move(), act(token.address, upgrade(good))),
    )
    late = Transaction(
        sender=wallet.account,
        frames=wallet.forged(act(token.address, upgrade(evil))),
        error=INVALID,
    )
    life_goes_on = Call(holder, token, transfer(VICTIM, 900)).transaction(pre)

    token.storage |= {at(holder, BALANCES): 0, at(VICTIM, BALANCES): 900}
    blockchain_test(
        pre=pre,
        blocks=[
            Block(txs=[hack]),
            Block(txs=[theft]),
            Block(txs=[rescue]),
            Block(txs=[late], exception=INVALID),
            Block(txs=[life_goes_on]),
        ],
        post={
            thief: refused("slot"),
            holder: succeeded(TRUE),
            token.address: token.account(),
            wallet.account: Account(storage=wallet.moved),
        },
    )
