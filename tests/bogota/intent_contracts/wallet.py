"""
A wallet that survives the end of its signature scheme.

It stores two hashes: `NOW` commits to the key in use, `NEXT` to the key
after it, which nobody has seen. Both are

    keccak256(verifier || k || m || key || salt)

where `k` and `m` are the lengths of the key and of the message it signs. A
key is used by showing what is behind its hash, together with a proof frame
in which the verifier accepts a signature of the transaction by that key.

- Either key can approve a transaction.
- Only the next key can move the wallet on. It becomes the key in use, and a
  new hash takes its place.

So whoever breaks the scheme in use can spend, until the owner moves on, but
can never take the wallet over. A hash is all that protects the next key, and
hashes are what quantum computers are bad at. The salt keeps the hash from
being recognized by someone who has seen the key elsewhere. A new scheme
needs no new wallet, only the address of its verifier.

The idea is known as pre-rotation. It is an ordinary wallet, and no part of
the protocol change.
"""

from execution_testing import (
    Address,
    Bytecode,
    Conditional,
    Op,
)

from .helpers import Word, word

NOW, NEXT = 0, 1

_VERIFIER_SIZE = 20
_SALT_SIZE = 32
_SCRATCH = 0x200
"""
Where to hash. The claim is written to the start of memory, and the zero
bytes behind it are part of it: they stand for the transaction's hash.
"""


def opening(verifier: Address, key: bytes, m: int, salt: Word) -> bytes:
    """
    Return what is behind the hash of a key. All fields but the key have a
    fixed size, so no two keys share an opening.
    """
    return bytes(verifier) + bytes([len(key), m]) + bytes(key) + word(salt)


def _opens(size: Bytecode, *slots: int) -> Bytecode:
    """Check that the first `size` bytes of input are behind one of `slots`."""
    found = Bytecode()
    for index, slot in enumerate(slots):
        match = Op.EQ(Op.SLOAD(slot), Op.SHA3(_SCRATCH, size))
        found = match if index == 0 else Op.OR(found, match)
    return Op.CALLDATACOPY(_SCRATCH, 0, size) + found


def _is_proven(size: Bytecode) -> Bytecode:
    """
    Check that a proof frame of this transaction has the key's signature.

    The claim is `k || m || key` followed by `m` zero bytes.
    """
    head_size = Op.SUB(size, _VERIFIER_SIZE + _SALT_SIZE)
    m = Op.BYTE(_VERIFIER_SIZE + 1, Op.CALLDATALOAD(0))
    return Op.CALLDATACOPY(0, _VERIFIER_SIZE, head_size) + Op.HASCLAIM(
        Op.SHR(96, Op.CALLDATALOAD(0)), 0, Op.ADD(head_size, m)
    )


def two_hash_wallet() -> Bytecode:
    """
    Return the code of the wallet, for accounts to delegate to.

    A call by the wallet itself moves it on: its input is the opening of the
    next key followed by the hash after that. Any other call with input
    approves the transaction: its input is the opening of either key. A call
    without input is a payment.
    """
    fail = Op.REVERT(0, 0)
    move_size = Op.SUB(Op.CALLDATASIZE, 32)
    move = Conditional(
        condition=_opens(move_size, NEXT),
        if_true=Conditional(
            condition=_is_proven(move_size),
            if_true=Op.SSTORE(NOW, Op.SLOAD(NEXT))
            + Op.SSTORE(NEXT, Op.CALLDATALOAD(move_size))
            + Op.STOP,
            if_false=fail,
        ),
        if_false=fail,
    )
    approve = Conditional(
        condition=_opens(Op.CALLDATASIZE, NOW, NEXT),
        if_true=Conditional(
            condition=_is_proven(Op.CALLDATASIZE),
            if_true=Op.APPROVE(0, 0, 3),
            if_false=fail,
        ),
        if_false=fail,
    )
    return Conditional(
        condition=Op.ISZERO(Op.CALLDATASIZE),
        if_true=Op.STOP,
        if_false=Conditional(
            condition=Op.EQ(Op.CALLER, Op.ADDRESS),
            if_true=move,
            if_false=approve,
        ),
    )
