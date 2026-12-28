"""
Intent contracts keep a promise, whatever code they run.

An ordinary contract commits to its code, bugs included. An intent contract
commits to a **promise**: a pure contract that is shown everything a call
did and answers yes or no. The code that computes the result, called the
**logic**, is never trusted, and an admin may replace it at any time.

Every call takes three steps:

1. [`open_intent`] locks the contract and loads its logic.
1. The logic runs as the contract, while [`record_call`] and [`record_log`]
   write down what it does that others can see.
1. [`judge`] shows the promise the call, every changed storage slot, and the
   recorded effects. Unless the promise accepts, the call is undone.

Creating the contract and installing new logic are judged the same way. A
promise that only accepts moves from one healthy state to another therefore
keeps the contract healthy forever, by induction, and no step of that
argument mentions the logic or the admin.

No signature or proof is checked anywhere in this module. A promise compares
values, and the instructions and precompiles it can reach hold no elliptic
curve, so what it enforces does not end with the hardness of a discrete
logarithm. The one assumption it inherits is that of all contract storage:
that keccak256 does not collide.

[`open_intent`]: ref:ethereum.forks.bogota.vm.intent.open_intent
[`record_call`]: ref:ethereum.forks.bogota.vm.intent.record_call
[`record_log`]: ref:ethereum.forks.bogota.vm.intent.record_log
[`judge`]: ref:ethereum.forks.bogota.vm.intent.judge
"""

from dataclasses import dataclass
from typing import Optional, final

from ethereum_types.bytes import Bytes
from ethereum_types.frozen import slotted_freezable

from ethereum.state import Address

INTENT_MARKER = b"\xef\x49\x00"
"""
First bytes of an intent contract's code. No ordinary code starts with
`0xEF` ([EIP-3541]), so the marker cannot be confused with a program.

[EIP-3541]: https://eips.ethereum.org/EIPS/eip-3541
"""

INTENT_CODE_LENGTH = 63
"""
Length of the marker followed by three addresses.
"""


@final
@slotted_freezable
@dataclass
class IntentCode:
    """
    What the code of an intent contract says.

    The promise and the admin are fixed when the contract is created. Only
    the logic can change, and only the admin can change it. An admin of zero
    makes the logic permanent, since no call comes from the zero address.
    """

    promise: Address
    admin: Address
    logic: Address


def parse_intent_code(code: Bytes) -> Optional[IntentCode]:
    """
    Take the code of an intent contract apart, or return `None` if `code` is
    anything else.
    """
    if len(code) != INTENT_CODE_LENGTH or code[:3] != INTENT_MARKER:
        return None
    return IntentCode(
        promise=Address(code[3:23]),
        admin=Address(code[23:43]),
        logic=Address(code[43:63]),
    )
