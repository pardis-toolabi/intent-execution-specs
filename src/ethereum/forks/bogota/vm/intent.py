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

from dataclasses import dataclass, field
from typing import List, Optional, Tuple, final

from ethereum_types.bytes import Bytes, Bytes32
from ethereum_types.frozen import slotted_freezable
from ethereum_types.numeric import U256

from ethereum.state import Address

from ..blocks import Log
from ..state_tracker import TransactionState
from . import Evm
from .exceptions import InvalidIntentUse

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

MAX_EFFECTS = 64
"""
Most effects one call may have.
"""

MAX_RECORDED_BYTES = 32768
"""
Most call data, return data, and log data one call may have recorded.
"""

EFFECT_CALL = 1
EFFECT_STATICCALL = 2
EFFECT_LOG = 3

MODE_CALL = 0
MODE_BIRTH = 1
MODE_UPGRADE = 2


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


@final
@slotted_freezable
@dataclass
class Effect:
    """
    Something the logic did that others can see, or a fact it looked up.

    A static call changes nothing, yet it is recorded: it lets a promise rely
    on an outside fact, such as a token balance. The logic asks the question,
    and the protocol vouches for the answer.
    """

    kind: int
    to: Address
    value: U256
    success: bool
    data: Bytes
    output: Bytes
    topics: Tuple[Bytes32, ...]


@final
@dataclass
class Activation:
    """
    One use of an intent contract, from entry to the promise's verdict.
    """

    contract: Address
    code: IntentCode
    mode: int
    caller: Address
    value: U256
    data: Bytes

    pre_state: TransactionState
    """
    The state before the call, and before the value it carries moved. Every
    old value the promise sees comes from here.
    """

    effects: List[Effect] = field(default_factory=list)

    recorded_bytes: int = 0
    """
    Total data recorded so far. Effects undone with a failed
    `DELEGATECALL` still count, because recording them was work.
    """

    def record(self, effect: Effect) -> None:
        """
        Append an effect, halting the logic once it exceeds a limit.
        """
        self.effects.append(effect)
        self.recorded_bytes += len(effect.data) + len(effect.output)
        if (
            len(self.effects) > MAX_EFFECTS
            or self.recorded_bytes > MAX_RECORDED_BYTES
        ):
            raise InvalidIntentUse("too many effects")


def record_log(activation: Activation, log: Log) -> None:
    """
    Record a log the contract emitted.
    """
    activation.record(
        Effect(
            kind=EFFECT_LOG,
            to=log.address,
            value=U256(0),
            success=True,
            data=log.data,
            output=Bytes(b""),
            topics=tuple(Bytes32(topic) for topic in log.topics),
        )
    )


def record_call(
    activation: Activation,
    child_evm: Evm,
    is_staticcall: bool,
    is_precompile: bool,
    effects_before: int,
) -> None:
    """
    Record a call the logic made, once it has returned.

    A `DELEGATECALL` is not an effect of its own: the code it reaches runs
    as the contract and records its own effects, which are dropped here if
    it failed. A precompile that receives no value only computes, so it is
    left out as well.
    """
    if child_evm.intent is activation:
        if child_evm.error is not None:
            del activation.effects[effects_before:]
        return
    if is_precompile and child_evm.value == U256(0):
        return
    activation.record(
        Effect(
            kind=EFFECT_STATICCALL if is_staticcall else EFFECT_CALL,
            to=child_evm.current_target,
            value=child_evm.value,
            success=child_evm.error is None,
            data=child_evm.call_data,
            output=child_evm.output,
            topics=(),
        )
    )
