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
from typing import List, Optional, Tuple, Union, final

from ethereum_types.bytes import Bytes, Bytes32
from ethereum_types.frozen import slotted_freezable
from ethereum_types.numeric import U256, Uint, ulen

from ethereum.crypto.hash import keccak256
from ethereum.state import Address
from ethereum.utils.numeric import ceil32

from ..blocks import Log
from ..fork_types import ExecutionGas, StateGas
from ..state_tracker import (
    TransactionState,
    get_account,
    get_code,
    get_storage,
)
from . import Evm, incorporate_child
from .exceptions import InvalidIntentUse, Revert
from .gas import GasCosts, GasMeter, StateGasReservoir, charge_gas
from .precompiled_contracts import (
    IDENTITY_ADDRESS,
    SHA256_ADDRESS,
    STATE_READ_ADDRESS,
)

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

JUDGE_PRECOMPILES = frozenset(
    {SHA256_ADDRESS, IDENTITY_ADDRESS, STATE_READ_ADDRESS}
)
"""
The only accounts a promise can call: one hash function, memory copying,
and the state it judges. Signature recovery, curves, and pairings are out of
reach, so no promise can come to rest on an assumption that a quantum
computer breaks, not even by accident.
"""

MAX_DIFFS = 256
"""
Most storage slots one call may change.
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

CHECK_SELECTOR = keccak256(
    b"check("
    b"(address,address,address,uint256,uint256,uint256,uint256,uint256,"
    b"uint8,bool,bytes),"
    b"(bytes32,bytes32,bytes32)[],"
    b"(uint8,address,uint256,bool,bytes,bytes,bytes32[])[],"
    b"bytes)"
)[:4]
"""
Selector of the promise's only function. It is also the only answer that
means yes, so that a contract that returns something by accident, or nothing
at all, refuses.
"""

PROMISE_BROKEN_SELECTOR = keccak256(b"PromiseBroken(bytes)")[:4]
"""
Selector of the error a refused call reverts with. It wraps the reason the
promise gave.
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


def charge_account_access(evm: Evm, address: Address) -> None:
    """
    Charge for reading the account at `address`, warm or cold.
    """
    if address in evm.accessed_addresses:
        charge_gas(evm, GasCosts.WARM_ACCESS)
    else:
        charge_gas(evm, GasCosts.COLD_ACCOUNT_ACCESS)
        evm.accessed_addresses.add(address)


def load_code(evm: Evm, address: Address) -> Bytes:
    """
    Charge for and return the code of the account at `address`.
    """
    charge_account_access(evm, address)
    tx_state = evm.tx_env.state
    return get_code(tx_state, get_account(tx_state, address).code_hash)


def is_active(evm: Evm, address: Address) -> bool:
    """
    Check whether the intent contract at `address` is in the middle of a
    call further up the call stack.
    """
    ancestor = evm.parent_evm
    while ancestor is not None:
        activation = ancestor.intent
        if activation is not None and activation.contract == address:
            return True
        ancestor = ancestor.parent_evm
    return False


def open_intent(evm: Evm, pre_state: TransactionState) -> Optional[Activation]:
    """
    Prepare a call that enters an intent contract, and return `None` for any
    other call.

    Two uses halt. A contract entered through `DELEGATECALL`, `CALLCODE`, or
    a delegation would work on another account's storage. And a contract that
    is already active would show its unfinished state.
    """
    from .runtime import get_valid_jump_destinations

    if evm.code_address is None:
        return None
    code = parse_intent_code(evm.code)
    if code is None:
        return None

    if evm.code_address != evm.current_target:
        raise InvalidIntentUse("not a library")
    if is_active(evm, evm.current_target):
        raise InvalidIntentUse("already active")

    evm.code = load_code(evm, code.logic)
    evm.valid_jump_destinations = get_valid_jump_destinations(evm.code)
    evm.intent = Activation(
        contract=evm.current_target,
        code=code,
        mode=MODE_CALL,
        caller=evm.caller,
        value=evm.value,
        data=evm.call_data,
        pre_state=pre_state,
    )
    return evm.intent


def storage_diffs(
    evm: Evm, activation: Activation
) -> List[Tuple[Bytes32, U256, U256]]:
    """
    Return the slot, old value, and new value of everything that changed in
    the contract's storage, in slot order. A slot that was written and then
    put back has not changed.
    """
    contract = activation.contract
    writes = evm.tx_env.state.storage_writes.get(contract, {})
    diffs = []
    for slot in sorted(writes):
        old = get_storage(activation.pre_state, contract, slot)
        if writes[slot] != old:
            diffs.append((slot, old, writes[slot]))
    if len(diffs) > MAX_DIFFS:
        raise InvalidIntentUse("too many storage changes")
    return diffs


def encode_check(evm: Evm, activation: Activation) -> Bytes:
    """
    Encode what the promise is shown, as a call to
    `check(Context, Diff[], Effect[], bytes)`.
    """
    contract = activation.contract
    old_balance = get_account(activation.pre_state, contract).balance
    new_balance = get_account(evm.tx_env.state, contract).balance

    context = _tuple(
        _word(contract),
        _word(activation.code.admin),
        _word(activation.caller),
        _word(activation.value),
        _word(old_balance),
        _word(new_balance),
        _word(evm.block_env.time),
        _word(evm.block_env.number),
        _word(activation.mode),
        _word(evm.is_static),
        _bytes(activation.data),
    )
    diffs = [
        _tuple(_word(slot), _word(old), _word(new))
        for slot, old, new in storage_diffs(evm, activation)
    ]
    effects = [
        _Tail(
            _tuple(
                _word(effect.kind),
                _word(effect.to),
                _word(effect.value),
                _word(effect.success),
                _bytes(effect.data),
                _bytes(effect.output),
                _array([_word(topic) for topic in effect.topics]),
            )
        )
        for effect in activation.effects
    ]
    # Initcode returns the contract's code, which is not an answer to anyone.
    output = b"" if activation.mode == MODE_BIRTH else evm.output

    return Bytes(
        CHECK_SELECTOR
        + _tuple(
            _Tail(context), _array(diffs), _array(effects), _bytes(output)
        )
    )


def judge(evm: Evm, activation: Activation) -> None:
    """
    Ask the promise about what just happened, and revert unless it accepts.

    The promise runs as a static call that receives all remaining gas, in the
    same pure context as the verifier of a proof frame, plus access to the
    storage it judges. Running out of gas is not an answer, so it refuses.
    """
    from .interpreter import process_call
    from .runtime import get_valid_jump_destinations

    promise = activation.code.promise
    call_data = encode_check(evm, activation)
    words = ceil32(ulen(call_data)) // Uint(32)
    charge_gas(evm, ExecutionGas(GasCosts.OPCODE_COPY_PER_WORD * words))
    code = load_code(evm, promise)

    # A static call creates no state, so it needs no state gas. The meter
    # only has to be of the same kind as its parent's.
    reservoir = None
    if evm.gas_meter.reservoir is not None:
        reservoir = StateGasReservoir(
            state_gas_left=StateGas(Uint(0)),
            state_gas_baseline=StateGas(Uint(0)),
        )
    judge_evm = Evm(
        # Context
        block_env=evm.block_env,
        tx_env=evm.tx_env,
        parent_evm=evm,
        depth=evm.depth + Uint(1),
        # Call Parameters
        caller=activation.contract,
        current_target=promise,
        value=U256(0),
        call_data=call_data,
        should_transfer_value=False,
        is_static=True,
        disable_precompiles=False,
        # Code
        code_address=promise,
        code=code,
        valid_jump_destinations=get_valid_jump_destinations(code),
        # Machine State
        gas_meter=GasMeter(
            gas_left=evm.gas_meter.gas_left, reservoir=reservoir
        ),
        pc=Uint(0),
        stack=[],
        memory=bytearray(),
        return_data=b"",
        # Accrued Effects
        logs=(),
        accessed_addresses=evm.accessed_addresses.copy(),
        accessed_storage_keys=evm.accessed_storage_keys.copy(),
        # Outcome
        running=True,
        output=b"",
        error=None,
        # Intent Contracts
        judging=activation,
    )
    evm.gas_meter.gas_left = ExecutionGas(Uint(0))
    process_call(judge_evm)
    incorporate_child(evm, judge_evm)

    accepted = CHECK_SELECTOR + bytes(28)
    if judge_evm.error is not None or judge_evm.output != accepted:
        evm.output = Bytes(
            PROMISE_BROKEN_SELECTOR + _tuple(_bytes(judge_evm.output))
        )
        raise Revert


@final
@slotted_freezable
@dataclass
class _Tail:
    """
    An ABI encoding of dynamic size. Its place in the head of the enclosing
    tuple or array is taken by an offset.
    """

    encoding: bytes


def _word(value: Union[int, Uint, U256, bytes]) -> bytes:
    """
    Encode a number, flag, address, or hash as one left-padded word.
    """
    if isinstance(value, bytes):
        return value.rjust(32, b"\0")
    return int(value).to_bytes(32, "big")


def _tuple(*members: Union[bytes, _Tail]) -> bytes:
    """
    Encode a tuple as a head, which holds the members of fixed size, and a
    tail, which holds the others.
    """
    head_size = sum(
        32 if isinstance(member, _Tail) else len(member) for member in members
    )
    head, tail = b"", b""
    for member in members:
        if isinstance(member, _Tail):
            head += _word(head_size + len(tail))
            tail += member.encoding
        else:
            head += member
    return head + tail


def _array(items: Union[List[bytes], List[_Tail]]) -> _Tail:
    """
    Encode an array as its length and the tuple of its items.
    """
    return _Tail(_word(len(items)) + _tuple(*items))


def _bytes(data: bytes) -> _Tail:
    """
    Encode a byte string as its length and its data, padded to whole words.
    """
    return _Tail(_word(len(data)) + data + bytes(-len(data) % 32))
