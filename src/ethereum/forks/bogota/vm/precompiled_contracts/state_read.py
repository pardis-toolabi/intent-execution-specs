"""
The `STATE_READ` precompiled contract shows a promise the storage it judges.

A promise runs outside the intent contract, so `SLOAD` would read the
promise's own storage, which is empty. This precompile is its only view of
the state, and the view is narrow on purpose: the slots of the one contract
under judgement, before and after the call.
"""

from ethereum_types.bytes import Bytes, Bytes32

from ...state_tracker import get_storage
from ...vm import Evm
from ...vm.exceptions import InvalidIntentUse
from ...vm.gas import GasCosts, charge_gas


def state_read(evm: Evm) -> None:
    """
    Return the old and the new value of the storage slot named by the input.

    Halts for anyone but a promise, and for an input that is not one word.
    The price is that of `SLOAD`, and a slot the logic touched is warm.
    """
    activation = evm.judging
    if activation is None:
        raise InvalidIntentUse("not a promise")
    if len(evm.call_data) != 32:
        raise InvalidIntentUse("not a storage slot")
    slot = Bytes32(evm.call_data)

    # GAS
    key = (activation.contract, slot)
    if key in evm.accessed_storage_keys:
        charge_gas(evm, GasCosts.WARM_ACCESS)
    else:
        charge_gas(evm, GasCosts.COLD_STORAGE_ACCESS)
        evm.accessed_storage_keys.add(key)

    # OPERATION
    old = get_storage(activation.pre_state, activation.contract, slot)
    new = get_storage(evm.tx_env.state, activation.contract, slot)
    evm.output = Bytes(old.to_be_bytes32() + new.to_be_bytes32())
