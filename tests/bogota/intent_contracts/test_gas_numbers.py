"""
What a promise costs, in gas.

Every operation runs in four versions that lead to the same storage:

- `ordinary`: the logic is the contract, and nobody can change it.
- `proxy`: the usual way to change code today. The contract looks up where
  its logic is and borrows it. Nothing limits what new logic may do.
- `protocol`: an intent contract whose promise says yes to everything, which
  shows what the protocol's part costs.
- `intent`: an intent contract with its real promise.

The costs are exact, so a change to any of them fails a test. The first two
versions cost the same on the unchanged specification.
"""

from typing import Dict, Tuple

import pytest
from execution_testing import (
    Account,
    Address,
    Alloc,
    Block,
    BlockchainTestFiller,
    Bytecode,
    Conditional,
    Op,
    Transaction,
    TransactionReceipt,
    compute_create_address,
    keccak256,
)

from .helpers import (
    ALICE,
    BALANCES,
    BOB,
    CAROL,
    ETHER,
    ETHER_TOTAL,
    SUPPLY_SLOT,
    TOKENS,
    TOKENS_TOTAL,
    VICTIM,
    IntentContract,
    allowance,
    at,
    call_data,
    deploy_token,
    hashed,
    intent_code,
    runtime,
    settle,
    store,
    transfer,
    upgrade,
)
from .spec import REFERENCE_SPEC_GIT_PATH, REFERENCE_SPEC_VERSION
from .test_birth import returning
from .test_frame_transactions import (
    act,
    post_quantum_account,
    signed_by_key,
)
from .test_vault import buy, deploy_vault

__all__ = ("REFERENCE_SPEC_GIT_PATH", "REFERENCE_SPEC_VERSION")

pytestmark = [
    pytest.mark.valid_from("Bogota"),
    pytest.mark.pre_alloc_mutable,
]

VERSIONS = ("ordinary", "proxy", "protocol", "intent")

COSTS: Dict[str, Tuple[int, int, int, int]] = {
    "transfer": (42225, 47410, 48968, 55626),
    "transferFrom": (54994, 60185, 61749, 70798),
    "approve": (29661, 34846, 36395, 41858),
    "settle": (57706, 62912, 64512, 76014),
    "balanceOf": (17736, 22915, 24413, 27829),
    "deposit": (45852, 51022, 52541, 56852),
    "withdraw": (49093, 54269, 55818, 61712),
    "buy": (111838, 117020, 118677, 131264),
}
"""Gas of a transaction with an ECDSA signature, for each of `VERSIONS`."""

POST_QUANTUM_COST = 351968
"""
Gas of a `transfer` with a leanSPHINCS signature, in every version. The least
that a transaction of this size has to pay is more than all of its work.
"""

SETUP_COSTS = {
    "ordinary_token": 2058602,
    "intent_token": 541097,
    "logic": 1835342,
    "promise": 7097819,
}
"""
Gas of creating a token with one holder, and the two contracts that an intent
contract needs. Those exist once, for any number of tokens.
"""

UPGRADE_COST = 33754
"""Gas of a transaction that installs new logic."""

PROXY_SLOT = hashed(b"eip1967.proxy.implementation") - 1
PROXY = (
    Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
    + Op.DELEGATECALL(
        gas=Op.GAS, address=Op.SLOAD(PROXY_SLOT), args_size=Op.CALLDATASIZE
    )
    + Op.RETURNDATACOPY(0, 0, Op.RETURNDATASIZE)
    + Conditional(
        condition=Op.ISZERO,
        if_true=Op.REVERT(0, Op.RETURNDATASIZE),
        if_false=Op.RETURN(0, Op.RETURNDATASIZE),
    )
)
"""The smallest proxy that uses the standard storage slot."""


def turn_into(pre: Alloc, contract: IntentContract, version: str) -> None:
    """Replace an intent contract by another version of itself."""
    if version == "protocol":
        pre[contract.promise] = Account(nonce=1, code=runtime("YesPromise"))
    if version in ("protocol", "intent"):
        return
    code: object = PROXY
    if version == "proxy":
        contract.storage[PROXY_SLOT] = int.from_bytes(contract.logic, "big")
    else:
        logic = pre[contract.logic]
        assert logic is not None
        code = logic.code
    pre[contract.address] = Account(
        nonce=1,
        code=code,
        storage=dict(contract.storage),
        balance=contract.balance,
    )


def prepare(
    pre: Alloc, operation: str, user: Address
) -> Tuple[IntentContract, bytes, int, Dict[int, int]]:
    """
    Return a contract, the call to make, its value, and the slots it changes.

    No slot is zero before or after, so nobody pays for new state or gets a
    refund, and what is left is the cost of the work.
    """
    if operation in ("deposit", "withdraw", "buy"):
        vault = deploy_vault(pre, user, "DirectRoute")
        if operation == "buy":
            changes = {at(user, ETHER): 20, ETHER_TOTAL: 80}
            changes |= {at(user, TOKENS): 400, TOKENS_TOTAL: 1100}
            return vault, buy(20, 200), 0, changes
        if operation == "deposit":
            changes = {at(user, ETHER): 45, ETHER_TOTAL: 105}
            return vault, call_data("deposit()"), 5, changes
        changes = {at(user, ETHER): 10, ETHER_TOTAL: 70}
        return vault, call_data("withdraw(uint256)", 30), 0, changes

    token = deploy_token(
        pre,
        {user: 100, VICTIM: 900, BOB: 1, CAROL: 1},
        allowances={(VICTIM, user): 50, (user, BOB): 5},
        logic="SettleLogic" if operation == "settle" else "TokenLogic",
    )
    data, changes = {
        "transfer": (
            transfer(BOB, 30),
            {at(user, BALANCES): 70, at(BOB, BALANCES): 31},
        ),
        "transferFrom": (
            call_data(
                "transferFrom(address,address,uint256)", VICTIM, BOB, 30
            ),
            {
                allowance(VICTIM, user): 20,
                at(VICTIM, BALANCES): 870,
                at(BOB, BALANCES): 31,
            },
        ),
        "approve": (
            call_data("approve(address,uint256)", BOB, 7),
            {allowance(user, BOB): 7},
        ),
        "settle": (
            settle((BOB, 10), (CAROL, 20)),
            {
                at(user, BALANCES): 70,
                at(BOB, BALANCES): 11,
                at(CAROL, BALANCES): 21,
            },
        ),
        "balanceOf": (call_data("balanceOf(address)", VICTIM), {}),
    }[operation]
    return token, data, 0, changes


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("operation", list(COSTS))
def test_cost_of_a_call(
    blockchain_test: BlockchainTestFiller,
    pre: Alloc,
    operation: str,
    version: str,
) -> None:
    """Do the same work in every version, and compare the bill."""
    sender = pre.fund_eoa()
    contract, data, value, changes = prepare(pre, operation, sender)
    turn_into(pre, contract, version)
    gas = COSTS[operation][VERSIONS.index(version)]
    tx = Transaction(
        sender=sender,
        to=contract.address,
        data=data,
        value=value,
        gas_limit=1_000_000,
        expected_receipt=TransactionReceipt(cumulative_gas_used=gas),
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx])],
        post={contract.address: Account(storage=contract.storage | changes)},
    )


@pytest.mark.parametrize("version", VERSIONS)
def test_cost_with_a_post_quantum_signature(
    blockchain_test: BlockchainTestFiller, pre: Alloc, version: str
) -> None:
    """Send a transfer with a leanSPHINCS key, whose proof is 6.8 KB long."""
    sender = post_quantum_account(pre)
    contract, data, _, changes = prepare(pre, "transfer", sender)
    turn_into(pre, contract, version)
    tx = Transaction(
        sender=sender,
        frames=signed_by_key(act(contract.address, data, state_gas_limit=0)),
        expected_receipt=TransactionReceipt(
            cumulative_gas_used=POST_QUANTUM_COST
        ),
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx])],
        post={contract.address: Account(storage=contract.storage | changes)},
    )


@pytest.mark.parametrize("what", list(SETUP_COSTS))
def test_cost_of_setup(
    blockchain_test: BlockchainTestFiller, pre: Alloc, what: str
) -> None:
    """Create a token, or one of the contracts that an intent token needs."""
    sender = pre.fund_eoa()
    storage = {SUPPLY_SLOT: 1000, at(BOB, BALANCES): 1000}
    event = keccak256(b"Transfer(address,address,uint256)")
    birth = store(storage) + Op.MSTORE(0, 1000)
    birth += Op.LOG3(0, 32, event, 0, BOB)
    if what == "ordinary_token":
        code = runtime("TokenLogic")
    elif what == "intent_token":
        code = intent_code(
            pre.deploy_contract(runtime("TokenPromise")),
            ALICE,
            pre.deploy_contract(runtime("TokenLogic")),
        )
    else:
        code = runtime("TokenLogic" if what == "logic" else "TokenPromise")
        birth, storage = Bytecode(), {}
    tx = Transaction(
        sender=sender,
        to=None,
        data=returning(code, before=birth),
        gas_limit=15_000_000,
        expected_receipt=TransactionReceipt(
            cumulative_gas_used=SETUP_COSTS[what]
        ),
    )
    created = compute_create_address(address=sender, nonce=0)
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx])],
        post={created: Account(code=code, storage=storage)},
    )


def test_cost_of_an_upgrade(
    blockchain_test: BlockchainTestFiller, pre: Alloc
) -> None:
    """Install new logic."""
    admin = pre.fund_eoa()
    token = deploy_token(pre, {VICTIM: 1000}, admin=admin)
    token.logic = pre.deploy_contract(runtime("SettleLogic"))
    tx = Transaction(
        sender=admin,
        to=token.address,
        data=upgrade(token.logic),
        gas_limit=1_000_000,
        expected_receipt=TransactionReceipt(cumulative_gas_used=UPGRADE_COST),
    )
    blockchain_test(
        pre=pre,
        blocks=[Block(txs=[tx])],
        post={token.address: token.account()},
    )
