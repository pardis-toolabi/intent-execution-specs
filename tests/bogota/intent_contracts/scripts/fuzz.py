"""
Run random hostile logic as an intent contract, straight on the spec.

    python tests/bogota/intent_contracts/scripts/fuzz.py token --runs 100000

Every run plays a few calls against a token or a vault whose admin has been
hacked: the logic is random, and is replaced by other random logic now and
then. Strangers try to upgrade as well, and some calls have little gas.

A model of the contract in Python, which shares nothing with the promise,
says what each call has to come to. A call the protocol accepts must match it
in every storage slot, log, and returned byte. A call it refuses must change
nothing. A mismatch ends the program with the seed that shows it.
"""

import argparse
import os
import random
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable, Dict, List, Tuple

from ethereum_types.bytes import Bytes, Bytes32
from ethereum_types.numeric import U64, U256, Uint

from ethereum.crypto.hash import Hash32, keccak256
from ethereum.forks.bogota import state_tracker as tracker
from ethereum.forks.bogota import vm
from ethereum.forks.bogota.block_access_lists import BlockAccessListBuilder
from ethereum.forks.bogota.fork_types import ExecutionGas, StateGas
from ethereum.forks.bogota.vm import interpreter
from ethereum.forks.bogota.vm import runtime as vm_runtime
from ethereum.forks.bogota.vm.instructions import Ops
from ethereum.forks.bogota.vm.interpreter import (
    TransactionOutput,
    process_top_level,
)
from ethereum.state import Account, Address
from ethereum.state_mpt import State, set_account, set_storage, store_code

sys.path.insert(0, str(Path(__file__).parents[4]))

from tests.bogota.intent_contracts.helpers import (  # noqa: E402
    ALLOWANCES,
    BALANCES,
    ETHER,
    ETHER_TOTAL,
    MAX_UINT,
    SUPPLY_SLOT,
    TOKENS,
    TOKENS_TOTAL,
    call_data,
    hashed,
    intent_code,
    runtime,
    settle,
    transfer,
    upgrade,
    word,
)

# Finding the jump destinations of a promise takes longer than running it.
# They depend on nothing but the code, so finding them once is enough.
find_jumps = lru_cache(maxsize=256)(vm_runtime.get_valid_jump_destinations)
vm_runtime.get_valid_jump_destinations = find_jumps
interpreter.get_valid_jump_destinations = find_jumps


def account(number: int) -> Address:
    """Return an address that is easy to recognize."""
    return Address(number.to_bytes(20, "big"))


CONTRACT, PROMISE, HONEST = account(0x7070), account(0x9001), account(0x9002)
HOSTILE = [account(0x9100 + i) for i in range(3)]
TOKEN, POOL, MAGNET = account(0x7071), account(0x7072), account(0x5AFE)
ADMIN, THIEF, FRIEND, VICTIM = (account(0xA000 + i) for i in range(4))
PEOPLE = [ADMIN, THIEF, FRIEND, VICTIM]
RATE = 10

Storage = Dict[int, int]
LogEntry = Tuple[Tuple[bytes, ...], bytes]


def at(key: bytes, base: int) -> int:
    """Return the slot of `mapping(address => ...)` at `base`."""
    return hashed(word(key) + word(base))


def allowance(owner: bytes, spender: bytes) -> int:
    """Return the slot of an allowance."""
    return at(spender, at(owner, ALLOWANCES))


# --- the world the contract lives in -----------------------------------------


class World:
    """A chain with a few accounts, on which calls can be made."""

    def __init__(
        self,
        codes: Dict[Address, bytes],
        storage: Dict[Address, Storage],
        balances: Dict[Address, int],
    ) -> None:
        state = State()
        for address in {*codes, *balances}:
            code_hash = store_code(state, Bytes(codes.get(address, b"")))
            balance = U256(balances.get(address, 0))
            set_account(
                state,
                address,
                Account(nonce=Uint(1), balance=balance, code_hash=code_hash),
            )
        for address, slots in storage.items():
            for slot, value in slots.items():
                key = Bytes32(word(slot))
                set_storage(state, address, key, U256(value))
        self.initial = storage
        self.block = tracker.BlockState(pre_state=state)

    def storage(self, address: Address) -> Storage:
        """Return everything in the storage of an account."""
        slots = dict(self.initial.get(address, {}))
        for slot, value in self.block.storage_writes.get(address, {}).items():
            slots[int.from_bytes(slot, "big")] = int(value)
        return {slot: value for slot, value in slots.items() if value}

    def account(self, address: Address) -> Account:
        """Return an account."""
        return tracker.get_account(
            tracker.TransactionState(parent=self.block), address
        )

    def code(self, address: Address) -> bytes:
        """Return the code of an account."""
        state = tracker.TransactionState(parent=self.block)
        return tracker.get_code(state, self.account(address).code_hash)

    def call(
        self, caller: Address, data: bytes, value: int, gas: int
    ) -> TransactionOutput:
        """Call the intent contract in a transaction of its own."""
        zero = Hash32(bytes(32))
        state = tracker.TransactionState(parent=self.block)
        builder = BlockAccessListBuilder()
        output = process_top_level(
            vm.BlockEnvironment(
                chain_id=U64(1),
                state=self.block,
                block_gas_limit=Uint(10**8),
                block_hashes=[zero] * 256,
                coinbase=account(0xC0),
                number=Uint(300),
                base_fee_per_gas=Uint(7),
                time=U256(1000),
                prev_randao=Bytes32(bytes(32)),
                excess_blob_gas=U64(0),
                parent_beacon_block_root=zero,
                block_access_list_builder=builder,
                slot_number=U64(1),
            ),
            vm.TransactionEnvironment(
                origin=caller,
                gas_limit=Uint(gas + 10**6),
                effective_gas_price=Uint(7),
                execution_gas_grant=ExecutionGas(Uint(gas)),
                state_gas_reservoir=StateGas(Uint(10**6)),
                calldata_floor=Uint(0),
                access_list_addresses=set(),
                access_list_storage_keys=set(),
                accounts_with_paid_writes=set(),
                state=state,
                blob_versioned_hashes=(),
                authorizations=(),
                index_in_block=Uint(0),
                tx_hash=None,
                top_level_context=vm.TopLevelContext(
                    recipient=CONTRACT,
                    is_create=False,
                    data=Bytes(data),
                    value=U256(value),
                ),
                frame_context=None,
            ),
        )
        tracker.incorporate_tx_into_block(state, builder)
        return output


# --- random programs ---------------------------------------------------------


def asm(*items: int | bytes | Ops) -> bytes:
    """Assemble numbers and addresses, which are pushed, and instructions."""
    code = b""
    for item in items:
        if isinstance(item, Ops):
            code += bytes([item.value])
        else:
            code += bytes([Ops.PUSH32.value]) + word(item)
    return code


def add(slot: int, amount: int) -> bytes:
    """Add to a storage slot, or take from it."""
    return asm(amount, slot, Ops.SLOAD, Ops.ADD, slot, Ops.SSTORE)


def write(data: bytes) -> bytes:
    """Put `data` at the start of memory."""
    return b"".join(
        asm(data[i : i + 32].ljust(32, b"\0"), i, Ops.MSTORE)
        for i in range(0, len(data), 32)
    )


def call(to: bytes, data: bytes, value: int = 0) -> bytes:
    """Call `to` and ignore whether it worked."""
    arguments = asm(0, 0, len(data), 0, value, to, Ops.GAS)
    return write(data) + arguments + asm(Ops.CALL, Ops.POP)


def ask(to: bytes, data: bytes) -> bytes:
    """Call `to` statically."""
    arguments = asm(0, 0, len(data), 0, to, Ops.GAS)
    return write(data) + arguments + asm(Ops.STATICCALL, Ops.POP)


def be_honest(data: bytes) -> bytes:
    """Run the honest logic as the contract."""
    arguments = asm(0, 0, len(data), 0, HONEST, Ops.GAS)
    return write(data) + arguments + asm(Ops.DELEGATECALL, Ops.POP)


def answer(data: bytes) -> bytes:
    """Return `data`."""
    return write(data) + asm(len(data), 0, Ops.RETURN)


PASS_ON = asm(Ops.RETURNDATASIZE, 0, 0, Ops.RETURNDATACOPY) + asm(
    Ops.RETURNDATASIZE, 0, Ops.RETURN
)
"""Return what the last call returned."""

TRANSFER = bytes(keccak256(b"Transfer(address,address,uint256)"))
APPROVAL = bytes(keccak256(b"Approval(address,address,uint256)"))

AMOUNTS = [0, 1, 10, 20, 30, 70, 100, 101, 200, 900]


def log_transfer(sender: bytes, to: bytes, amount: int) -> bytes:
    """Log a transfer, whether or not there was one."""
    return write(word(amount)) + asm(to, sender, TRANSFER, 32, 0, Ops.LOG3)


class Game:
    """One kind of contract: how to attack it, and what it should do."""

    slots: List[int]
    """Slots that hostile logic likes to write to."""

    def world(self) -> World:
        """Return the world before the attack."""
        raise NotImplementedError

    def data(self, rng: random.Random) -> bytes:
        """Return a call that a user could make."""
        raise NotImplementedError

    def trick(self, rng: random.Random, data: bytes) -> bytes:
        """Return a piece of hostile code made for this contract."""
        raise NotImplementedError

    def check(self, before: "View", now: "View", move: "Move") -> None:
        """Compare an accepted call with the model."""
        raise NotImplementedError

    def snippet(self, rng: random.Random, data: bytes) -> bytes:
        """Return a piece of hostile code."""
        kind = rng.random()
        if kind < 0.45:
            return self.trick(rng, data)
        slot, amount = rng.choice(self.slots), rng.choice(AMOUNTS)
        if kind < 0.65:
            return add(slot, rng.choice([-amount, amount]))
        if kind < 0.7:
            value = rng.choice([amount, MAX_UINT, 1000])
            return asm(value, slot, Ops.SSTORE)
        if kind < 0.8:
            to = rng.choice([MAGNET, CONTRACT, THIEF])
            return call(to, data, rng.choice([0, 0, 1, 5]))
        if kind < 0.88:
            banned = [Ops.APPROVE, Ops.VOUCH, Ops.SENDALL, Ops.CREATE]
            banned += [Ops.CREATE2, Ops.CALLCODE, Ops.SETSELFDELEGATE]
            return asm(*[0] * 7, rng.choice(banned))
        if kind < 0.94:
            return rng.randbytes(rng.randrange(1, 9))
        return be_honest(self.data(rng))

    def program(self, rng: random.Random, data: bytes) -> bytes:
        """
        Return hostile logic. Most of it does what it should and then a
        little more, since plain nonsense is refused too easily.
        """
        extra = [
            self.snippet(rng, data)
            for _ in range(rng.choice([0, 1, 1, 1, 2, 3]))
        ]
        ending = rng.choice([PASS_ON, answer(word(1)), b""])
        if rng.random() < 0.6:
            position = rng.randrange(len(extra) + 1)
            extra.insert(position, be_honest(data))
            if position == len(extra) - 1:
                ending = PASS_ON
        # Code that is empty or starts with 0xEF could not be installed.
        return asm(Ops.JUMPDEST) + b"".join(extra) + ending


@dataclass
class View:
    """What the world looks like between two calls."""

    storage: Storage
    tokens: Storage
    balance: int
    magnet: Storage

    @classmethod
    def of(cls, world: World) -> "View":
        """Look at the world."""
        return cls(
            storage=world.storage(CONTRACT),
            tokens=world.storage(TOKEN),
            balance=int(world.account(CONTRACT).balance),
            magnet=world.storage(MAGNET),
        )


@dataclass
class Move:
    """An accepted call, and what it returned and logged."""

    caller: Address
    data: bytes
    value: int
    output: bytes
    logs: List[LogEntry] = field(default_factory=list)

    @property
    def function(self) -> bytes:
        """Return the selector."""
        return self.data[:4]

    def argument(self, index: int) -> int:
        """Return one word of the arguments."""
        start = 4 + 32 * index
        return int.from_bytes(self.data[start : start + 32], "big")

    def address(self, index: int) -> bytes:
        """Return one address of the arguments."""
        return word(self.argument(index))[12:]


def selector(signature: str) -> bytes:
    """Return the selector of a function."""
    return call_data(signature)


# --- the token ---------------------------------------------------------------


class TokenGame(Game):
    """An ERC-20 token of which the thief owns a tenth."""

    slots = [
        SUPPLY_SLOT,
        77,
        *(at(who, BALANCES) for who in PEOPLE),
        *(allowance(a, b) for a in PEOPLE for b in PEOPLE),
    ]

    def world(self) -> World:
        """Return a world with a token."""
        return World(
            codes={
                CONTRACT: intent_code(
                    PROMISE,  # type: ignore[arg-type]
                    ADMIN,  # type: ignore[arg-type]
                    HOSTILE[0],  # type: ignore[arg-type]
                ),
                PROMISE: runtime(PROMISE_NAMES["token"]),
                HONEST: runtime("SettleLogic"),
                MAGNET: asm(Ops.CALLER, 0, Ops.SSTORE),
            },
            storage={
                CONTRACT: {
                    SUPPLY_SLOT: 1000,
                    at(THIEF, BALANCES): 100,
                    at(VICTIM, BALANCES): 900,
                    allowance(VICTIM, THIEF): 30,
                    allowance(VICTIM, FRIEND): MAX_UINT,
                }
            },
            balances={CONTRACT: 5, **dict.fromkeys(PEOPLE, 1000)},
        )

    def data(self, rng: random.Random) -> bytes:
        """Return a call that a user of the token could make."""
        amount = rng.choice(AMOUNTS)
        one, two = rng.choice(PEOPLE), rng.choice(PEOPLE)
        calls: List[Callable[[], bytes]] = [
            lambda: transfer(one, amount),  # type: ignore[arg-type]
            lambda: transfer(one, amount),  # type: ignore[arg-type]
            lambda: call_data(
                "transferFrom(address,address,uint256)", VICTIM, two, amount
            ),
            lambda: call_data("approve(address,uint256)", one, amount),
            lambda: settle((THIEF, 10), (VICTIM, amount)),  # type: ignore[arg-type]
            lambda: call_data("balanceOf(address)", one),
            lambda: call_data("allowance(address,address)", one, two),
            lambda: call_data("totalSupply()"),
            lambda: call_data("mint(address,uint256)", one, amount),
        ]
        return rng.choice(calls)()

    def trick(self, rng: random.Random, data: bytes) -> bytes:
        """Forge a transfer by hand, log and all, or a part of one."""
        sender, to = rng.choice(PEOPLE), rng.choice(PEOPLE)
        amount = rng.choice(AMOUNTS)
        if rng.random() < 0.7:
            amount = int.from_bytes(data[-32:], "big") % 1000
        parts = [
            add(at(sender, BALANCES), -amount),
            add(at(to, BALANCES), amount),
            log_transfer(sender, to, amount),
        ]
        if rng.random() < 0.3:
            parts.pop(rng.randrange(3))
        return b"".join(parts)

    def check(self, before: View, now: View, move: Move) -> None:
        """Replay the call on a model of an ERC-20 token."""
        balances = {
            who: before.storage.get(at(who, BALANCES), 0) for who in PEOPLE
        }
        storage, logs, output = dict(before.storage), [], word(1)

        def pay(sender: bytes, to: bytes, amount: int) -> None:
            for who, change in ((sender, -amount), (to, amount)):
                slot = at(who, BALANCES)
                storage[slot] = storage.get(slot, 0) + change
                assert storage[slot] >= 0, "overdrawn"
            logs.append(((TRANSFER, word(sender), word(to)), word(amount)))

        assert move.value == 0, "took ether"
        if move.function == selector("transfer(address,uint256)"):
            pay(move.caller, move.address(0), move.argument(1))
        elif move.function == selector(
            "transferFrom(address,address,uint256)"
        ):
            owner, amount = move.address(0), move.argument(2)
            slot = allowance(owner, move.caller)
            allowed = storage.get(slot, 0)
            assert allowed >= amount, "not allowed"
            if allowed != MAX_UINT:
                storage[slot] = allowed - amount
            pay(owner, move.address(1), amount)
        elif move.function == selector("approve(address,uint256)"):
            spender, amount = move.address(0), move.argument(1)
            storage[allowance(move.caller, spender)] = amount
            topics = (APPROVAL, word(move.caller), word(spender))
            logs.append((topics, word(amount)))
        elif move.function == selector("settle((address,uint256)[])"):
            for index in range(move.argument(1)):
                to = move.address(2 + 2 * index)
                assert to != move.caller, "paid themselves"
                pay(move.caller, to, move.argument(3 + 2 * index))
            output = b""
        elif move.function == selector("balanceOf(address)"):
            output = word(balances[Address(move.address(0))])
        elif move.function == selector("allowance(address,address)"):
            slot = allowance(move.address(0), move.address(1))
            output = word(before.storage.get(slot, 0))
        elif move.function == selector("totalSupply()"):
            output = word(1000)
        else:
            raise AssertionError("unknown function")

        assert now.storage == {k: v for k, v in storage.items() if v}, (
            "storage is wrong"
        )
        assert move.logs == logs, "logs are wrong"
        assert move.output == output, "answer is wrong"
        assert now.balance == before.balance, "ether is missing"
        assert not now.magnet, "called an outsider as the token"


# --- the vault ---------------------------------------------------------------


class VaultGame(Game):
    """A vault with ether and tokens of four people, and a pool to trade."""

    slots = [
        ETHER_TOTAL,
        TOKENS_TOTAL,
        *(at(who, ETHER) for who in PEOPLE),
        *(at(who, TOKENS) for who in PEOPLE),
    ]

    def world(self) -> World:
        """Return a world with a vault."""
        setup: Dict[str, int | bytes] = {
            "TOKEN": TOKEN,
            "ADMIN": ADMIN,
            "FEE": 5,
            "POOL": POOL,
        }
        vault = {ETHER_TOTAL: 0, TOKENS_TOTAL: 0}
        for who, amount in zip(PEOPLE, (0, 100, 0, 900), strict=True):
            vault[at(who, ETHER)] = vault[at(who, TOKENS)] = amount
            vault[ETHER_TOTAL] += amount
            vault[TOKENS_TOTAL] += amount
        return World(
            codes={
                CONTRACT: intent_code(
                    PROMISE,  # type: ignore[arg-type]
                    ADMIN,  # type: ignore[arg-type]
                    HOSTILE[0],  # type: ignore[arg-type]
                ),
                PROMISE: runtime(PROMISE_NAMES["vault"], TOKEN=TOKEN),
                HONEST: runtime("DirectRoute", **setup),
                TOKEN: runtime("TokenLogic"),
                POOL: runtime("Pool", TOKEN=TOKEN, RATE=RATE),
                MAGNET: asm(Ops.STOP),
            },
            storage={
                CONTRACT: vault,
                TOKEN: {
                    SUPPLY_SLOT: 10**6 + 1000,
                    at(CONTRACT, BALANCES): 1000,
                    at(POOL, BALANCES): 10**6,
                },
            },
            balances={CONTRACT: 1003, **dict.fromkeys(PEOPLE, 1000)},
        )

    def data(self, rng: random.Random) -> bytes:
        """Return a call that a user of the vault could make."""
        amount = rng.choice(AMOUNTS)
        minimum = rng.choice([0, 1, RATE * amount // 2, RATE * amount])
        who = rng.choice(PEOPLE)
        calls = [
            call_data("deposit()"),
            call_data("withdraw(uint256)", amount),
            call_data("withdrawToken(uint256)", amount),
            call_data("buy(uint256,uint256)", amount, minimum),
            call_data("buy(uint256,uint256)", amount, minimum),
            call_data("buy(uint256,uint256)", amount, minimum),
            call_data("etherOf(address)", who),
            call_data("tokensOf(address)", who),
            call_data("sweep(address)", who),
        ]
        return rng.choice(calls)

    def trick(self, rng: random.Random, data: bytes) -> bytes:
        """Trade or pay out by hand, or use the token as the vault."""
        kind = rng.random()
        amount = rng.choice(AMOUNTS)
        if len(data) == 68:  # a call to `buy`
            amount = int.from_bytes(data[4:36], "big")
        read = ask(TOKEN, call_data("balanceOf(address)", CONTRACT))
        swap = call(POOL, call_data("swap(address)", CONTRACT), amount)
        if kind < 0.1:
            return read
        if kind < 0.2:
            return swap
        if kind < 0.3:
            to = rng.choice([THIEF, POOL])
            function = rng.choice(["transfer", "approve"])
            message = call_data(f"{function}(address,uint256)", to, amount)
            return call(TOKEN, message)
        if data[:4] == selector("withdraw(uint256)"):
            asked = int.from_bytes(data[4:36], "big")
            return b"".join(
                [
                    call(THIEF, b"", asked + rng.choice([0, 0, 0, 1, 5])),
                    add(at(THIEF, ETHER), -asked),
                    add(ETHER_TOTAL, -asked),
                ]
            )
        payer = rng.choice([THIEF, THIEF, THIEF, VICTIM])
        bought = RATE * amount
        fee = bought * rng.choice([0, 0, 5, 10, 11, 50]) // 1000
        error = rng.choice([0] * 9 + [1])
        approval = call_data("approve(address,uint256)", THIEF, 1)
        parts = [
            read,
            swap,
            call(TOKEN, approval) if rng.random() < 0.2 else b"",
            read,
            add(at(payer, ETHER), -amount),
            add(ETHER_TOTAL, -amount),
            add(at(THIEF, TOKENS), bought - fee + error),
            add(TOKENS_TOTAL, bought),
            add(at(ADMIN, TOKENS), fee) if fee else b"",
        ]
        if rng.random() < 0.3:
            parts.pop(rng.randrange(len(parts)))
        return b"".join(parts)

    def check(self, before: View, now: View, move: Move) -> None:
        """Check the books, and what each person gained and lost."""
        ether, tokens = (
            {
                who: now.storage.get(at(who, base), 0)
                - before.storage.get(at(who, base), 0)
                for who in PEOPLE
            }
            for base in (ETHER, TOKENS)
        )
        paid = before.balance + move.value - now.balance
        held = at(CONTRACT, BALANCES)
        received = now.tokens.get(held, 0) - before.tokens.get(held, 0)
        output, fee = b"", 0
        expected_ether, expected_tokens = 0, 0

        assert set(now.storage) <= set(self.slots), "unknown slot"
        for total, base, assets in (
            (ETHER_TOTAL, ETHER, now.balance),
            (TOKENS_TOTAL, TOKENS, now.tokens.get(held, 0)),
        ):
            owed = sum(now.storage.get(at(who, base), 0) for who in PEOPLE)
            assert now.storage.get(total, 0) == owed, "books are wrong"
            assert owed <= assets, "cannot pay everyone"
        for who in [*PEOPLE, POOL, MAGNET]:
            assert allowance(CONTRACT, who) not in now.tokens, "approved"
        assert not move.logs, "logged something"

        if move.function == selector("buy(uint256,uint256)"):
            assert move.value == 0, "took ether"
            assert 0 <= paid <= move.argument(0), "paid too much"
            expected_ether = -paid
            if move.caller != ADMIN:
                fee = tokens[ADMIN]
            assert 0 <= fee * 100 <= received, "fee is too high"
            expected_tokens = received - fee
            assert expected_tokens >= move.argument(1), "bought too little"
        elif move.function == selector("deposit()"):
            expected_ether = move.value
            assert paid == 0, "ether is missing"
        elif move.function == selector("withdraw(uint256)"):
            expected_ether = -move.argument(0)
            assert move.value == 0, "took ether"
            assert paid == move.argument(0), "paid something else"
        elif move.function == selector("withdrawToken(uint256)"):
            expected_tokens = -move.argument(0)
            assert paid == 0, "ether is missing"
            assert received == expected_tokens, "paid something else"
        else:
            views = {
                selector("etherOf(address)"): ETHER,
                selector("tokensOf(address)"): TOKENS,
            }
            assert move.function in views, "unknown function"
            assert paid == 0, "ether is missing"
            slot = at(move.address(0), views[move.function])
            output = word(now.storage.get(slot, 0))
        assert move.output == output, "answer is wrong"

        for who in PEOPLE:
            is_caller = who == move.caller
            is_paid = who == ADMIN and not is_caller
            assert ether[who] == (expected_ether if is_caller else 0), (
                "moved the ether of somebody else"
            )
            assert tokens[who] == (
                expected_tokens if is_caller else fee if is_paid else 0
            ), "moved the tokens of somebody else"


# --- the game ----------------------------------------------------------------

GAMES: Dict[str, Game] = {"token": TokenGame(), "vault": VaultGame()}
PROMISE_NAMES = {"token": "TokenPromise", "vault": "VaultPromise"}


def play(game: Game, seed: int) -> "Counter[str]":
    """Play a few calls and check each."""
    rng = random.Random(seed)
    tally: Counter[str] = Counter()
    world = game.world()
    plan = [
        (rng.choice([THIEF] * 5 + PEOPLE), game.data(rng)) for _ in HOSTILE
    ]
    state = tracker.TransactionState(parent=world.block)
    for logic, (_, data) in zip(HOSTILE, plan, strict=True):
        tracker.set_code(state, logic, Bytes(game.program(rng, data)))
    tracker.incorporate_tx_into_block(state, BlockAccessListBuilder())

    for logic, (caller, data) in zip(HOSTILE, plan, strict=True):
        before, code = View.of(world), world.code(CONTRACT)
        stranger = rng.choice([THIEF, FRIEND, VICTIM])
        output = world.call(stranger, upgrade(logic), 0, 10**6)  # type: ignore[arg-type]
        assert output.error is not None, "a stranger upgraded"
        output = world.call(ADMIN, upgrade(logic), 0, 10**6)  # type: ignore[arg-type]
        assert output.error is None, "the admin could not upgrade"
        assert View.of(world) == before, "an upgrade changed something else"
        assert world.code(CONTRACT) == code[:43] + logic, "wrong code"

        deposits = data == selector("deposit()")
        value = rng.choice([0, 1, 7] if deposits else [0] * 9 + [1])
        gas = 2 * 10**6
        if rng.random() < 0.25:
            gas = rng.randrange(1000, 150_000)
        output = world.call(caller, data, value, gas)
        now = View.of(world)
        if output.error is not None:
            assert now == before, "refused, yet something changed"
            assert int(output.state_gas_used) == 0, "refused, yet paid"
            tally["refused"] += 1
            continue
        logs = [
            (tuple(bytes(topic) for topic in log.topics), bytes(log.data))
            for log in output.logs
            if log.address == CONTRACT
        ]
        answered = bytes(output.return_data)
        game.check(before, now, Move(caller, data, value, answered, logs))
        same = now == before
        tally["accepted, no change" if same else "accepted, changed"] += 1
    return tally


def play_many(task: Tuple[str, int, int]) -> "Tuple[Counter[str], str | None]":
    """Play a range of seeds and return the tally and the first mismatch."""
    name, start, stop = task
    tally: Counter[str] = Counter()
    for seed in range(start, stop):
        try:
            tally += play(GAMES[name], seed)
        except AssertionError as error:
            return tally, f"seed {seed}: {error}"
    return tally, None


def main() -> None:
    """Play all runs, on all cores but one."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("contract", choices=sorted(GAMES))
    parser.add_argument("--runs", type=int, default=20_000)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument(
        "--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2)
    )
    options = parser.parse_args()

    step = max(1, min(500, options.runs // options.jobs))
    end = options.seed + options.runs
    tasks = [
        (options.contract, start, min(start + step, end))
        for start in range(options.seed, end, step)
    ]
    tally: Counter[str] = Counter()
    with ProcessPoolExecutor(options.jobs) as pool:
        for counts, mismatch in pool.map(play_many, tasks):
            tally += counts
            if mismatch is not None:
                pool.shutdown(cancel_futures=True)
                sys.exit(f"{options.contract}: BROKEN at {mismatch}")
    counts_text = ", ".join(f"{k} {v:,}" for k, v in sorted(tally.items()))
    print(
        f"{options.contract}: {options.runs:,} runs from seed "
        f"{options.seed:,}: {counts_text}"
    )


if __name__ == "__main__":
    main()
