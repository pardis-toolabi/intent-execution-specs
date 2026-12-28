# Intent Contracts

A prototype on Ethereum's post-quantum devnet spec, where a contract commits to a promise, an admin can change its code, and the protocol checks every call, so no upgrade can get past the promise.

> [!WARNING]
> This is research code. Nobody has audited it, and it is not part of Ethereum.

It is a fork of [ethereum/execution-specs](https://github.com/ethereum/execution-specs), the Python specification of Ethereum's execution layer, at the [`devnets/hegota/1`](https://github.com/ethereum/execution-specs/tree/8f251b1893d798e4477fd5ffabb50683e4307d87) branch. The change is about 830 lines of spec, most of them in [`intent.py`](src/ethereum/forks/bogota/vm/intent.py).

## Why

A smart contract today has two ways to live, and both can end badly:

- **The code can never change.** Then a bug stays forever.
- **An admin can change the code.** Then whoever steals the admin's key owns everything in the contract. The thief installs code that says "send it all to me", and the protocol runs it.

The admin's key is also a signature, and quantum computers are expected to break the signatures that Ethereum uses today. Every upgradeable contract would fall with its admin.

The root of this is that a contract commits to its *code*, when what its users care about is what the code must *never do*. For a token, that takes a few sentences: only the holder can move their balance, and nobody can create tokens from nothing. Those sentences don't change when the code does.

## How it works

An intent contract holds no code of its own. It names three accounts:

```text
0xef4900 | promise (20 bytes) | admin (20 bytes) | logic (20 bytes)
             what must hold      who may upgrade    how it is done
             never changes       never changes      can be replaced
```

Every call goes through the same steps:

```text
        call
          |
          v
   1. run the logic ........ it is not trusted
          |
          v
   2. ask the promise ...... it sees the call, every storage slot that
          |                  changed, every call and log, and the result
          |
     yes  |  anything else
      +---+---+
      v       v
   keep it   undo it
```

The protocol runs these steps, not the contract, so the logic has no way around them. Birth and upgrades are judged as well. If the first state is healthy, and every accepted step leads from a healthy state to a healthy state, then the contract is always healthy. That argument never mentions the logic or the admin, so neither has to be trusted.

This is what the promise of a token says about a transfer ([`TokenPromise.sol`](tests/bogota/intent_contracts/contracts/TokenPromise.sol)):

```solidity
_logs(effects, index, IToken.Transfer.selector, from, to, amount);
changes = _takes(_at(from, BALANCES), amount);
changes += _adds(_at(to, BALANCES), amount);
```

There is one log, one balance goes down by `amount`, and one goes up by the same. The call is refused if anything else changed. A promise states the exact outcome it expects, so a forgotten rule makes it refuse too much, never too little.

### Upgrades

The admin calls the contract with `"intentUP"` and the address of the new logic. The next call already runs it. Nobody inspects new logic, and nobody has to, since the promise judges each of its calls. An admin of zero makes the logic permanent.

### What the logic and the promise may do

The **logic** can do most of what a contract can. It cannot use instructions that act for the contract without leaving anything to judge, such as `APPROVE`, which signs a transaction in the contract's name. The list says what is allowed, so an instruction that Ethereum adds later is out until someone has thought about it.

The **promise** can compare values, hash, and read the storage it judges through a small precompile, `STATE_READ` at `0x4901`. It cannot call other contracts or look at anything else. That address was unused before, and a call to it by anyone but a promise now fails. It is the only thing that changes for existing contracts.

## What it fixes

| | Fixed code | Upgradeable proxy | Intent contract |
| --- | --- | --- | --- |
| A bug can be repaired | no | yes | yes |
| A stolen admin key can take users' funds | no admin | **yes** | only what the promise allows |
| A bug in the logic can take users' funds | **yes** | **yes** | only what the promise allows |
| A stolen admin key can stop the contract | no admin | yes | **yes**, until the owner is back |

[`test_hacked_admin`](tests/bogota/intent_contracts/test_broken_scheme.py) plays the worst day from start to end. The signature scheme of a token's admin breaks. A thief installs logic that robs a holder, and calls it. The promise refuses. The admin moves to a backup key and installs good logic in the same transaction. The thief is locked out, and the holder still has every token and can move them.

The second example is a [vault](tests/bogota/intent_contracts/contracts/VaultPromise.sol) that trades. Finding a good route takes code that changes often, and saying what a fair trade is takes a few lines that don't. Three very different routes work under one promise: spend no more than the user allowed, deliver no less than they asked for, and keep at most 1% as a fee.

## Where cryptography is needed, and where it isn't

**The promise uses none.** It compares numbers, so there is no signature to forge and no proof to fake. Signature recovery, curves and pairings are out of its reach, so nobody can build a promise on them by accident. What remains is keccak256, which already protects all of Ethereum's storage, and hashes are what quantum computers are bad at.

We could have asked for a zero-knowledge proof that new logic is correct. That adds a proof system to trust and a formal specification to get right, to answer a question we don't need to ask. It is enough to know that *this call* did nothing wrong, and that is a comparison.

**People still need signatures**, to say who is calling. That part belongs to their accounts, and this base already has a hash-based scheme, leanSPHINCS. A promise knows people by their address, so a user can replace an old key by a post-quantum one and keep their tokens.

**An admin should be ready to lose a key.** The tests include a [wallet](tests/bogota/intent_contracts/wallet.py) that stores two hashes: one of the key in use, and one of the next key, which nobody has seen. Only the next key can move the wallet on. Whoever breaks the key in use can act as the admin for a while, but can never take the wallet over.

## Try it

You need [`uv`](https://docs.astral.sh/uv/) and [`just`](https://just.systems/). The last two commands also need `solc` 0.8.28.

```console
git clone --branch devnets/hegota/1 https://github.com/pardis-toolabi/intent-execution-specs
cd intent-execution-specs
uv sync
just intent-test            # run the tests
just intent-fuzz            # attack both contracts with random logic
just intent-mutate          # remove each rule, and check that a test notices
just intent-compile-check   # check the compiled contracts against the source
```

| Where | What |
| --- | --- |
| [`vm/intent.py`](src/ethereum/forks/bogota/vm/intent.py) | The protocol change |
| [`precompiled_contracts/state_read.py`](src/ethereum/forks/bogota/vm/precompiled_contracts/state_read.py) | How a promise reads storage |
| [`intent_contracts/contracts`](tests/bogota/intent_contracts/contracts) | The token and the vault, their promises, and logic that attacks them |
| [`intent_contracts`](tests/bogota/intent_contracts) | The tests |

## What it costs

**Everything that exists today costs the same as before.** We ran 41,150 of the official tests with and without the change, and every result is identical, gas included.

A call to an intent contract costs more than a call to an ordinary one, since the promise has to be asked. This is the gas of a whole transaction. The proxy is the usual way to make a contract upgradeable, so it is the fair comparison:

| | Ordinary | Proxy | Intent contract | Added to ordinary | Added to proxy |
| --- | ---: | ---: | ---: | ---: | ---: |
| `transfer` | 42,225 | 47,410 | 55,626 | 13,401 (32%) | 8,216 (17%) |
| `transferFrom` | 54,994 | 60,185 | 70,798 | 15,804 (29%) | 10,613 (18%) |
| `approve` | 29,661 | 34,846 | 41,858 | 12,197 (41%) | 7,012 (20%) |
| `settle` with two people | 57,706 | 62,912 | 76,014 | 18,308 (32%) | 13,102 (21%) |
| `balanceOf` | 17,736 | 22,915 | 27,829 | 10,093 (57%) | 4,914 (21%) |
| Vault: `deposit` | 45,852 | 51,022 | 56,852 | 11,000 (24%) | 5,830 (11%) |
| Vault: `withdraw` | 49,093 | 54,269 | 61,712 | 12,619 (26%) | 7,443 (14%) |
| Vault: `buy` | 111,838 | 117,020 | 131,264 | 19,426 (17%) | 14,244 (12%) |

About 6,700 of what is added is the protocol's part, and it is the same for every call: 6,000 to load two more accounts, the promise and the logic, and the rest to show the promise what happened. What remains is the promise doing its checks, from 3,400 for `balanceOf` to 12,600 for `buy`.

With a post-quantum signature, the promise adds nothing to the bill of a `transfer`. Its work is the same, but the least that a transaction with a 6.8 KB proof has to pay, 351,968 gas, is already more than all the work in it.

Setting up costs more once, and less every time after:

| | Gas |
| --- | ---: |
| Create an ordinary token | 2,058,602 |
| Create an intent token | 541,097 |
| Create its logic, once for any number of tokens | 1,835,342 |
| Create its promise, once for any number of tokens | 7,097,819 |
| Install new logic | 33,754 |

[`test_gas_numbers.py`](tests/bogota/intent_contracts/test_gas_numbers.py) pins these numbers, so they cannot drift from the code.

## What has been checked

- **522 tests** of honest use and of attacks. Each attack has to be refused for the right reason.
- **71 rules removed, one at a time.** A test notices 69 of them. The other two cannot be broken today, and stay so that a promise refuses what it does not know.
- **40,000 random attacks**, each with three rounds of random logic, compared with a model that shares nothing with the promise. It found no difference. To see whether it would, we weakened promises on purpose in 16 ways, and it noticed 15. The tests cover the last one.

None of this is a proof.

## Limits

- **The promise is everything.** It can never change, and a rule that nobody wrote down is a rule that nobody enforces.
- **A promise can be longer than the code it guards.** Here it is, for both examples, since it covers every function. It pays off when the logic is complex or changes often.
- **A hacked admin can still do harm.** They can install logic that fails, which freezes the contract until the owner is back. They can waste gas, and they can do anything the promise allows. A way for users to leave a frozen contract is future work.
- **Bad logic is not refused when it is installed.** It is refused when it does something wrong.
- **A promise can only repeat what outsiders say.** If a token lies about its balances, the vault believes it.
- **Some things are not possible in an intent contract:** creating contracts, `SELFDESTRUCT`, being called back in the middle of a call, being used as a library, taking ether from a transfer that brings only 2,300 gas, sending or paying for transactions, and verifying signatures.
- **You still trust** the client, the EVM and consensus, as with any contract.
- **It is only a specification.** No production client implements it.

## Credits

The starting point is the thread [Does smart contracts concept still make sense PQAI?](https://ethresear.ch/t/does-smart-contracts-concept-still-make-sense-pqai/26357) on ethresear.ch (6 December 2026): what a contract can commit to for good is its intent, not the code behind it.

The parts of this idea are not new. It builds on:

- Checking the outcome of a transaction in the protocol: [EIP-7906](https://eips.ethereum.org/EIPS/eip-7906), and the [Phylax Credible Layer](https://docs.phylax.systems/credible/credible-layer-overview)
- Fixing the specification and changing the code: [Specification is Law](https://arxiv.org/abs/2205.07529) (2022)
- Judging a result instead of computing it: [Cardano's validators](https://developers.cardano.org/docs/developers/curriculum/smart-contracts/overview/), [Anoma's validity predicates](https://medium.com/anomanetwork/an-overview-of-anoma-s-architecture-26b72e8c9be5), and the `k` check of Uniswap V2
- What a monitor can and cannot enforce: [Schneider](https://dl.acm.org/doi/10.1145/353323.353382) (2000)
- Committing to the next key in advance: [KERI](https://datatracker.ietf.org/doc/html/draft-ssmith-keri)
- Accounts with any signature scheme: [EIP-8141](https://eips.ethereum.org/EIPS/eip-8141)

## License

[CC0 1.0](LICENSE.md), like the specification it extends.
