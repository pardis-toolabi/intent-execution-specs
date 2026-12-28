"""
Remove each rule in turn, and check that a test notices.

    python tests/bogota/intent_contracts/scripts/mutate.py [FILTER]

The rules are found in the source, so a new one cannot be forgotten: every
condition of a `require` in a promise, and every `raise` in the spec that
protects an intent contract. The rules that are not a single line are listed
below. Each change is made to a copy, never to the working tree, and the
copies are tested in parallel.

A rule that no test misses is either untested or not needed.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Tuple

ROOT = Path(__file__).parents[4]
sys.path.insert(0, str(ROOT))

from tests.bogota.intent_contracts.scripts.compile import (  # noqa: E402
    SOURCES,
    compile_contracts,
)

SPEC = ROOT / "src" / "ethereum"
VM = Path("forks/bogota/vm")
TESTS = Path("tests/bogota/intent_contracts")
FIRST = {".sol": ["test_token.py", "test_vault.py"], ".py": ["test_engine.py"]}
"""
The tests most likely to notice, by the kind of file. The others follow.
"""


@dataclass
class Mutant:
    """One rule less."""

    name: str
    file: Path
    old: str
    new: str
    start: int

    @property
    def is_contract(self) -> bool:
        """Whether the rule is part of a promise."""
        return self.file.suffix == ".sol"


def spec_mutants() -> Iterator[Mutant]:
    """Find the rules of the protocol."""
    halt = re.compile(
        r"raise (?:InvalidIntentUse|WriteInStaticContext|Revert)\b(\([^)]*\))?"
    )
    for name in (
        "intent.py",
        "interpreter.py",
        "instructions/system.py",
        "precompiled_contracts/state_read.py",
    ):
        text = (SPEC / VM / name).read_text()
        for match in halt.finditer(text):
            is_ours = name == "intent.py" or "InvalidIntentUse" in match[0]
            # A comment or a renamed error is not a rule.
            if not is_ours or "from error" in text[match.end() :][:12]:
                continue
            line = text.count("\n", 0, match.start()) + 1
            yield Mutant(
                f"{name}:{line} {match[1] or match[0]}",
                VM / name,
                match[0],
                "pass",
                match.start(),
            )
    for name, file, old, new in LISTED:
        text = (SPEC / VM / file).read_text()
        assert text.count(old) == 1, f"{name}: {text.count(old)} matches"
        yield Mutant(name, VM / file, old, new, text.index(old))


LISTED: List[Tuple[str, str, str, str]] = [
    (
        "a promise may run any instruction",
        "interpreter.py",
        "evm.judging is not None or is_pure_context(evm.tx_env)",
        "is_pure_context(evm.tx_env)",
    ),
    (
        "an intent contract is a verifier",
        "frame_interpreter.py",
        "if parse_intent_code(code) is not None:\n        return False",
        "",
    ),
    (
        "birth is not judged",
        "interpreter.py",
        "if parse_intent_code(contract_code) is not None:",
        "if False:",
    ),
    (
        "birth hides its logs",
        "intent.py",
        "if log.address == evm.current_target:",
        "if False:",
    ),
    (
        "logs are not recorded",
        "instructions/log.py",
        "if evm.intent is not None:",
        "if False:",
    ),
    (
        "calls are not recorded",
        "instructions/system.py",
        "if evm.intent is not None:\n        record_call(",
        "if False:\n        record_call(",
    ),
    (
        "calls to precompiles hide the ether they carry",
        "intent.py",
        "if is_precompile and child_evm.value == U256(0):",
        "if is_precompile:",
    ),
    (
        "failed library calls leave their effects",
        "intent.py",
        "del activation.effects[effects_before:]",
        "pass",
    ),
    (
        "storage changes are hidden",
        "intent.py",
        "if writes[slot] != old:",
        "if False:",
    ),
    (
        "old state includes the value of the call",
        "interpreter.py",
        "activation = open_intent(evm, snapshot)",
        "activation = open_intent(evm, tx_state)",
    ),
    (
        "a failed promise that returned yes accepts",
        "intent.py",
        "judge_evm.error is not None or judge_evm.output != accepted",
        "judge_evm.output != accepted",
    ),
    (
        "an answer that merely starts with yes accepts",
        "intent.py",
        "judge_evm.output != accepted",
        "judge_evm.output[:4] != accepted[:4]",
    ),
    (
        "the promise is not charged for what it is shown",
        "intent.py",
        "GasCosts.OPCODE_COPY_PER_WORD * ",
        "GasCosts.ZERO * ",
    ),
]


KEPT = {
    "context.mode == MODE_UPGRADE": "the protocol has no fourth mode yet",
    "ok": "the protocol ends a promise whose call fails",
}
"""
Rules that nothing can break today, and why. They stay, so that a promise
refuses what it does not know.
"""


def promise_mutants() -> Iterator[Mutant]:
    """Find the rules of the promises, one for each part of an `&&`."""
    for name in ("Promise.sol", "TokenPromise.sol", "VaultPromise.sol"):
        text = (SOURCES / name).read_text()
        for match in re.finditer(r"\brequire\(", text):
            start, depth, part = match.end(), 0, match.end()
            for position in range(start, len(text)):
                char = text[position]
                if char in ")," and depth == 0:
                    end = position
                    break
                depth += (char in "([") - (char in ")]")
                if text.startswith("&&", position) and depth == 0:
                    yield contract_mutant(name, text, part, position)
                    part = position + 2
            yield contract_mutant(name, text, part, end)


def contract_mutant(name: str, text: str, start: int, end: int) -> Mutant:
    """Replace one condition by `true`."""
    condition = text[start:end]
    line = text.count(
        "\n", 0, start + len(condition) - len(condition.lstrip())
    )
    label = " ".join(condition.split())
    return Mutant(
        f"{name}:{line + 1} {label}", Path(name), condition, " true", start
    )


def test(mutant: Mutant) -> str | None:
    """Test a copy with the change, and return the first test that fails."""
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        environment = dict(os.environ)
        if mutant.is_contract:
            shutil.copytree(SOURCES, work / "contracts")
            target = work / "contracts" / mutant.file
        else:
            shutil.copytree(
                SPEC,
                work / "src" / "ethereum",
                ignore=shutil.ignore_patterns("__pycache__"),
            )
            target = work / "src" / "ethereum" / mutant.file
            environment["PYTHONPATH"] = str(work / "src")
        text = target.read_text()
        end = mutant.start + len(mutant.old)
        assert text[mutant.start : end] == mutant.old
        target.write_text(text[: mutant.start] + mutant.new + text[end:])
        if mutant.is_contract:
            compiled = work / "contracts.json"
            compiled.write_text(
                json.dumps(compile_contracts(work / "contracts"))
            )
            environment["INTENT_CONTRACTS"] = str(compiled)

        first = [TESTS / name for name in FIRST[mutant.file.suffix]]
        others = set((ROOT / TESTS).glob("test_*.py"))
        # Costs change with every rule, which says nothing about safety.
        others -= {ROOT / TESTS / "test_gas_numbers.py"}
        others -= {ROOT / name for name in first}
        run = subprocess.run(
            [
                Path(sys.executable).parent / "fill",
                *("--fork", "Bogota", "--clean", "-q", "--maxfail=1"),
                *("-m", "state_test or blockchain_test"),
                *first,
                *sorted(others),
                f"--output={work / 'fixtures'}",
            ],
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
        )
    failure = re.search(r"^FAILED \S*::(\S+)", run.stdout, re.M)
    if failure is None:
        assert " passed" in run.stdout, run.stdout[-2000:] + run.stderr[-2000:]
        return None
    return failure[1].split("@")[0]


def main() -> None:
    """Test all mutants and list those that nobody noticed."""
    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    mutants = [
        mutant
        for mutant in [*spec_mutants(), *promise_mutants()]
        if wanted in mutant.name
    ]
    # Copies without a change have to pass, or a failure would mean nothing.
    for name in (VM / "intent.py", Path("Promise.sol")):
        assert test(Mutant("control", name, "", "", 0)) is None

    missed = kept = 0
    with ThreadPoolExecutor(max(1, (os.cpu_count() or 2) - 3)) as pool:
        for mutant, failure in zip(
            mutants, pool.map(test, mutants), strict=True
        ):
            reason = KEPT.get(mutant.name.partition(" ")[2])
            missed += failure is None and reason is None
            kept += failure is None and reason is not None
            result = failure or reason or "NOBODY NOTICED"
            print(f"{mutant.name}\n    {result}", flush=True)
    noticed = len(mutants) - missed - kept
    print(
        f"{len(mutants)} rules removed: {noticed} noticed, {kept} kept for a "
        f"reason, {missed} missed"
    )
    sys.exit(bool(missed))


if __name__ == "__main__":
    main()
