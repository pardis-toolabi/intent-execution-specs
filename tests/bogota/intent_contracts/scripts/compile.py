"""
Compile the contracts of the intent contract tests.

    python tests/bogota/intent_contracts/scripts/compile.py [--check]

The tests read the result, `contracts.json`, so that running them takes no
Solidity compiler. It holds the creation code of the contracts whose
constructor matters, and the deployed code of all others, with the places
where their immutables go.

With `--check`, compare it with a fresh build instead of writing it: the
bytecode in the repository is then exactly what the source next to it says.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

VERSION = "0.8.28"
ROOT = Path(__file__).parents[1]
SOURCES = ROOT / "contracts"
OUTPUT = ROOT / "contracts.json"


def compile_contracts(sources: Path) -> Dict[str, Any]:
    """Compile all of `sources` and return the code of each contract."""
    solc = shutil.which("solc")
    if solc is None:
        sys.exit(f"solc {VERSION} is not installed")
    # Ask `solc-select` for the version. Without `VIRTUAL_ENV`, it looks where
    # the user installed it. Any other `solc` ignores this.
    environment = {**os.environ, "SOLC_VERSION": VERSION}
    environment.pop("VIRTUAL_ENV", None)
    version = subprocess.check_output(
        [solc, "--version"], text=True, env=environment
    )
    if f"Version: {VERSION}+" not in version:
        sys.exit(f"solc {VERSION} is needed, but found: {version}")

    request = {
        "language": "Solidity",
        "sources": {
            path.name: {"content": path.read_text()}
            for path in sorted(sources.glob("*.sol"))
        },
        "settings": {
            "evmVersion": "cancun",
            "viaIR": True,
            "optimizer": {"enabled": True, "runs": 200},
            # Without the metadata, a comment does not change the bytecode.
            "metadata": {"appendCBOR": False, "bytecodeHash": "none"},
            "outputSelection": {
                "*": {
                    "": ["ast"],
                    "*": [
                        "evm.bytecode.object",
                        "evm.deployedBytecode.object",
                        "evm.deployedBytecode.immutableReferences",
                    ],
                }
            },
        },
    }
    run = subprocess.run(
        [solc, "--standard-json"],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        check=True,
        env=environment,
    )
    result = json.loads(run.stdout)
    errors = [
        error["formattedMessage"]
        for error in result.get("errors", [])
        if error["severity"] == "error"
    ]
    if errors:
        sys.exit("\n".join(errors))

    # The compiler refers to an immutable by the number of its declaration.
    immutable_names = {
        str(member["id"]): member["name"]
        for source in result["sources"].values()
        for contract in source["ast"]["nodes"]
        for member in contract.get("nodes", [])
        if member.get("mutability") == "immutable"
    }
    contracts: Dict[str, Any] = {}
    for units in result["contracts"].values():
        for name, contract in units.items():
            code = contract["evm"]["deployedBytecode"]
            if name.endswith("Birth"):
                contracts[name] = {
                    "init": contract["evm"]["bytecode"]["object"]
                }
            elif code["object"]:
                contracts[name] = {
                    "runtime": code["object"],
                    "immutables": {
                        immutable_names[number]: [
                            place["start"] for place in places
                        ]
                        for number, places in sorted(
                            code["immutableReferences"].items()
                        )
                    },
                }
    return dict(sorted(contracts.items()))


def main() -> None:
    """Write `contracts.json`, or check it."""
    fresh = json.dumps(compile_contracts(SOURCES), indent=1) + "\n"
    if "--check" not in sys.argv[1:]:
        OUTPUT.write_text(fresh)
    elif OUTPUT.read_text() != fresh:
        sys.exit("contracts.json does not match its source")


if __name__ == "__main__":
    main()
