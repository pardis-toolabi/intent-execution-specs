"""Constants of the intent contract specification."""

from execution_testing import Address


class Spec:
    """
    Parameters of intent contracts, written out so that the tests do not
    read what they check from the fork.
    """

    MARKER = bytes.fromhex("ef4900")
    UPGRADE_MAGIC = b"intentUP"
    STATE_READ = Address(0x4901)

    MAX_DIFFS = 256
    MAX_EFFECTS = 64
    MAX_RECORDED_BYTES = 32768

    MODE_CALL = 0
    MODE_BIRTH = 1
    MODE_UPGRADE = 2

    EFFECT_CALL = 1
    EFFECT_STATICCALL = 2
    EFFECT_LOG = 3

    CONTEXT_TYPE = (
        "(address,address,address,uint256,uint256,uint256,uint256,uint256,"
        "uint8,bool,bytes)"
    )
    DIFFS_TYPE = "(bytes32,bytes32,bytes32)[]"
    EFFECTS_TYPE = "(uint8,address,uint256,bool,bytes,bytes,bytes32[])[]"
    CHECK_SIGNATURE = (
        f"check({CONTEXT_TYPE},{DIFFS_TYPE},{EFFECTS_TYPE},bytes)"
    )


REFERENCE_SPEC_GIT_PATH = "EIPS/eip-8141.md"
"""
Intent contracts have no EIP. They build on the pure context and the frames
of this one.
"""
REFERENCE_SPEC_VERSION = "19ca3abf"
