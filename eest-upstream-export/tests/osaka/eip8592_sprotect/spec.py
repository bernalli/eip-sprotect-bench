# SPDX-License-Identifier: CC0-1.0
"""EIP-8592 parameters and test activation."""

import os

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-8592.md"
REFERENCE_SPEC_VERSION = "ca4ad84c1735d5841fded0f99f865aea760efb94"

SPROTECT_OPCODE = os.getenv("SPROTECT_OPCODE", "TBD")
UPSTREAM_FORK = os.getenv("SPROTECT_FORK")
MODEL_OPCODE = 0xB0  # Private replay byte, never activates filling.
SPROTECT_GAS = 100
MAX_LIVE_RANGES = 8
SSTORE_BOUND_SURCHARGE = 20
MAX_CALL_DEPTH = 1024
MAX_SLOT = 2**256 - 1
SHARED_STORAGE = {"DELEGATECALL", "CALLCODE"}
PROTECTED_OPS = {"SSTORE", "SELFDESTRUCT", "SETSELFDELEGATE"}
PROTECT_TRANSIENT = False
PROTECT_DECLARER = False
STATIC_ALLOWED = True

FRAME_TX_TYPE = 0x06
VERIFY = 1
SENDER = 2
APPROVE = 0xAA
APPROVE_EXECUTION_AND_PAYMENT = 3
FRAME_GAS = 2_000_000
FRAME_STATE_GAS = 1_000_000
DELEGATION_PREFIX = b"\xef\x01\x00"


def opcode_byte(value: str | int) -> int:
    """Reject malformed assignments and collisions with Osaka instructions."""
    byte = int(value, 0) if isinstance(value, str) else value
    if type(byte) is not int or not (
        0x0C <= byte <= 0x0F
        or 0x21 <= byte <= 0x2F
        or 0x4C <= byte <= 0x4F
        or 0xA6 <= byte <= 0xEF
        and byte != APPROVE
        or 0xF6 <= byte <= 0xF9
        or byte in (0xFB, 0xFC)
    ):
        raise ValueError(f"invalid or occupied SPROTECT byte {value!r}")
    return byte
