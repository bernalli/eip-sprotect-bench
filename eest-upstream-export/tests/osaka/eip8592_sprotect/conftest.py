# SPDX-License-Identifier: CC0-1.0
"""Fork activation and execution-layer test fixtures."""

import execution_testing as tools
import pytest

from . import spec
from .builder import build_state_test_inputs, eest_inputs


@pytest.fixture
def sprotect_opcode() -> int:
    """Only an explicit assignment can activate a client fill."""
    if spec.SPROTECT_OPCODE == "TBD" or not spec.UPSTREAM_FORK:
        pytest.skip("Set SPROTECT_OPCODE and SPROTECT_FORK after activation")
    return spec.opcode_byte(spec.SPROTECT_OPCODE)


@pytest.fixture
def sprotect_inputs(vector, pre, fork, sprotect_opcode):
    """Keep the two EIP-8141 cases on forks supporting frame transactions."""
    if len(vector["transaction"]["frames"]) > 1 and spec.FRAME_TX_TYPE not in fork.tx_types():
        pytest.skip("EIP-8141 is inactive on this fork")
    inputs = build_state_test_inputs(vector, opcode=sprotect_opcode)
    return eest_inputs(inputs, pre, tools)
