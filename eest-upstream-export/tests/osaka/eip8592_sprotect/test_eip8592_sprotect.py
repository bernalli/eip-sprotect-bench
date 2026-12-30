# SPDX-License-Identifier: CC0-1.0
"""EIP-8592 frame-scoped SSTORE tests, keyed by canonical vector ID."""

import pytest
from execution_testing import StateTestFiller

from . import spec
from .builder import load_vectors

REFERENCE_SPEC_GIT_PATH = spec.REFERENCE_SPEC_GIT_PATH
REFERENCE_SPEC_VERSION = spec.REFERENCE_SPEC_VERSION

pytestmark = [
    pytest.mark.valid_from(spec.UPSTREAM_FORK or "Osaka"),
    pytest.mark.pre_alloc_mutable,
]


@pytest.mark.parametrize("vector", load_vectors(), ids=lambda vector: vector["id"])
def test_sprotect(state_test: StateTestFiller, sprotect_inputs) -> None:
    """Check storage, completion probes and creation outcomes for one program."""
    env, pre, tx, post = sprotect_inputs
    state_test(env=env, pre=pre, tx=tx, post=post)
