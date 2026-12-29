<!-- SPDX-License-Identifier: CC0-1.0 -->

# SPROTECT EEST export

This CC0-1.0 kit exports all 52 canonical vectors across the 22 cases in the [draft specification](../EIP-SPROTECT.md). The opcode byte is `TBD`. `EIP-SPROTECT` is the draft fork tag used to group expectations until the activated EEST fork has a name.

Run from the repository root with Python 3.10 or later on POSIX.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 eest-upstream-export/export_eest_suite.py
PYTHONDONTWRITEBYTECODE=1 python3 eest-upstream-export/export_eest_suite.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s eest-upstream-export -p 'test_*.py' -v
ruff check --isolated --no-cache eest-upstream-export
```

The tests also run under `pytest`. The local `conftest.py` excludes `generated/` from collection because that module needs the EEST packages.

The exporter uses the standard library. `--source` and `--output-dir` override the default paths. The exporter checks the suite metadata, exact vector count, and a fingerprint of normalized JSON covering every input, field type, and expectation. Duplicate keys, changed values, and reordered vectors fail validation. `--check` compares both artifact files byte-for-byte without writing. Writes traverse directories through no-follow `dir_fd` opens using `O_SEARCH` or `O_PATH` where available, then atomically replace each file. Parent traversal, symlinks, `.env*` path components, and output aliases of the source are refused.

## Generated files

- [State-test descriptors](generated/state_test_fixtures.json) map vector IDs to `env`, `pre`, `transaction`, and fork-keyed `post` entries. The environment supplies block defaults. Accounts, inline programs, transaction frames, and creation targets use the canonical suite's logical representation. Each `post` entry contains a single set of indexes and the original expectations.
- [Pytest skeleton](generated/test_eip_sprotect_eest.py) embeds the same 52 descriptors and uses each vector ID as a pytest parameter ID. It calls `StateTestFiller` with `env`, `pre`, `tx`, and `post` through a fork-specific adapter. The module skips the cases while the opcode or activated fork is pending.

The `expect` object includes persistent storage, transient storage, ordered frame exits and halt reasons, warm accesses, and gas observations. `frameGas` appears on the two metered vectors. Its rows follow exit order and contain entry gas, remaining gas, and the frame's observed refund delta. The separate `refund` field gives the surviving transaction refund counter. The symbolic execution gas in these vectors must be translated when constructing a real EEST transaction.

`warmAccounts` is a model observation, not the complete [EIP-2929](https://eips.ethereum.org/EIPS/eip-2929) access set. It lists the sender, transaction-frame targets, creation addresses, and any `SELFDESTRUCT` beneficiary reached. It omits the targets of `CALL`, `CALLCODE`, `DELEGATECALL`, and `STATICCALL`, plus [EIP-7702](https://eips.ethereum.org/EIPS/eip-7702) delegation targets, precompiles, and the coinbase. Clients warm those accounts too, so add them before comparing against a trace.

The `assertions` object records the call-depth bounds of 0 through 1024 and the depths actually observed in each vector. The canonical suite observes depths 0 through 2. Creation and indirect reentry entries identify program sites by a zero-based path starting with the transaction-frame index. They retain distinct `CREATE` and `CREATE2` sites and `A → B → A` storage-account paths. Consult the ordered exits for runtime outcomes such as creation collision or a protected write during reentry.

## Port to an activated fork

1. Copy the generated Python module into the fork's test directory and set `EXPERIMENTAL_OPCODE` and `UPSTREAM_FORK` to the assigned byte and activated EEST fork name. Adjust the `ethereum_test_tools` import if the target checkout exposes the EEST types under another package name.
2. Implement `build_state_test_inputs` with the fork's EEST types. Allocate concrete accounts, map inline branches to bytecode, derive `CREATE` and `CREATE2` addresses, and use the fork's frame-transaction type for the two EIP-8141 vectors. Translate the sparse persistent storage expectations to account assertions, including explicit zero checks where writes must be blocked or rolled back.
3. Use fork-appropriate probes or trace assertions for inner frame outcomes, transient state, warm accesses, gas, and refunds. Account for intrinsic gas and bytecode overhead when checking model gas observations against client execution. Keep the 52 parameter IDs so the filled tests map back to the canonical suite.
