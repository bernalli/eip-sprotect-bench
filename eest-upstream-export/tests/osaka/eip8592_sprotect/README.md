<!-- SPDX-License-Identifier: CC0-1.0 -->

# EIP-8592 SPROTECT state tests

This package covers 52 CC0-1.0 programs across 22 draft cases. Copy this entire
directory, including `vectors.json`, to `tests/osaka/eip8592_sprotect/` in
[execution-specs](https://github.com/ethereum/execution-specs) or to the
activating fork's directory. Osaka is a staging location. The opcode remains
`TBD`.

## Fill on an activated client

Use a checkout with the `execution_testing` package and a transition tool
implementing the same fork and opcode. Set `SPROTECT_FORK` to the first active
fork's EEST name and `SPROTECT_OPCODE` to the assigned byte in hex or decimal.
For example, with the client's settings already exported, run

```sh
uv run fill tests/osaka/eip8592_sprotect --fork "$SPROTECT_FORK"
```

The tests skip until both settings exist. Only `transaction_frames` and
`frame_rollback` additionally require type 6 on the selected fork. Their
[EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) payload starts with a
contract sender authorizing payment and execution in a VERIFY frame, followed
by the two canonical SENDER frames. The offline replay byte `0xb0` never
enables filling automatically.

## Match failures to the draft

Each pytest parameter ID is the original `id` in
`eest-vectors/sprotect_vectors.json` and the matching key in
`generated/state_test_fixtures.json`. Look up `case` in the packaged copy
to find the numbered row in the **Test Cases** table of `EIPS/eip-8592.md`.
Rows 1–8 cover bounds, stack and quota, 9–16 cover writes, calls, creation and
unwinding, and 17–22 cover static and transient behavior, account destruction,
delegation, transaction frames and gas. Include the ID, fork, byte and client
version in any discrepancy report.

Calldata selects each inline branch. Completion slots starting at
`0x85920000` expose failed checks for call status, creation results, gas
deltas and transient values. Sparse storage includes explicit zeros. Reverted
creation also requires the destination to be absent. Gas probes isolate
instruction costs and apply each metered child's effective forwarding budget.
The transaction gas limit includes room for dispatch, probes and intrinsic gas.
Exact halt reasons, journaled refunds and model access sets require trace
comparison. The model omits ordinary call and delegation targets from
`warmAccounts`.

From the benchmark repository root, run
`python3 -B eest-upstream-export/test_eest_osaka_suite.py -v` for offline
parity and bytecode replay. The harness covers the emitted instruction subset
and uses the reference frame journal. Client filling remains a separate check.
