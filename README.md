<!-- SPDX-License-Identifier: MIT -->
# EIP-8592 — Frame-Scoped `SSTORE` Write Firewall

EIP-8592 proposes a frame-scoped `SSTORE` write firewall as a Core Ethereum EIP. An EVM call frame uses `SPROTECT(first, last)` to mark an inclusive range of its account's persistent storage slots read-only for descendant frames. A descendant that attempts an `SSTORE` to a protected slot in that account halts, including when it re-enters the account. The declaration leaves the declaring frame's write permissions intact and expires when that frame exits.

By Samuele Martinalli (@bernalli).

## Contents

| Path | Role |
| --- | --- |
| [`EIPS/eip-8592.md`](EIPS/eip-8592.md) | Core EIP draft with opcode semantics, gas schedule, and required client benchmarks |
| [`bench-sprotect/`](bench-sprotect/) | Zero-dependency Rust interval table with O(1) frame entry and exit, a mini-interpreter, and micro-benchmarks |
| [`bench-harness/`](bench-harness/) | Offline Python tooling for `revm` and Criterion benchmarks, with Markdown, CSV, and JSON reports |
| [`revm-bench-v120/`](revm-bench-v120/) | `revm` prototype patch, raw measurements, and benchmark reports |
| [`check_eip_sprotect.py`](check_eip_sprotect.py) | EIP-1 conformance checker and executable reference model |
| [`test_check_eip_sprotect.py`](test_check_eip_sprotect.py) | Conformance and reference state-machine tests |
| [`eest-vectors/sprotect_vectors.json`](eest-vectors/sprotect_vectors.json) | 52 CC0-1.0 fixtures covering all 22 numbered draft cases, including contract creation, refund rollback and capped call gas |
| [`generate_eest_vectors.py`](generate_eest_vectors.py) | Deterministic fixture generator with explicit expected outcomes |
| [`check_eest_vectors.py`](check_eest_vectors.py) | Differential replay against Python and the Rust mini-interpreter, with [mutation tests](test_check_eest_vectors.py) |
| [`eest-upstream-export/`](eest-upstream-export/) | CC0-1.0 exporter that converts the fixtures into EEST state-test descriptors and a pytest skeleton |
| [`REVM_BENCH_PLAN.md`](REVM_BENCH_PLAN.md) | Checklist for measuring `SPROTECT` in an `revm` fork and calibrating its gas cost |

## Status and security

The `revm` prototype passed all nine benchmark checks on Apple M1 Pro, with two warnings detailed in the [benchmark report](revm-bench-v120/report.md). The prototype is unaudited, the opcode byte is unassigned, and gas costs remain provisional pending cross-client measurements.

- [EIP-8592 discussion on Ethereum Magicians](https://ethereum-magicians.org/t/eip-8592-frame-scoped-sstore-write-firewall/31016)
- [EIP-8592 draft pull request in `ethereum/EIPs`](https://github.com/ethereum/EIPs/pull/13061)
- [Private security reporting](SECURITY.md#reporting-a-vulnerability)

## Verification commands

### Python conformance checker and reference test suite (Python 3.9+, stdlib only)

```bash
python3 -B check_eip_sprotect.py
python3 -B -m unittest discover -s . -p test_check_eip_sprotect.py -v
```

The conformance suite contains 33 tests. The vector suite adds 16 tests, for 49 tests under full Python discovery. Four vector tests compile the Rust replay helper.

The Python model exercises firewall semantics with callable contracts and symbolic creation addresses. Vector replay also meters storage gas, call forwarding, and refunds.

### EEST-style vectors and differential replay

Run from the repository root with Python 3.9+ and `rustc` supporting Rust 2021. The checker compiles the [Rust replay helper](eest-vectors/replay.rs) with the standard library.

```bash
python3 -B check_eest_vectors.py
python3 -B -m unittest discover -s . -p "test_*.py" -v
```

To regenerate the fixtures, run `python3 -B generate_eest_vectors.py`. The generator imports neither interpreter. The tests verify byte-for-byte regeneration and coverage of the draft's numbered rows.

The fixtures use symbolic instructions and explicit pre-state, transaction frames, and postconditions. Use the [EEST exporter](eest-upstream-export/) to generate state-test descriptors.

- `case` selects a draft row and `id` identifies its variant. Accounts are small integer addresses. Words are unsigned hexadecimal strings. Storage and transient rows contain `[account, slot, value]` with zero entries omitted.
- `pre.delegations` lists `[account, implementation]` pairs. Each transaction frame contains a target and code. Calls inline the selected branch as `[opcode, target, code]` and can append a requested gas cap. `CREATE` and `CREATE2` take a resolved symbolic destination and inline initcode. A creation destination has no callable inline runtime until initcode succeeds, unless it already has code as the first frame's target, a delegation account or implementation, or an account listed in optional `pre.deployed`. A repeated `CREATE2` at the same destination can exercise a collision with a successfully created account. Operands are in stack-top-first order. Falling off the end and `STOP` count as successful returns.
- `post.exits` records frame outcomes as `[depth, storageAccount, status]`, with a reason appended for `HALT`. Empty-code calls, collisions and depth rejections also record their outcomes at the attempted depth. Empty-code calls and depth rejections return all forwarded gas. A caller continues after a child fails. The final state includes transient storage before transaction cleanup.
- `warmSlots` lists all warm `[account, slot]` pairs. `warmAccounts` covers the sender, top-level targets, accessed beneficiaries and attempted creation destinations. `persistentAccesses` counts permitted writes and loads even in rolled-back frames. `sloadGas` lists individual read charges and `sprotectGas` totals declaration charges, including invalid ranges and quota failures.
- An optional `transaction.gas` sets the starting execution budget of each top-level frame. Metering covers `SPROTECT`, `SLOAD`, `SSTORE` and the call forwarding rule. The call budget is measured at the forwarding boundary, after any call or memory overhead in a full client. `post.frameGas` aligns with `post.exits` and contains `[gasAllocated, gasRemaining, refundDeltaBeforeRollback]` per exit. `post.refund` is the surviving transaction refund counter before the transaction-wide refund cap. [EIP-150](https://eips.ethereum.org/EIPS/eip-150), [EIP-2200](https://eips.ethereum.org/EIPS/eip-2200), [EIP-2929](https://eips.ethereum.org/EIPS/eip-2929), [EIP-3529](https://eips.ethereum.org/EIPS/eip-3529).

### Rust unit tests and micro-benchmark (Rust 2021, zero dependencies)

```bash
cargo test --manifest-path bench-sprotect/Cargo.toml --release
cargo run --manifest-path bench-sprotect/Cargo.toml --release --bin bench_sprotect
cargo run --manifest-path bench-sprotect/Cargo.toml --release --bin bench_sprotect -- --mode interpreter
```

Both modes of `bench_sprotect` sweep `0, 1, 2, 3, 4, 6, 8` active disjoint ranges. The default mode measures storage-write checks and frame entry and exit. It tests call depths `1, 4, 16, 64, 256` with `0`, `4`, and `8` live ranges. It also measures declaration and cleanup for `1`, `4`, and `8` declarations per frame, and a full-range declaration with `0`, `3`, or `7` ranges already live. Use `--iters <N>` to adjust the iteration count.

`--mode interpreter` compares execution with the protection check enabled and disabled in the standalone mini-interpreter. Its `cross_account_frames` workload alternates `CALL`s between the declaring account and a second account (`A -> B -> A`). Add `--json` for machine-readable output.

The Rust suite contains 29 tests (26 library tests and 3 binary tests), including the 20,000-step randomized oracle.

## Downstream use case

A smart account can protect owner and recovery slots while running a module via `DELEGATECALL`.

## License

Code and benchmark harness are released under the [MIT License](LICENSE). The EIP specification in `EIPS/eip-8592.md`, the fixtures in `eest-vectors/sprotect_vectors.json`, and the benchmark plan are dedicated to the public domain under CC0-1.0.
