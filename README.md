<!-- SPDX-License-Identifier: MIT -->
# EIP-SPROTECT — Frame-Scoped `SSTORE` Write Firewall

A smart account that runs a module through `DELEGATECALL` gives that module write access to its storage, including owner and recovery settings. SPROTECT proposes a way to make selected slots read-only for nested calls until the declaring call returns. This repository contains the draft specification, test vectors, and performance measurements from one execution client.

The `revm` prototype passed nine benchmark checks with two warnings. Gas prices remain provisional pending cross-client measurements.

## Contents

| Path | Role |
| --- | --- |
| [`EIP-SPROTECT.md`](EIP-SPROTECT.md) | Core EIP draft (`CC0-1.0`) with a provisional gas schedule and required client benchmarks |
| [`bench-sprotect/`](bench-sprotect/) | Standalone zero-dependency Rust 2021 crate implementing the interval table (append-only stack per account, O(1) watermark frame entry/exit, sorted index with binary search, depth cap) and hot-path micro-benchmark |
| [`bench-harness/`](bench-harness/) | Offline Python stdlib `B0`-`B4` `revm`/Criterion benchmark gate and deterministic Markdown, CSV, and JSON report emitter |
| [`revm-bench-v120/`](revm-bench-v120/) | Full `B0`–`B4` evaluation on `bluealloy/revm v120` (`6b2e655b`, `SpecId::OSAKA`, opcode `0xae`, Apple M1 Pro, `11` rounds + `31` paired ABBA): patch, raw `summary.json`, `verdict.json`, `report.md`, `report.csv` (`9/9` PASS, provisional `20`-gas surcharge / `8` ranges) |
| [`check_eip_sprotect.py`](check_eip_sprotect.py) | Offline Python stdlib conformance checker (EIP-1 frontmatter, section order, CC0 footer, cross-artifact constant parity, leak scan) + executable reference state machine |
| [`test_check_eip_sprotect.py`](test_check_eip_sprotect.py) | Conformance and reference state-machine tests |
| [`eest-vectors/sprotect_vectors.json`](eest-vectors/sprotect_vectors.json) | 52 CC0-1.0 fixtures covering all 22 numbered draft cases, including contract creation, refund rollback and capped call gas |
| [`generate_eest_vectors.py`](generate_eest_vectors.py) | Deterministic fixture generator with explicit expected outcomes |
| [`check_eest_vectors.py`](check_eest_vectors.py) | Differential replay against Python and the Rust mini-interpreter, with [mutation tests](test_check_eest_vectors.py) |
| [`eest-upstream-export/`](eest-upstream-export/) | CC0-1.0 exporter turning all 52 canonical vectors into EEST state-test descriptors and a pytest skeleton |
| [`REVM_BENCH_PLAN.md`](REVM_BENCH_PLAN.md) | Checklist for measuring `SPROTECT` in an `revm` fork and calibrating its gas cost |

## Submission status

1. `bench-sprotect` and the `revm` benchmarks ([`REVM_BENCH_PLAN.md`](REVM_BENCH_PLAN.md)) are recorded on Apple Silicon (`revm v120` artifacts in [`revm-bench-v120/`](revm-bench-v120/): `9/9` gates PASS under provisional single-client caps). Cross-checks on `geth`, `nethermind`, and `besu` remain open before moving to Review.
2. Discussion thread is live on Ethereum Magicians: [topic #31016](https://ethereum-magicians.org/t/new-eip-frame-scoped-sstore-write-firewall-sprotect/31016).
3. Draft PR is open in `ethereum/EIPs`: [ethereum/EIPs#13061](https://github.com/ethereum/EIPs/pull/13061).

## Verification commands

### Python conformance checker and reference test suite (Python 3.9+, stdlib only)

```bash
python3 -B check_eip_sprotect.py
python3 -B -m unittest discover -s . -p test_check_eip_sprotect.py -v
```

The conformance suite contains 32 tests. The vector suite adds 16 tests, for 48 tests under full Python discovery. Four vector tests compile the Rust replay helper.

The Python model exercises firewall semantics with callable contracts and symbolic creation addresses. Deep callback chains are subject to Python's recursion limit. The vector replay can also meter storage gas, call forwarding and the refund counter.

Proposal and CC0 links in `EIP-SPROTECT.md` are relative to the `ethereum/EIPs` layout required by [EIP-1](https://eips.ethereum.org/EIPS/eip-1), so they do not resolve in this repository. The `discussions-to` field points to [Ethereum Magicians topic #31016](https://ethereum-magicians.org/t/new-eip-frame-scoped-sstore-write-firewall-sprotect/31016).

### EEST-style vectors and differential replay

Run from the repository root with Python 3.9+ and `rustc` supporting Rust 2021. The checker compiles [the Rust replay test](eest-vectors/replay.rs) in a temporary directory, using only the standard library. A missing compiler, missing result or mismatch fails the check.

```bash
python3 -B check_eest_vectors.py
python3 -B -m unittest discover -s . -p "test_*.py" -v
```

To regenerate the fixtures, run `python3 -B generate_eest_vectors.py`. The generator imports neither interpreter. The tests verify byte-for-byte regeneration and coverage of the draft's numbered rows.

The opcode byte is still unassigned. These fixtures use a local EEST-style format with symbolic instructions and explicit pre-state, transaction frames and postconditions. They require translation before use with an execution client.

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

### Recorded `revm` benchmark results

The separate `revm v120` run on an Apple M1 Pro passed 9 checks with 2 warnings. At eight ranges, some measured deltas were within layout noise. The worst single-row frame delta exceeded the gas cap used for the pooled confidence interval. See the [benchmark report](revm-bench-v120/report.md) for gas calibration and detailed results.

## License

Code and benchmark harness are released under the [MIT License](LICENSE). The EIP specification in `EIP-SPROTECT.md`, the fixtures in `eest-vectors/sprotect_vectors.json`, and the benchmark plan are dedicated to the public domain under CC0-1.0.
