<!-- SPDX-License-Identifier: CC0-1.0 -->
# `revm` benchmark plan for `SPROTECT`

Goal: measure the interpreter cost of `SPROTECT` and of the range check, then confirm or revise the provisional constants in [`EIP-SPROTECT.md`](EIP-SPROTECT.md).

| Constant | Draft value |
| --- | --- |
| `SPROTECT_OPCODE` | `TBD` |
| `SPROTECT_GAS` | `100` (provisional) |
| `MAX_LIVE_RANGES` | `8` per storage account (provisional) |
| `SSTORE_BOUND_SURCHARGE` | `20` on passing `SSTORE` in a bound frame (provisional) |
| Call depth limit | `1024` (depths `0` to `1024`, so at most `1025` frames) |

Status: Completed full `B0`–`B4` run on `bluealloy/revm v120` (`6b2e655b91f21c3a21770bed78def5b379ed1d17`, `SpecId::OSAKA`, opcode `0xae`, Apple M1 Pro, `rustc 1.100.1`, `11` full rounds + `31` balanced ABBA `B0`/`B1`/`B4` frame pairs): **9/9 gates PASS** (`acd_ready = true`, 2 warnings: `k8` `B3 - B4` layout noise and localized `same_account depth = 2` worst single-row frame delta `11.43 gas > 5.00 gas` pooled-CI cap; artifacts in [`revm-bench-v120/`](revm-bench-v120/)). Constants remain provisional pending cross-client measurements on `geth`, `nethermind`, and `besu`.

## 1. Pin the environment

- [ ] Record the `revm` commit, hardfork (spec ID), Rust toolchain, `Cargo.lock` and release profile.
- [ ] Record CPU model, core count, OS and frequency-scaling settings. Use an otherwise idle machine and pin the benchmark to one core where the OS allows it.
- [ ] Pick a benchmark-only opcode byte that is unassigned in the pinned opcode table. This is not a proposed assignment. Do not reuse an assigned byte (`0x5e`, for instance, is `MCOPY`).

## 2. Patch the fork

Locate these in the pinned commit (opcode table, instruction table, state host instructions, frame handling):

- [ ] Register `SPROTECT`: 2 stack inputs, 0 outputs, `first` on top, gas `SPROTECT_GAS`. Halt on underflow, out of gas, `first > last` or a full quota. Allow it in static frames.
- [ ] Add the range table to per-execution context. Empty it at the start of each top-level call.
- [ ] Key it by the frame's storage address (the call target), never the bytecode address. This covers `DELEGATECALL`, `CALLCODE` and EIP-7702 delegation.
- [ ] Store ranges in one append-only stack per account. Count raw declarations against the cap, even if a lookup index is kept beside the stack.
- [ ] Preserve the entry watermark. In `B1`, derive it lazily at `SSTORE` and `SELFDESTRUCT`. Use the saved pre-declaration length if the current frame has declared, or the account's live count otherwise. Once any children have unwound, that count equals the entry watermark for a frame with no declarations.
- [ ] Key create frames by the created storage address. Neither `CREATE` nor `CREATE2` inherits the creator's ranges.
- [ ] Append declarations to the bounded range table. The first successful declaration by a frame saves its pre-declaration length in the declaring-frame stack.
- [ ] Look up ranges by storage address. `B1` has a primary-account fast path, a bounded scan for a small number of extra accounts and a hash map for larger tables.
- [ ] In `SSTORE`, run the bound check after the existing operand, stipend and static-context guards and before any host or journal load, warming or dynamic gas. Charge `20` gas when the frame is bound. Skip the lookup when no ranges are live.
- [ ] Guard `SELFDESTRUCT` (`watermark > 0`) before accessing the beneficiary. Guard `SETSELFDELEGATE` only if the fork implements it.

The pinned Osaka prototype lacks native EIP-8141 transaction frames and EIP-7851 `SETSELFDELEGATE`. Case 21 is emulated via two separate committed transactions, with native EIP-8141 semantics N/A. Case 19 is partial and covers `SELFDESTRUCT` only, with `SETSELFDELEGATE` N/A. EIP-7928 access lists are outside this run.

### Exactly-once truncation rule

Every declaring frame's saved watermark is consumed by exactly one truncation.

- **Record** the watermark in `declare_at_depth` before the first successful declaration. Early call and create results never execute the opcode and create no declaration record.
- **Truncate** in the return arm of `process_next_action` when the exiting depth matches the top declaring frame. For a create frame this holds whether the code deposit succeeds or fails. Frames with no declarations have no range work to undo.
- **Keep result handling separate.** In the pinned code, `return_result` can receive early results that never created a frame, so truncation belongs only to the actual frame exit.

## 3. Correctness gate (before any timing)

- [ ] Report coverage of all 22 draft cases, marking native, emulated and partial coverage. Give the N/A reason for each unavailable native path.
- [ ] Differential-test nested and reverting call sequences against the model in [`check_eip_sprotect.py`](check_eip_sprotect.py).
- [ ] For a blocked `SSTORE` to a cold slot, assert **zero host and database loads** before the halt. Count calls to the host's storage entry points and to a counting database wrapper placed directly below the journal, and compare the counts immediately before the opcode and at the halt. Checking afterwards that the slot is cold is not enough: reverting the journal makes the slot cold again, so that check also passes when the slot was loaded first.
- [ ] Use the same counters to assert that a blocked `SELFDESTRUCT` loads neither the beneficiary nor its balance.
- [ ] Test the exactly-once truncation rule with ranges live in the caller. After each result that creates no frame (depth limit, insufficient balance, precompile, empty code, `CREATE2` collision), and after a create frame that succeeds, reverts, halts or fails its code deposit, the caller's stack must be unchanged and a sibling must still be bound by it.
- [ ] Test the depth boundary: `1025` nested frames (depths `0` to `1024`) run, and the next call fails without changing the caller's binding.
- [ ] If the fork uses a lookup index, differential-test it against a linear scan of the entries below the watermark, including declarations made after a sibling frame has exited.

## 4. Builds to compare

| Build | Description |
| --- | --- |
| `B0` | Stock `revm` at the pinned commit |
| `B1` | Full `SPROTECT`: opcode, structure-of-arrays (SoA) range filter, lazy watermark, `SSTORE` check and `SELFDESTRUCT` guard |
| `B2` | `B1` with an array-of-structures (AoS) linear scan of entries below the watermark |
| `B3` | `B1` with the `SSTORE` check compiled out. Range declarations and exit cleanup remain. |
| `B4` | `B0` plus an inert `SPROTECT` (pops two words, charges gas) and the unused context fields of `B1` |

In `B0` bytecode, replace each `SPROTECT` with two `POP`s. All builds use identical flags and hardfork.

`B1 - B0` is the total cost. The other builds attribute it:

| Difference | Attributes |
| --- | --- |
| `B4 - B0` | Layout noise: changed dispatch table, code placement and struct sizes |
| `B3 - B4` | Range-table and lazy declaration bookkeeping cost on equivalent paths |
| `B1 - B3` | `SSTORE` check |
| `B2 - B1` | AoS linear scan compared with the SoA filter |

Use the magnitude of `B4 - B0` as a layout control when interpreting small differences. `B1` and `B2` must both pass the correctness gate. `B3` retains the `SELFDESTRUCT` guard. Use `B3` and `B4` only for attribution workloads that execute equivalent paths across the builds, such as the warm miss loop.

## 5. Workloads

Range layout for `k` ranges: `[100*i + 10, 100*i + 20]`, `i` in `0..k`. The ranges are disjoint and non-adjacent, so they cannot be merged. Each declaration counts against the cap of 8.

**Harness pitfall:** ranges do not bind the declaring frame. Declare in the parent and run the measured loop in a `DELEGATECALL` child, otherwise the check is never exercised.

Sweep `k = 0, 1, 2, 3, 4, 6, 8` plus the 7-ranges-plus-full-range workload. Report sequential and randomized results for each measured row.

### 5.1 `SSTORE` hot path

- [ ] Warm no-op `SSTORE` loop (cheapest gas, so the worst ratio of CPU time to gas), slot not protected: below the first range, between ranges, above the last range.
- [ ] Boundary misses: `first - 1`, `last + 1`.
- [ ] Randomized slot order: visit the same slots in a shuffled sequence, so that branch prediction cannot learn the search path. Generate the sequence before timing from a recorded seed, make it long enough not to be memorized, and use it unchanged in every build. Report it next to the sequential order.
- [ ] For 7 ranges plus a full range, the parent declares 7 disjoint ranges and its `DELEGATECALL` child declares `(0, 2**256 - 1)`. The child can write gaps because its watermark remains 7. A grandchild inherits all 8 declarations and cannot write any slot. The original harness records this workload as `15_segments`.
- [ ] Value-changing warm `SSTORE` loop, as a secondary data point.
- [ ] Hits (`first`, middle, `last`): the write halts the frame, so loop in the parent over a child that writes once. Forward a fixed gas cap and report the cost against the same loop with a child that halts for another reason.
- [ ] `k = 0` twice: with no ranges anywhere, and with live ranges on a *different* account. Both are unbound and pay zero surcharge. The all-empty workload skips the lookup. The other-account row measures the primary-account fast path.

### 5.2 `TSTORE` control

`TSTORE` is not checked by `SPROTECT`.

- [ ] Run the same `k` sweep with a `TSTORE` loop. `B1 - B0` should be indistinguishable from noise; if not, investigate build or layout effects before trusting the `SSTORE` deltas.
- [ ] Use the `B0` result as one of the `ns/gas` references.

### 5.3 `SPROTECT` declaration

- [ ] Loop calling a child that declares `1`, `4` or `8` ranges and returns. A single frame cannot loop `SPROTECT` beyond the cap.
- [ ] Use disjoint ranges for the ordinary declaration workloads.
- [ ] For `worst_case_7_plus_full`, with 7 disjoint ranges live in the parent, loop calling a child that declares `(0, 2**256 - 1)` once and returns. Measure the declaration cost separately from the lookup.

### 5.4 Frame transitions (adversarial)

This is the cheap-call amplification case: ranges are paid for once, then every nested call would repeat the work if entry or exit depended on `k`. With watermarks, the cost must not grow with `k`. If it does, the implementation is doing per-frame range work; fix it before calibrating.

- [ ] With `k` live ranges, loop on warm `CALL`, `DELEGATECALL`, `CALLCODE` and `STATICCALL` re-entering the protected account with a minimal callee.
- [ ] Nesting depths `1, 2, 4, 8, 16, 64, 256, 1024` with `k = 0, 2, 4, 8`.
- [ ] Cross-account re-entry `A -> B -> A` with warm `CALL`s. Report it separately from same-account re-entry. `B1` has no per-entry watermark lookup in either workload.
- [ ] Follow-up workload: measure unbound `SSTORE` with many distinct accounts holding live ranges to isolate hash-map lookup cost. This workload was outside the v120 run.

### 5.5 Creation, `SELFDESTRUCT` and rollback

Run each workload with `k = 0` and `k = 8` live ranges on the calling account, and compare it with the same workload in `B0`.

- [ ] `CREATE` and `CREATE2` with minimal initcode that deploys minimal code. Use a new salt for each `CREATE2`.
- [ ] `CREATE2` address collision. No frame is created, so `B1` must do no range-table work beyond what it does for `k = 0`.
- [ ] Initcode that executes `REVERT`, once immediately and once after declaring 8 ranges on the created account.
- [ ] Code-deposit failure: initcode returns code that starts with `0xef`, exceeds the size limit, or cannot pay the deposit cost.
- [ ] `SELFDESTRUCT` in a child: allowed with `k = 0`, and halted by the guard with `k = 8`. Compare the halt with a child that halts for another reason.
- [ ] `REVERT` rollback: a child reached by `CALL` on a different account, which has its own quota, declares `1`, `4` or `8` ranges, writes `0`, `1` or `16` slots of its own and reverts. Compare it with the same child ending in `RETURN`. The range table's share must not grow with the number of ranges, because truncation is its only undo step.

Setup that changes state between iterations (nonces, salts, deployed accounts) must be identical in all builds and stay outside the timed region where possible.

### 5.6 Non-users

- [ ] Run the pinned commit's existing interpreter benchmarks and a mixed call/storage workload that never executes `SPROTECT`, in `B0`, `B1` and `B4`.

## 6. Measure

- [ ] Use `criterion` or an equivalent harness. Run several independent process invocations and shuffle the build order (`B0` to `B4`) in each round.
- [ ] Report median and confidence interval, not single runs.
- [ ] Subtract an identical loop without the measured opcode to get `ns/op`.
- [ ] Verify with counters or an inspector run, outside the timed run, that each workload executed the intended opcodes and halts.

## 7. Calibrate

Before the first run, write down the reference workload, the thresholds and the absolute throughput target in `mgas/s` with the hardware it applies to. Fix them then, not after seeing results.

For cap 8 and the provisional 20-gas surcharge, check the measured suite against the throughput floor of `150 Mgas/s` and the measured `SSTORE` throughput-overhead limit of `15%`. Record wall-clock time as well. Charged gas is included in throughput and can increase Mgas/s for a loop that takes longer to execute.

```text
ns_per_gas          = min(B0 SSTORE loop time / gas, B0 TSTORE loop time / gas)
mgas_per_s(B, k)    = 1000 * gas consumed / loop time in ns   (whole loop, no control subtracted)
delta_sstore(k)     = ns_op(B1, k) - ns_op(B0)
implied_surcharge   = delta_sstore(k) / ns_per_gas
implied_sprotect    = ns_op(SPROTECT declaration) / ns_per_gas
implied_frame_extra = (ns_frame(B1, k) - ns_frame(B0)) / ns_per_gas
```

Compare the implied costs with the provisional `SPROTECT_GAS = 100` and `SSTORE_BOUND_SURCHARGE = 20` at that reference rate. The reference includes loop instructions. A standalone warm no-op `SSTORE` rate uses the net opcode time divided by the opcode's 100 gas, so the same measured delta implies more gas at that rate in this run. Check frame cost scaling and the pooled confidence interval against the thresholds in the harness, and report localized outliers and the layout control.

## 8. Report

Full `B0`–`B4` hardware results from `bluealloy/revm v120` (`6b2e655b91f21c3a21770bed78def5b379ed1d17`, `SpecId::OSAKA`, opcode `0xae`, `Apple M1 Pro`, `aarch64`, `macos`, `rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)`, `shuffle_seed = 0x5350524f54454354`, `11` full rounds + `31` balanced ABBA `B0`/`B1`/`B4` frame pairs) are stored in [`revm-bench-v120/`](revm-bench-v120/).

`eval_bench_report.py --require-real-revm --min-mgas-per-s 150.0` reports **9/9 gates PASS** (`acd_ready = true`, 2 warnings: `k8` `B3 - B4` layout noise and localized `same_account depth = 2` worst single-row frame delta `11.43 gas > 5.00 gas` pooled-CI cap):

- **Functional & isolation gates:** `GATE_PROVENANCE_AND_SYNTHETIC_LABEL`, `GATE_REAL_HARDWARE_REQUIRED`, `GATE_REQUIRED_BUILDS` (`B0`–`B4`), `GATE_ZERO_DB_LOAD` (`max_db_delta=0`, `max_host_delta=0`), `GATE_REQUIRED_SCENARIOS` (`missing=0`, `k0..k8` plus 7 ranges and a full range), `GATE_LIFECYCLE_AND_CREATE` (20 native cases, 1 emulated (case 21 via two separate committed transactions, native EIP-8141 N/A), 1 partial (case 19 `SELFDESTRUCT` only, `SETSELFDELEGATE` N/A), `33/33` unit tests on `B1` and `B2`, `create2_collision_k8_vs_k0 = 0.33%`).
- **`GATE_MGAS_THROUGHPUT` (PASS):** worst measured `SSTORE` throughput overhead in this suite, `3.89%`, on `k = 0` with ranges on another account (`1,584.62 Mgas/s` vs `1,648.76` `B0 seq`, paying the lookup without a surcharge; `k = 0 rand = 1,617.47 Mgas/s`, `k = 8 rand = 1,674.61 Mgas/s`), `TSTORE` control `2.46%` (`<= 3.00%`), non-user overhead `0.09%` (`<= 2.00%`). Unbound-frame hash-map lookup with live ranges on many distinct protected accounts was not separately benchmarked. On `k = 8 rand`, `Mgas/s` rises `+2.02%` (`-2.02%` overhead, `1,641.51 -> 1,674.61`) because `B1` bills `+20 gas/op`; raw wall-clock time rises `+11.1%` over the loop (`748,583 -> 831,625 ns`) and `+33.8%` net per op (`26.21 -> 35.06 ns/op`).
- **`GATE_CALIBRATION_CONSTANTS` (PASS, provisional single-client):** effective `ns_per_gas = 0.5000` (whole-loop `B0` `TSTORE` rate), largest implied `SSTORE` surcharge at that harness rate `19.18 gas` (`k = 2 seq`; `k = 4 seq = 19.01`, `k = 8 seq = 18.51`; paired per-round medians `~18.1–18.8 gas` with `3/11` rounds > `20` on `k = 2` and `k = 4`), worst `SPROTECT` declaration `41.02 ns` = `82.04 gas` (`<= 100.00 gas`; normal `k = 1/4/8` declarations `19.86 / 8.24 / 4.83 ns`). The standalone warm no-op `SSTORE` opcode rate implies roughly `1.8–1.9×` as much gas for the same check delta, so the harness gate supports provisional calibration at its chosen reference rate.
- **`GATE_DEPTH_SCALING` (PASS, paired ABBA):** `depth 1..1024` (`1,025` frames), `linearity_ratio = 1.111 <= 1.50`. Across `31` balanced ABBA (`B0`/`B1`/`B4`) `--frames-only` pairs (used because unpaired cross-process max-of-64 jitter exceeded `5 ns` even on identical builds), pooled 64-row median `B1 - B0 = +0.694 ns` (`+1.39 gas`), 95% bootstrap CI `[+0.290, +1.411] ns` (upper `+2.82 gas <= 5.00 gas`), within-round `k_drift = 2.025 ns <= 5.00 ns` (recomputed paired row `k`-spread `1.709 ns`). Zero-hook `B4 - B0` control measures `+0.992 ns` (`95% CI [+0.292, +1.762] ns`, `max |B4 - B0| = 3.016 ns`). One row family (`same_account depth = 2`) shows `+4.5` to `+5.7 ns` paired deltas (`worst = +5.717 ns`, `11.43 gas`, exceeding the `5.00`-gas cap that applies to the pooled 95% CI upper bound) vs `0.7` to `2.7 ns` in `B4 - B0`.

`SSTORE` and frame transitions (`MAX_LIVE_RANGES = 8`). Miss times show `seq / rand` in ns/op; throughput columns show randomized `mgas/s`. The two frame columns show `B1 - B0` per frame in ns for same-account (`d = 1`) and `A -> B -> A` (`d = 2`).

| `k` | `B0` seq/rand ns/op | `B1` miss seq/rand ns/op | `B1` hit ns/op | `implied_surcharge` seq/rand (gas) | `B0` `mgas/s` (rand) | `B1` `mgas/s` (rand) | Frame, same account | Frame, `A -> B -> A` |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 26.17 / 26.53 | 27.17 / 28.15 | n/a | 1.99 / 3.24 | 1635.68 | 1617.47 | 1.54 | -1.19 |
| 1 | 26.15 / 26.47 | 35.26 / 35.41 | 202.56 | 18.21 / 17.88 | 1629.36 | 1664.19 | n/a | n/a |
| 2 | 26.11 / 26.41 | 35.70 / 34.44 | 195.80 | 19.18 / 16.06 | 1635.14 | 1684.31 | 1.38 | -0.83 |
| 3 | 26.35 / 26.19 | 35.68 / 34.57 | 189.62 | 18.66 / 16.76 | 1631.97 | 1706.68 | n/a | n/a |
| 4 | 26.38 / 26.34 | 35.89 / 34.89 | 191.73 | 19.01 / 17.10 | 1640.78 | 1704.06 | 1.37 | 0.57 |
| 6 | 26.55 / 26.45 | 35.36 / 35.09 | 198.65 | 17.63 / 17.27 | 1633.96 | 1679.66 | n/a | n/a |
| 8 | 26.41 / 26.21 | 35.66 / 35.06 | 197.51 | 18.51 / 17.71 | 1641.51 | 1674.61 | 0.71 | -0.25 |
| 7 + full range | 26.13 / 26.00 | 34.08 / 34.11 | 223.96 | 15.90 / 16.23 | 1636.50 | 1718.88 | n/a | n/a |

`B1` sequential `k = 0` with ranges on another account measured `29.47 ns/op` and `1,584.62 mgas/s` (`3.89%` overhead vs `1,648.76` `B0 seq`).

Attribution of the `k = 8` warm no-op miss loop (randomized, ns/op; SoA filter speedup `1.66x` over AoS scan):

| `B0` | `B1` | `B2` | `B3` | `B4` | Layout noise (`B4 - B0`) | Table (`B3 - B4`) | Check (`B1 - B3`) | AoS scan vs SoA filter (`B2 - B1`) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 26.21 | 35.06 | 58.36 | 26.20 | 25.76 | -0.45 | 0.44 | 8.86 | 23.30 |

Creation, `SELFDESTRUCT` and rollback, in ns per iteration:

| Workload | `B0` | `B1`, `k = 0` | `B1`, `k = 8` |
| --- | ---: | ---: | ---: |
| `CREATE` | 872.73 | 867.51 | 836.59 |
| `CREATE2` | 1022.46 | 985.68 | 982.42 |
| `CREATE2` collision | 686.85 | 690.77 | 693.04 |
| Initcode `REVERT` | 572.92 | 547.52 | 549.48 |
| Code-deposit failure | 761.07 | 728.84 | 732.74 |
| `SELFDESTRUCT` | 222.34 | 216.80 | 191.08 |
| `REVERT` rollback | 390.62 | 425.46 | 445.31 |

The patch, harness, raw output, verdict, and environment record are published in [`revm-bench-v120/`](revm-bench-v120/).

The userspace micro-benchmark in [`bench-sprotect/`](bench-sprotect/) measures the data structure alone and is reported separately (isolated userspace data-structure latency on Apple Silicon, not full `revm` execution gas; `29` release tests including a 20,000-step randomized oracle; `check_iters=2_000_000`, `frame_iters=200_000`):

1. **`is_protected` hot-path check (depth = 1):**

| Ranges | Index search | Miss (ns/op) | Hit (ns/op) | Mixed (ns/op) | Unindexed scan, mixed (ns/op) |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 | none | 1.35 | 1.37 | 1.38 | 0.46 |
| 1 | linear | 3.73 | 3.95 | 3.89 | 2.58 |
| 2 | linear | 5.23 | 4.92 | 5.01 | 3.82 |
| 4 | linear | 8.20 | 7.23 | 7.94 | 6.08 |
| 8 | linear | 11.87 | 10.42 | 11.31 | 10.51 |
| 16 | binary | 10.90 | 11.52 | 11.17 | 19.34 |
| 64 | binary | 15.50 | 16.26 | 16.19 | 79.34 |

At 64 ranges, binary search over the sorted index is 4.9x faster than the unindexed scan (`16.19` vs `79.34` ns/op mixed).

2. **O(1) watermark `push_frame` + `pop_frame` and 64-range check latency:**

| Depth | 0 ranges push/pop (ns) | 8 ranges push/pop (ns) | 64 ranges push/pop (ns) | 64 ranges check miss (ns) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 4.32 | 4.70 | 4.69 | 15.56 |
| 4 | 4.47 | 4.92 | 4.83 | 15.99 |
| 16 | 4.33 | 4.75 | 4.89 | 16.07 |
| 64 | 4.41 | 4.82 | 4.80 | 15.63 |
| 256 | 4.55 | 5.38 | 5.03 | 16.13 |

3. **Declaration + frame exit cleanup (`sprotect` x `K` + `pop_frame`):**

| Declarations (`K`) | Total per frame (ns) | Amortized per `sprotect` (ns) |
| ---: | ---: | ---: |
| 1 | 44.42 | 44.42 |
| 8 | 139.17 | 17.40 |
| 64 | 1,106.98 | 17.30 |

4. **Worst-case single declaration (full-range `sprotect` over existing ranges):**

| Existing live ranges | `push_frame` + `sprotect` + `pop_frame` (ns) |
| ---: | ---: |
| 0 | 46.84 |
| 7 | 72.24 |
| 63 | 554.42 |

Cross-checking in `geth`, `nethermind` and `besu` is also required by the draft before Review and is not covered by this plan.
