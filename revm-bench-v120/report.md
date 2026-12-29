# EIP-SPROTECT `revm` Benchmark Gate Report

> **Status:** `real_revm` hardware evaluation — **PASS (ACD-READY)**.

## 1. Run Summary & Environment

| Field | Value |
| --- | --- |
| `run_kind` | `real_revm` |
| `overall_verdict` | `PASS` |
| `acd_ready` | `true` |
| `arch` | `aarch64` |
| `cpu_model` | `Apple M1 Pro` |
| `frame_abba_pairs` | `31` |
| `max_call_depth` | `1024` |
| `max_live_ranges` | `8` |
| `mode` | `full` |
| `os` | `macos` |
| `revm_commit` | `6b2e655b91f21c3a21770bed78def5b379ed1d17` |
| `rounds` | `11` |
| `rust_version` | `rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)` |
| `shuffle_seed` | `0x5350524f54454354` |
| `spec_id` | `OSAKA` |
| `sprotect_gas` | `100` |
| `sprotect_opcode` | `0xae` |

## 2. Acceptance Gate Verdicts

| Gate | Verdict | Measured | Threshold | Detail |
| --- | --- | --- | --- | --- |
| `GATE_PROVENANCE_AND_SYNTHETIC_LABEL` | **PASS** | real_revm | valid run_kind + pinned environment (when real_revm) | ok |
| `GATE_REAL_HARDWARE_REQUIRED` | **PASS** | real_revm | real_revm | real revm hardware provenance declared |
| `GATE_REQUIRED_BUILDS` | **PASS** | B0,B1,B2,B3,B4 | B0,B1,B2,B3,B4 | all B0-B4 builds declared |
| `GATE_ZERO_DB_LOAD` | **PASS** | max_db_delta=0, max_host_delta=0 | 0 extra host/DB loads on every cold/warm blocked path | zero extra host/DB loads verified |
| `GATE_REQUIRED_SCENARIOS` | **PASS** | missing=0 | 0 missing scenarios (B0-B4, k0..k8 plus 7 ranges and a full range, CREATE/CREATE2, depth 1..1024) | all required scenarios present |
| `GATE_MGAS_THROUGHPUT` | **PASS** | max_measured_sstore_overhead=3.89% (k0_other_account), b1_min_mgas=1584.62, tstore_overhead=2.46%, non_user_overhead=0.09% | sstore <= 15.00%, tstore <= 3.00%, non_user <= 2.00%, b1_mgas >= 150.00 | all throughput & control gates within limits |
| `GATE_CALIBRATION_CONSTANTS` | **PASS** | harness_ns_per_gas=0.5000 (B0 whole-loop TSTORE), implied_surcharge=19.18 gas (k2), implied_sprotect=82.04 gas | surcharge <= 20.00 gas, sprotect <= 100.00 gas | within provisional caps at the harness reference rate |
| `GATE_DEPTH_SCALING` | **PASS** | linearity_ratio=1.111, k_drift=2.025 ns, max_frames=1025 | monotonic + ratio <= 1.50, k_drift <= 5.00 ns, depth 0..=1024 (1025 frames) | depth scaling monotonic/linear and O(1) watermark confirmed |
| `GATE_LIFECYCLE_AND_CREATE` | **PASS** | draft_case_checks=22/22, create2_collision_k8_vs_k0=0.33% | B1/B2 correctness, all draft-case harness checks, exactly-once + CREATE/CREATE2 isolation, collision overhead <= 5.00% | all correctness and CREATE/CREATE2 lifecycle gates passed |

The pinned v120 patch exercises 20 native, 1 emulated and 1 partial draft case. Case 21 uses two separate committed transactions (native EIP-8141 frames N/A). Case 19 covers `SELFDESTRUCT` only (`SETSELFDELEGATE` N/A on the prototype).

The throughput maximum refers to the measured suite. The v120 run did not separately benchmark unbound-frame hash-map lookups with live ranges on many distinct protected accounts.

The implied surcharge uses the harness whole-loop reference. At the standalone warm no-op `SSTORE` opcode rate (net time per 100 gas), the same time delta implies 1.91× as much gas.

### Warnings

- k8 deltas below layout noise should be treated as inconclusive (range table)
- worst single-row paired frame delta (+5.717 ns, 11.43 gas) exceeds the 5.00 gas cap applied to the pooled 95% CI upper bound

## 3. `SSTORE` Hot Path & Frame Transition Summary

| Case | `B0` seq/rand (ns/op) | `B1` miss seq/rand (ns/op) | `B1` hit (ns/op) | `implied_surcharge` seq/rand (gas) | `B0` `mgas/s` (rand) | `B1` `mgas/s` (rand) | Overhead rand (%) | Frame same `d=1` (ns) | Frame `A->B->A` `d=2` (ns) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `k0` | 26.17 / 26.53 | 27.17 / 28.15 | n/a | 1.99 / 3.24 | 1635.68 | 1617.47 | 1.11% | 1.54 | -1.19 |
| `k1` | 26.15 / 26.47 | 35.26 / 35.41 | 202.56 | 18.21 / 17.88 | 1629.36 | 1664.19 | -2.14% | n/a | n/a |
| `k2` | 26.11 / 26.41 | 35.70 / 34.44 | 195.80 | 19.18 / 16.06 | 1635.14 | 1684.31 | -3.01% | 1.38 | -0.83 |
| `k3` | 26.35 / 26.19 | 35.68 / 34.57 | 189.62 | 18.66 / 16.76 | 1631.97 | 1706.68 | -4.58% | n/a | n/a |
| `k4` | 26.38 / 26.34 | 35.89 / 34.89 | 191.73 | 19.01 / 17.10 | 1640.78 | 1704.06 | -3.86% | 1.37 | 0.57 |
| `k6` | 26.55 / 26.45 | 35.36 / 35.09 | 198.65 | 17.63 / 17.27 | 1633.96 | 1679.66 | -2.80% | n/a | n/a |
| `k8` | 26.41 / 26.21 | 35.66 / 35.06 | 197.51 | 18.51 / 17.71 | 1641.51 | 1674.61 | -2.02% | 0.71 | -0.25 |
| `7 + full range` | 26.13 / 26.00 | 34.08 / 34.11 | 223.96 | 15.90 / 16.23 | 1636.50 | 1718.88 | -5.03% | n/a | n/a |

B1 sequential `k = 0` with ranges on another account measured 29.47 ns/op and 1584.62 mgas/s.

## 4. `B0`–`B4` Attribution (`k = 8`, randomized warm no-op `SSTORE`)

| `B0` | `B1` | `B2` | `B3` | `B4` | Layout noise (`B4-B0`) | Table (`B3-B4`) | Check (`B1-B3`) | AoS scan vs SoA filter (`B2-B1`) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 26.21 | 35.06 | 58.36 | 26.20 | 25.76 | -0.45 | 0.44 | 8.86 | 23.30 |

## 5. Depth Scaling (`depth = 1, 2, 4, 8, 16, 64, 256, 1024`, `k = 0, 2, 4, 8`)

Paired ABBA estimator (31 rounds, `balanced_abba_B0_B1_B4`): pooled 64-row median `B1 - B0` = **+0.694 ns** (+1.39 gas), 95% bootstrap CI = [`+0.290`, `+1.411`] ns (upper bound **2.82 gas**), within-round max `k_drift` = **2.025 ns**, worst single-row paired delta = `+5.717 ns` (11.43 gas). Layout-noise control (`B4 - B0`, inert build, zero hook executed): pooled median = `+0.992 ns`, 95% CI = [`+0.292`, `+1.762`] ns, max `|B4 - B0|` = `3.016 ns`.

| Mode | Depth | `k` | `B0` chain (ns) | `B1` chain (ns) | `B1` per frame (ns) | Unpaired `B1 - B0` (ns) | Paired `B1 - B0` (ns) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `same_account` | 1 | 0 | 196.49 | 198.03 | 198.03 | 1.54 | +1.724 |
| `same_account` | 2 | 0 | 408.55 | 418.00 | 209.00 | 4.73 | +5.630 |
| `same_account` | 4 | 0 | 790.06 | 797.63 | 199.41 | 1.89 | +1.694 |
| `same_account` | 8 | 0 | 1550.46 | 1557.62 | 194.70 | 0.90 | +0.880 |
| `same_account` | 16 | 0 | 3086.67 | 3081.95 | 192.62 | -0.30 | -0.549 |
| `same_account` | 64 | 0 | 12045.24 | 12121.41 | 189.40 | 1.19 | +0.656 |
| `same_account` | 256 | 0 | 49983.09 | 50108.06 | 195.73 | 0.49 | +0.046 |
| `same_account` | 1024 | 0 | 204843.62 | 205703.12 | 200.88 | 0.84 | +1.485 |
| `same_account` | 1 | 2 | 196.84 | 198.22 | 198.22 | 1.38 | +1.516 |
| `same_account` | 2 | 2 | 405.75 | 417.12 | 208.56 | 5.69 | +4.588 |
| `same_account` | 4 | 2 | 788.80 | 798.95 | 199.74 | 2.54 | +2.126 |
| `same_account` | 8 | 2 | 1549.24 | 1560.91 | 195.11 | 1.46 | +1.292 |
| `same_account` | 16 | 2 | 3084.07 | 3080.24 | 192.52 | -0.24 | -0.168 |
| `same_account` | 64 | 2 | 12080.73 | 12114.91 | 189.30 | 0.53 | +0.819 |
| `same_account` | 256 | 2 | 50095.06 | 50203.12 | 196.11 | 0.42 | +0.600 |
| `same_account` | 1024 | 2 | 204875.00 | 205901.00 | 201.08 | 1.00 | +1.485 |
| `same_account` | 1 | 4 | 196.63 | 198.00 | 198.00 | 1.37 | +1.379 |
| `same_account` | 2 | 4 | 407.71 | 415.96 | 207.98 | 4.12 | +4.506 |
| `same_account` | 4 | 4 | 788.72 | 797.24 | 199.31 | 2.13 | +2.731 |
| `same_account` | 8 | 4 | 1546.75 | 1567.42 | 195.93 | 2.58 | +1.734 |
| `same_account` | 16 | 4 | 3078.78 | 3078.86 | 192.43 | 0.01 | -0.529 |
| `same_account` | 64 | 4 | 12078.45 | 12104.49 | 189.13 | 0.41 | +0.580 |
| `same_account` | 256 | 4 | 49932.28 | 50220.06 | 196.17 | 1.12 | +0.092 |
| `same_account` | 1024 | 4 | 204911.38 | 204958.25 | 200.15 | 0.05 | +0.676 |
| `same_account` | 1 | 8 | 197.23 | 197.94 | 197.94 | 0.71 | +0.997 |
| `same_account` | 2 | 8 | 405.24 | 419.62 | 209.81 | 7.19 | +5.717 |
| `same_account` | 4 | 8 | 789.79 | 797.79 | 199.45 | 2.00 | +1.302 |
| `same_account` | 8 | 8 | 1547.57 | 1567.83 | 195.98 | 2.53 | +1.689 |
| `same_account` | 16 | 8 | 3080.57 | 3078.86 | 192.43 | -0.11 | -0.600 |
| `same_account` | 64 | 8 | 12077.15 | 12083.01 | 188.80 | 0.09 | +0.310 |
| `same_account` | 256 | 8 | 49924.47 | 50039.06 | 195.47 | 0.45 | +0.697 |
| `same_account` | 1024 | 8 | 205343.75 | 205916.75 | 201.09 | 0.56 | +1.882 |
| `cross_account` | 1 | 0 | 218.50 | 219.95 | 219.95 | 1.44 | +0.417 |
| `cross_account` | 2 | 0 | 467.84 | 465.47 | 232.74 | -1.19 | -0.458 |
| `cross_account` | 4 | 0 | 949.73 | 952.13 | 238.03 | 0.60 | +0.692 |
| `cross_account` | 8 | 0 | 1868.94 | 1836.79 | 229.60 | -4.02 | -1.195 |
| `cross_account` | 16 | 0 | 3661.05 | 3654.62 | 228.41 | -0.40 | -0.900 |
| `cross_account` | 64 | 0 | 14371.42 | 14349.28 | 224.21 | -0.35 | -1.139 |
| `cross_account` | 256 | 0 | 58744.78 | 59183.59 | 231.19 | 1.71 | +1.663 |
| `cross_account` | 1024 | 0 | 235213.62 | 238250.00 | 232.67 | 2.97 | +2.035 |
| `cross_account` | 1 | 2 | 218.84 | 219.55 | 219.55 | 0.71 | +0.900 |
| `cross_account` | 2 | 2 | 468.03 | 466.36 | 233.18 | -0.83 | -0.432 |
| `cross_account` | 4 | 2 | 946.64 | 949.34 | 237.34 | 0.68 | +0.509 |
| `cross_account` | 8 | 2 | 1855.96 | 1841.27 | 230.16 | -1.84 | -1.414 |
| `cross_account` | 16 | 2 | 3656.74 | 3629.80 | 226.86 | -1.68 | -0.519 |
| `cross_account` | 64 | 2 | 14394.52 | 14405.60 | 225.09 | 0.17 | -0.219 |
| `cross_account` | 256 | 2 | 58778.66 | 58925.78 | 230.18 | 0.57 | +1.144 |
| `cross_account` | 1024 | 2 | 235541.75 | 237177.12 | 231.62 | 1.60 | +2.208 |
| `cross_account` | 1 | 4 | 219.52 | 219.70 | 219.70 | 0.18 | +0.371 |
| `cross_account` | 2 | 4 | 467.89 | 469.03 | 234.52 | 0.57 | +0.458 |
| `cross_account` | 4 | 4 | 948.42 | 950.83 | 237.71 | 0.60 | +0.854 |
| `cross_account` | 8 | 4 | 1859.62 | 1842.24 | 230.28 | -2.17 | -0.651 |
| `cross_account` | 16 | 4 | 3658.29 | 3639.32 | 227.46 | -1.19 | -1.185 |
| `cross_account` | 64 | 4 | 14350.91 | 14391.28 | 224.86 | 0.63 | +0.570 |
| `cross_account` | 256 | 4 | 58792.97 | 59006.50 | 230.49 | 0.83 | +1.439 |
| `cross_account` | 1024 | 4 | 235437.38 | 237390.62 | 231.83 | 1.91 | +1.490 |
| `cross_account` | 1 | 8 | 218.64 | 219.93 | 219.93 | 1.29 | +1.607 |
| `cross_account` | 2 | 8 | 467.73 | 467.22 | 233.61 | -0.25 | -0.092 |
| `cross_account` | 4 | 8 | 948.69 | 950.85 | 237.71 | 0.54 | +0.412 |
| `cross_account` | 8 | 8 | 1863.48 | 1846.56 | 230.82 | -2.12 | -0.768 |
| `cross_account` | 16 | 8 | 3660.89 | 3669.68 | 229.35 | 0.55 | -0.620 |
| `cross_account` | 64 | 8 | 14428.71 | 14456.05 | 225.88 | 0.43 | +0.086 |
| `cross_account` | 256 | 8 | 58733.06 | 59040.34 | 230.63 | 1.20 | +1.531 |
| `cross_account` | 1024 | 8 | 235208.38 | 237583.38 | 232.02 | 2.32 | +1.414 |

## 6. Creation (`CREATE`/`CREATE2`), `SELFDESTRUCT` and Rollback (ns/iter)

| Workload | `B0` | `B1`, `k = 0` | `B1`, `k = 8` |
| --- | ---: | ---: | ---: |
| `create` | 872.73 | 867.51 | 836.59 |
| `create2` | 1022.46 | 985.68 | 982.42 |
| `create2_collision` | 686.85 | 690.77 | 693.04 |
| `initcode_revert` | 572.92 | 547.52 | 549.48 |
| `code_deposit_failure` | 761.07 | 728.84 | 732.74 |
| `selfdestruct` | 222.34 | 216.80 | 191.08 |
| `revert_rollback` | 390.62 | 425.46 | 445.31 |

## 7. Zero-DB-Load Invariant Counters

| Scenario | Extra Host Loads | Extra State-DB Loads |
| --- | ---: | ---: |
| `sstore_blocked_cold` | 0 | 0 |
| `sstore_blocked_warm` | 0 | 0 |
| `selfdestruct_blocked` | 0 | 0 |
| `depth_1024_stress` (frames=1025) | 0 | 0 |
