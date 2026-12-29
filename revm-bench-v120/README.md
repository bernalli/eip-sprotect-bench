<!-- SPDX-License-Identifier: MIT -->
# `revm v120` `SPROTECT` Benchmark Artifacts

This directory stores the patch, raw summary, gate verdict, and generated reports from the full `B0`–`B4` evaluation of the [EIP-8592](../EIPS/eip-8592.md) opcode `SPROTECT(first, last)` on `bluealloy/revm v120` (`SpecId::OSAKA`, benchmark-only opcode byte `0xae`).

> **Status.** Full hardware run completed on Apple M1 Pro (`11` full rounds + `31` balanced ABBA `B0`/`B1`/`B4` frame pairs): **9/9 acceptance gates PASS** (`acd_ready = true`, 2 warnings: `k8` `B3 - B4` layout noise and localized `same_account depth = 2` worst single-row frame delta `11.43 gas > 5.00 gas` pooled-CI cap). Provisional constants (`SPROTECT_GAS = 100`, `MAX_LIVE_RANGES = 8`, `SSTORE_BOUND_SURCHARGE = 20`) fall within caps on this single client (`revm v120`, Apple M1 Pro / macOS), with `k2 seq` (`19.18 gas`) close to the `20`-gas cap. Cross-checks on `geth`, `nethermind`, and `besu` remain required before the EIP leaves `Draft`.

## Contents

| File | Description |
| --- | --- |
| [`revm-v120-sprotect.patch`](revm-v120-sprotect.patch) | Complete patch against `bluealloy/revm` commit `6b2e655b91f21c3a21770bed78def5b379ed1d17` adding `SPROTECT` behind mutually exclusive Cargo features and the `bins/sprotect-bench` runner |
| [`summary.json`](summary.json) | Raw merged `B0`–`B4` benchmark summary (`run_kind: "real_revm"`, `mode: "full"`) |
| [`verdict.json`](verdict.json) | Machine-readable gate evaluation emitted by `eval_bench_report.py` |
| [`report.md`](report.md) | Human-readable report emitted by `eval_bench_report.py` |
| [`report.csv`](report.csv) | Tabular CSV export emitted by `eval_bench_report.py` |

## Pinned environment

| Field | Value |
| --- | --- |
| Upstream repository | `bluealloy/revm` (`v120`) |
| Commit | `6b2e655b91f21c3a21770bed78def5b379ed1d17` |
| Hardfork (`spec_id`) | `OSAKA` |
| Benchmark opcode | `0xae` (unassigned byte; not a proposed assignment) |
| Provisional parameters | `SPROTECT_GAS = 100`, `MAX_LIVE_RANGES = 8`, `SSTORE_BOUND_SURCHARGE = 20`, `max_call_depth = 1024` |
| Rounds | `11` full rounds + `31` balanced ABBA (`B0`/`B1`/`B4`) `--frames-only` pairs |
| Toolchain | `rustc 1.100.1 (20ddd0171 2026-11-25) (Homebrew)` |
| Hardware / OS | `Apple M1 Pro`, `aarch64`, `macos` |
| Shuffle seed | `0x5350524f54454354` |

## Reproducing the run

### 1. Apply the patch

```bash
git clone https://github.com/bluealloy/revm.git
cd revm
git checkout 6b2e655b91f21c3a21770bed78def5b379ed1d17
git apply path/to/revm-v120-sprotect.patch
```

### 2. Run correctness and regression tests

```bash
# B1 (SoA range filter): 33/33 tests
cargo test --release -p sprotect-bench --features sprotect-full

# B2 (AoS linear scan): 33/33 tests
cargo test --release -p sprotect-bench --features sprotect-linear

# Stock revm regression check: 98/98 tests reported on v120
cargo test --release -p revm
```

### 3. Build and execute `B0`–`B4`

The `B0`–`B4` Cargo features in `bins/sprotect-bench/Cargo.toml` are mutually exclusive:

| Build | Feature flag | Description |
| --- | --- | --- |
| `B0` | *(none / default)* | Stock `revm` (`SPROTECT` replaced by two `POP`s in bytecode) |
| `B1` | `sprotect-full` | Full `SPROTECT` with a SoA range filter and lazy watermark derivation at `SSTORE` and `SELFDESTRUCT`. Only declaring frames save a watermark for exit cleanup. |
| `B2` | `sprotect-linear` | `B1` using AoS linear scan over entries below watermark |
| `B3` | `sprotect-no-sstore-check` | `B1` with the `SSTORE` range check compiled out |
| `B4` | `sprotect-inert` | `B0` plus inert `SPROTECT` opcode and unused struct fields |

```bash
mkdir -p out

cargo build --release -p sprotect-bench
./target/release/sprotect-bench --build B0 --out out/B0.json

cargo build --release -p sprotect-bench --features sprotect-full
./target/release/sprotect-bench --build B1 --out out/B1.json

cargo build --release -p sprotect-bench --features sprotect-linear
./target/release/sprotect-bench --build B2 --out out/B2.json

cargo build --release -p sprotect-bench --features sprotect-no-sstore-check
./target/release/sprotect-bench --build B3 --out out/B3.json

cargo build --release -p sprotect-bench --features sprotect-inert
./target/release/sprotect-bench --build B4 --out out/B4.json

./target/release/sprotect-bench --merge out --out out/summary.json
```

Pass `--quick` to each `--build` invocation for a short smoke run with fewer iterations.

### 4. Validate with `eval_bench_report.py`

From the root of this repository:

```bash
python3 -B bench-harness/eval_bench_report.py \
  --input revm-bench-v120/summary.json \
  --require-real-revm \
  --min-mgas-per-s 150.0 \
  --out-md report.md \
  --out-csv report.csv \
  --out-json verdict.json
```

This command exits with status `0` (`9/9` acceptance gates PASS, zero schema errors, `2` warnings: `k8` range-table delta `B3 - B4` below layout noise, and worst single-row paired frame delta `11.43 gas > 5.00 gas` pooled-CI cap). The generated `report.md`, `report.csv`, and `verdict.json` match the committed files byte for byte.

## Gate summary (9/9 PASS)

All nine functional, provenance, zero-DB-load, throughput, calibration, and depth-scaling gates pass on this single-client benchmark (`revm v120`, Apple M1 Pro / macOS).

| Gate | Verdict | Measured | Threshold |
| --- | --- | --- | --- |
| `GATE_PROVENANCE_AND_SYNTHETIC_LABEL` | **PASS** | `real_revm` | Valid `run_kind` + pinned environment |
| `GATE_REAL_HARDWARE_REQUIRED` | **PASS** | `real_revm` | `real_revm` |
| `GATE_REQUIRED_BUILDS` | **PASS** | `B0,B1,B2,B3,B4` | `B0,B1,B2,B3,B4` |
| `GATE_ZERO_DB_LOAD` | **PASS** | `max_db_delta=0`, `max_host_delta=0` | `0` extra host/DB loads on blocked paths |
| `GATE_REQUIRED_SCENARIOS` | **PASS** | `missing=0` | All `B0`–`B4`, `k0..k8+15seg`, `CREATE`/`CREATE2`, `depth 1..1024` |
| `GATE_LIFECYCLE_AND_CREATE` | **PASS** | 20 native, 1 emulated, 1 partial (see coverage below), `create2_collision_k8_vs_k0=0.33%` | Correctness, exactly-once, isolation, collision `<= 5.00%` |
| `GATE_MGAS_THROUGHPUT` | **PASS** | `max_measured_sstore_overhead=3.89%` (`k0_other_account`), `b1_min_mgas=1584.62`, `tstore_overhead=2.46%`, `non_user_overhead=0.09%` | `sstore <= 15.00%`, `tstore <= 3.00%`, `non_user <= 2.00%`, `b1_mgas >= 150.00` |
| `GATE_CALIBRATION_CONSTANTS` | **PASS** | `harness_ns_per_gas=0.5000` (whole-loop `B0 TSTORE`), `implied_surcharge=19.18 gas` (`k2`), `implied_sprotect=82.04 gas` | `surcharge <= 20.00 gas`, `sprotect <= 100.00 gas` |
| `GATE_DEPTH_SCALING` | **PASS** | `linearity_ratio=1.111`, `k_drift=2.025 ns`, `max_frames=1025` | Monotonic + `ratio <= 1.50`, `k_drift <= 5.00 ns`, `depth 0..=1024` |

## Key takeaways

- **Correctness and isolation hold:** 20 native cases, 1 emulated (case 21 via two separate committed transactions, native EIP-8141 frames N/A), 1 partial (case 19 `SELFDESTRUCT` only, `SETSELFDELEGATE` N/A on the prototype), `33/33` unit tests on both `B1` and `B2` (including EIP-2200 stipend ordering before the `20`-gas surcharge), `0` extra host or state-DB loads on cold/warm blocked `SSTORE` and blocked `SELFDESTRUCT`, `1,025` nested frames (`depth 0..=1024`) with overflow halt preserving the caller watermark, and `0.33%` `CREATE2` collision delta (`k=8` vs `k=0`).
- **SoA filter beats AoS scan:** at `k = 8` randomized warm no-op `SSTORE`, `B0 = 26.21 ns/op`, `B1 = 35.06 ns/op` (`check = B1 - B3 = +8.86 ns`, `table = B3 - B4 = +0.44 ns` below `|B4 - B0| = 0.45 ns` layout noise, inconclusive), and `B2 = 58.36 ns/op` (`1.66x` speedup for the SoA filter).
- **Throughput and raw wall-clock time:** `B1` stays well above the `150 Mgas/s` floor (`1,584.62 Mgas/s` minimum in this suite on `k = 0` with ranges on another account, `3.89%` overhead vs `1,648.76` `B0 seq`, paying the lookup without a surcharge; `1,617.47 Mgas/s` on `k = 0 rand`; `1,674.61 Mgas/s` on `k = 8 rand`). This was the worst measured `SSTORE` throughput overhead. The run did not separately benchmark unbound-frame hash-map lookups with live ranges on many distinct protected accounts. On `k = 8 rand`, `Mgas/s` rises `+2.02%` (`-2.02%` overhead, `1,641.51 -> 1,674.61`) only because `B1` bills `+20 gas/op` (`1,392,647` vs `1,228,807 gas`); raw wall-clock time increases `+11.1%` over the whole loop (`748,583 -> 831,625 ns`) and `+33.8%` net per op (`26.21 -> 35.06 ns/op`).
- **Provisional constant calibration (single-client caveat):** against the whole-loop `TSTORE` reference `ns_per_gas = 0.5000`, worst-case declaration `worst_case_7_plus_full` costs `41.02 ns` (`82.04 gas <= 100 gas`; normal `k = 1/4/8` declarations cost `19.86 / 8.24 / 4.83 ns`). The largest implied `SSTORE` surcharge at that harness rate is `19.18 gas` (`k = 2 seq`; `k = 4 seq = 19.01`, `k = 8 seq = 18.51`). Paired per-round medians sit around `18.1–18.8 gas`, with `3/11` individual rounds exceeding `20 gas` on `k = 2` and `k = 4`, so `SSTORE_BOUND_SURCHARGE = 20` remains provisional. The standalone warm no-op `SSTORE` opcode rate implies roughly `1.8–1.9×` as much gas for the same time delta.
- **Paired ABBA frame transitions (`31` balanced `B0`/`B1`/`B4` pairs):** pooled 64-row median `B1 - B0 = +0.694 ns` (`+1.39 gas`), 95% bootstrap CI `[+0.290, +1.411] ns` (upper bound `+2.82 gas <= 5.00 gas`), within-round `k_drift = 2.025 ns <= 5.00 ns` (recomputed paired row `k`-spread `1.709 ns`), and `linearity_ratio = 1.111`. The zero-hook `B4 - B0` inert control measures `+0.992 ns` (`95% CI [+0.292, +1.762] ns`, `max |B4 - B0| = 3.016 ns`). One localized row family (`same_account depth = 2`) shows consistent `+4.5` to `+5.7 ns` paired deltas (`worst = +5.717 ns`, `11.43 gas`, exceeding the `5.00`-gas cap that applies to the pooled 95% CI upper bound) versus `0.7` to `2.7 ns` in `B4 - B0`, emitted as an explicit warning in [`report.md`](report.md).
- **Cross-client work still required:** these measurements cover one client (`revm v120`) on one CPU/OS (`Apple M1 Pro`, `macos`). Cross-client verification on `geth`, `nethermind`, and `besu` remains mandatory before moving past `Draft`.
