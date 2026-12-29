<!-- SPDX-License-Identifier: MIT -->
# `bench-harness` — EIP-SPROTECT `B0`–`B4` Benchmark Gate & Report Emitter

Offline Python 3.9+ (standard library only) evaluation gate and report generator for [`REVM_BENCH_PLAN.md`](../REVM_BENCH_PLAN.md). File output uses POSIX no-follow path traversal on macOS and Linux.

`eval_bench_report.py` ingests structured `B0`–`B4` benchmark JSON summaries and/or Rust Criterion `new/estimates.json` directories, enforces fail-closed acceptance gates, and emits deterministic Markdown (formatted for Ethereum Magicians / ACD review), CSV, and JSON verdict artifacts.

## What It Enforces

1. **Provenance & Synthetic Isolation (`GATE_PROVENANCE_AND_SYNTHETIC_LABEL`, `GATE_REAL_HARDWARE_REQUIRED`)**
   - The summary must declare `run_kind` as `"real_revm"` or `"synthetic"`. Criterion data inherits its declaration from a separate manifest in the Criterion directory.
   - Synthetic inputs are visibly bannered in Markdown, tagged on every CSV row (`run_kind=synthetic`), and always marked `acd_ready: false` in JSON so synthetic test runs can never be mistaken for real `revm` hardware numbers.
   - Pass `--require-real-revm` to fail the release gate on synthetic data.
   - Real `revm` runs require pinned environment metadata (`revm_commit`, `spec_id`, `rust_version`, `cpu_model`, `os`, `arch`, unassigned `sprotect_opcode` byte, `max_call_depth = 1024`).
2. **Build & Scenario Completeness (`GATE_REQUIRED_BUILDS`, `GATE_REQUIRED_SCENARIOS`)**
   - Requires all five builds (`B0`, `B1`, `B2`, `B3`, `B4`) for `k = 8` attribution (`B4 - B0` layout noise, `B3 - B4` range table, `B1 - B3` `SSTORE` check, `B2 - B1` lookup layout). `B1` checks a structure-of-arrays (SoA) table with an 8-lane SIMD filter (128-bit/256-bit SIMD), and `B2` scans an array of structures (AoS) linearly.
   - Requires the full `SSTORE` sweep (`k in {0, 1, 2, 3, 4, 6, 8}` plus `15_segments`) in sequential and randomized miss orders, hits (`k > 0`), and a second B1 `k = 0` case with ranges live on another account. The `TSTORE` control uses the full `k` sweep.
   - Requires `SPROTECT` declarations (`k1`, `k4`, `k8`, `worst_case_7_plus_full`), `non_users` (`B0`, `B1`, `B4`), all 7 lifecycle workloads (`create`, `create2`, `create2_collision`, `initcode_revert`, `code_deposit_failure`, `selfdestruct`, `revert_rollback`), and `depth_1024_stress`.
3. **Zero-DB-Load Invariant (`GATE_ZERO_DB_LOAD`)**
   - Requires separate `host_loads_delta` and `db_loads_delta` counters for blocked cold/warm `SSTORE`, blocked `SELFDESTRUCT`, and `depth_1024_stress`. Both counters must equal zero.
4. **Throughput & Calibration (`GATE_MGAS_THROUGHPUT`, `GATE_CALIBRATION_CONSTANTS`)**
   - Computes `mgas/s = 1000 * gas_consumed / loop_time_ns` from the whole loop and gates `B0 -> B1` regression against `--max-overhead-pct`. A real run requires the absolute `--min-mgas-per-s` floor fixed before measurement. If the slowest B1 loop at `k = 8` or `15_segments` misses the floor, the harness checks its corresponding B0 loop to determine whether the hardware can decide the gate.
   - Uses the smaller of the B0 warm no-op `SSTORE` and `TSTORE` loop times per gas. Gates `implied_surcharge` at `k = 8`, including `15_segments`, and `implied_sprotect` against configurable gas limits (default `20.0` and `100.0` gas).
   - Gates the absolute `TSTORE` control change across the full sweep and the `non_users` regression.
5. **Depth Scaling & `O(1)` Watermarks (`GATE_DEPTH_SCALING`)**
   - Verifies strict chain-time monotonicity and bounded per-frame linearity across `depth in {1, 2, 4, 8, 16, 64, 256, 1024}` for `k in {0, 2, 4, 8}` on both `same_account` and `cross_account` (`A -> B -> A`). The timing depth counts nested transitions from the depth-zero root, which also counts toward the boundary stress test's total frame count.
   - Verifies `B1 - B0` per-frame watermark overhead stays flat across `k = 0, 2, 4, 8` and validates the `0..=1024` (`1025`-frame) call-depth overflow boundary.
6. **Lifecycle & Creation Isolation (`GATE_LIFECYCLE_AND_CREATE`)**
   - Requires 22/22 B1 draft test cases, exactly-once truncation, `CREATE`/`CREATE2` non-inheritance, lookup-vs-linear differential parity, and bounded `CREATE2` collision overhead (`B1_k8` vs. `B1_k0`, `--max-create2-collision-k8-overhead-pct`, default `5.0`). Set `correctness.b2_correctness_passed` after B2 passes the same correctness gate.

## Usage

### Evaluate a structured summary JSON

```bash
python3 -B bench-harness/eval_bench_report.py \
  --input path/to/revm_summary.json \
  --min-mgas-per-s 150.0 \
  --out-md report.md \
  --out-csv report.csv \
  --out-json verdict.json
```

### Merge Criterion `new/estimates.json` timings with a metadata JSON

```bash
python3 -B bench-harness/eval_bench_report.py \
  --input run_meta.json \
  --criterion-dir target/criterion \
  --allowed-root path/to/workspace \
  --max-overhead-pct 15.0 \
  --min-mgas-per-s 150.0 \
  --require-real-revm \
  --out-md report.md \
  --out-csv report.csv \
  --out-json verdict.json
```

Paths in this example are relative to `--allowed-root`. Use a symlink-free path for the root and all output directories.

Input, Criterion and output paths cannot contain a component named `.env*` (for example `.env`, `.env.local` or `.envrc`, in any letter case). The harness refuses such a path without opening it and exits with code `2`.

For a real Criterion run, record `{"run_kind":"real_revm"}` in `run_provenance.json` at the Criterion directory root. This declaration applies to every timing file in that tree. A missing manifest, a synthetic manifest, or an estimate explicitly marked `"run_kind":"synthetic"` keeps the merged report watermarked. The harness relies on the provenance declarations made by the run producer.

Metadata for each overlaid `SSTORE`, `TSTORE`, and declaration entry must give a positive integer `ops_per_loop` and a measured `control_loop_time_ns`. The harness computes `ns_op = (Criterion median - control_loop_time_ns) / ops_per_loop` and uses the whole-loop median for throughput. For a blocked `SSTORE` hit, use the matching loop with a child that halts for another reason as the control. Structured summaries supply already normalized `ns_op` values directly. Reports retain the raw Criterion medians and confidence bounds.

Canonical Criterion directory paths recognized under `--criterion-dir`:

| Benchmark Group | Relative Path under `--criterion-dir` |
| --- | --- |
| `SSTORE` miss (sequential / randomized) | `sstore_miss_{seq,rand}/<B0..B4>/<kN\|15_segments>/new/estimates.json` |
| `SSTORE` miss with ranges on another account | `sstore_miss_seq/B1/k0_other_account/new/estimates.json` |
| `SSTORE` hit | `sstore_hit/B1/<kN\|15_segments>/new/estimates.json` |
| `TSTORE` control | `tstore_control/<B0\|B1>/<kN>/new/estimates.json` |
| `SPROTECT` declaration | `sprotect_decl/B1/<k1\|k4\|k8\|worst_case_7_plus_full>/new/estimates.json` |
| Frame transitions | `frame_{same,cross}_account/<B0\|B1>/d<depth>_k<k>/new/estimates.json` |
| Lifecycle & creation | `lifecycle/<B0\|B1_k0\|B1_k8>/<workload>/new/estimates.json` |
| Non-users | `non_users/<B0\|B1\|B4>/new/estimates.json` |
| Depth-1024 stress | `depth_1024_stress/<B0\|B1>/new/estimates.json` |

### Exit Codes

| Code | Meaning |
| ---: | --- |
| `0` | All active acceptance gates passed |
| `1` | One or more acceptance gates failed (reports still written) |
| `2` | Invalid JSON, schema/numeric error, path traversal/symlink/`.env*` refusal, or CLI error |

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s bench-harness -p "test_*.py" -v
ruff check --no-cache bench-harness
```

## License

Released under the [MIT License](../LICENSE).
