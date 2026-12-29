# SPDX-License-Identifier: MIT
"""Unit and adversarial tests for the EIP-SPROTECT B0-B4 benchmark gate harness.

Run:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s bench-harness -p "test_*.py" -v
"""

from __future__ import annotations

import csv
import io
import json
import math
import os
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import eval_bench_report as harness
from eval_bench_report import (
    REQUIRED_DEPTHS,
    REQUIRED_FRAME_KS,
    REQUIRED_LIFECYCLE_WORKLOADS,
    REQUIRED_SSTORE_KS,
    REQUIRED_TSTORE_KS,
    GateThresholds,
    PathSafetyError,
    ValidationError,
    evaluate_benchmark,
    load_criterion_directory,
    load_criterion_estimate,
    load_json_strict,
    main,
    merge_criterion_into_payload,
    render_csv,
    render_json,
    render_markdown,
    sanitize_csv_cell,
    validate_safe_path,
)


def make_loop_sample(
    ns_op: float,
    ops: int = 1000,
    gas_per_op: int = 100,
) -> dict[str, Any]:
    loop_time_ns = ns_op * ops
    gas_consumed = float(ops * gas_per_op)
    return {
        "ns_op": ns_op,
        "loop_time_ns": loop_time_ns,
        "gas_consumed": gas_consumed,
        "ops_per_loop": ops,
    }


def build_valid_payload(*, run_kind: str = "synthetic") -> dict[str, Any]:
    """Construct a complete, passing B0-B4 synthetic or real_revm fixture."""
    sstore_hot_path: dict[str, Any] = {}
    for k in REQUIRED_SSTORE_KS:
        b0_seq = 500.0
        b0_rand = 510.0
        # Slight monotonic increase up to k=8, well within 15% overhead and 20-gas surcharge.
        extra = 0.0 if k == 0 else min(16.0, 2.0 + math.log2(k + 1) * 2.2)
        b1_seq = b0_seq + extra
        b1_rand = b0_rand + extra + 1.0
        entry: dict[str, Any] = {
            "B0": {
                "miss_seq": make_loop_sample(b0_seq),
                "miss_rand": make_loop_sample(b0_rand),
            },
            "B1": {
                "miss_seq": make_loop_sample(b1_seq),
                "miss_rand": make_loop_sample(b1_rand),
            },
        }
        if k == 0:
            entry["B1"]["k0_other_account_miss_seq"] = make_loop_sample(b0_seq + 1.5)
        else:
            entry["B1"]["hit"] = {"ns_op": b1_rand + 4.0}
        if k == 8:
            # B4 layout noise = +2.0 ns; B3 table = +3.0 ns; B1 check = +5.0 ns; B2 linear scan = +65 ns over B1.
            entry["B4"] = {
                "miss_seq": make_loop_sample(b0_seq + 2.0),
                "miss_rand": make_loop_sample(b0_rand + 2.0),
            }
            entry["B3"] = {
                "miss_seq": make_loop_sample(b0_seq + 5.0),
                "miss_rand": make_loop_sample(b0_rand + 5.0),
            }
            entry["B2"] = {
                "miss_seq": make_loop_sample(b1_seq + 60.0),
                "miss_rand": make_loop_sample(b1_rand + 65.0),
            }
        sstore_hot_path[f"k{k}"] = entry

    sstore_hot_path["15_segments"] = {
        "B0": {
            "miss_seq": make_loop_sample(500.0),
            "miss_rand": make_loop_sample(510.0),
        },
        "B1": {
            "miss_seq": make_loop_sample(518.0),
            "miss_rand": make_loop_sample(528.0),
            "hit": {"ns_op": 530.0},
        },
    }

    frame_transitions: dict[str, list[dict[str, Any]]] = {
        "same_account": [],
        "cross_account": [],
    }
    for mode, base_b0, base_delta in (
        ("same_account", 220.0, 4.5),
        ("cross_account", 240.0, 6.0),
    ):
        for depth in REQUIRED_DEPTHS:
            for k in REQUIRED_FRAME_KS:
                # Constant O(1) watermark overhead independent of k (tiny jitter < 0.8 ns).
                jitter = 0.2 * (REQUIRED_FRAME_KS.index(k))
                b0_pf = base_b0 + (0.01 * math.log2(depth + 1))
                b1_pf = b0_pf + base_delta + jitter
                frame_transitions[mode].append(
                    {
                        "depth": depth,
                        "k": k,
                        "b0_chain_ns": round(b0_pf * depth, 4),
                        "b1_chain_ns": round(b1_pf * depth, 4),
                    }
                )

    lifecycle_workloads: dict[str, dict[str, float]] = {}
    for idx, wl in enumerate(REQUIRED_LIFECYCLE_WORKLOADS):
        base = 1200.0 + idx * 150.0
        lifecycle_workloads[wl] = {
            "B0": base,
            "B1_k0": base + 8.0,
            "B1_k8": base + 12.0,
        }

    env = {
        "revm_commit": "abcdef1234567890abcdef1234567890abcdef12",
        "spec_id": "OSAKA",
        "rust_version": "1.85.0",
        "cpu_model": "Apple M3 Max" if run_kind == "real_revm" else "Synthetic Model",
        "os": "darwin",
        "arch": "aarch64",
        "sprotect_opcode": "0x21",
        "sprotect_gas": 100,
        "max_live_ranges": 8,
        "max_call_depth": 1024,
        "eip_8141_in_scope": False,
        "eip_7928_in_scope": False,
    }

    return {
        "schema_version": "1.0.0",
        "run_kind": run_kind,
        "environment": env,
        "builds": ["B0", "B1", "B2", "B3", "B4"],
        "correctness": {
            "draft_cases_passed": 22,
            "draft_cases_total": 22,
            "exactly_once_truncation": True,
            "create_create2_no_inheritance": True,
            "index_matches_linear_scan": True,
            "b2_correctness_passed": True,
            "db_load_checks": [
                {
                    "scenario": "sstore_blocked_cold",
                    "host_loads_delta": 0,
                    "db_loads_delta": 0,
                },
                {
                    "scenario": "sstore_blocked_warm",
                    "host_loads_delta": 0,
                    "db_loads_delta": 0,
                },
                {
                    "scenario": "selfdestruct_blocked",
                    "host_loads_delta": 0,
                    "db_loads_delta": 0,
                },
            ],
        },
        "sstore_hot_path": sstore_hot_path,
        "tstore_control": {
            f"k{k}": {
                "B0": make_loop_sample(480.0 + k / 8),
                "B1": make_loop_sample(483.0 + k / 4),
            }
            for k in REQUIRED_TSTORE_KS
        },
        "sprotect_declaration": {
            "k1": {"ns_op": 45.0},
            "k4": {"ns_op": 90.0},
            "k8": {"ns_op": 140.0},
            "worst_case_7_plus_full": {"ns_op": 420.0},
        },
        "frame_transitions": frame_transitions,
        "lifecycle_workloads": lifecycle_workloads,
        "depth_1024_stress": {
            "max_call_depth": 1024,
            "max_frames_executed": 1025,
            "overflow_depth_1025_halted": True,
            "watermark_preserved_on_overflow": True,
            "host_loads_delta": 0,
            "db_loads_delta": 0,
            "b0_chain_ns": 225_500.0,
            "b1_chain_ns": 230_500.0,
        },
        "non_users": {
            "B0": {"loop_time_ns": 1_000_000.0, "gas_consumed": 200_000.0},
            "B1": {"loop_time_ns": 1_005_000.0, "gas_consumed": 200_000.0},
            "B4": {"loop_time_ns": 1_004_000.0, "gas_consumed": 200_000.0},
        },
    }


def write_criterion_estimate(
    root: Path,
    bench_id: str,
    median_ns: float,
    ci_low_ns: float | None = None,
    ci_high_ns: float | None = None,
) -> Path:
    low = median_ns * 0.98 if ci_low_ns is None else ci_low_ns
    high = median_ns * 1.02 if ci_high_ns is None else ci_high_ns
    target = root / bench_id / "new" / "estimates.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "mean": {
            "confidence_interval": {
                "confidence_level": 0.95,
                "lower_bound": low,
                "upper_bound": high,
            },
            "point_estimate": median_ns,
            "standard_error": (high - low) / 4.0,
        },
        "median": {
            "confidence_interval": {
                "confidence_level": 0.95,
                "lower_bound": low,
                "upper_bound": high,
            },
            "point_estimate": median_ns,
            "standard_error": (high - low) / 4.0,
        },
    }
    target.write_text(json.dumps(doc), encoding="utf-8")
    return target


def gate_by_id(report: harness.EvaluationReport, gid: str) -> harness.GateResult:
    for g in report.gates:
        if g.gate_id == gid:
            return g
    raise AssertionError(f"gate not found: {gid}")


class EvalBenchReportTests(unittest.TestCase):
    # --- 1. Valid synthetic & real_revm runs ---

    def test_01_valid_synthetic_run_passes_and_tags_all_outputs(self) -> None:
        payload = build_valid_payload(run_kind="synthetic")
        report = evaluate_benchmark(payload)
        self.assertTrue(report.passed, [g for g in report.gates if not g.passed])
        self.assertFalse(report.acd_ready)
        self.assertEqual(report.run_kind, "synthetic")

        md = render_markdown(report)
        self.assertIn("SYNTHETIC BENCHMARK DATA", md)
        self.assertIn("[PENDING: revm interpreter benchmark]", md)

        csv_text = render_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertGreater(len(rows), 20)
        self.assertTrue(all(r["run_kind"] == "synthetic" for r in rows))

        parsed_json = json.loads(render_json(report))
        self.assertEqual(parsed_json["run_kind"], "synthetic")
        self.assertFalse(parsed_json["acd_ready"])
        self.assertTrue(parsed_json["passed"])

    def test_02_valid_real_revm_run_is_acd_ready(self) -> None:
        payload = build_valid_payload(run_kind="real_revm")
        report = evaluate_benchmark(
            payload, thresholds=GateThresholds(require_real_revm=True, min_mgas_per_s=150.0)
        )
        self.assertTrue(report.passed, [g for g in report.gates if not g.passed])
        self.assertTrue(report.acd_ready)
        self.assertTrue(gate_by_id(report, "GATE_REAL_HARDWARE_REQUIRED").passed)

        md = render_markdown(report)
        self.assertIn("PASS (ACD-READY)", md)
        self.assertNotIn("SYNTHETIC BENCHMARK DATA", md)

    def test_03_synthetic_rejected_when_require_real_revm_enabled(self) -> None:
        payload = build_valid_payload(run_kind="synthetic")
        report = evaluate_benchmark(
            payload, thresholds=GateThresholds(require_real_revm=True)
        )
        self.assertFalse(report.passed)
        self.assertFalse(report.acd_ready)
        self.assertFalse(gate_by_id(report, "GATE_REAL_HARDWARE_REQUIRED").passed)

    # --- 2. Provenance & environment checks ---

    def test_04_missing_or_invalid_run_kind_rejected(self) -> None:
        for bad in (None, "", "hardware", "revm", 123):
            payload = build_valid_payload()
            payload["run_kind"] = bad
            with self.assertRaises(ValidationError):
                evaluate_benchmark(payload)

    def test_05_real_revm_rejects_unpinned_env_and_assigned_opcode(self) -> None:
        payload = build_valid_payload(run_kind="real_revm")
        payload["environment"]["revm_commit"] = "0000000000"
        payload["environment"]["sprotect_opcode"] = "0x5e"  # MCOPY
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        gate = gate_by_id(report, "GATE_PROVENANCE_AND_SYNTHETIC_LABEL")
        self.assertFalse(gate.passed)
        self.assertIn("all-zero", gate.detail)
        self.assertIn("0x5e", gate.detail)

    def test_06_push0_opcode_0x5f_and_wrong_max_call_depth_rejected(self) -> None:
        payload = build_valid_payload(run_kind="real_revm")
        payload["environment"]["sprotect_opcode"] = "0x5f"  # PUSH0
        payload["environment"]["max_call_depth"] = 512
        report = evaluate_benchmark(payload)
        gate = gate_by_id(report, "GATE_PROVENANCE_AND_SYNTHETIC_LABEL")
        self.assertFalse(gate.passed)
        self.assertIn("0x5f", gate.detail)
        self.assertIn("1024", gate.detail)

    # --- 3. Required builds & scenarios ---

    def test_07_missing_build_b3_fails_builds_and_scenarios(self) -> None:
        payload = build_valid_payload()
        payload["builds"] = ["B0", "B1", "B2", "B4"]
        del payload["sstore_hot_path"]["k8"]["B3"]
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        self.assertFalse(gate_by_id(report, "GATE_REQUIRED_BUILDS").passed)
        self.assertFalse(gate_by_id(report, "GATE_REQUIRED_SCENARIOS").passed)
        self.assertFalse(gate_by_id(report, "GATE_MGAS_THROUGHPUT").passed)

    def test_08_missing_sstore_k2_k8_or_15_segments_fails(self) -> None:
        for missing_key in ("k2", "k8", "15_segments"):
            with self.subTest(missing_key=missing_key):
                payload = build_valid_payload()
                del payload["sstore_hot_path"][missing_key]
                report = evaluate_benchmark(payload)
                self.assertFalse(report.passed)
                gate = gate_by_id(report, "GATE_REQUIRED_SCENARIOS")
                self.assertFalse(gate.passed)
                self.assertIn(missing_key, gate.detail)

    def test_09_missing_b1_hit_on_nonzero_k_fails(self) -> None:
        payload = build_valid_payload()
        del payload["sstore_hot_path"]["k6"]["B1"]["hit"]
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        self.assertFalse(gate_by_id(report, "GATE_REQUIRED_SCENARIOS").passed)

    def test_10_missing_create2_lifecycle_workload_fails(self) -> None:
        payload = build_valid_payload()
        del payload["lifecycle_workloads"]["create2"]
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        gate = gate_by_id(report, "GATE_REQUIRED_SCENARIOS")
        self.assertFalse(gate.passed)
        self.assertIn("lifecycle_workloads.create2", gate.detail)

    def test_11_missing_depth_1024_or_k2_frame_row_fails(self) -> None:
        payload = build_valid_payload()
        payload["frame_transitions"]["cross_account"] = [
            r
            for r in payload["frame_transitions"]["cross_account"]
            if not (r["depth"] == 1024 and r["k"] == 2)
        ]
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        self.assertFalse(gate_by_id(report, "GATE_REQUIRED_SCENARIOS").passed)
        self.assertFalse(gate_by_id(report, "GATE_DEPTH_SCALING").passed)

    # --- 4. Zero-DB-load invariant ---

    def test_12_db_load_delta_nonzero_on_cold_sstore_fails(self) -> None:
        payload = build_valid_payload()
        payload["correctness"]["db_load_checks"][0]["db_loads_delta"] = 1
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        gate = gate_by_id(report, "GATE_ZERO_DB_LOAD")
        self.assertFalse(gate.passed)
        self.assertIn("sstore_blocked_cold", gate.detail)

    def test_13_host_load_delta_nonzero_on_selfdestruct_fails(self) -> None:
        payload = build_valid_payload()
        payload["correctness"]["db_load_checks"][2]["host_loads_delta"] = 1
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        gate = gate_by_id(report, "GATE_ZERO_DB_LOAD")
        self.assertFalse(gate.passed)
        self.assertIn("selfdestruct_blocked", gate.detail)

    def test_14_missing_warm_db_check_or_stress_db_load_fails(self) -> None:
        payload = build_valid_payload()
        payload["correctness"]["db_load_checks"] = [
            r
            for r in payload["correctness"]["db_load_checks"]
            if r["scenario"] != "sstore_blocked_warm"
        ]
        payload["depth_1024_stress"]["db_loads_delta"] = 2
        report = evaluate_benchmark(payload)
        gate = gate_by_id(report, "GATE_ZERO_DB_LOAD")
        self.assertFalse(gate.passed)
        self.assertIn("sstore_blocked_warm", gate.detail)
        self.assertIn("depth_1024_stress", gate.detail)

    # --- 5. Throughput (mgas/s) & calibration & attribution ---

    def test_15_mgas_throughput_regression_fails_gate(self) -> None:
        payload = build_valid_payload()
        # Slow down B1 k8 miss_rand by 30% -> mgas/s drops > 15% threshold
        payload["sstore_hot_path"]["k8"]["B1"]["miss_rand"] = make_loop_sample(670.0)
        report = evaluate_benchmark(
            payload, thresholds=GateThresholds(max_mgas_overhead_pct=15.0)
        )
        self.assertFalse(report.passed)
        gate = gate_by_id(report, "GATE_MGAS_THROUGHPUT")
        self.assertFalse(gate.passed)
        self.assertIn("k8", gate.detail)

    def test_16_absolute_min_mgas_target_flags_b1_and_undecidable_b0(self) -> None:
        payload = build_valid_payload()
        # B0 rand is ~196.08 mgas/s, B1 15_segments rand is ~189.39 mgas/s.
        # Case A: floor=192 -> B0 passes, B1 fails.
        rep_b1_fail = evaluate_benchmark(
            payload, thresholds=GateThresholds(min_mgas_per_s=192.0)
        )
        self.assertFalse(rep_b1_fail.passed)
        self.assertIn(
            "B1 worst-case", gate_by_id(rep_b1_fail, "GATE_MGAS_THROUGHPUT").detail
        )
        # Case B: floor=250 -> B0 also misses target -> undecidable on this machine.
        rep_b0_fail = evaluate_benchmark(
            payload, thresholds=GateThresholds(min_mgas_per_s=250.0)
        )
        self.assertFalse(rep_b0_fail.passed)
        self.assertIn(
            "undecidable", gate_by_id(rep_b0_fail, "GATE_MGAS_THROUGHPUT").detail
        )

    def test_17_tstore_control_and_non_user_regressions_fail(self) -> None:
        payload = build_valid_payload()
        payload["tstore_control"]["k8"]["B1"] = make_loop_sample(520.0)
        payload["non_users"]["B1"]["loop_time_ns"] = 1_050_000.0
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        detail = gate_by_id(report, "GATE_MGAS_THROUGHPUT").detail
        self.assertIn("TSTORE control", detail)
        self.assertIn("non-user overhead", detail)

    def test_18_calibration_uses_smaller_ns_per_gas_and_gates_surcharge_and_sprotect(
        self,
    ) -> None:
        self.assertEqual(GateThresholds().max_implied_surcharge_gas, 20.0)
        payload = build_valid_payload()
        # TSTORE B0 is 4.8 ns/gas vs SSTORE B0 5.0 ns/gas -> effective ns_per_gas must be 4.8.
        report = evaluate_benchmark(payload)
        self.assertAlmostEqual(
            report.metrics["calibration"]["ns_per_gas_effective"], 4.8, places=6
        )

        # Inflate worst-case SPROTECT declaration above 100 gas (> 480 ns).
        bad_decl = deepcopy(payload)
        bad_decl["sprotect_declaration"]["worst_case_7_plus_full"]["ns_op"] = 600.0
        rep_decl = evaluate_benchmark(bad_decl)
        self.assertFalse(rep_decl.passed)
        self.assertIn(
            "implied SPROTECT cost",
            gate_by_id(rep_decl, "GATE_CALIBRATION_CONSTANTS").detail,
        )

        # Tighten implied surcharge threshold to 1.0 gas -> should fail.
        rep_sur = evaluate_benchmark(
            payload, thresholds=GateThresholds(max_implied_surcharge_gas=1.0)
        )
        self.assertFalse(rep_sur.passed)
        self.assertIn(
            "implied SSTORE surcharge",
            gate_by_id(rep_sur, "GATE_CALIBRATION_CONSTANTS").detail,
        )

    def test_19_attribution_math_and_layout_noise_warning(self) -> None:
        payload = build_valid_payload()
        report = evaluate_benchmark(payload)
        attr = report.metrics["attribution_k8"]
        self.assertAlmostEqual(attr["layout_noise_b4_minus_b0_ns"], 2.0, places=4)
        self.assertAlmostEqual(attr["table_b3_minus_b4_ns"], 3.0, places=4)
        self.assertAlmostEqual(
            attr["check_b1_minus_b3_ns"],
            attr["B1_ns"] - attr["B3_ns"],
            places=4,
        )
        self.assertAlmostEqual(attr["scan_vs_index_b2_minus_b1_ns"], 65.0, places=4)
        self.assertGreater(attr["index_speedup_x"], 1.1)

        # Make layout noise bigger than B1 - B0 -> must emit attribution warning.
        noisy = deepcopy(payload)
        noisy["sstore_hot_path"]["k8"]["B4"]["miss_rand"] = make_loop_sample(540.0)
        rep_noisy = evaluate_benchmark(noisy)
        self.assertTrue(
            any("layout noise" in w for w in rep_noisy.warnings),
            rep_noisy.warnings,
        )

    # --- 6. Depth scaling, O(1) watermark, and depth=1024 stress ---

    def test_20_depth_non_monotonicity_fails_gate(self) -> None:
        payload = build_valid_payload()
        for row in payload["frame_transitions"]["same_account"]:
            if row["depth"] == 64 and row["k"] == 8:
                # Smaller than depth=8 chain time!
                row["b1_chain_ns"] = 100.0
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        self.assertIn("non-monotonic", gate_by_id(report, "GATE_DEPTH_SCALING").detail)

    def test_21_depth_superlinear_blowup_fails_linearity_gate(self) -> None:
        payload = build_valid_payload()
        for row in payload["frame_transitions"]["cross_account"]:
            if row["depth"] == 1024 and row["k"] == 8:
                # 3x per-frame blowup at depth=1024 (quadratic-like regression)
                row["b1_chain_ns"] *= 3.0
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        self.assertIn(
            "super-linear", gate_by_id(report, "GATE_DEPTH_SCALING").detail
        )

    def test_22_non_o1_watermark_k_drift_fails_gate(self) -> None:
        payload = build_valid_payload()
        for row in payload["frame_transitions"]["same_account"]:
            if row["depth"] == 64 and row["k"] == 8:
                # Add 20 ns/frame extra only when k=8 -> O(k) watermark bug!
                row["b1_chain_ns"] += 20.0 * 64
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        self.assertIn(
            "non-O(1) watermark", gate_by_id(report, "GATE_DEPTH_SCALING").detail
        )

    def test_23_depth_1024_stress_boundary_violations_fail(self) -> None:
        for field, bad_val, expected_msg in (
            ("max_call_depth", 1023, "max_call_depth"),
            ("max_frames_executed", 1024, "max_frames_executed"),
            ("overflow_depth_1025_halted", False, "did not halt"),
            ("watermark_preserved_on_overflow", False, "watermark was corrupted"),
        ):
            with self.subTest(field=field):
                payload = build_valid_payload()
                payload["depth_1024_stress"][field] = bad_val
                report = evaluate_benchmark(payload)
                self.assertFalse(report.passed)
                self.assertIn(
                    expected_msg, gate_by_id(report, "GATE_DEPTH_SCALING").detail
                )

    def test_24_lifecycle_and_draft_correctness_failures(self) -> None:
        payload = build_valid_payload()
        payload["correctness"]["draft_cases_passed"] = 21
        payload["correctness"]["exactly_once_truncation"] = False
        payload["correctness"]["create_create2_no_inheritance"] = False
        payload["lifecycle_workloads"]["create2_collision"]["B1_k8"] = 2500.0
        report = evaluate_benchmark(payload)
        self.assertFalse(report.passed)
        detail = gate_by_id(report, "GATE_LIFECYCLE_AND_CREATE").detail
        self.assertIn("21/22", detail)
        self.assertIn("exactly_once_truncation", detail)
        self.assertIn("create_create2_no_inheritance", detail)
        self.assertIn("CREATE2 collision", detail)

    # --- 7. Adversarial numeric & JSON validation ---

    def test_25_nan_inf_negative_zero_bool_rejected_programmatically(self) -> None:
        for bad_val in (float("nan"), float("inf"), float("-inf"), 0.0, -5.0, True, "100"):
            with self.subTest(bad_val=bad_val):
                payload = build_valid_payload()
                payload["sstore_hot_path"]["k8"]["B1"]["miss_rand"]["ns_op"] = bad_val
                with self.assertRaises(ValidationError):
                    evaluate_benchmark(payload)

    def test_26_json_nan_infinity_and_duplicate_keys_rejected_on_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in (
                ("nan.json", '{"run_kind": "synthetic", "x": NaN}'),
                ("inf.json", '{"run_kind": "synthetic", "x": Infinity}'),
                ("dup.json", '{"run_kind": "synthetic", "run_kind": "real_revm"}'),
            ):
                p = root / name
                p.write_text(content, encoding="utf-8")
                with self.assertRaises(ValidationError):
                    load_json_strict(p, allowed_root=root)

    def test_27_inconsistent_mgas_and_frame_chain_vs_per_frame_rejected(self) -> None:
        payload = build_valid_payload()
        payload["sstore_hot_path"]["k0"]["B0"]["miss_seq"]["mgas_per_s"] = 9999.0
        with self.assertRaises(ValidationError):
            evaluate_benchmark(payload)

        payload2 = build_valid_payload()
        payload2["frame_transitions"]["same_account"][1]["b0_ns_per_frame"] = 1.0
        with self.assertRaises(ValidationError):
            evaluate_benchmark(payload2)

        # Also check valid ns_per_frame-only input works cleanly.
        payload3 = build_valid_payload()
        row0 = payload3["frame_transitions"]["same_account"][2]
        depth = row0["depth"]
        row0["b0_ns_per_frame"] = row0.pop("b0_chain_ns") / depth
        row0["b1_ns_per_frame"] = row0.pop("b1_chain_ns") / depth
        self.assertTrue(evaluate_benchmark(payload3).passed)

    def test_28_invalid_thresholds_rejected(self) -> None:
        payload = build_valid_payload()
        for bad_cfg in (
            GateThresholds(max_mgas_overhead_pct=-1.0),
            GateThresholds(max_mgas_overhead_pct=float("nan")),
            GateThresholds(min_mgas_per_s=0.0),
            GateThresholds(max_depth_linearity_ratio=0.9),
        ):
            with self.assertRaises(ValidationError):
                evaluate_benchmark(payload, thresholds=bad_cfg)

    # --- 8. Criterion ingestion ---

    def test_29_criterion_estimate_validation_valid_and_adversarial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = write_criterion_estimate(root, "sstore_miss_seq/B0/k8", 500_000.0)
            est = load_criterion_estimate(good, criterion_root=root)
            self.assertAlmostEqual(est.median_ns, 500_000.0)
            self.assertLess(est.ci_low_ns, est.median_ns)
            self.assertGreater(est.ci_high_ns, est.median_ns)

            # Inverted CI: lower > median -> rejected
            bad_ci = write_criterion_estimate(
                root, "sstore_miss_seq/B1/k8", 500.0, ci_low_ns=600.0, ci_high_ns=700.0
            )
            with self.assertRaises(ValidationError):
                load_criterion_estimate(bad_ci, criterion_root=root)

            # Negative median -> rejected
            bad_neg = write_criterion_estimate(
                root, "sstore_miss_seq/B2/k8", -10.0, ci_low_ns=-12.0, ci_high_ns=-8.0
            )
            with self.assertRaises(ValidationError):
                load_criterion_estimate(bad_neg, criterion_root=root)

            for value in (None, True, 0, float("nan"), float("inf"), 10**400):
                with self.subTest(value=value):
                    doc = json.loads(good.read_text(encoding="utf-8"))
                    doc["median"]["point_estimate"] = value
                    bad_neg.write_text(json.dumps(doc), encoding="utf-8")
                    with self.assertRaises(ValidationError):
                        load_criterion_estimate(bad_neg, criterion_root=root)

    def test_30_criterion_directory_merge_and_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            crit_dir = root / "criterion"
            # Override several metrics from Criterion estimates.json
            write_criterion_estimate(crit_dir, "sstore_miss_seq/B1/k8", 524_000.0)
            write_criterion_estimate(crit_dir, "sstore_miss_rand/B1/k8", 532_000.0)
            write_criterion_estimate(crit_dir, "sstore_hit/B1/k8", 535.0)
            write_criterion_estimate(crit_dir, "tstore_control/B1/k8", 494_000.0)
            write_criterion_estimate(
                crit_dir, "sprotect_decl/B1/worst_case_7_plus_full", 425.0
            )
            write_criterion_estimate(
                crit_dir, "frame_same_account/B1/d1024_k8", 230_500.0
            )
            write_criterion_estimate(crit_dir, "lifecycle/B1_k8/create2", 1365.0)
            write_criterion_estimate(crit_dir, "non_users/B1", 1_003_000.0)
            write_criterion_estimate(crit_dir, "depth_1024_stress/B1", 230_100.0)

            base_payload = build_valid_payload(run_kind="synthetic")
            sstore = base_payload["sstore_hot_path"]["k8"]["B1"]
            sstore["miss_seq"]["control_loop_time_ns"] = 10_000.0
            sstore["miss_rand"]["control_loop_time_ns"] = 10_000.0
            sstore["hit"].update(ops_per_loop=1, control_loop_time_ns=10.0)
            base_payload["tstore_control"]["k8"]["B1"]["control_loop_time_ns"] = 10_000.0
            base_payload["sprotect_declaration"]["worst_case_7_plus_full"].update(
                ops_per_loop=1, control_loop_time_ns=10.0
            )
            input_path = root / "summary.json"
            input_path.write_text(json.dumps(base_payload), encoding="utf-8")

            out_md = root / "out" / "report.md"
            out_csv = root / "out" / "report.csv"
            out_json = root / "out" / "verdict.json"

            rc = main(
                [
                    "--input",
                    str(input_path),
                    "--criterion-dir",
                    str(crit_dir),
                    "--allowed-root",
                    str(root),
                    "--out-md",
                    str(out_md),
                    "--out-csv",
                    str(out_csv),
                    "--out-json",
                    str(out_json),
                ]
            )
            self.assertEqual(rc, 0)
            verdict = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(verdict["passed"])
            self.assertFalse(verdict["acd_ready"])
            # Confirm the control-subtracted Criterion override took effect.
            self.assertAlmostEqual(
                verdict["metrics"]["attribution_k8"]["B1_ns"], 522.0, places=3
            )
            self.assertAlmostEqual(
                verdict["metrics"]["lifecycle"]["create2"]["B1_k8"], 1365.0, places=3
            )
            raw = verdict["metrics"]["criterion_estimates"]["sstore_miss_rand/B1/k8"]
            self.assertEqual(raw["median_ns"], 532_000.0)
            self.assertLess(raw["ci_low_ns"], raw["median_ns"])
            self.assertGreater(raw["ci_high_ns"], raw["median_ns"])
            self.assertIn("SYNTHETIC BENCHMARK DATA", out_md.read_text(encoding="utf-8"))
            self.assertIn("synthetic,", out_csv.read_text(encoding="utf-8"))

    def test_31_criterion_unknown_group_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_criterion_estimate(root, "bogus_group/B0/k8", 100.0)
            ests = load_criterion_directory(root, allowed_root=root)
            with self.assertRaises(ValidationError):
                merge_criterion_into_payload(build_valid_payload(), ests)

    # --- 9. Path traversal & symlink refusal ---

    def test_32_path_traversal_and_root_escape_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sandbox"
            root.mkdir()
            outside = Path(tmp) / "secret.json"
            outside.write_text("{}", encoding="utf-8")

            with self.assertRaises(PathSafetyError):
                validate_safe_path("../secret.json", allowed_root=root)
            with self.assertRaises(PathSafetyError):
                validate_safe_path(outside, allowed_root=root, must_exist=True)
            with self.assertRaises(PathSafetyError):
                validate_safe_path(root / "sub" / ".." / "x.json", allowed_root=root)
            with self.assertRaises(PathSafetyError):
                validate_safe_path("foo\x00bar.json", allowed_root=root)

    def test_33_symlinks_refused_on_input_output_and_criterion_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_file = root / "real.json"
            real_file.write_text(json.dumps(build_valid_payload()), encoding="utf-8")

            # Input symlink
            link_in = root / "link_in.json"
            os.symlink(real_file, link_in)
            with self.assertRaises(PathSafetyError):
                load_json_strict(link_in, allowed_root=root)
            with self.assertRaises(PathSafetyError):
                load_json_strict(link_in)

            # Nested symlinked parent dir without allowed_root
            real_dir = root / "real_dir"
            real_dir.mkdir()
            (real_dir / "nested.json").write_text("{}", encoding="utf-8")
            link_dir = root / "link_dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(PathSafetyError):
                validate_safe_path(link_dir / "nested.json", must_exist=True)

            # Output symlink
            target_out = root / "target_out.md"
            target_out.write_text("do not overwrite", encoding="utf-8")
            link_out = root / "link_out.md"
            os.symlink(target_out, link_out)
            rc = main(
                [
                    "--input",
                    str(real_file),
                    "--allowed-root",
                    str(root),
                    "--out-md",
                    str(link_out),
                ]
            )
            self.assertEqual(rc, 2)
            self.assertEqual(target_out.read_text(encoding="utf-8"), "do not overwrite")

            # Symlink inside Criterion tree
            crit_dir = root / "crit_with_link"
            est_path = write_criterion_estimate(crit_dir, "sstore_miss_seq/B0/k8", 500.0)
            os.symlink(est_path, crit_dir / "sneaky_link.json")
            with self.assertRaises(PathSafetyError):
                load_criterion_directory(crit_dir, allowed_root=root)

    # --- 10. CSV formula injection & Markdown escaping & determinism ---

    def test_34_csv_formula_injection_neutralized(self) -> None:
        for evil in (
            "=CMD|' /C calc'!A0",
            "+1+1",
            "-2+3",
            "@SUM(A1:A2)",
            "\t=1+1",
            "\r=1+1",
            "   =HYPERLINK(\"http://evil\")",
        ):
            safe = sanitize_csv_cell(evil)
            self.assertTrue(
                safe.startswith("'"), f"expected leading quote for {evil!r}, got {safe!r}"
            )
            self.assertNotIn("\n", safe)
            self.assertNotIn("\r", safe)

        # End-to-end check: adversarial environment field neutralized in rendered CSV
        payload = build_valid_payload()
        payload["environment"]["cpu_model"] = "=HYPERLINK(\"https://example.invalid\")"
        payload["environment"]["spec_id"] = "+OSAKA\nINJECTED"
        report = evaluate_benchmark(payload)
        csv_text = render_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        cpu_row = next(r for r in rows if r["section"] == "environment" and r["scenario"] == "cpu_model")
        spec_row = next(r for r in rows if r["section"] == "environment" and r["scenario"] == "spec_id")
        self.assertTrue(cpu_row["value"].startswith("'="))
        self.assertTrue(spec_row["value"].startswith("'+"))
        self.assertNotIn("\n", spec_row["value"])

    def test_35_deterministic_outputs_and_markdown_table_escaping(self) -> None:
        payload = build_valid_payload(run_kind="synthetic")
        payload["environment"]["cpu_model"] = "CPU | `Pipe` \n Break"
        rep1 = evaluate_benchmark(payload)
        rep2 = evaluate_benchmark(deepcopy(payload))

        md1, md2 = render_markdown(rep1), render_markdown(rep2)
        csv1, csv2 = render_csv(rep1), render_csv(rep2)
        js1, js2 = render_json(rep1), render_json(rep2)

        self.assertEqual(md1, md2)
        self.assertEqual(csv1, csv2)
        self.assertEqual(js1, js2)
        self.assertIn(r"CPU \| \`Pipe\`   Break", md1)

    def test_36_cli_returns_exit_code_1_on_gate_failure_and_2_on_bad_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            p_syn = root / "syn.json"
            p_syn.write_text(
                json.dumps(build_valid_payload(run_kind="synthetic")), encoding="utf-8"
            )
            rc_fail = main(
                [
                    "--input",
                    str(p_syn),
                    "--allowed-root",
                    str(root),
                    "--require-real-revm",
                    "--out-json",
                    str(root / "v.json"),
                ]
            )
            self.assertEqual(rc_fail, 1)

            p_bad = root / "bad.json"
            p_bad.write_text("{not valid json", encoding="utf-8")
            rc_err = main(["--input", str(p_bad), "--allowed-root", str(root)])
            self.assertEqual(rc_err, 2)

    def test_37_harness_files_pass_sprotect_leak_scan(self) -> None:
        sprotect_root = HARNESS_DIR.parent
        if str(sprotect_root) not in sys.path:
            sys.path.insert(0, str(sprotect_root))
        import check_eip_sprotect as spec

        for fname in ("eval_bench_report.py", "test_eval_bench_report.py", "README.md"):
            fpath = HARNESS_DIR / fname
            self.assertTrue(fpath.is_file(), f"missing {fname}")
            findings = spec.scan_for_leaks(fpath.read_text(encoding="utf-8"), fname)
            self.assertEqual(findings, [], f"leak scan failed for {fname}: {findings}")

    def test_real_run_requires_an_absolute_throughput_floor(self) -> None:
        report = evaluate_benchmark(build_valid_payload(run_kind="real_revm"))
        self.assertFalse(gate_by_id(report, "GATE_MGAS_THROUGHPUT").passed)
        self.assertFalse(report.acd_ready)

    def test_plan_requires_intermediate_tstore_and_frame_samples(self) -> None:
        payload = build_valid_payload()
        payload["tstore_control"].pop("k4", None)
        payload["frame_transitions"]["same_account"] = [
            row for row in payload["frame_transitions"]["same_account"] if row["depth"] != 4
        ]
        report = evaluate_benchmark(payload)
        gate = gate_by_id(report, "GATE_REQUIRED_SCENARIOS")
        self.assertFalse(gate.passed)
        self.assertIn("tstore_control.k4", gate.detail)
        self.assertIn("depth=4", gate.detail)

    def test_unrepresentable_derived_throughput_is_invalid(self) -> None:
        payload = build_valid_payload()
        sample = payload["sstore_hot_path"]["k8"]["B0"]["miss_seq"]
        sample.update(loop_time_ns=1e308, gas_consumed=5e-324)
        with self.assertRaises(ValidationError):
            evaluate_benchmark(payload)

    def test_criterion_loop_uses_control_only_for_per_op_timing(self) -> None:
        payload = build_valid_payload()
        sample = payload["sstore_hot_path"]["k8"]["B1"]["miss_rand"]
        sample["control_loop_time_ns"] = 10_000.0
        estimates = {
            "sstore_miss_rand/B1/k8": harness.CriterionEstimate(
                532_000.0, 531_000.0, 533_000.0, None, "estimates.json"
            )
        }
        merged = merge_criterion_into_payload(payload, estimates)
        report = evaluate_benchmark(merged)
        self.assertEqual(report.metrics["attribution_k8"]["B1_ns"], 522.0)
        row = next(row for row in report.metrics["sstore_rows"] if row["case"] == "k8")
        self.assertAlmostEqual(row["b1_mgas_rand"], 1000 * sample["gas_consumed"] / 532_000.0)
        del sample["control_loop_time_ns"]
        with self.assertRaises(ValidationError):
            merge_criterion_into_payload(payload, estimates)
        sample["control_loop_time_ns"] = 532_000.0
        with self.assertRaises(ValidationError):
            merge_criterion_into_payload(payload, estimates)

    def test_criterion_provenance_applies_to_all_output_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            summary = root / "summary.json"
            summary.write_text(json.dumps(build_valid_payload(run_kind="real_revm")), encoding="utf-8")
            criterion = root / "criterion"
            estimate_path = write_criterion_estimate(criterion, "lifecycle/B1_k8/create2", 1365.0)
            md, csv_path, verdict = (root / name for name in ("report.md", "report.csv", "verdict.json"))
            args = [
                "--input", str(summary), "--criterion-dir", str(criterion),
                "--min-mgas-per-s", "150", "--require-real-revm",
                "--out-md", str(md), "--out-csv", str(csv_path), "--out-json", str(verdict),
            ]

            def assert_synthetic() -> None:
                self.assertEqual(main(args), 1)
                self.assertIn("SYNTHETIC BENCHMARK DATA", md.read_text(encoding="utf-8"))
                with csv_path.open(encoding="utf-8") as handle:
                    self.assertEqual({row["run_kind"] for row in csv.DictReader(handle)}, {"synthetic"})
                result = json.loads(verdict.read_text(encoding="utf-8"))
                self.assertEqual(result["run_kind"], "synthetic")
                self.assertFalse(result["acd_ready"])

            assert_synthetic()
            manifest = criterion / "run_provenance.json"
            manifest.write_text('{"run_kind":"synthetic"}', encoding="utf-8")
            assert_synthetic()
            manifest.write_text('{"run_kind":"real_revm"}', encoding="utf-8")
            self.assertEqual(main(args), 0)
            self.assertTrue(json.loads(verdict.read_text(encoding="utf-8"))["acd_ready"])
            estimate = json.loads(estimate_path.read_text(encoding="utf-8"))
            estimate["run_kind"] = "synthetic"
            estimate_path.write_text(json.dumps(estimate), encoding="utf-8")
            assert_synthetic()

    def test_all_outputs_refuse_symlink_ancestors_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            summary = root / "summary.json"
            summary.write_text(json.dumps(build_valid_payload()), encoding="utf-8")
            workspace = root / "real" / "workspace"
            workspace.mkdir(parents=True)
            (workspace / "input.json").write_bytes(summary.read_bytes())
            link = root / "link"
            link.symlink_to(workspace.parent, target_is_directory=True)
            output_link = workspace / "link"
            output_link.symlink_to(summary)
            for flag in ("--out-md", "--out-csv", "--out-json"):
                for allowed, output in (
                    (None, link / "workspace" / "report"),
                    (link / "workspace", Path("report")),
                    (workspace, Path("link")),
                    (workspace, Path("../report")),
                ):
                    with self.subTest(flag=flag, output=output, allowed=allowed):
                        args = ["--input", str(summary)] if allowed is None else [
                            "--input", "input.json", "--allowed-root", str(allowed),
                        ]
                        self.assertEqual(main([*args, flag, str(output)]), 2)
            self.assertFalse((workspace / "report").exists())

    def test_env_file_paths_are_refused_for_inputs_and_all_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            summary = root / "summary.json"
            summary.write_text(json.dumps(build_valid_payload()), encoding="utf-8")
            original = summary.read_bytes()
            names = (".env", ".ENV.local", ".envrc")
            for name in names:
                # A parseable payload, so only the name can cause the refusal.
                (root / name).write_bytes(original)
            nested = root / ".env.d"
            nested.mkdir()
            flags = ("--out-md", "--out-csv", "--out-json")

            for name in names:
                for flag in flags:
                    for args in (
                        ["--input", str(summary), flag, str(root / name)],
                        ["--input", "summary.json", "--allowed-root", str(root), flag, name],
                    ):
                        with self.subTest(name=name, flag=flag, args=args):
                            self.assertEqual(main(args), 2)
                with self.subTest(name=name, role="input"):
                    self.assertEqual(main(["--input", str(root / name)]), 2)
                    self.assertEqual(
                        main(["--input", name, "--allowed-root", str(root)]), 2
                    )
                    with self.assertRaises(PathSafetyError):
                        validate_safe_path(root / name, allowed_root=root, must_exist=True)
                self.assertEqual((root / name).read_bytes(), original)

            for flag in flags:
                with self.subTest(flag=flag, role="directory"):
                    self.assertEqual(
                        main(["--input", str(summary), flag, str(nested / "report")]), 2
                    )
            self.assertEqual(list(nested.iterdir()), [])

            # Names that only resemble an environment file stay usable.
            control = root / "env.json"
            self.assertEqual(main(["--input", str(summary), "--out-json", str(control)]), 0)
            self.assertTrue(control.is_file())

    def test_csv_prefixes_are_checked_before_whitespace_normalization(self) -> None:
        for value in (" \rplain", "\r", "\u00a0+1", "\n  =1", " \tplain"):
            with self.subTest(value=value):
                sanitized = sanitize_csv_cell(value)
                self.assertTrue(sanitized.startswith("'"))
                self.assertNotIn("\r", sanitized)
                self.assertNotIn("\n", sanitized)

    def test_correctness_requires_b2_and_depth_stress_host_evidence(self) -> None:
        payload = build_valid_payload()
        payload["correctness"]["b2_correctness_passed"] = False
        payload["depth_1024_stress"]["host_loads_delta"] = 1
        report = evaluate_benchmark(payload)
        self.assertFalse(gate_by_id(report, "GATE_LIFECYCLE_AND_CREATE").passed)
        self.assertFalse(gate_by_id(report, "GATE_ZERO_DB_LOAD").passed)

    def test_tstore_change_at_intermediate_k_fails_control_gate(self) -> None:
        payload = build_valid_payload()
        payload["tstore_control"]["k4"] = {
            "B0": make_loop_sample(480.0),
            "B1": make_loop_sample(400.0),
        }
        gate = gate_by_id(evaluate_benchmark(payload), "GATE_MGAS_THROUGHPUT")
        self.assertFalse(gate.passed)
        self.assertIn("TSTORE control k4", gate.detail)

    def test_criterion_confidence_interval_is_ordered_at_small_scales(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = write_criterion_estimate(root, "sstore_miss_seq/B0/k8", 1e-12, 3e-12, 2e-12)
            with self.assertRaises(ValidationError):
                load_criterion_estimate(path, criterion_root=root)

    def test_paired_abba_frame_summary_gates_on_ci95_upper_and_rejects_tampering(self) -> None:
        payload = build_valid_payload(run_kind="real_revm")
        for mode in ("same_account", "cross_account"):
            for row in payload["frame_transitions"][mode]:
                row["paired_delta_ns_per_frame"] = 0.5
                row["b4_layout_delta_ns_per_frame"] = 0.4
        payload["frame_transitions"]["same_account"][0]["paired_delta_ns_per_frame"] = 3.5
        payload["frame_transitions"]["same_account"][0]["b4_layout_delta_ns_per_frame"] = -2.4
        payload["frame_transitions"]["paired_summary"] = {
            "paired_rounds": 31,
            "schedule": "balanced_abba_B0_B1_B4",
            "bootstrap_resamples": 2000,
            "bootstrap_seed": 42,
            "pooled_median_delta_ns": 0.5,
            "pooled_ci95_low_ns": -0.2,
            "pooled_ci95_high_ns": 1.2,
            "worst_single_row_delta_ns": 3.5,
            "paired_max_k_drift_ns": 1.8,
            "paired_max_k_drift_context": "same_account depth=2",
            "b4_layout_pooled_median_ns": 0.4,
            "b4_layout_ci95_low_ns": -0.3,
            "b4_layout_ci95_high_ns": 1.1,
            "b4_layout_max_abs_delta_ns": 2.4,
        }
        report = evaluate_benchmark(payload, GateThresholds(min_mgas_per_s=150.0))
        self.assertTrue(report.acd_ready)
        self.assertTrue(gate_by_id(report, "GATE_DEPTH_SCALING").passed)
        out_ps = report.metrics["depth_scaling"]["paired_summary"]
        self.assertEqual(out_ps["bootstrap_resamples"], 2000)
        self.assertEqual(out_ps["bootstrap_seed"], 42)
        md = render_markdown(report)
        self.assertIn("Paired ABBA estimator (31 rounds", md)
        self.assertIn("Layout-noise control (`B4 - B0`", md)

        # High 95% CI upper bound (> 5.0 gas) must fail fail-closed.
        over_ci = deepcopy(payload)
        over_ci["frame_transitions"]["paired_summary"]["pooled_ci95_high_ns"] = 25.0
        fail_report = evaluate_benchmark(over_ci, GateThresholds(min_mgas_per_s=150.0))
        self.assertFalse(gate_by_id(fail_report, "GATE_DEPTH_SCALING").passed)
        self.assertIn("paired 95% CI upper", gate_by_id(fail_report, "GATE_DEPTH_SCALING").detail)

        # Tampered pooled_median disagreeing with the 64 published rows must raise ValidationError.
        tampered = deepcopy(payload)
        tampered["frame_transitions"]["paired_summary"]["pooled_median_delta_ns"] = 0.0
        with self.assertRaises(ValidationError):
            evaluate_benchmark(tampered)

        # Too few paired rounds (< 11) must raise ValidationError.
        too_few = deepcopy(payload)
        too_few["frame_transitions"]["paired_summary"]["paired_rounds"] = 5
        with self.assertRaises(ValidationError):
            evaluate_benchmark(too_few)

        # Paired row k-spread > threshold must fail GATE_DEPTH_SCALING even if reported k_drift is low.
        high_row_kd = deepcopy(payload)
        high_row_kd["frame_transitions"]["same_account"][0]["paired_delta_ns_per_frame"] = 6.5
        high_row_kd["frame_transitions"]["paired_summary"]["worst_single_row_delta_ns"] = 6.5
        high_row_kd["frame_transitions"]["paired_summary"]["paired_max_k_drift_ns"] = 1.8
        row_kd_report = evaluate_benchmark(high_row_kd, GateThresholds(min_mgas_per_s=150.0))
        self.assertFalse(gate_by_id(row_kd_report, "GATE_DEPTH_SCALING").passed)
        self.assertIn("paired row k-spread", gate_by_id(row_kd_report, "GATE_DEPTH_SCALING").detail)

        # Worst single row exceeding pooled-CI cap emits an explicit warning.
        warn_row = deepcopy(payload)
        warn_row["frame_transitions"]["same_account"][0]["paired_delta_ns_per_frame"] = 5.4
        warn_row["frame_transitions"]["paired_summary"]["worst_single_row_delta_ns"] = 5.4
        warn_report = evaluate_benchmark(
            warn_row, GateThresholds(min_mgas_per_s=150.0, max_implied_frame_gas=0.5)
        )
        self.assertTrue(
            any("worst single-row paired frame delta" in w for w in warn_report.warnings)
        )

        # Missing required provenance keys (schedule, bootstrap_resamples, bootstrap_seed) must raise.
        for req_key in ("schedule", "bootstrap_resamples", "bootstrap_seed"):
            with self.subTest(missing=req_key):
                missing_p = deepcopy(payload)
                del missing_p["frame_transitions"]["paired_summary"][req_key]
                with self.assertRaises(ValidationError):
                    evaluate_benchmark(missing_p)

        # Paired within-round k_drift > threshold must fail GATE_DEPTH_SCALING.
        high_kd = deepcopy(payload)
        high_kd["frame_transitions"]["paired_summary"]["paired_max_k_drift_ns"] = 6.5
        kd_report = evaluate_benchmark(high_kd, GateThresholds(min_mgas_per_s=150.0))
        self.assertFalse(gate_by_id(kd_report, "GATE_DEPTH_SCALING").passed)
        self.assertIn("paired within-round k_drift", gate_by_id(kd_report, "GATE_DEPTH_SCALING").detail)

    def test_paired_summary_ci_ordering_bounds_and_antitamper_fail_closed(self) -> None:
        base = build_valid_payload(run_kind="real_revm")
        for mode in ("same_account", "cross_account"):
            for row in base["frame_transitions"][mode]:
                row["paired_delta_ns_per_frame"] = 0.5
                row["b4_layout_delta_ns_per_frame"] = 0.4
        base["frame_transitions"]["same_account"][0]["paired_delta_ns_per_frame"] = 3.5
        base["frame_transitions"]["same_account"][0]["b4_layout_delta_ns_per_frame"] = -2.4
        base["frame_transitions"]["paired_summary"] = {
            "paired_rounds": 11,
            "schedule": "balanced_abba_B0_B1_B4",
            "bootstrap_resamples": 200,
            "bootstrap_seed": 0,
            "pooled_median_delta_ns": 0.5,
            "pooled_ci95_low_ns": -0.2,
            "pooled_ci95_high_ns": 1.2,
            "worst_single_row_delta_ns": 3.5,
            "paired_max_k_drift_ns": 1.8,
            "paired_max_k_drift_context": "same_account depth=2",
            "b4_layout_pooled_median_ns": 0.4,
            "b4_layout_ci95_low_ns": -0.3,
            "b4_layout_ci95_high_ns": 1.1,
            "b4_layout_max_abs_delta_ns": 2.4,
        }
        base_report = evaluate_benchmark(base, GateThresholds(min_mgas_per_s=150.0))
        self.assertTrue(base_report.acd_ready)
        self.assertEqual(base_report.metrics["depth_scaling"]["paired_summary"]["bootstrap_resamples"], 200)
        self.assertEqual(base_report.metrics["depth_scaling"]["paired_summary"]["bootstrap_seed"], 0)

        # 1. Strict CI ordering on pooled_* (including small-scale 1e-10 inversion) and b4_layout_*.
        ci_mutations = [
            ("pooled_inverted_small", {"pooled_ci95_low_ns": 0.5 + 1e-10, "pooled_ci95_high_ns": 0.5 - 1e-10}),
            ("pooled_lo_gt_med", {"pooled_ci95_low_ns": 0.6}),
            ("pooled_med_gt_hi", {"pooled_ci95_high_ns": 0.4}),
            ("b4_inverted", {"b4_layout_ci95_low_ns": 1.5, "b4_layout_ci95_high_ns": -0.5}),
            ("b4_lo_gt_med", {"b4_layout_ci95_low_ns": 0.5}),
            ("b4_med_gt_hi", {"b4_layout_ci95_high_ns": 0.3}),
            ("b4_inverted_small", {"b4_layout_ci95_low_ns": 0.4 + 1e-10, "b4_layout_ci95_high_ns": 0.4 - 1e-10}),
            ("neg_k_drift", {"paired_max_k_drift_ns": -0.01}),
            ("neg_b4_max_abs", {"b4_layout_max_abs_delta_ns": -0.1}),
            ("b4_max_abs_lt_med", {"b4_layout_max_abs_delta_ns": 0.2}),
            ("b4_max_abs_inflated", {"b4_layout_max_abs_delta_ns": 5.0}),
            ("worst_lt_med", {"worst_single_row_delta_ns": 0.2}),
            ("nan_ci", {"pooled_ci95_high_ns": float("nan")}),
            ("bool_rounds", {"paired_rounds": True}),
            ("empty_schedule", {"schedule": "   "}),
            ("bad_ctx_type", {"paired_max_k_drift_context": 42}),
            ("resamples_too_low", {"bootstrap_resamples": 199}),
            ("resamples_bool", {"bootstrap_resamples": True}),
            ("resamples_none", {"bootstrap_resamples": None}),
            ("resamples_str", {"bootstrap_resamples": "2000"}),
            ("seed_negative", {"bootstrap_seed": -1}),
            ("seed_bool", {"bootstrap_seed": True}),
            ("seed_none", {"bootstrap_seed": None}),
            ("seed_str", {"bootstrap_seed": "42"}),
        ]
        for label, updates in ci_mutations:
            with self.subTest(case=label):
                mut = deepcopy(base)
                mut["frame_transitions"]["paired_summary"].update(updates)
                with self.assertRaises(ValidationError):
                    evaluate_benchmark(mut)

        # 2. Missing all 64 paired_delta_ns_per_frame rows must NOT bypass anti-tampering.
        no_rows = deepcopy(base)
        for mode in ("same_account", "cross_account"):
            for row in no_rows["frame_transitions"][mode]:
                row.pop("paired_delta_ns_per_frame", None)
        with self.assertRaises(ValidationError):
            evaluate_benchmark(no_rows)

        # 2b. Missing all 64 b4_layout_delta_ns_per_frame rows must NOT bypass anti-tampering.
        no_b4_rows = deepcopy(base)
        for mode in ("same_account", "cross_account"):
            for row in no_b4_rows["frame_transitions"][mode]:
                row.pop("b4_layout_delta_ns_per_frame", None)
        with self.assertRaises(ValidationError):
            evaluate_benchmark(no_b4_rows)

        # 3. Substituting a non-canonical dummy row for a canonical row must NOT pass 64-row check.
        sub_row = deepcopy(base)
        sub_row["frame_transitions"]["same_account"][-1].pop("paired_delta_ns_per_frame")
        sub_row["frame_transitions"]["same_account"].append(
            {
                "depth": 3,
                "k": 1,
                "b0_chain_ns": 660.0,
                "b1_chain_ns": 673.5,
                "paired_delta_ns_per_frame": 0.5,
                "b4_layout_delta_ns_per_frame": 0.4,
            }
        )
        with self.assertRaises(ValidationError):
            evaluate_benchmark(sub_row)

        sub_b4_row = deepcopy(base)
        sub_b4_row["frame_transitions"]["same_account"][-1].pop("b4_layout_delta_ns_per_frame")
        sub_b4_row["frame_transitions"]["same_account"].append(
            {
                "depth": 3,
                "k": 1,
                "b0_chain_ns": 660.0,
                "b1_chain_ns": 673.5,
                "paired_delta_ns_per_frame": 0.5,
                "b4_layout_delta_ns_per_frame": 0.4,
            }
        )
        with self.assertRaises(ValidationError):
            evaluate_benchmark(sub_b4_row)

        # 4. Tampered worst_single_row_delta_ns, b4_layout_pooled_median_ns, or b4_layout_max_abs_delta_ns.
        bad_worst = deepcopy(base)
        bad_worst["frame_transitions"]["paired_summary"]["worst_single_row_delta_ns"] = 2.0
        with self.assertRaises(ValidationError):
            evaluate_benchmark(bad_worst)

        bad_b4_med = deepcopy(base)
        bad_b4_med["frame_transitions"]["paired_summary"]["b4_layout_pooled_median_ns"] = 0.0
        with self.assertRaises(ValidationError):
            evaluate_benchmark(bad_b4_med)

        bad_b4_max = deepcopy(base)
        bad_b4_max["frame_transitions"]["same_account"][0]["b4_layout_delta_ns_per_frame"] = -5.0
        with self.assertRaises(ValidationError):
            evaluate_benchmark(bad_b4_max)

        partial_b4 = deepcopy(base)
        partial_b4["frame_transitions"]["cross_account"][0].pop("b4_layout_delta_ns_per_frame")
        with self.assertRaises(ValidationError):
            evaluate_benchmark(partial_b4)

        # 5. Whitespace-only paired_max_k_drift_context falls back cleanly to "paired".
        ws_ctx = deepcopy(base)
        ws_ctx["frame_transitions"]["paired_summary"]["paired_max_k_drift_context"] = "   "
        ws_ctx["frame_transitions"]["paired_summary"]["paired_max_k_drift_ns"] = 6.5
        ws_report = evaluate_benchmark(ws_ctx, GateThresholds(min_mgas_per_s=150.0))
        self.assertEqual(ws_report.metrics["depth_scaling"]["paired_summary"]["paired_max_k_drift_context"], "")
        self.assertIn("paired: paired within-round k_drift", gate_by_id(ws_report, "GATE_DEPTH_SCALING").detail)

    def test_paired_summary_renders_markdown_on_incomplete_throughput_and_invalidates_on_criterion_merge(
        self,
    ) -> None:
        payload = build_valid_payload(run_kind="synthetic")
        for mode in ("same_account", "cross_account"):
            for row in payload["frame_transitions"][mode]:
                row["paired_delta_ns_per_frame"] = 0.5
                row["b4_layout_delta_ns_per_frame"] = 0.1
        payload["frame_transitions"]["same_account"][0]["b4_layout_delta_ns_per_frame"] = -0.5
        payload["frame_transitions"]["paired_summary"] = {
            "paired_rounds": 11,
            "schedule": "abba`|pipe",
            "bootstrap_resamples": 2000,
            "bootstrap_seed": 42,
            "pooled_median_delta_ns": 0.5,
            "pooled_ci95_low_ns": -0.1,
            "pooled_ci95_high_ns": 0.9,
            "worst_single_row_delta_ns": 0.5,
            "paired_max_k_drift_ns": 0.4,
            "paired_max_k_drift_context": "same_account depth=1",
            "b4_layout_pooled_median_ns": 0.1,
            "b4_layout_ci95_low_ns": -0.2,
            "b4_layout_ci95_high_ns": 0.3,
            "b4_layout_max_abs_delta_ns": 0.5,
        }
        # Remove B3 so can_compute_throughput is False (ns_per_gas_eff is None).
        incomplete = deepcopy(payload)
        del incomplete["sstore_hot_path"]["k8"]["B3"]
        report = evaluate_benchmark(incomplete)
        self.assertFalse(report.passed)
        md = render_markdown(report)
        self.assertIn("Paired ABBA estimator (11 rounds", md)
        self.assertIn(r"abba\`\|pipe", md)
        self.assertIn("(n/a)", md)

        # Criterion frame override must drop stale paired_summary and row paired fields.
        estimates = {
            "frame_same_account/B1/d1024_k8": harness.CriterionEstimate(
                230_500.0, 229_000.0, 232_000.0, None, "estimates.json"
            )
        }
        merged = merge_criterion_into_payload(payload, estimates)
        self.assertNotIn("paired_summary", merged["frame_transitions"])
        overridden_row = next(
            r for r in merged["frame_transitions"]["same_account"]
            if r["depth"] == 1024 and r["k"] == 8
        )
        self.assertNotIn("paired_delta_ns_per_frame", overridden_row)
        self.assertNotIn("b4_layout_delta_ns_per_frame", overridden_row)
        merged_report = evaluate_benchmark(merged)
        self.assertTrue(merged_report.passed)

    def test_worst_sstore_metrics_include_all_k_and_other_account_and_paired_md_column(self) -> None:
        # 1. Worst implied_surcharge at k2 (not only k8/15_segments) must fail calibration gate.
        p_k2 = build_valid_payload()
        p_k2["sstore_hot_path"]["k2"]["B1"]["miss_seq"] = make_loop_sample(650.0)
        r_k2 = evaluate_benchmark(p_k2)
        cal_gate = next(g for g in r_k2.gates if g.gate_id == "GATE_CALIBRATION_CONSTANTS")
        self.assertFalse(cal_gate.passed)
        self.assertEqual(r_k2.metrics["calibration"]["worst_implied_surcharge_case"], "k2")

        # 2. k0_other_account_miss_seq must be reflected in worst_sstore_overhead and b1_min_mgas.
        p_oa = build_valid_payload()
        p_oa["sstore_hot_path"]["k0"]["B1"]["k0_other_account_miss_seq"] = make_loop_sample(580.0)
        r_oa = evaluate_benchmark(p_oa)
        thr_gate = next(g for g in r_oa.gates if g.gate_id == "GATE_MGAS_THROUGHPUT")
        self.assertIn("k0_other_account", thr_gate.measured)

        # 3. Markdown Section 5 includes Paired B1 - B0 column when paired_summary is present.
        p_md = build_valid_payload()
        for mode in ("same_account", "cross_account"):
            for row in p_md["frame_transitions"][mode]:
                row["paired_delta_ns_per_frame"] = 0.5
                row["b4_layout_delta_ns_per_frame"] = 0.25
        p_md["frame_transitions"]["paired_summary"] = {
            "paired_rounds": 11,
            "schedule": "balanced_abba_B0_B1_B4",
            "bootstrap_resamples": 2000,
            "bootstrap_seed": 42,
            "pooled_median_delta_ns": 0.5,
            "pooled_ci95_low_ns": 0.2,
            "pooled_ci95_high_ns": 0.9,
            "worst_single_row_delta_ns": 0.5,
            "paired_max_k_drift_ns": 0.4,
            "paired_max_k_drift_context": "same_account depth=2",
            "b4_layout_pooled_median_ns": 0.25,
            "b4_layout_ci95_low_ns": 0.1,
            "b4_layout_ci95_high_ns": 0.4,
            "b4_layout_max_abs_delta_ns": 0.25,
        }
        md = render_markdown(evaluate_benchmark(p_md))
        self.assertIn("Paired `B1 - B0` (ns)", md)
        self.assertIn("Unpaired `B1 - B0` (ns)", md)
        self.assertIn("| +0.500 |", md)


if __name__ == "__main__":
    unittest.main()
