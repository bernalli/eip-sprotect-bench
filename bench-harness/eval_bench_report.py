# SPDX-License-Identifier: MIT
"""B0-B4 revm/Criterion benchmark gate and ACD report emitter for EIP-SPROTECT.

Python 3.9+, standard library only.

Ingests structured B0-B4 benchmark JSON and/or Rust Criterion `estimates.json`
trees, enforces fail-closed acceptance gates derived from `REVM_BENCH_PLAN.md`,
and emits deterministic Markdown, CSV, and JSON reports.

Synthetic test inputs are explicitly tagged across every output artifact so they
can never be mistaken for real execution-client hardware measurements.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import math
import os
import re
import stat
import statistics
import sys
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

REQUIRED_BUILDS: tuple[str, ...] = ("B0", "B1", "B2", "B3", "B4")
REQUIRED_SSTORE_KS: tuple[int, ...] = (0, 1, 2, 3, 4, 6, 8)
# Legacy artifact key for seven disjoint ranges plus a full-range declaration.
WORST_CASE_SEGMENTS_KEY = "15_segments"
REVM_V120_COMMIT = "6b2e655b91f21c3a21770bed78def5b379ed1d17"
REQUIRED_TSTORE_KS = REQUIRED_SSTORE_KS
REQUIRED_SPROTECT_DECL_CASES: tuple[str, ...] = (
    "k1",
    "k4",
    "k8",
    "worst_case_7_plus_full",
)
REQUIRED_DEPTHS: tuple[int, ...] = (1, 2, 4, 8, 16, 64, 256, 1024)
REQUIRED_FRAME_KS: tuple[int, ...] = (0, 2, 4, 8)
REQUIRED_FRAME_MODES: tuple[str, ...] = ("same_account", "cross_account")
REQUIRED_LIFECYCLE_WORKLOADS: tuple[str, ...] = (
    "create",
    "create2",
    "create2_collision",
    "initcode_revert",
    "code_deposit_failure",
    "selfdestruct",
    "revert_rollback",
)
REQUIRED_DB_LOAD_SCENARIOS: tuple[str, ...] = (
    "sstore_blocked_cold",
    "sstore_blocked_warm",
    "selfdestruct_blocked",
)

MAX_CALL_DEPTH = 1024
MAX_CALL_FRAMES = 1025  # depths 0..=1024 inclusive
PROVISIONAL_SPROTECT_GAS = 100
PROVISIONAL_MAX_LIVE_RANGES = 8
PROVISIONAL_SSTORE_BOUND_SURCHARGE = 20
MAX_JSON_BYTES = 32 * 1024 * 1024
CRITERION_PROVENANCE_FILE = "run_provenance.json"

VALID_RUN_KINDS: frozenset[str] = frozenset({"real_revm", "synthetic"})

# Common assigned EVM opcodes that must never be picked as a benchmark byte
# (REVM_BENCH_PLAN.md section 1 calls out 0x5e MCOPY explicitly).
ASSIGNED_EVM_OPCODES: frozenset[str] = frozenset(
    {
        "0x00",
        "0x01",
        "0x02",
        "0x03",
        "0x04",
        "0x05",
        "0x50",
        "0x51",
        "0x52",
        "0x53",
        "0x54",
        "0x55",
        "0x56",
        "0x57",
        "0x58",
        "0x59",
        "0x5a",
        "0x5b",
        "0x5c",
        "0x5d",
        "0x5e",
        "0x5f",
        "0xf0",
        "0xf1",
        "0xf2",
        "0xf3",
        "0xf4",
        "0xf5",
        "0xfa",
        "0xfd",
        "0xfe",
        "0xff",
    }
)

_HEX_COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_OPCODE_BYTE_RE = re.compile(r"^0x[0-9a-fA-F]{2}$")
_CRITERION_FRAME_CASE_RE = re.compile(r"^d([1-9][0-9]*)_k(0|[1-9][0-9]*)$")
_CSV_FORMULA_PREFIX_RE = re.compile(r"^[^\S\t\r]*[=+\-@\t\r]")


class PathSafetyError(ValueError):
    """Raised when a path escapes its root, traverses '..', hits a symlink or names `.env*`."""


class ValidationError(ValueError):
    """Raised when input JSON, Criterion files, or thresholds fail validation."""


@dataclass(frozen=True)
class GateThresholds:
    """Configurable acceptance thresholds fixed prior to evaluating a run."""

    max_mgas_overhead_pct: float = 15.0
    min_mgas_per_s: float | None = None
    max_implied_surcharge_gas: float = float(PROVISIONAL_SSTORE_BOUND_SURCHARGE)
    max_implied_sprotect_gas: float = float(PROVISIONAL_SPROTECT_GAS)
    max_tstore_overhead_pct: float = 3.0
    max_non_user_overhead_pct: float = 2.0
    max_depth_linearity_ratio: float = 1.5
    max_frame_k_drift_ns: float = 5.0
    max_implied_frame_gas: float = 5.0
    max_create2_collision_k8_overhead_pct: float = 5.0
    require_real_revm: bool = False

    def validate(self) -> None:
        _require_non_negative_float(self.max_mgas_overhead_pct, "max_mgas_overhead_pct")
        if self.min_mgas_per_s is not None:
            _require_positive_float(self.min_mgas_per_s, "min_mgas_per_s")
        _require_non_negative_float(
            self.max_implied_surcharge_gas, "max_implied_surcharge_gas"
        )
        _require_positive_float(
            self.max_implied_sprotect_gas, "max_implied_sprotect_gas"
        )
        _require_non_negative_float(
            self.max_tstore_overhead_pct, "max_tstore_overhead_pct"
        )
        _require_non_negative_float(
            self.max_non_user_overhead_pct, "max_non_user_overhead_pct"
        )
        ratio = _require_positive_float(
            self.max_depth_linearity_ratio, "max_depth_linearity_ratio"
        )
        if ratio < 1.0:
            raise ValidationError("max_depth_linearity_ratio must be >= 1.0")
        _require_non_negative_float(self.max_frame_k_drift_ns, "max_frame_k_drift_ns")
        _require_non_negative_float(self.max_implied_frame_gas, "max_implied_frame_gas")
        _require_non_negative_float(
            self.max_create2_collision_k8_overhead_pct,
            "max_create2_collision_k8_overhead_pct",
        )
        _require_bool(self.require_real_revm, "require_real_revm")


@dataclass(frozen=True)
class CriterionEstimate:
    """Validated timing estimate loaded from Criterion `new/estimates.json`."""

    median_ns: float
    ci_low_ns: float
    ci_high_ns: float
    mean_ns: float | None
    source_relpath: str
    run_kind: str = "synthetic"


@dataclass(frozen=True)
class GateResult:
    """Single deterministic acceptance gate outcome."""

    gate_id: str
    passed: bool
    measured: str
    threshold: str
    detail: str


@dataclass(frozen=True)
class EvaluationReport:
    """Complete evaluation outcome across all gates and metrics."""

    schema_version: str
    run_kind: str
    passed: bool
    acd_ready: bool
    environment: dict[str, Any]
    thresholds: dict[str, Any]
    gates: list[GateResult]
    metrics: dict[str, Any]
    warnings: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_kind": self.run_kind,
            "passed": self.passed,
            "acd_ready": self.acd_ready,
            "environment": self.environment,
            "thresholds": self.thresholds,
            "gates": [asdict(g) for g in self.gates],
            "metrics": self.metrics,
            "warnings": list(self.warnings),
        }


# ---------------------------------------------------------------------------
# Strict validation & path safety helpers
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise ValidationError(f"non-finite JSON constant rejected: {token!r}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValidationError(f"duplicate JSON key rejected: {key!r}")
        out[key] = value
    return out


def _require_bool(value: Any, field: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{field}: expected boolean, got {type(value).__name__}")
    return value


def _require_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{field}: expected integer, got {type(value).__name__}")
    return value


def _require_non_negative_int(value: Any, field: str) -> int:
    val = _require_int(value, field)
    if val < 0:
        raise ValidationError(f"{field}: expected integer >= 0, got {val}")
    return val


def _require_positive_int(value: Any, field: str) -> int:
    val = _require_int(value, field)
    if val <= 0:
        raise ValidationError(f"{field}: expected integer > 0, got {val}")
    return val


def _require_finite_float(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{field}: expected finite number, got {type(value).__name__}")
    try:
        fval = float(value)
    except OverflowError as exc:
        raise ValidationError(f"{field}: number is out of float range") from exc
    if not math.isfinite(fval):
        raise ValidationError(f"{field}: expected finite number, got {value!r}")
    return fval


def _require_positive_float(value: Any, field: str) -> float:
    fval = _require_finite_float(value, field)
    if fval <= 0.0:
        raise ValidationError(f"{field}: expected > 0, got {fval}")
    return fval


def _require_non_negative_float(value: Any, field: str) -> float:
    fval = _require_finite_float(value, field)
    if fval < 0.0:
        raise ValidationError(f"{field}: expected >= 0, got {fval}")
    return fval


def _require_mapping(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError(f"{field}: expected object, got {type(value).__name__}")
    return value


def _require_non_empty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field}: expected non-empty string")
    return value.strip()


def _require_run_kind(value: Any, field: str) -> str:
    if not isinstance(value, str) or value not in VALID_RUN_KINDS:
        raise ValidationError(f"{field}: expected one of {sorted(VALID_RUN_KINDS)}")
    return value


def _refuse_env_file_path(path: Path, raw: str) -> None:
    """Refuse any component named `.env*` (case-insensitive), file or directory."""
    if any(part.casefold().startswith(".env") for part in path.parts):
        raise PathSafetyError(f"environment file path refused: {raw}")


def validate_safe_path(
    raw_path: str | Path,
    *,
    allowed_root: Path | None = None,
    must_exist: bool = False,
    expect_dir: bool = False,
) -> Path:
    """Validate a filesystem path, rejecting traversal (`..`), symlinks and `.env*` names.

    When `allowed_root` is supplied, every component strictly below `allowed_root`
    is checked for symlinks and the resolved target must remain inside
    `allowed_root.resolve()`.
    """
    raw_str = str(raw_path)
    if not raw_str or "\x00" in raw_str:
        raise PathSafetyError("empty or NUL-containing path refused")

    path_obj = Path(raw_str)
    if ".." in path_obj.parts:
        raise PathSafetyError(f"path traversal ('..') refused: {raw_str}")
    # Checked on the name as given, before the filesystem is touched.
    _refuse_env_file_path(path_obj, raw_str)

    if allowed_root is not None:
        root_obj = Path(allowed_root)
        if ".." in root_obj.parts:
            raise PathSafetyError(f"allowed_root contains '..': {allowed_root}")
        if root_obj.is_symlink():
            raise PathSafetyError(f"allowed_root must not be a symlink: {allowed_root}")
        root_resolved = root_obj.resolve(strict=True)

        if path_obj.is_absolute():
            # Check leaf and any segment strictly below allowed_root when lexically nested.
            candidate = path_obj
            try:
                rel_from_root = candidate.relative_to(root_obj)
            except ValueError:
                try:
                    rel_from_root = candidate.relative_to(root_resolved)
                except ValueError as exc:
                    raise PathSafetyError(
                        f"path escapes allowed root: {raw_str}"
                    ) from exc
            base = root_resolved
            cur = base
            for part in rel_from_root.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise PathSafetyError(f"symlink refused in path: {cur}")
            resolved = cur.resolve(strict=False)
        else:
            cur = root_resolved
            for part in path_obj.parts:
                if part in ("", "."):
                    continue
                cur = cur / part
                if cur.is_symlink():
                    raise PathSafetyError(f"symlink refused in path: {cur}")
            resolved = cur.resolve(strict=False)

        if not resolved.is_relative_to(root_resolved):
            raise PathSafetyError(f"resolved path escapes allowed root: {raw_str}")
        target = cur
    else:
        darwin_os_links = (
            {Path("/var"), Path("/tmp"), Path("/etc")}
            if sys.platform == "darwin"
            else set()
        )
        if path_obj.is_absolute():
            cur = Path(path_obj.anchor)
            for part in path_obj.parts[1:]:
                cur = cur / part
                if cur not in darwin_os_links and cur.is_symlink():
                    raise PathSafetyError(f"symlink refused in path: {cur}")
            target = path_obj
        else:
            cur = Path.cwd()
            for part in path_obj.parts:
                if part in ("", "."):
                    continue
                cur = cur / part
                if cur.is_symlink():
                    raise PathSafetyError(f"symlink refused in path: {cur}")
            target = cur

    # Checked again on the full target, which includes the root or working directory.
    _refuse_env_file_path(target, raw_str)

    if target.is_symlink():
        raise PathSafetyError(f"symlink refused: {raw_str}")

    if must_exist:
        if not target.exists():
            raise PathSafetyError(f"path does not exist: {raw_str}")
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            raise PathSafetyError(f"symlink refused: {raw_str}")
        if expect_dir:
            if not stat.S_ISDIR(st.st_mode):
                raise PathSafetyError(f"expected directory: {raw_str}")
        else:
            if not stat.S_ISREG(st.st_mode):
                raise PathSafetyError(f"expected regular file: {raw_str}")
    else:
        if target.exists():
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode):
                raise PathSafetyError(f"symlink output refused: {raw_str}")
            if not expect_dir and stat.S_ISDIR(st.st_mode):
                raise PathSafetyError(f"output file path is a directory: {raw_str}")

    return target


def load_json_strict(
    path: str | Path,
    *,
    allowed_root: Path | None = None,
) -> dict[str, Any]:
    """Load a JSON object strictly (no symlinks, no NaN/Inf, no duplicate keys)."""
    safe_path = validate_safe_path(
        path, allowed_root=allowed_root, must_exist=True, expect_dir=False
    )
    size = safe_path.stat().st_size
    if size > MAX_JSON_BYTES:
        raise ValidationError(f"JSON file exceeds {MAX_JSON_BYTES} bytes: {safe_path.name}")
    raw_text = safe_path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_json_constant,
            parse_float=lambda value: _require_finite_float(float(value), safe_path.name),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except ValidationError:
        raise
    except ValueError as exc:
        raise ValidationError(f"invalid JSON in {safe_path.name}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValidationError(f"expected top-level JSON object in {safe_path.name}")
    return parsed


# ---------------------------------------------------------------------------
# Criterion estimates.json ingestion
# ---------------------------------------------------------------------------


def load_criterion_estimate(
    path: str | Path,
    *,
    criterion_root: Path,
    tree_run_kind: str = "synthetic",
) -> CriterionEstimate:
    """Load and validate one Criterion `estimates.json` file."""
    safe_path = validate_safe_path(
        path, allowed_root=criterion_root, must_exist=True, expect_dir=False
    )
    doc = load_json_strict(safe_path, allowed_root=criterion_root)
    median_obj = _require_mapping(doc.get("median"), f"{safe_path.name}:median")
    median_ns = _require_positive_float(
        median_obj.get("point_estimate"), f"{safe_path.name}:median.point_estimate"
    )
    ci_obj = _require_mapping(
        median_obj.get("confidence_interval"),
        f"{safe_path.name}:median.confidence_interval",
    )
    ci_low_ns = _require_positive_float(
        ci_obj.get("lower_bound"), f"{safe_path.name}:median.ci.lower_bound"
    )
    ci_high_ns = _require_positive_float(
        ci_obj.get("upper_bound"), f"{safe_path.name}:median.ci.upper_bound"
    )
    if not ci_low_ns <= median_ns <= ci_high_ns:
        raise ValidationError(
            f"{safe_path.name}: inconsistent Criterion CI "
            f"({ci_low_ns} <= {median_ns} <= {ci_high_ns} violated)"
        )

    mean_ns: float | None = None
    if "mean" in doc and doc["mean"] is not None:
        mean_obj = _require_mapping(doc["mean"], f"{safe_path.name}:mean")
        mean_ns = _require_positive_float(
            mean_obj.get("point_estimate"), f"{safe_path.name}:mean.point_estimate"
        )

    tree_run_kind = _require_run_kind(tree_run_kind, "Criterion tree run_kind")
    file_run_kind = _require_run_kind(
        doc.get("run_kind", tree_run_kind), "Criterion estimate run_kind"
    )
    run_kind = "synthetic" if "synthetic" in (tree_run_kind, file_run_kind) else "real_revm"
    rel = safe_path.resolve().relative_to(criterion_root.resolve()).as_posix()
    return CriterionEstimate(
        median_ns=median_ns,
        ci_low_ns=ci_low_ns,
        ci_high_ns=ci_high_ns,
        mean_ns=mean_ns,
        source_relpath=rel,
        run_kind=run_kind,
    )


def load_criterion_directory(
    criterion_dir: str | Path,
    *,
    allowed_root: Path | None = None,
) -> dict[str, CriterionEstimate]:
    """Walk a Criterion output tree without following symlinks and load `new/estimates.json`."""
    safe_dir = validate_safe_path(
        criterion_dir, allowed_root=allowed_root, must_exist=True, expect_dir=True
    )
    manifest_path = safe_dir / CRITERION_PROVENANCE_FILE
    tree_run_kind = "synthetic"
    if manifest_path.exists() or manifest_path.is_symlink():
        manifest = load_json_strict(manifest_path, allowed_root=safe_dir)
        tree_run_kind = _require_run_kind(
            manifest.get("run_kind"), f"{CRITERION_PROVENANCE_FILE}.run_kind"
        )

    estimates: dict[str, CriterionEstimate] = {}
    for root_str, dirnames, filenames in os.walk(safe_dir, followlinks=False):
        root_path = Path(root_str)
        dirnames.sort()
        filenames.sort()
        for dname in dirnames:
            dpath = root_path / dname
            if dpath.is_symlink():
                raise PathSafetyError(f"symlinked directory refused inside criterion tree: {dpath}")
        for fname in filenames:
            fpath = root_path / fname
            if fpath.is_symlink():
                raise PathSafetyError(f"symlinked file refused inside criterion tree: {fpath}")
            if fname == "estimates.json" and root_path.name == "new":
                rel_bench = root_path.parent.relative_to(safe_dir).as_posix()
                if not rel_bench or rel_bench == ".":
                    raise ValidationError(
                        "Criterion estimates.json must reside under <bench_id>/new/estimates.json"
                    )
                estimates[rel_bench] = load_criterion_estimate(
                    fpath, criterion_root=safe_dir, tree_run_kind=tree_run_kind
                )
    if not estimates:
        raise ValidationError(
            f"no Criterion new/estimates.json files found under {safe_dir.name}"
        )
    return estimates


def _merge_object(parent: dict[str, Any], key: str, label: str) -> dict[str, Any]:
    value = parent.setdefault(key, {})
    if not isinstance(value, dict):
        raise ValidationError(f"{label}: expected metadata object for {key}")
    return value


def _merge_criterion_op_timing(
    entry: dict[str, Any], est: CriterionEstimate, bench_id: str
) -> None:
    ops_field = f"{bench_id}.ops_per_loop"
    ops = _require_positive_int(entry.get("ops_per_loop"), ops_field)
    control = _require_positive_float(
        entry.get("control_loop_time_ns"), f"{bench_id}.control_loop_time_ns"
    )
    entry["ns_op"] = _require_positive_float(
        (est.median_ns - control) / _require_positive_float(ops, ops_field),
        f"{bench_id}.control_subtracted_ns_op",
    )
    entry["loop_time_ns"] = est.median_ns
    entry.pop("mgas_per_s", None)
    entry["ci_low_ns"] = est.ci_low_ns
    entry["ci_high_ns"] = est.ci_high_ns
    entry["criterion_source"] = est.source_relpath


def merge_criterion_into_payload(
    base_payload: Mapping[str, Any],
    estimates: Mapping[str, CriterionEstimate],
) -> dict[str, Any]:
    """Merge Criterion `new/estimates.json` medians/CIs into a benchmark payload.

    Canonical Criterion benchmark IDs supported automatically:
      - `sstore_miss_seq/<build>/<kN|15_segments>`
      - `sstore_miss_rand/<build>/<kN|15_segments>`
      - `sstore_hit/<build>/<kN|15_segments>`
      - `tstore_control/<build>/<kN>`
      - `sprotect_decl/B1/<k1|k4|k8|worst_case_7_plus_full>`
      - `frame_same_account/<B0|B1>/d<depth>_k<k>`
      - `frame_cross_account/<B0|B1>/d<depth>_k<k>`
      - `lifecycle/<B0|B1_k0|B1_k8>/<workload>`
      - `non_users/<B0|B1|B4>`
      - `depth_1024_stress/<B0|B1>`
    """
    payload = deepcopy(dict(base_payload))
    _require_run_kind(payload.get("run_kind"), "run_kind")

    for bench_id, est in sorted(estimates.items()):
        if _require_run_kind(est.run_kind, f"{bench_id}.run_kind") == "synthetic":
            payload["run_kind"] = "synthetic"
        parts = bench_id.split("/")
        if len(parts) < 2:
            raise ValidationError(f"unrecognized Criterion benchmark ID: {bench_id!r}")
        group = parts[0]

        if group in ("sstore_miss_seq", "sstore_miss_rand", "sstore_hit"):
            if len(parts) != 3:
                raise ValidationError(f"invalid Criterion sstore ID: {bench_id!r}")
            _, build, case_key = parts
            variant = {
                "sstore_miss_seq": "miss_seq",
                "sstore_miss_rand": "miss_rand",
                "sstore_hit": "hit",
            }[group]
            if case_key == "k0_other_account" and build == "B1" and variant == "miss_seq":
                case_key, variant = "k0", "k0_other_account_miss_seq"
            sstore = _merge_object(payload, "sstore_hot_path", bench_id)
            case_node = _merge_object(sstore, case_key, bench_id)
            build_node = _merge_object(case_node, build, bench_id)
            entry = _merge_object(build_node, variant, bench_id)
            _merge_criterion_op_timing(entry, est, bench_id)

        elif group == "tstore_control":
            if len(parts) != 3:
                raise ValidationError(f"invalid Criterion tstore ID: {bench_id!r}")
            _, build, case_key = parts
            tstore = _merge_object(payload, "tstore_control", bench_id)
            case_node = _merge_object(tstore, case_key, bench_id)
            entry = _merge_object(case_node, build, bench_id)
            _merge_criterion_op_timing(entry, est, bench_id)

        elif group == "sprotect_decl":
            if len(parts) != 3 or parts[1] != "B1":
                raise ValidationError(f"invalid Criterion sprotect_decl ID: {bench_id!r}")
            _, _, case_key = parts
            decl = _merge_object(payload, "sprotect_declaration", bench_id)
            entry = _merge_object(decl, case_key, bench_id)
            _merge_criterion_op_timing(entry, est, bench_id)

        elif group in ("frame_same_account", "frame_cross_account"):
            if len(parts) != 3:
                raise ValidationError(f"invalid Criterion frame ID: {bench_id!r}")
            _, build, param = parts
            if build not in ("B0", "B1"):
                raise ValidationError(f"frame benchmark expects B0 or B1: {bench_id!r}")
            match = _CRITERION_FRAME_CASE_RE.fullmatch(param)
            if not match:
                raise ValidationError(
                    f"frame Criterion param must match d<depth>_k<k>: {bench_id!r}"
                )
            depth_key, k_key = match.groups()
            if len(depth_key) > 4 or len(k_key) > 2:
                raise ValidationError(f"{bench_id}: frame depth or k exceeds the plan")
            depth = int(depth_key)
            k_val = int(k_key)
            mode = "same_account" if group == "frame_same_account" else "cross_account"
            frames = _merge_object(payload, "frame_transitions", bench_id)
            rows = frames.setdefault(mode, [])
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise ValidationError(f"{bench_id}: expected a list of frame metadata objects")
            target_row = next(
                (r for r in rows if r.get("depth") == depth and r.get("k") == k_val),
                None,
            )
            if target_row is None:
                target_row = {"depth": depth, "k": k_val}
                rows.append(target_row)
            prefix = build.lower()
            target_row[f"{prefix}_chain_ns"] = est.median_ns
            target_row.pop(f"{prefix}_ns_per_frame", None)
            target_row.pop("paired_delta_ns_per_frame", None)
            target_row.pop("b4_layout_delta_ns_per_frame", None)
            frames.pop("paired_summary", None)

        elif group == "lifecycle":
            if len(parts) != 3:
                raise ValidationError(f"invalid Criterion lifecycle ID: {bench_id!r}")
            _, build_slot, workload = parts
            if build_slot not in ("B0", "B1_k0", "B1_k8"):
                raise ValidationError(f"invalid lifecycle build slot: {bench_id!r}")
            lc = _merge_object(payload, "lifecycle_workloads", bench_id)
            _merge_object(lc, workload, bench_id)[build_slot] = est.median_ns

        elif group == "non_users":
            if len(parts) != 2:
                raise ValidationError(f"invalid Criterion non_users ID: {bench_id!r}")
            _, build = parts
            if build not in ("B0", "B1", "B4"):
                raise ValidationError(f"invalid non_users build: {bench_id!r}")
            nu = _merge_object(payload, "non_users", bench_id)
            entry = _merge_object(nu, build, bench_id)
            entry["loop_time_ns"] = est.median_ns
            entry["ci_low_ns"] = est.ci_low_ns
            entry["ci_high_ns"] = est.ci_high_ns

        elif group == "depth_1024_stress":
            if len(parts) != 2 or parts[1] not in ("B0", "B1"):
                raise ValidationError(f"invalid Criterion depth_1024_stress ID: {bench_id!r}")
            _, build = parts
            ds = _merge_object(payload, "depth_1024_stress", bench_id)
            ds["b0_chain_ns" if build == "B0" else "b1_chain_ns"] = est.median_ns

        else:
            raise ValidationError(f"unknown Criterion benchmark group: {bench_id!r}")

        timings = _merge_object(payload, "criterion_estimates", bench_id)
        timings[bench_id] = asdict(est)

    return payload


# ---------------------------------------------------------------------------
# Core evaluation & acceptance gates
# ---------------------------------------------------------------------------


def _mgas_per_s(gas_consumed: float, loop_time_ns: float, label: str) -> float:
    return _require_positive_float(1000.0 * (gas_consumed / loop_time_ns), f"{label}.mgas_per_s")


def _percent_change(value: float, baseline: float, label: str) -> float:
    return _require_finite_float(((value - baseline) / baseline) * 100.0, label)


def _validate_loop_sample(obj: Any, label: str) -> dict[str, float]:
    m = _require_mapping(obj, label)
    ns_op = _require_positive_float(m.get("ns_op"), f"{label}.ns_op")
    loop_time_ns = _require_positive_float(m.get("loop_time_ns"), f"{label}.loop_time_ns")
    gas_consumed = _require_positive_float(m.get("gas_consumed"), f"{label}.gas_consumed")
    mgas = _mgas_per_s(gas_consumed, loop_time_ns, label)
    if "mgas_per_s" in m and m["mgas_per_s"] is not None:
        reported = _require_positive_float(m["mgas_per_s"], f"{label}.mgas_per_s")
        rel_err = abs(reported - mgas) / mgas
        if rel_err > 1e-2:
            raise ValidationError(
                f"{label}.mgas_per_s ({reported:.4f}) disagrees with "
                f"1000 * gas_consumed / loop_time_ns ({mgas:.4f})"
            )
    if "ci_low_ns" in m or "ci_high_ns" in m:
        ci_lo = _require_positive_float(m.get("ci_low_ns"), f"{label}.ci_low_ns")
        ci_hi = _require_positive_float(m.get("ci_high_ns"), f"{label}.ci_high_ns")
        if not ci_lo <= loop_time_ns <= ci_hi:
            raise ValidationError(f"{label}: confidence interval must contain loop_time_ns")
    return {
        "ns_op": ns_op,
        "loop_time_ns": loop_time_ns,
        "gas_consumed": gas_consumed,
        "mgas_per_s": mgas,
    }


def _evaluate_provenance(
    payload: Mapping[str, Any],
    thresholds: GateThresholds,
    run_kind: str,
) -> tuple[dict[str, Any], list[GateResult], list[str]]:
    warnings: list[str] = []
    gates: list[GateResult] = []

    env_raw = _require_mapping(payload.get("environment"), "environment")
    env = dict(env_raw)
    prov_issues: list[str] = []

    sprotect_gas = env.get("sprotect_gas")
    if sprotect_gas is not None:
        gas_i = _require_positive_int(sprotect_gas, "environment.sprotect_gas")
        if gas_i != PROVISIONAL_SPROTECT_GAS:
            warnings.append(
                f"environment.sprotect_gas={gas_i} differs from draft provisional {PROVISIONAL_SPROTECT_GAS}"
            )
    max_ranges = env.get("max_live_ranges")
    if max_ranges is not None:
        mr_i = _require_positive_int(max_ranges, "environment.max_live_ranges")
        if mr_i != PROVISIONAL_MAX_LIVE_RANGES:
            warnings.append(
                f"environment.max_live_ranges={mr_i} differs from draft provisional {PROVISIONAL_MAX_LIVE_RANGES}"
            )
    max_depth = env.get("max_call_depth")
    if max_depth is not None:
        md_i = _require_positive_int(max_depth, "environment.max_call_depth")
        if md_i != MAX_CALL_DEPTH:
            prov_issues.append(
                f"environment.max_call_depth must be {MAX_CALL_DEPTH}, got {md_i}"
            )

    opcode_raw = env.get("sprotect_opcode")
    if opcode_raw is not None:
        op_str = _require_non_empty_str(opcode_raw, "environment.sprotect_opcode").lower()
        if not _OPCODE_BYTE_RE.fullmatch(op_str):
            prov_issues.append(f"invalid sprotect_opcode hex byte: {opcode_raw!r}")
        elif op_str in ASSIGNED_EVM_OPCODES:
            prov_issues.append(
                f"sprotect_opcode {op_str} collides with an assigned EVM opcode"
            )

    if run_kind == "real_revm":
        for req_field in ("revm_commit", "spec_id", "rust_version", "cpu_model", "os", "arch"):
            val = env.get(req_field)
            if not isinstance(val, str) or not val.strip():
                prov_issues.append(f"missing pinned environment.{req_field} for real_revm run")
        commit_val = env.get("revm_commit", "")
        if isinstance(commit_val, str) and commit_val.strip():
            if not _HEX_COMMIT_RE.fullmatch(commit_val.strip()):
                prov_issues.append(
                    f"environment.revm_commit must be a 7-40 hex SHA, got {commit_val!r}"
                )
            elif set(commit_val.strip()) == {"0"}:
                prov_issues.append("environment.revm_commit cannot be all-zero placeholder")
        if not opcode_raw:
            prov_issues.append("missing environment.sprotect_opcode for real_revm run")
        if max_depth is None:
            prov_issues.append("missing environment.max_call_depth for real_revm run")
    else:
        warnings.append(
            "SYNTHETIC INPUT: run_kind='synthetic' — numbers are not real revm hardware measurements"
        )

    gates.append(
        GateResult(
            gate_id="GATE_PROVENANCE_AND_SYNTHETIC_LABEL",
            passed=len(prov_issues) == 0,
            measured=run_kind,
            threshold="valid run_kind + pinned environment (when real_revm)",
            detail="ok" if not prov_issues else "; ".join(prov_issues),
        )
    )

    if thresholds.require_real_revm:
        real_ok = run_kind == "real_revm"
        gates.append(
            GateResult(
                gate_id="GATE_REAL_HARDWARE_REQUIRED",
                passed=real_ok,
                measured=run_kind,
                threshold="real_revm",
                detail=(
                    "real revm hardware provenance declared"
                    if real_ok
                    else "synthetic run rejected under --require-real-revm"
                ),
            )
        )

    return env, gates, warnings


def evaluate_benchmark(
    payload: Mapping[str, Any],
    thresholds: GateThresholds | None = None,
) -> EvaluationReport:
    """Validate and evaluate a B0-B4 SPROTECT benchmark dataset against all gates."""
    cfg = thresholds if thresholds is not None else GateThresholds()
    cfg.validate()

    if not isinstance(payload, Mapping):
        raise ValidationError("benchmark payload must be a JSON object")

    run_kind = _require_run_kind(payload.get("run_kind"), "run_kind")
    criterion_timings: dict[str, dict[str, Any]] = {}
    for bench_id, raw in _require_mapping(
        payload.get("criterion_estimates", {}), "criterion_estimates"
    ).items():
        label = f"criterion_estimates.{bench_id}"
        timing = _require_mapping(raw, label)
        kind = _require_run_kind(timing.get("run_kind"), f"{label}.run_kind")
        if kind == "synthetic":
            run_kind = "synthetic"
        median = _require_positive_float(timing.get("median_ns"), f"{label}.median_ns")
        ci_low = _require_positive_float(timing.get("ci_low_ns"), f"{label}.ci_low_ns")
        ci_high = _require_positive_float(timing.get("ci_high_ns"), f"{label}.ci_high_ns")
        if not ci_low <= median <= ci_high:
            raise ValidationError(f"{label}: confidence interval must contain median_ns")
        criterion_timings[bench_id] = {
            "median_ns": median,
            "ci_low_ns": ci_low,
            "ci_high_ns": ci_high,
            "run_kind": kind,
        }

    env, gates, warnings = _evaluate_provenance(payload, cfg, run_kind)

    # 1. Required builds B0..B4
    builds_raw = payload.get("builds")
    if not isinstance(builds_raw, Sequence) or isinstance(builds_raw, (str, bytes)):
        raise ValidationError("builds: expected list of build identifiers")
    if not all(isinstance(b, str) for b in builds_raw):
        raise ValidationError("builds: all entries must be strings")
    builds_set = set(builds_raw)
    missing_builds = [b for b in REQUIRED_BUILDS if b not in builds_set]
    gates.append(
        GateResult(
            gate_id="GATE_REQUIRED_BUILDS",
            passed=len(missing_builds) == 0,
            measured=",".join(sorted(b for b in builds_set if b in REQUIRED_BUILDS)),
            threshold=",".join(REQUIRED_BUILDS),
            detail=(
                "all B0-B4 builds declared"
                if not missing_builds
                else f"missing required builds: {', '.join(missing_builds)}"
            ),
        )
    )

    # 2. Correctness & Zero-DB-Load Invariant
    correctness = _require_mapping(payload.get("correctness"), "correctness")
    draft_passed = _require_non_negative_int(
        correctness.get("draft_cases_passed"), "correctness.draft_cases_passed"
    )
    draft_total = _require_positive_int(
        correctness.get("draft_cases_total"), "correctness.draft_cases_total"
    )
    exactly_once = _require_bool(
        correctness.get("exactly_once_truncation"), "correctness.exactly_once_truncation"
    )
    create_isolated = _require_bool(
        correctness.get("create_create2_no_inheritance"),
        "correctness.create_create2_no_inheritance",
    )
    index_matches = _require_bool(
        correctness.get("index_matches_linear_scan"),
        "correctness.index_matches_linear_scan",
    )
    b2_correctness_passed = _require_bool(
        correctness.get("b2_correctness_passed"), "correctness.b2_correctness_passed"
    )

    db_checks_raw = correctness.get("db_load_checks")
    if not isinstance(db_checks_raw, list) or not db_checks_raw:
        raise ValidationError("correctness.db_load_checks: expected non-empty list")

    db_issues: list[str] = []
    seen_db_scenarios: set[str] = set()
    db_rows: list[dict[str, Any]] = []
    max_db_delta = 0
    max_host_delta = 0
    for idx, item in enumerate(db_checks_raw):
        rec = _require_mapping(item, f"correctness.db_load_checks[{idx}]")
        scen = _require_non_empty_str(
            rec.get("scenario"), f"correctness.db_load_checks[{idx}].scenario"
        )
        if scen in seen_db_scenarios:
            raise ValidationError(f"duplicate db_load_checks scenario: {scen!r}")
        seen_db_scenarios.add(scen)
        host_delta = _require_non_negative_int(
            rec.get("host_loads_delta"),
            f"correctness.db_load_checks[{idx}].host_loads_delta",
        )
        db_delta = _require_non_negative_int(
            rec.get("db_loads_delta"),
            f"correctness.db_load_checks[{idx}].db_loads_delta",
        )
        max_db_delta = max(max_db_delta, db_delta)
        max_host_delta = max(max_host_delta, host_delta)
        db_rows.append(
            {
                "scenario": scen,
                "host_loads_delta": host_delta,
                "db_loads_delta": db_delta,
            }
        )
        if db_delta != 0 or host_delta != 0:
            db_issues.append(
                f"{scen}: host_loads_delta={host_delta}, db_loads_delta={db_delta} (expected 0)"
            )

    for req_scen in REQUIRED_DB_LOAD_SCENARIOS:
        if req_scen not in seen_db_scenarios:
            db_issues.append(f"missing required zero-DB-load scenario {req_scen!r}")

    depth_stress = _require_mapping(payload.get("depth_1024_stress"), "depth_1024_stress")
    stress_db_delta = _require_non_negative_int(
        depth_stress.get("db_loads_delta"), "depth_1024_stress.db_loads_delta"
    )
    stress_host_delta = _require_non_negative_int(
        depth_stress.get("host_loads_delta"), "depth_1024_stress.host_loads_delta"
    )
    max_db_delta = max(max_db_delta, stress_db_delta)
    max_host_delta = max(max_host_delta, stress_host_delta)
    if stress_db_delta or stress_host_delta:
        db_issues.append(
            f"depth_1024_stress: host_loads_delta={stress_host_delta}, "
            f"db_loads_delta={stress_db_delta} (expected 0)"
        )

    gates.append(
        GateResult(
            gate_id="GATE_ZERO_DB_LOAD",
            passed=len(db_issues) == 0,
            measured=f"max_db_delta={max_db_delta}, max_host_delta={max_host_delta}",
            threshold="0 extra host/DB loads on every cold/warm blocked path",
            detail="zero extra host/DB loads verified" if not db_issues else "; ".join(db_issues),
        )
    )

    # 3. SSTORE Hot Path, TSTORE Control, SPROTECT Declaration, Attribution, Non-Users
    sstore = _require_mapping(payload.get("sstore_hot_path"), "sstore_hot_path")
    tstore = _require_mapping(payload.get("tstore_control"), "tstore_control")
    sprotect_decl = _require_mapping(
        payload.get("sprotect_declaration"), "sprotect_declaration"
    )
    frame_trans = _require_mapping(payload.get("frame_transitions"), "frame_transitions")
    lifecycle = _require_mapping(payload.get("lifecycle_workloads"), "lifecycle_workloads")
    non_users = _require_mapping(payload.get("non_users"), "non_users")

    missing_scenarios: list[str] = []
    sstore_parsed: dict[str, dict[str, dict[str, Any]]] = {}

    required_sstore_keys = [f"k{k}" for k in REQUIRED_SSTORE_KS] + [WORST_CASE_SEGMENTS_KEY]
    for case_key in required_sstore_keys:
        if case_key not in sstore:
            missing_scenarios.append(f"sstore_hot_path.{case_key}")
            continue
        case_obj = _require_mapping(sstore[case_key], f"sstore_hot_path.{case_key}")
        sstore_parsed[case_key] = {}
        req_builds_for_case = REQUIRED_BUILDS if case_key == "k8" else ("B0", "B1")
        for b in req_builds_for_case:
            if b not in case_obj:
                missing_scenarios.append(f"sstore_hot_path.{case_key}.{b}")
                continue
            b_obj = _require_mapping(case_obj[b], f"sstore_hot_path.{case_key}.{b}")
            b_parsed: dict[str, Any] = {}
            for variant in ("miss_seq", "miss_rand"):
                if variant not in b_obj:
                    missing_scenarios.append(f"sstore_hot_path.{case_key}.{b}.{variant}")
                else:
                    b_parsed[variant] = _validate_loop_sample(
                        b_obj[variant], f"sstore_hot_path.{case_key}.{b}.{variant}"
                    )
            if b == "B1" and case_key != "k0":
                if "hit" not in b_obj:
                    missing_scenarios.append(f"sstore_hot_path.{case_key}.B1.hit")
                else:
                    hit_obj = _require_mapping(
                        b_obj["hit"], f"sstore_hot_path.{case_key}.B1.hit"
                    )
                    b_parsed["hit"] = {
                        "ns_op": _require_positive_float(
                            hit_obj.get("ns_op"),
                            f"sstore_hot_path.{case_key}.B1.hit.ns_op",
                        )
                    }
            if b == "B1" and case_key == "k0":
                variant = "k0_other_account_miss_seq"
                label = f"sstore_hot_path.k0.B1.{variant}"
                if variant in b_obj:
                    b_parsed[variant] = _validate_loop_sample(b_obj[variant], label)
                else:
                    missing_scenarios.append(label)
            sstore_parsed[case_key][b] = b_parsed

    # TSTORE control
    tstore_parsed: dict[str, dict[str, dict[str, float]]] = {}
    for k in REQUIRED_TSTORE_KS:
        tk = f"k{k}"
        if tk not in tstore:
            missing_scenarios.append(f"tstore_control.{tk}")
            continue
        tk_obj = _require_mapping(tstore[tk], f"tstore_control.{tk}")
        tstore_parsed[tk] = {}
        for b in ("B0", "B1"):
            if b not in tk_obj:
                missing_scenarios.append(f"tstore_control.{tk}.{b}")
            else:
                tstore_parsed[tk][b] = _validate_loop_sample(
                    tk_obj[b], f"tstore_control.{tk}.{b}"
                )

    # SPROTECT declaration
    decl_parsed: dict[str, float] = {}
    for dk in REQUIRED_SPROTECT_DECL_CASES:
        if dk not in sprotect_decl:
            missing_scenarios.append(f"sprotect_declaration.{dk}")
        else:
            d_obj = _require_mapping(sprotect_decl[dk], f"sprotect_declaration.{dk}")
            decl_parsed[dk] = _require_positive_float(
                d_obj.get("ns_op"), f"sprotect_declaration.{dk}.ns_op"
            )

    # Lifecycle workloads (CREATE, CREATE2, etc.)
    lifecycle_parsed: dict[str, dict[str, float]] = {}
    for wl in REQUIRED_LIFECYCLE_WORKLOADS:
        if wl not in lifecycle:
            missing_scenarios.append(f"lifecycle_workloads.{wl}")
            continue
        wl_obj = _require_mapping(lifecycle[wl], f"lifecycle_workloads.{wl}")
        row_lc: dict[str, float] = {}
        for slot in ("B0", "B1_k0", "B1_k8"):
            if slot not in wl_obj:
                missing_scenarios.append(f"lifecycle_workloads.{wl}.{slot}")
            else:
                row_lc[slot] = _require_positive_float(
                    wl_obj[slot], f"lifecycle_workloads.{wl}.{slot}"
                )
        lifecycle_parsed[wl] = row_lc

    # Non-users
    non_users_parsed: dict[str, dict[str, float]] = {}
    for b in ("B0", "B1", "B4"):
        if b not in non_users:
            missing_scenarios.append(f"non_users.{b}")
        else:
            nu_obj = _require_mapping(non_users[b], f"non_users.{b}")
            loop_ns = _require_positive_float(
                nu_obj.get("loop_time_ns"), f"non_users.{b}.loop_time_ns"
            )
            gas = _require_positive_float(
                nu_obj.get("gas_consumed"), f"non_users.{b}.gas_consumed"
            )
            non_users_parsed[b] = {
                "loop_time_ns": loop_ns,
                "gas_consumed": gas,
                "mgas_per_s": _mgas_per_s(gas, loop_ns, f"non_users.{b}"),
            }

    # Frame transitions parsing
    frames_parsed: dict[str, dict[tuple[int, int], dict[str, float]]] = {}
    for mode in REQUIRED_FRAME_MODES:
        if mode not in frame_trans:
            missing_scenarios.append(f"frame_transitions.{mode}")
            continue
        raw_rows = frame_trans[mode]
        if not isinstance(raw_rows, list):
            raise ValidationError(f"frame_transitions.{mode}: expected list")
        mode_map: dict[tuple[int, int], dict[str, float]] = {}
        for idx, row in enumerate(raw_rows):
            r = _require_mapping(row, f"frame_transitions.{mode}[{idx}]")
            depth = _require_positive_int(
                r.get("depth"), f"frame_transitions.{mode}[{idx}].depth"
            )
            k_val = _require_non_negative_int(
                r.get("k"), f"frame_transitions.{mode}[{idx}].k"
            )
            if depth > MAX_CALL_DEPTH or k_val > PROVISIONAL_MAX_LIVE_RANGES:
                raise ValidationError(f"frame_transitions.{mode}[{idx}]: depth or k exceeds the plan")
            if (depth, k_val) in mode_map:
                raise ValidationError(
                    f"duplicate frame_transitions.{mode} entry for depth={depth}, k={k_val}"
                )
            b0_chain, b0_pf = _extract_frame_timing(
                r, "b0", depth, f"frame_transitions.{mode}[{idx}]"
            )
            b1_chain, b1_pf = _extract_frame_timing(
                r, "b1", depth, f"frame_transitions.{mode}[{idx}]"
            )
            row_entry: dict[str, float] = {
                "b0_chain_ns": b0_chain,
                "b1_chain_ns": b1_chain,
                "b0_per_frame_ns": b0_pf,
                "b1_per_frame_ns": b1_pf,
                "delta_per_frame_ns": b1_pf - b0_pf,
            }
            if r.get("paired_delta_ns_per_frame") is not None:
                row_entry["paired_delta_ns_per_frame"] = _require_finite_float(
                    r["paired_delta_ns_per_frame"],
                    f"frame_transitions.{mode}[{idx}].paired_delta_ns_per_frame",
                )
            if r.get("b4_layout_delta_ns_per_frame") is not None:
                row_entry["b4_layout_delta_ns_per_frame"] = _require_finite_float(
                    r["b4_layout_delta_ns_per_frame"],
                    f"frame_transitions.{mode}[{idx}].b4_layout_delta_ns_per_frame",
                )
            mode_map[(depth, k_val)] = row_entry
        for depth in REQUIRED_DEPTHS:
            for k_val in REQUIRED_FRAME_KS:
                if (depth, k_val) not in mode_map:
                    missing_scenarios.append(
                        f"frame_transitions.{mode}(depth={depth},k={k_val})"
                    )
        frames_parsed[mode] = mode_map

    paired_summary: dict[str, Any] | None = None
    if frame_trans.get("paired_summary") is not None:
        ps = _require_mapping(frame_trans["paired_summary"], "frame_transitions.paired_summary")
        paired_rounds = _require_positive_int(
            ps.get("paired_rounds"), "frame_transitions.paired_summary.paired_rounds"
        )
        if paired_rounds < 11:
            raise ValidationError(
                f"frame_transitions.paired_summary.paired_rounds={paired_rounds} (< 11 minimum)"
            )
        schedule = _require_non_empty_str(
            ps.get("schedule"), "frame_transitions.paired_summary.schedule"
        )
        if "paired_max_k_drift_context" in ps:
            raw_ctx = ps["paired_max_k_drift_context"]
            if not isinstance(raw_ctx, str):
                raise ValidationError(
                    "frame_transitions.paired_summary.paired_max_k_drift_context: expected string"
                )
            k_drift_ctx = raw_ctx.strip()
        else:
            k_drift_ctx = ""
        bootstrap_resamples = _require_positive_int(
            ps.get("bootstrap_resamples"),
            "frame_transitions.paired_summary.bootstrap_resamples",
        )
        if bootstrap_resamples < 200:
            raise ValidationError(
                f"frame_transitions.paired_summary.bootstrap_resamples={bootstrap_resamples} "
                "(< 200 minimum)"
            )
        bootstrap_seed = _require_non_negative_int(
            ps.get("bootstrap_seed"),
            "frame_transitions.paired_summary.bootstrap_seed",
        )
        pooled_med = _require_finite_float(
            ps.get("pooled_median_delta_ns"),
            "frame_transitions.paired_summary.pooled_median_delta_ns",
        )
        pooled_lo = _require_finite_float(
            ps.get("pooled_ci95_low_ns"),
            "frame_transitions.paired_summary.pooled_ci95_low_ns",
        )
        pooled_hi = _require_finite_float(
            ps.get("pooled_ci95_high_ns"),
            "frame_transitions.paired_summary.pooled_ci95_high_ns",
        )
        if not (pooled_lo <= pooled_med <= pooled_hi):
            raise ValidationError(
                "frame_transitions.paired_summary: pooled CI bounds must bracket pooled_median_delta_ns"
            )
        worst_row = _require_finite_float(
            ps.get("worst_single_row_delta_ns"),
            "frame_transitions.paired_summary.worst_single_row_delta_ns",
        )
        if worst_row < pooled_med:
            raise ValidationError(
                "frame_transitions.paired_summary.worst_single_row_delta_ns must be >= pooled_median_delta_ns"
            )
        paired_kd = _require_non_negative_float(
            ps.get("paired_max_k_drift_ns"),
            "frame_transitions.paired_summary.paired_max_k_drift_ns",
        )
        b4_med = _require_finite_float(
            ps.get("b4_layout_pooled_median_ns"),
            "frame_transitions.paired_summary.b4_layout_pooled_median_ns",
        )
        b4_lo = _require_finite_float(
            ps.get("b4_layout_ci95_low_ns"),
            "frame_transitions.paired_summary.b4_layout_ci95_low_ns",
        )
        b4_hi = _require_finite_float(
            ps.get("b4_layout_ci95_high_ns"),
            "frame_transitions.paired_summary.b4_layout_ci95_high_ns",
        )
        if not (b4_lo <= b4_med <= b4_hi):
            raise ValidationError(
                "frame_transitions.paired_summary: b4_layout CI bounds must bracket b4_layout_pooled_median_ns"
            )
        b4_max_abs = _require_non_negative_float(
            ps.get("b4_layout_max_abs_delta_ns"),
            "frame_transitions.paired_summary.b4_layout_max_abs_delta_ns",
        )
        if b4_max_abs < abs(b4_med):
            raise ValidationError(
                "frame_transitions.paired_summary.b4_layout_max_abs_delta_ns must be >= |b4_layout_pooled_median_ns|"
            )
        expected_rows = (
            len(REQUIRED_FRAME_MODES) * len(REQUIRED_DEPTHS) * len(REQUIRED_FRAME_KS)
        )
        canonical_paired: list[float] = []
        canonical_b4: list[float] = []
        for mode in REQUIRED_FRAME_MODES:
            mode_map = frames_parsed.get(mode, {})
            for depth in REQUIRED_DEPTHS:
                for k_val in REQUIRED_FRAME_KS:
                    rec = mode_map.get((depth, k_val))
                    if rec is None:
                        continue
                    if "paired_delta_ns_per_frame" in rec:
                        canonical_paired.append(rec["paired_delta_ns_per_frame"])
                    if "b4_layout_delta_ns_per_frame" in rec:
                        canonical_b4.append(rec["b4_layout_delta_ns_per_frame"])
        if len(canonical_paired) != expected_rows:
            raise ValidationError(
                f"frame_transitions.paired_summary requires paired_delta_ns_per_frame on all "
                f"{expected_rows} canonical rows (found {len(canonical_paired)})"
            )
        recomputed_med = statistics.median(canonical_paired)
        recomputed_max = max(canonical_paired)
        if abs(recomputed_med - pooled_med) > 0.05:
            raise ValidationError(
                f"frame_transitions.paired_summary.pooled_median_delta_ns ({pooled_med:.3f}) "
                f"disagrees with 64-row median ({recomputed_med:.3f})"
            )
        if abs(recomputed_max - worst_row) > 0.05:
            raise ValidationError(
                f"frame_transitions.paired_summary.worst_single_row_delta_ns ({worst_row:.3f}) "
                f"disagrees with 64-row max ({recomputed_max:.3f})"
            )
        if len(canonical_b4) != expected_rows:
            raise ValidationError(
                f"frame_transitions.paired_summary requires b4_layout_delta_ns_per_frame on all "
                f"{expected_rows} canonical rows (found {len(canonical_b4)})"
            )
        recomputed_b4_med = statistics.median(canonical_b4)
        recomputed_b4_max_abs = max(abs(v) for v in canonical_b4)
        if abs(recomputed_b4_med - b4_med) > 0.05:
            raise ValidationError(
                f"frame_transitions.paired_summary.b4_layout_pooled_median_ns ({b4_med:.3f}) "
                f"disagrees with 64-row median ({recomputed_b4_med:.3f})"
            )
        if abs(recomputed_b4_max_abs - b4_max_abs) > 0.05:
            raise ValidationError(
                f"frame_transitions.paired_summary.b4_layout_max_abs_delta_ns ({b4_max_abs:.3f}) "
                f"disagrees with 64-row max abs delta ({recomputed_b4_max_abs:.3f})"
            )
        paired_summary = {
            "paired_rounds": paired_rounds,
            "schedule": schedule,
            "pooled_median_delta_ns": pooled_med,
            "pooled_ci95_low_ns": pooled_lo,
            "pooled_ci95_high_ns": pooled_hi,
            "worst_single_row_delta_ns": worst_row,
            "paired_max_k_drift_ns": paired_kd,
            "paired_max_k_drift_context": k_drift_ctx,
            "b4_layout_pooled_median_ns": b4_med,
            "b4_layout_ci95_low_ns": b4_lo,
            "b4_layout_ci95_high_ns": b4_hi,
            "b4_layout_max_abs_delta_ns": b4_max_abs,
        }
        if bootstrap_resamples is not None:
            paired_summary["bootstrap_resamples"] = bootstrap_resamples
        if bootstrap_seed is not None:
            paired_summary["bootstrap_seed"] = bootstrap_seed

    # Depth 1024 stress timings
    stress_max_depth = _require_positive_int(
        depth_stress.get("max_call_depth"), "depth_1024_stress.max_call_depth"
    )
    stress_max_frames = _require_positive_int(
        depth_stress.get("max_frames_executed"), "depth_1024_stress.max_frames_executed"
    )
    stress_overflow_halted = _require_bool(
        depth_stress.get("overflow_depth_1025_halted"),
        "depth_1024_stress.overflow_depth_1025_halted",
    )
    stress_wm_preserved = _require_bool(
        depth_stress.get("watermark_preserved_on_overflow"),
        "depth_1024_stress.watermark_preserved_on_overflow",
    )
    stress_b0_ns = _require_positive_float(
        depth_stress.get("b0_chain_ns"), "depth_1024_stress.b0_chain_ns"
    )
    stress_b1_ns = _require_positive_float(
        depth_stress.get("b1_chain_ns"), "depth_1024_stress.b1_chain_ns"
    )

    gates.append(
        GateResult(
            gate_id="GATE_REQUIRED_SCENARIOS",
            passed=len(missing_scenarios) == 0,
            measured=f"missing={len(missing_scenarios)}",
            threshold="0 missing scenarios (B0-B4, k0..k8 plus 7 ranges and a full range, CREATE/CREATE2, depth 1..1024)",
            detail=(
                "all required scenarios present"
                if not missing_scenarios
                else f"missing: {', '.join(missing_scenarios[:10])}"
                + (
                    f" (+{len(missing_scenarios) - 10} more)"
                    if len(missing_scenarios) > 10
                    else ""
                )
            ),
        )
    )

    # 4. Compute calibration, mgas/s throughput, and attribution metrics (fail closed if incomplete)
    metrics: dict[str, Any] = {
        "db_load_checks": db_rows,
        "sstore_rows": [],
        "attribution_k8": {},
        "calibration": {},
        "depth_scaling": {},
        "sstore_k0_other_account": sstore_parsed.get("k0", {}).get("B1", {}).get(
            "k0_other_account_miss_seq"
        ),
        "lifecycle": lifecycle_parsed,
        "sprotect_declaration": decl_parsed,
        "tstore_control": tstore_parsed,
        "non_users": non_users_parsed,
        "depth_1024_stress": {
            "max_call_depth": stress_max_depth,
            "max_frames_executed": stress_max_frames,
            "overflow_depth_1025_halted": stress_overflow_halted,
            "watermark_preserved_on_overflow": stress_wm_preserved,
            "host_loads_delta": stress_host_delta,
            "db_loads_delta": stress_db_delta,
            "b0_chain_ns": stress_b0_ns,
            "b1_chain_ns": stress_b1_ns,
            "overhead_pct": _percent_change(stress_b1_ns, stress_b0_ns, "depth_1024_stress.overhead_pct"),
        },
    }
    if criterion_timings:
        metrics["criterion_estimates"] = criterion_timings

    can_compute_throughput = (
        "k0" in sstore_parsed
        and "B0" in sstore_parsed["k0"]
        and "miss_seq" in sstore_parsed["k0"]["B0"]
        and "k8" in sstore_parsed
        and all(
            b in sstore_parsed["k8"]
            and "miss_seq" in sstore_parsed["k8"][b]
            and "miss_rand" in sstore_parsed["k8"][b]
            for b in REQUIRED_BUILDS
        )
        and WORST_CASE_SEGMENTS_KEY in sstore_parsed
        and all(
            b in sstore_parsed[WORST_CASE_SEGMENTS_KEY]
            and "miss_seq" in sstore_parsed[WORST_CASE_SEGMENTS_KEY][b]
            and "miss_rand" in sstore_parsed[WORST_CASE_SEGMENTS_KEY][b]
            for b in ("B0", "B1")
        )
        and all(set(tstore_parsed.get(f"k{k}", {})) == {"B0", "B1"} for k in REQUIRED_TSTORE_KS)
        and all(b in non_users_parsed for b in ("B0", "B1", "B4"))
    )

    if not can_compute_throughput:
        gates.append(
            GateResult(
                gate_id="GATE_MGAS_THROUGHPUT",
                passed=False,
                measured="incomplete",
                threshold=f"overhead <= {cfg.max_mgas_overhead_pct:.2f}%",
                detail="cannot evaluate throughput: required SSTORE/TSTORE/non-user scenarios missing",
            )
        )
        gates.append(
            GateResult(
                gate_id="GATE_CALIBRATION_CONSTANTS",
                passed=False,
                measured="incomplete",
                threshold=(
                    f"implied_surcharge <= {cfg.max_implied_surcharge_gas:.2f} gas; "
                    f"implied_sprotect <= {cfg.max_implied_sprotect_gas:.2f} gas"
                ),
                detail="cannot evaluate calibration: required baseline scenarios missing",
            )
        )
    else:
        b0_sstore_ref = sstore_parsed["k0"]["B0"]["miss_seq"]
        b0_tstore_ref = tstore_parsed["k0"]["B0"]
        ns_per_gas_sstore = _require_positive_float(
            b0_sstore_ref["loop_time_ns"] / b0_sstore_ref["gas_consumed"], "SSTORE B0 ns_per_gas"
        )
        ns_per_gas_tstore = _require_positive_float(
            b0_tstore_ref["loop_time_ns"] / b0_tstore_ref["gas_consumed"], "TSTORE B0 ns_per_gas"
        )
        # REVM_BENCH_PLAN.md section 7: use smaller ns_per_gas (higher implied gas).
        ns_per_gas = min(ns_per_gas_sstore, ns_per_gas_tstore)
        reference_loop = "TSTORE" if ns_per_gas_tstore <= ns_per_gas_sstore else "SSTORE"

        # Build SSTORE report rows for the k sweep and seven ranges plus a full range.
        worst_overhead_pct = -math.inf
        worst_overhead_label = ""
        worst_b1_mgas = math.inf
        matching_b0_mgas = math.inf
        worst_implied_surcharge = -math.inf
        worst_surcharge_label = ""

        for case_key in required_sstore_keys:
            if case_key not in sstore_parsed:
                continue
            entry = sstore_parsed[case_key]
            if "B0" not in entry or "B1" not in entry:
                continue
            if "miss_seq" not in entry["B0"] or "miss_rand" not in entry["B0"]:
                continue
            if "miss_seq" not in entry["B1"] or "miss_rand" not in entry["B1"]:
                continue
            b0_seq = entry["B0"]["miss_seq"]
            b0_rand = entry["B0"]["miss_rand"]
            b1_seq = entry["B1"]["miss_seq"]
            b1_rand = entry["B1"]["miss_rand"]
            b1_hit_ns = entry["B1"]["hit"]["ns_op"] if "hit" in entry["B1"] else None

            # Use worst-case (randomized vs sequential) for conservative gate
            overhead_seq_pct = -_percent_change(
                b1_seq["mgas_per_s"], b0_seq["mgas_per_s"], f"SSTORE {case_key} sequential overhead"
            )
            overhead_rand_pct = -_percent_change(
                b1_rand["mgas_per_s"], b0_rand["mgas_per_s"], f"SSTORE {case_key} randomized overhead"
            )
            delta_seq_ns = b1_seq["ns_op"] - b0_seq["ns_op"]
            delta_rand_ns = b1_rand["ns_op"] - b0_rand["ns_op"]
            surcharge_seq = _require_finite_float(delta_seq_ns / ns_per_gas, f"SSTORE {case_key} sequential surcharge")
            surcharge_rand = _require_finite_float(delta_rand_ns / ns_per_gas, f"SSTORE {case_key} randomized surcharge")

            case_overhead = max(overhead_seq_pct, overhead_rand_pct)
            case_surcharge = max(surcharge_seq, surcharge_rand)
            if case_overhead > worst_overhead_pct:
                worst_overhead_pct = case_overhead
                worst_overhead_label = case_key
            if case_surcharge > worst_implied_surcharge:
                worst_implied_surcharge = case_surcharge
                worst_surcharge_label = case_key
            for b0_sample, b1_sample in ((b0_seq, b1_seq), (b0_rand, b1_rand)):
                if b1_sample["mgas_per_s"] < worst_b1_mgas:
                    worst_b1_mgas = b1_sample["mgas_per_s"]
                    matching_b0_mgas = b0_sample["mgas_per_s"]

            metrics["sstore_rows"].append(
                {
                    "case": case_key,
                    "b0_miss_seq_ns": b0_seq["ns_op"],
                    "b0_miss_rand_ns": b0_rand["ns_op"],
                    "b1_miss_seq_ns": b1_seq["ns_op"],
                    "b1_miss_rand_ns": b1_rand["ns_op"],
                    "b1_hit_ns": b1_hit_ns,
                    "implied_surcharge_seq_gas": surcharge_seq,
                    "implied_surcharge_rand_gas": surcharge_rand,
                    "b0_mgas_seq": b0_seq["mgas_per_s"],
                    "b0_mgas_rand": b0_rand["mgas_per_s"],
                    "b1_mgas_seq": b1_seq["mgas_per_s"],
                    "b1_mgas_rand": b1_rand["mgas_per_s"],
                    "overhead_seq_pct": overhead_seq_pct,
                    "overhead_rand_pct": overhead_rand_pct,
                }
            )

        # Also fold k0_other_account (ranges on another account, no surcharge charged)
        # into worst-case SSTORE overhead, min Mgas/s, and implied surcharge.
        other_acc_b1 = sstore_parsed.get("k0", {}).get("B1", {}).get("k0_other_account_miss_seq")
        other_acc_b0 = sstore_parsed.get("k0", {}).get("B0", {}).get("miss_seq")
        if other_acc_b1 is not None and other_acc_b0 is not None:
            oa_overhead_pct = -_percent_change(
                other_acc_b1["mgas_per_s"],
                other_acc_b0["mgas_per_s"],
                "SSTORE k0_other_account sequential overhead",
            )
            oa_surcharge = _require_finite_float(
                (other_acc_b1["ns_op"] - other_acc_b0["ns_op"]) / ns_per_gas,
                "SSTORE k0_other_account sequential surcharge",
            )
            if oa_overhead_pct > worst_overhead_pct:
                worst_overhead_pct = oa_overhead_pct
                worst_overhead_label = "k0_other_account"
            if oa_surcharge > worst_implied_surcharge:
                worst_implied_surcharge = oa_surcharge
                worst_surcharge_label = "k0_other_account"
            if other_acc_b1["mgas_per_s"] < worst_b1_mgas:
                worst_b1_mgas = other_acc_b1["mgas_per_s"]
                matching_b0_mgas = other_acc_b0["mgas_per_s"]

        # Attribution at k=8 uses the randomized miss workload.
        k8 = sstore_parsed["k8"]
        b0_ns = k8["B0"]["miss_rand"]["ns_op"]
        b1_ns = k8["B1"]["miss_rand"]["ns_op"]
        b2_ns = k8["B2"]["miss_rand"]["ns_op"]
        b3_ns = k8["B3"]["miss_rand"]["ns_op"]
        b4_ns = k8["B4"]["miss_rand"]["ns_op"]

        layout_noise_ns = b4_ns - b0_ns
        table_ns = b3_ns - b4_ns
        check_ns = b1_ns - b3_ns
        scan_vs_index_ns = b2_ns - b1_ns
        total_delta_ns = b1_ns - b0_ns
        if abs(total_delta_ns) < abs(layout_noise_ns):
            warnings.append(
                f"k8 total delta ({total_delta_ns:.3f} ns) is smaller than layout noise "
                f"|B4 - B0| ({abs(layout_noise_ns):.3f} ns); do not attribute to SPROTECT"
            )
        below_noise = [
            label
            for label, delta in (
                ("range table", table_ns),
                ("SSTORE check", check_ns),
                ("AoS scan vs SoA filter", scan_vs_index_ns),
            )
            if abs(delta) < abs(layout_noise_ns)
        ]
        if below_noise:
            warnings.append(
                f"k8 deltas below layout noise should be treated as inconclusive ({', '.join(below_noise)})"
            )
        metrics["attribution_k8"] = {
            "variant": "miss_rand",
            "B0_ns": b0_ns,
            "B1_ns": b1_ns,
            "B2_ns": b2_ns,
            "B3_ns": b3_ns,
            "B4_ns": b4_ns,
            "total_b1_minus_b0_ns": total_delta_ns,
            "layout_noise_b4_minus_b0_ns": layout_noise_ns,
            "table_b3_minus_b4_ns": table_ns,
            "check_b1_minus_b3_ns": check_ns,
            "scan_vs_index_b2_minus_b1_ns": scan_vs_index_ns,
            "index_speedup_x": _require_positive_float(b2_ns / b1_ns, "index_speedup_x"),
        }

        # TSTORE control & Non-user overhead checks
        tstore_changes: dict[str, float] = {}
        for k in REQUIRED_TSTORE_KS:
            tk = f"k{k}"
            tb0 = tstore_parsed[tk]["B0"]["mgas_per_s"]
            tb1 = tstore_parsed[tk]["B1"]["mgas_per_s"]
            tstore_changes[tk] = abs(_percent_change(tb1, tb0, f"TSTORE {tk} throughput change"))
        worst_tstore_case = max(tstore_changes, key=tstore_changes.__getitem__)
        worst_tstore_overhead_pct = tstore_changes[worst_tstore_case]

        nu_b0 = non_users_parsed["B0"]["mgas_per_s"]
        nu_b1 = non_users_parsed["B1"]["mgas_per_s"]
        nu_b4 = non_users_parsed["B4"]["mgas_per_s"]
        non_user_overhead_pct = -_percent_change(nu_b1, nu_b0, "non-user overhead")
        non_user_noise_pct = abs(_percent_change(nu_b4, nu_b0, "non-user layout noise"))

        throughput_issues: list[str] = []
        if worst_overhead_pct > cfg.max_mgas_overhead_pct:
            throughput_issues.append(
                f"SSTORE {worst_overhead_label} mgas/s overhead {worst_overhead_pct:.2f}% "
                f"> {cfg.max_mgas_overhead_pct:.2f}%"
            )
        if cfg.min_mgas_per_s is None:
            if run_kind == "real_revm":
                throughput_issues.append("real_revm requires a preset absolute --min-mgas-per-s target")
        elif worst_b1_mgas < cfg.min_mgas_per_s:
            if matching_b0_mgas < cfg.min_mgas_per_s:
                throughput_issues.append(
                    f"B0 baseline ({matching_b0_mgas:.2f} mgas/s) also missed target "
                    f"{cfg.min_mgas_per_s:.2f} mgas/s (gate undecidable on this machine)"
                )
            else:
                throughput_issues.append(
                    f"B1 worst-case ({worst_b1_mgas:.2f} mgas/s) < target "
                    f"{cfg.min_mgas_per_s:.2f} mgas/s"
                )
        if worst_tstore_overhead_pct > cfg.max_tstore_overhead_pct:
            throughput_issues.append(
                f"TSTORE control {worst_tstore_case} throughput change {worst_tstore_overhead_pct:.2f}% "
                f"> {cfg.max_tstore_overhead_pct:.2f}%"
            )
        if non_user_overhead_pct > max(cfg.max_non_user_overhead_pct, non_user_noise_pct):
            throughput_issues.append(
                f"non-user overhead {non_user_overhead_pct:.2f}% exceeds "
                f"max({cfg.max_non_user_overhead_pct:.2f}%, layout noise {non_user_noise_pct:.2f}%)"
            )

        gates.append(
            GateResult(
                gate_id="GATE_MGAS_THROUGHPUT",
                passed=len(throughput_issues) == 0,
                measured=(
                    f"max_measured_sstore_overhead={worst_overhead_pct:.2f}% ({worst_overhead_label}), "
                    f"b1_min_mgas={worst_b1_mgas:.2f}, tstore_overhead={worst_tstore_overhead_pct:.2f}%, "
                    f"non_user_overhead={non_user_overhead_pct:.2f}%"
                ),
                threshold=(
                    f"sstore <= {cfg.max_mgas_overhead_pct:.2f}%, "
                    f"tstore <= {cfg.max_tstore_overhead_pct:.2f}%, "
                    f"non_user <= {cfg.max_non_user_overhead_pct:.2f}%"
                    + (
                        f", b1_mgas >= {cfg.min_mgas_per_s:.2f}"
                        if cfg.min_mgas_per_s is not None
                        else ""
                    )
                ),
                detail="all throughput & control gates within limits"
                if not throughput_issues
                else "; ".join(throughput_issues),
            )
        )

        # Calibration gate: implied SSTORE surcharge and implied SPROTECT declaration cost
        cal_issues: list[str] = []
        if worst_implied_surcharge > cfg.max_implied_surcharge_gas:
            cal_issues.append(
                f"implied SSTORE surcharge {worst_implied_surcharge:.2f} gas ({worst_surcharge_label}) "
                f"> {cfg.max_implied_surcharge_gas:.2f} gas"
            )
        worst_decl_ns = max(decl_parsed.values()) if decl_parsed else math.nan
        implied_sprotect_gas = (
            _require_positive_float(worst_decl_ns / ns_per_gas, "implied_sprotect_gas")
            if decl_parsed else math.nan
        )
        if not decl_parsed:
            cal_issues.append("missing SPROTECT declaration workloads")
        elif implied_sprotect_gas > cfg.max_implied_sprotect_gas:
            cal_issues.append(
                f"implied SPROTECT cost {implied_sprotect_gas:.2f} gas "
                f"> {cfg.max_implied_sprotect_gas:.2f} gas"
            )

        metrics["calibration"] = {
            "ns_per_gas_sstore_b0": ns_per_gas_sstore,
            "ns_per_gas_tstore_b0": ns_per_gas_tstore,
            "ns_per_gas_effective": ns_per_gas,
            "worst_implied_surcharge_gas": worst_implied_surcharge,
            "worst_implied_surcharge_case": worst_surcharge_label,
            "worst_sprotect_decl_ns": worst_decl_ns if decl_parsed else None,
            "implied_sprotect_gas": implied_sprotect_gas if decl_parsed else None,
            "worst_tstore_overhead_pct": worst_tstore_overhead_pct,
            "non_user_overhead_pct": non_user_overhead_pct,
            "non_user_layout_noise_pct": non_user_noise_pct,
        }

        gates.append(
            GateResult(
                gate_id="GATE_CALIBRATION_CONSTANTS",
                passed=len(cal_issues) == 0,
                measured=(
                    f"harness_ns_per_gas={ns_per_gas:.4f} (B0 whole-loop {reference_loop}), "
                    f"implied_surcharge={worst_implied_surcharge:.2f} gas ({worst_surcharge_label}), "
                    f"implied_sprotect={implied_sprotect_gas:.2f} gas"
                    if decl_parsed
                    else "missing declaration data"
                ),
                threshold=(
                    f"surcharge <= {cfg.max_implied_surcharge_gas:.2f} gas, "
                    f"sprotect <= {cfg.max_implied_sprotect_gas:.2f} gas"
                ),
                detail="within provisional caps at the harness reference rate"
                if not cal_issues
                else "; ".join(cal_issues),
            )
        )

    # 5. Depth-scaling monotonicity, linearity & O(1) watermark k-invariance
    depth_issues: list[str] = []
    max_observed_linearity_ratio = 0.0
    max_observed_k_drift_ns = 0.0
    max_observed_frame_delta_ns = 0.0
    ns_per_gas_eff = metrics["calibration"].get("ns_per_gas_effective")

    for mode in REQUIRED_FRAME_MODES:
        mode_map = frames_parsed.get(mode, {})
        mode_summary: dict[str, Any] = {"by_k": {}, "rows": []}
        for k_val in REQUIRED_FRAME_KS:
            series: list[tuple[int, dict[str, float]]] = []
            for depth in REQUIRED_DEPTHS:
                if (depth, k_val) in mode_map:
                    series.append((depth, mode_map[(depth, k_val)]))
            if len(series) != len(REQUIRED_DEPTHS):
                depth_issues.append(f"{mode} k={k_val}: incomplete depth series")
                continue

            # Monotonicity check on total chain time (strictly increasing with depth)
            for idx in range(len(series) - 1):
                d_prev, r_prev = series[idx]
                d_next, r_next = series[idx + 1]
                if not (r_next["b0_chain_ns"] > r_prev["b0_chain_ns"]):
                    depth_issues.append(
                        f"{mode} k={k_val} B0 non-monotonic: depth {d_next} "
                        f"({r_next['b0_chain_ns']:.2f} ns) <= depth {d_prev} ({r_prev['b0_chain_ns']:.2f} ns)"
                    )
                if not (r_next["b1_chain_ns"] > r_prev["b1_chain_ns"]):
                    depth_issues.append(
                        f"{mode} k={k_val} B1 non-monotonic: depth {d_next} "
                        f"({r_next['b1_chain_ns']:.2f} ns) <= depth {d_prev} ({r_prev['b1_chain_ns']:.2f} ns)"
                    )

            # Linearity check: per-frame time must stay bounded across depth 1..1024
            b1_per_frames = [r["b1_per_frame_ns"] for _, r in series]
            linearity_ratio = _require_finite_float(
                max(b1_per_frames) / min(b1_per_frames), f"{mode} k={k_val} linearity ratio"
            )
            max_observed_linearity_ratio = max(
                max_observed_linearity_ratio, linearity_ratio
            )
            if linearity_ratio > cfg.max_depth_linearity_ratio:
                depth_issues.append(
                    f"{mode} k={k_val}: B1 per-frame linearity ratio {linearity_ratio:.3f} "
                    f"> {cfg.max_depth_linearity_ratio:.3f} (super-linear depth scaling)"
                )

            mode_summary["by_k"][f"k{k_val}"] = {
                "b1_per_frame_min_ns": min(b1_per_frames),
                "b1_per_frame_max_ns": max(b1_per_frames),
                "linearity_ratio": linearity_ratio,
            }
            for depth, rec in series:
                max_observed_frame_delta_ns = max(
                    max_observed_frame_delta_ns, rec["delta_per_frame_ns"]
                )
                mode_summary["rows"].append(
                    {
                        "mode": mode,
                        "depth": depth,
                        "k": k_val,
                        **rec,
                    }
                )

        # Watermark O(1) check across k=0, 2, 4, 8 at every depth
        if paired_summary is None:
            for depth in REQUIRED_DEPTHS:
                deltas_for_depth = [
                    mode_map[(depth, k_val)]["delta_per_frame_ns"]
                    for k_val in REQUIRED_FRAME_KS
                    if (depth, k_val) in mode_map
                ]
                if len(deltas_for_depth) == len(REQUIRED_FRAME_KS):
                    k_drift = _require_finite_float(
                        max(deltas_for_depth) - min(deltas_for_depth),
                        f"{mode} depth={depth} frame drift",
                    )
                    max_observed_k_drift_ns = max(max_observed_k_drift_ns, k_drift)
                    if k_drift > cfg.max_frame_k_drift_ns:
                        depth_issues.append(
                            f"{mode} depth={depth}: B1-B0 frame delta drift across k=0,2,4,8 "
                            f"is {k_drift:.3f} ns > {cfg.max_frame_k_drift_ns:.3f} ns (non-O(1) watermark)"
                        )

        metrics["depth_scaling"][mode] = mode_summary

    if paired_summary is not None:
        # Recompute k-spread directly from the 64 paired row deltas and gate on
        # the larger of the reported within-round k_drift and the row-level k-spread.
        recomputed_row_k_drift = 0.0
        recomputed_row_k_drift_ctx = ""
        for mode in REQUIRED_FRAME_MODES:
            mode_map = frames_parsed.get(mode, {})
            for depth in REQUIRED_DEPTHS:
                paired_deltas_for_depth = [
                    mode_map[(depth, k_val)]["paired_delta_ns_per_frame"]
                    for k_val in REQUIRED_FRAME_KS
                    if (depth, k_val) in mode_map
                    and "paired_delta_ns_per_frame" in mode_map[(depth, k_val)]
                ]
                if len(paired_deltas_for_depth) == len(REQUIRED_FRAME_KS):
                    spread = _require_finite_float(
                        max(paired_deltas_for_depth) - min(paired_deltas_for_depth),
                        f"{mode} depth={depth} paired row k_drift",
                    )
                    if spread > recomputed_row_k_drift:
                        recomputed_row_k_drift = spread
                        recomputed_row_k_drift_ctx = f"{mode} depth={depth}"
        reported_k_drift = paired_summary["paired_max_k_drift_ns"]
        max_observed_k_drift_ns = max(reported_k_drift, recomputed_row_k_drift)
        if reported_k_drift > cfg.max_frame_k_drift_ns:
            ctx = paired_summary.get("paired_max_k_drift_context") or "paired"
            depth_issues.append(
                f"{ctx}: paired within-round k_drift {reported_k_drift:.3f} ns "
                f"> {cfg.max_frame_k_drift_ns:.3f} ns (non-O(1) watermark)"
            )
        if recomputed_row_k_drift > cfg.max_frame_k_drift_ns:
            depth_issues.append(
                f"{recomputed_row_k_drift_ctx or 'paired'}: paired row k-spread "
                f"{recomputed_row_k_drift:.3f} ns > {cfg.max_frame_k_drift_ns:.3f} ns "
                "(non-O(1) watermark)"
            )
        ps_out = dict(paired_summary)
        ps_out["recomputed_row_k_drift_ns"] = recomputed_row_k_drift
        ps_out["recomputed_row_k_drift_context"] = recomputed_row_k_drift_ctx
        metrics["depth_scaling"]["paired_summary"] = ps_out

    if ns_per_gas_eff is not None:
        if paired_summary is not None:
            pooled_ci95_hi_ns = max(0.0, paired_summary["pooled_ci95_high_ns"])
            implied_frame_gas = _require_finite_float(
                pooled_ci95_hi_ns / ns_per_gas_eff, "implied_frame_extra_gas_ci95_high"
            )
            implied_frame_med_gas = _require_finite_float(
                paired_summary["pooled_median_delta_ns"] / ns_per_gas_eff,
                "implied_frame_extra_gas_median",
            )
            implied_frame_worst_row_gas = _require_finite_float(
                max(0.0, paired_summary["worst_single_row_delta_ns"]) / ns_per_gas_eff,
                "implied_frame_extra_gas_worst_row",
            )
            metrics["depth_scaling"]["implied_frame_extra_gas"] = implied_frame_gas
            metrics["depth_scaling"]["implied_frame_extra_gas_median"] = implied_frame_med_gas
            metrics["depth_scaling"]["implied_frame_extra_gas_worst_row"] = (
                implied_frame_worst_row_gas
            )
            if implied_frame_gas > cfg.max_implied_frame_gas:
                depth_issues.append(
                    f"paired 95% CI upper implied frame extra {implied_frame_gas:.2f} gas "
                    f"> {cfg.max_implied_frame_gas:.2f} gas"
                )
            elif implied_frame_worst_row_gas > cfg.max_implied_frame_gas:
                warnings.append(
                    f"worst single-row paired frame delta "
                    f"({paired_summary['worst_single_row_delta_ns']:+.3f} ns, "
                    f"{implied_frame_worst_row_gas:.2f} gas) exceeds the "
                    f"{cfg.max_implied_frame_gas:.2f} gas cap applied to the pooled 95% CI upper bound"
                )
        else:
            implied_frame_gas = _require_finite_float(
                max_observed_frame_delta_ns / ns_per_gas_eff, "implied_frame_extra_gas"
            )
            metrics["depth_scaling"]["implied_frame_extra_gas"] = implied_frame_gas
            if implied_frame_gas > cfg.max_implied_frame_gas:
                depth_issues.append(
                    f"implied frame extra {implied_frame_gas:.2f} gas > {cfg.max_implied_frame_gas:.2f} gas"
                )

    if stress_max_depth != MAX_CALL_DEPTH:
        depth_issues.append(
            f"depth_1024_stress.max_call_depth={stress_max_depth} (expected {MAX_CALL_DEPTH})"
        )
    if stress_max_frames != MAX_CALL_FRAMES:
        depth_issues.append(
            f"depth_1024_stress.max_frames_executed={stress_max_frames} (expected {MAX_CALL_FRAMES})"
        )
    if not stress_overflow_halted:
        depth_issues.append("depth_1024_stress: depth-1025 overflow did not halt")
    if not stress_wm_preserved:
        depth_issues.append(
            "depth_1024_stress: caller watermark was corrupted on depth-1025 overflow"
        )

    gates.append(
        GateResult(
            gate_id="GATE_DEPTH_SCALING",
            passed=len(depth_issues) == 0,
            measured=(
                f"linearity_ratio={max_observed_linearity_ratio:.3f}, "
                f"k_drift={max_observed_k_drift_ns:.3f} ns, "
                f"max_frames={stress_max_frames}"
            ),
            threshold=(
                f"monotonic + ratio <= {cfg.max_depth_linearity_ratio:.2f}, "
                f"k_drift <= {cfg.max_frame_k_drift_ns:.2f} ns, "
                f"depth 0..=1024 ({MAX_CALL_FRAMES} frames)"
            ),
            detail="depth scaling monotonic/linear and O(1) watermark confirmed"
            if not depth_issues
            else "; ".join(depth_issues[:6])
            + (f" (+{len(depth_issues) - 6} more)" if len(depth_issues) > 6 else ""),
        )
    )

    # 6. Lifecycle, CREATE/CREATE2, and Draft Correctness Gate
    lc_issues: list[str] = []
    if draft_total < 22 or draft_passed != draft_total:
        lc_issues.append(
            f"draft-case harness checks {draft_passed}/{draft_total} (expected at least 22 checks, all passing)"
        )
    if not exactly_once:
        lc_issues.append("exactly_once_truncation invariant failed")
    if not create_isolated:
        lc_issues.append("create_create2_no_inheritance invariant failed")
    if not index_matches:
        lc_issues.append("index_matches_linear_scan differential invariant failed")
    if not b2_correctness_passed:
        lc_issues.append("B2 linear-scan correctness gate failed")

    col = lifecycle_parsed.get("create2_collision")
    col_overhead_pct = 0.0
    if col and "B1_k0" in col and "B1_k8" in col:
        col_overhead_pct = _percent_change(col["B1_k8"], col["B1_k0"], "CREATE2 collision overhead")
        if col_overhead_pct > cfg.max_create2_collision_k8_overhead_pct:
            lc_issues.append(
                f"CREATE2 collision B1_k8 vs B1_k0 overhead {col_overhead_pct:.2f}% "
                f"> {cfg.max_create2_collision_k8_overhead_pct:.2f}%"
            )
    else:
        lc_issues.append("missing lifecycle_workloads.create2_collision")

    gates.append(
        GateResult(
            gate_id="GATE_LIFECYCLE_AND_CREATE",
            passed=len(lc_issues) == 0,
            measured=(
                f"draft_case_checks={draft_passed}/{draft_total}, "
                f"create2_collision_k8_vs_k0={col_overhead_pct:.2f}%"
            ),
            threshold=(
                f"B1/B2 correctness, all draft-case harness checks, exactly-once + CREATE/CREATE2 isolation, "
                f"collision overhead <= {cfg.max_create2_collision_k8_overhead_pct:.2f}%"
            ),
            detail="all correctness and CREATE/CREATE2 lifecycle gates passed"
            if not lc_issues
            else "; ".join(lc_issues),
        )
    )

    all_passed = all(g.passed for g in gates)
    acd_ready = all_passed and run_kind == "real_revm"

    return EvaluationReport(
        schema_version=SCHEMA_VERSION,
        run_kind=run_kind,
        passed=all_passed,
        acd_ready=acd_ready,
        environment=env,
        thresholds=asdict(cfg),
        gates=gates,
        metrics=metrics,
        warnings=warnings,
    )


def _extract_frame_timing(
    row: Mapping[str, Any],
    prefix: str,
    depth: int,
    label: str,
) -> tuple[float, float]:
    chain_key = f"{prefix}_chain_ns"
    pf_key = f"{prefix}_ns_per_frame"
    has_chain = chain_key in row and row[chain_key] is not None
    has_pf = pf_key in row and row[pf_key] is not None
    if not has_chain and not has_pf:
        raise ValidationError(f"{label}: expected {chain_key} or {pf_key}")
    if has_chain and has_pf:
        chain_ns = _require_positive_float(row[chain_key], f"{label}.{chain_key}")
        pf_ns = _require_positive_float(row[pf_key], f"{label}.{pf_key}")
        expected_chain = _require_positive_float(pf_ns * depth, f"{label}.{pf_key} * depth")
        if abs(chain_ns - expected_chain) / expected_chain > 0.01:
            raise ValidationError(
                f"{label}: {chain_key} ({chain_ns}) disagrees with {pf_key} * depth ({expected_chain})"
            )
        return chain_ns, pf_ns
    if has_chain:
        chain_ns = _require_positive_float(row[chain_key], f"{label}.{chain_key}")
        return chain_ns, _require_positive_float(chain_ns / depth, f"{label}.{pf_key}")
    pf_ns = _require_positive_float(row[pf_key], f"{label}.{pf_key}")
    return _require_positive_float(pf_ns * depth, f"{label}.{pf_key} * depth"), pf_ns


# ---------------------------------------------------------------------------
# Deterministic emitters: Markdown (ACD / Magicians), CSV (safe), JSON
# ---------------------------------------------------------------------------


def sanitize_csv_cell(value: object) -> str:
    """Serialize a CSV cell while neutralizing spreadsheet formula injection."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValidationError(f"cannot emit non-finite float to CSV: {value!r}")
        return f"{value:.6f}"
    text = str(value)
    prefix = "'" if _CSV_FORMULA_PREFIX_RE.match(text) else ""
    return prefix + text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def _escape_md_cell(value: object) -> str:
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return text.replace("|", "\\|").replace("`", "\\`")


def _fmt_opt(value: float | None, decimals: int = 2) -> str:
    if value is None:
        return "n/a"
    return f"{value:.{decimals}f}"


def render_markdown(report: EvaluationReport) -> str:
    """Render deterministic Markdown suitable for Ethereum Magicians / ACD review."""
    lines: list[str] = []
    lines.append("# EIP-SPROTECT `revm` Benchmark Gate Report")
    lines.append("")

    if report.run_kind == "synthetic":
        lines.append(
            "> **SYNTHETIC BENCHMARK DATA — NOT REAL `revm` HARDWARE NUMBERS.** "
            "Do not cite these figures in Ethereum Magicians, ACD, or EIP status transitions. "
            "[PENDING: revm interpreter benchmark]"
        )
    else:
        status_banner = "PASS (ACD-READY)" if report.acd_ready else "FAIL (GATE BLOCKED)"
        lines.append(
            f"> **Status:** `real_revm` hardware evaluation — **{status_banner}**."
        )
    lines.append("")

    # Summary metadata
    lines.append("## 1. Run Summary & Environment")
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| `run_kind` | `{report.run_kind}` |")
    lines.append(f"| `overall_verdict` | `{'PASS' if report.passed else 'FAIL'}` |")
    lines.append(f"| `acd_ready` | `{'true' if report.acd_ready else 'false'}` |")
    for key in sorted(report.environment):
        lines.append(
            f"| `{_escape_md_cell(key)}` | `{_escape_md_cell(report.environment[key])}` |"
        )
    lines.append("")

    # Gate verdict table
    lines.append("## 2. Acceptance Gate Verdicts")
    lines.append("")
    lines.append("| Gate | Verdict | Measured | Threshold | Detail |")
    lines.append("| --- | --- | --- | --- | --- |")
    for gate in report.gates:
        verdict = "PASS" if gate.passed else "FAIL"
        lines.append(
            f"| `{gate.gate_id}` | **{verdict}** | "
            f"{_escape_md_cell(gate.measured)} | "
            f"{_escape_md_cell(gate.threshold)} | "
            f"{_escape_md_cell(gate.detail)} |"
        )
    lines.append("")

    if report.run_kind == "real_revm" and report.environment.get("revm_commit") == REVM_V120_COMMIT:
        lines.extend((
            "The pinned v120 patch exercises 20 native, 1 emulated and 1 partial draft case. "
            "Case 21 uses two separate committed transactions (native EIP-8141 frames N/A). "
            "Case 19 covers `SELFDESTRUCT` only (`SETSELFDELEGATE` N/A on the prototype).",
            "",
            "The throughput maximum refers to the measured suite. The v120 run did not separately "
            "benchmark unbound-frame hash-map lookups with live ranges on many distinct protected accounts.",
            "",
        ))

    calibration = report.metrics.get("calibration", {})
    reference_rate = calibration.get("ns_per_gas_effective")
    for row in report.metrics.get("sstore_rows", []):
        if row["case"] == "k0" and reference_rate and row["b0_miss_seq_ns"] > 0:
            standalone_rate = row["b0_miss_seq_ns"] / 100  # Gas for a warm no-op SSTORE.
            lines.extend((
                f"The implied surcharge uses the harness whole-loop reference. At the standalone "
                f"warm no-op `SSTORE` opcode rate (net time per 100 gas), the same time delta implies "
                f"{reference_rate / standalone_rate:.2f}× as much gas.",
                "",
            ))
            break

    if report.warnings:
        lines.append("### Warnings")
        lines.append("")
        for warn in report.warnings:
            lines.append(f"- {_escape_md_cell(warn)}")
        lines.append("")

    # SSTORE hot path table (REVM_BENCH_PLAN.md section 8)
    lines.append("## 3. `SSTORE` Hot Path & Frame Transition Summary")
    lines.append("")
    if report.run_kind == "synthetic":
        lines.append("*Note: all values below are synthetic test inputs (`run_kind=synthetic`).*")
        lines.append("")

    same_frame_lookup = {
        row["k"]: row["delta_per_frame_ns"]
        for row in report.metrics.get("depth_scaling", {})
        .get("same_account", {})
        .get("rows", [])
        if row["depth"] == 1
    }
    cross_frame_lookup = {
        row["k"]: row["delta_per_frame_ns"]
        for row in report.metrics.get("depth_scaling", {})
        .get("cross_account", {})
        .get("rows", [])
        if row["depth"] == 2
    }

    lines.append(
        "| Case | `B0` seq/rand (ns/op) | `B1` miss seq/rand (ns/op) | `B1` hit (ns/op) | "
        "`implied_surcharge` seq/rand (gas) | `B0` `mgas/s` (rand) | `B1` `mgas/s` (rand) | "
        "Overhead rand (%) | Frame same `d=1` (ns) | Frame `A->B->A` `d=2` (ns) |"
    )
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for row in report.metrics.get("sstore_rows", []):
        case = row["case"]
        k_int = int(case[1:]) if case.startswith("k") and case[1:].isdigit() else None
        f_same = same_frame_lookup.get(k_int) if k_int is not None else None
        f_cross = cross_frame_lookup.get(k_int) if k_int is not None else None
        case_label = "7 + full range" if case == WORST_CASE_SEGMENTS_KEY else case
        lines.append(
            f"| `{case_label}` | "
            f"{row['b0_miss_seq_ns']:.2f} / {row['b0_miss_rand_ns']:.2f} | "
            f"{row['b1_miss_seq_ns']:.2f} / {row['b1_miss_rand_ns']:.2f} | "
            f"{_fmt_opt(row['b1_hit_ns'])} | "
            f"{row['implied_surcharge_seq_gas']:.2f} / {row['implied_surcharge_rand_gas']:.2f} | "
            f"{row['b0_mgas_rand']:.2f} | "
            f"{row['b1_mgas_rand']:.2f} | "
            f"{row['overhead_rand_pct']:.2f}% | "
            f"{_fmt_opt(f_same)} | "
            f"{_fmt_opt(f_cross)} |"
        )
    other_account = report.metrics.get("sstore_k0_other_account")
    if other_account:
        lines.append("")
        lines.append(
            f"B1 sequential `k = 0` with ranges on another account measured "
            f"{other_account['ns_op']:.2f} ns/op and {other_account['mgas_per_s']:.2f} mgas/s."
        )
    lines.append("")

    # B0-B4 Attribution at k=8
    attr = report.metrics.get("attribution_k8", {})
    if attr:
        lines.append("## 4. `B0`–`B4` Attribution (`k = 8`, randomized warm no-op `SSTORE`)")
        lines.append("")
        lines.append(
            "| `B0` | `B1` | `B2` | `B3` | `B4` | Layout noise (`B4-B0`) | "
            "Table (`B3-B4`) | Check (`B1-B3`) | AoS scan vs SoA filter (`B2-B1`) |"
        )
        lines.append("| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        lines.append(
            f"| {attr['B0_ns']:.2f} | {attr['B1_ns']:.2f} | {attr['B2_ns']:.2f} | "
            f"{attr['B3_ns']:.2f} | {attr['B4_ns']:.2f} | "
            f"{attr['layout_noise_b4_minus_b0_ns']:.2f} | "
            f"{attr['table_b3_minus_b4_ns']:.2f} | "
            f"{attr['check_b1_minus_b3_ns']:.2f} | "
            f"{attr['scan_vs_index_b2_minus_b1_ns']:.2f} |"
        )
        lines.append("")

    # Depth scaling table
    depths = ", ".join(str(depth) for depth in REQUIRED_DEPTHS)
    lines.append(f"## 5. Depth Scaling (`depth = {depths}`, `k = 0, 2, 4, 8`)")
    lines.append("")
    ps = report.metrics.get("depth_scaling", {}).get("paired_summary")
    if ps:
        med_gas = report.metrics.get("depth_scaling", {}).get("implied_frame_extra_gas_median")
        ci_hi_gas = report.metrics.get("depth_scaling", {}).get("implied_frame_extra_gas")
        worst_gas = report.metrics.get("depth_scaling", {}).get("implied_frame_extra_gas_worst_row")
        med_gas_str = f"{med_gas:+.2f} gas" if med_gas is not None else "n/a"
        ci_hi_gas_str = f"{ci_hi_gas:.2f} gas" if ci_hi_gas is not None else "n/a"
        worst_gas_str = f"{worst_gas:.2f} gas" if worst_gas is not None else "n/a"
        lines.extend(
            (
                (
                    f"Paired ABBA estimator ({ps['paired_rounds']} rounds, "
                    f"`{_escape_md_cell(ps['schedule'])}`): "
                    f"pooled 64-row median `B1 - B0` = **{ps['pooled_median_delta_ns']:+.3f} ns** "
                    f"({med_gas_str}), 95% bootstrap CI = "
                    f"[`{ps['pooled_ci95_low_ns']:+.3f}`, `{ps['pooled_ci95_high_ns']:+.3f}`] ns "
                    f"(upper bound **{ci_hi_gas_str}**), within-round max `k_drift` = "
                    f"**{ps['paired_max_k_drift_ns']:.3f} ns**, worst single-row paired delta = "
                    f"`{ps['worst_single_row_delta_ns']:+.3f} ns` ({worst_gas_str}). "
                    f"Layout-noise control (`B4 - B0`, inert build, zero hook executed): "
                    f"pooled median = `{ps['b4_layout_pooled_median_ns']:+.3f} ns`, "
                    f"95% CI = [`{ps['b4_layout_ci95_low_ns']:+.3f}`, `{ps['b4_layout_ci95_high_ns']:+.3f}`] ns, "
                    f"max `|B4 - B0|` = `{ps['b4_layout_max_abs_delta_ns']:.3f} ns`."
                ),
                "",
            )
        )
    if ps:
        lines.append(
            "| Mode | Depth | `k` | `B0` chain (ns) | `B1` chain (ns) | `B1` per frame (ns) | Unpaired `B1 - B0` (ns) | Paired `B1 - B0` (ns) |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
        for mode in REQUIRED_FRAME_MODES:
            rows = report.metrics.get("depth_scaling", {}).get(mode, {}).get("rows", [])
            for row in sorted(rows, key=lambda r: (r["k"], r["depth"])):
                p_delta = row.get("paired_delta_ns_per_frame")
                p_str = f"{p_delta:+.3f}" if isinstance(p_delta, (int, float)) else "n/a"
                lines.append(
                    f"| `{mode}` | {row['depth']} | {row['k']} | "
                    f"{row['b0_chain_ns']:.2f} | {row['b1_chain_ns']:.2f} | "
                    f"{row['b1_per_frame_ns']:.2f} | {row['delta_per_frame_ns']:.2f} | {p_str} |"
                )
    else:
        lines.append(
            "| Mode | Depth | `k` | `B0` chain (ns) | `B1` chain (ns) | `B1` per frame (ns) | `B1 - B0` per frame (ns) |"
        )
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
        for mode in REQUIRED_FRAME_MODES:
            rows = report.metrics.get("depth_scaling", {}).get(mode, {}).get("rows", [])
            for row in sorted(rows, key=lambda r: (r["k"], r["depth"])):
                lines.append(
                    f"| `{mode}` | {row['depth']} | {row['k']} | "
                    f"{row['b0_chain_ns']:.2f} | {row['b1_chain_ns']:.2f} | "
                    f"{row['b1_per_frame_ns']:.2f} | {row['delta_per_frame_ns']:.2f} |"
                )
    lines.append("")

    # Lifecycle & CREATE/CREATE2 table
    lines.append("## 6. Creation (`CREATE`/`CREATE2`), `SELFDESTRUCT` and Rollback (ns/iter)")
    lines.append("")
    lines.append("| Workload | `B0` | `B1`, `k = 0` | `B1`, `k = 8` |")
    lines.append("| --- | ---: | ---: | ---: |")
    lc = report.metrics.get("lifecycle", {})
    for wl in REQUIRED_LIFECYCLE_WORKLOADS:
        if wl in lc and all(s in lc[wl] for s in ("B0", "B1_k0", "B1_k8")):
            lines.append(
                f"| `{wl}` | {lc[wl]['B0']:.2f} | {lc[wl]['B1_k0']:.2f} | {lc[wl]['B1_k8']:.2f} |"
            )
    lines.append("")

    # Zero DB load table
    lines.append("## 7. Zero-DB-Load Invariant Counters")
    lines.append("")
    lines.append("| Scenario | Extra Host Loads | Extra State-DB Loads |")
    lines.append("| --- | ---: | ---: |")
    for row in report.metrics.get("db_load_checks", []):
        lines.append(
            f"| `{_escape_md_cell(row['scenario'])}` | "
            f"{row['host_loads_delta']} | {row['db_loads_delta']} |"
        )
    stress = report.metrics.get("depth_1024_stress", {})
    lines.append(
        f"| `depth_1024_stress` (frames={stress.get('max_frames_executed')}) | "
        f"{stress.get('host_loads_delta')} | "
        f"{stress.get('db_loads_delta')} |"
    )
    lines.append("")

    criterion_timings = report.metrics.get("criterion_estimates", {})
    if criterion_timings:
        lines.extend((
            "## 8. Raw Criterion Timings",
            "",
            "| Benchmark | Median (ns) | CI lower (ns) | CI upper (ns) |",
            "| --- | ---: | ---: | ---: |",
        ))
        for bench_id, timing in sorted(criterion_timings.items()):
            lines.append(
                f"| `{_escape_md_cell(bench_id)}` | {timing['median_ns']:.2f} | "
                f"{timing['ci_low_ns']:.2f} | {timing['ci_high_ns']:.2f} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_csv(report: EvaluationReport) -> str:
    """Render deterministic CSV with explicit `run_kind` tagging and formula neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "run_kind",
            "section",
            "scenario",
            "build_or_mode",
            "metric",
            "value",
            "unit",
            "status",
        ]
    )

    def emit(
        section: str,
        scenario: str,
        build_or_mode: str,
        metric: str,
        value: object,
        unit: str,
        status: str,
    ) -> None:
        writer.writerow(
            [
                sanitize_csv_cell(report.run_kind),
                sanitize_csv_cell(section),
                sanitize_csv_cell(scenario),
                sanitize_csv_cell(build_or_mode),
                sanitize_csv_cell(metric),
                sanitize_csv_cell(value),
                sanitize_csv_cell(unit),
                sanitize_csv_cell(status),
            ]
        )

    for key in sorted(report.environment):
        emit("environment", key, "meta", "value", str(report.environment[key]), "text", "INFO")

    for gate in report.gates:
        emit(
            "gate",
            gate.gate_id,
            "gate",
            "detail",
            gate.detail,
            "text",
            "PASS" if gate.passed else "FAIL",
        )

    for row in report.metrics.get("sstore_rows", []):
        case = row["case"]
        emit("sstore", case, "B0", "miss_rand_mgas_per_s", row["b0_mgas_rand"], "mgas/s", "INFO")
        emit("sstore", case, "B1", "miss_rand_mgas_per_s", row["b1_mgas_rand"], "mgas/s", "INFO")
        emit("sstore", case, "B1_vs_B0", "overhead_rand_pct", row["overhead_rand_pct"], "pct", "INFO")
        emit(
            "sstore",
            case,
            "B1_vs_B0",
            "implied_surcharge_rand_gas",
            row["implied_surcharge_rand_gas"],
            "gas",
            "INFO",
        )
    if other_account := report.metrics.get("sstore_k0_other_account"):
        emit("sstore", "k0_other_account", "B1", "miss_seq_ns_op", other_account["ns_op"], "ns", "INFO")
        emit("sstore", "k0_other_account", "B1", "miss_seq_mgas_per_s", other_account["mgas_per_s"], "mgas/s", "INFO")

    attr = report.metrics.get("attribution_k8", {})
    for key in (
        "B0_ns",
        "B1_ns",
        "B2_ns",
        "B3_ns",
        "B4_ns",
        "layout_noise_b4_minus_b0_ns",
        "table_b3_minus_b4_ns",
        "check_b1_minus_b3_ns",
        "scan_vs_index_b2_minus_b1_ns",
    ):
        if key in attr:
            emit("attribution", "k8_miss_rand", "B0_B4", key, attr[key], "ns", "INFO")

    for mode in REQUIRED_FRAME_MODES:
        rows = report.metrics.get("depth_scaling", {}).get(mode, {}).get("rows", [])
        for row in sorted(rows, key=lambda r: (r["k"], r["depth"])):
            emit(
                "depth_scaling",
                f"d{row['depth']}_k{row['k']}",
                mode,
                "b1_per_frame_ns",
                row["b1_per_frame_ns"],
                "ns",
                "INFO",
            )
            emit(
                "depth_scaling",
                f"d{row['depth']}_k{row['k']}",
                mode,
                "delta_per_frame_ns",
                row["delta_per_frame_ns"],
                "ns",
                "INFO",
            )

    lc = report.metrics.get("lifecycle", {})
    for wl in REQUIRED_LIFECYCLE_WORKLOADS:
        if wl in lc:
            for slot in ("B0", "B1_k0", "B1_k8"):
                if slot in lc[wl]:
                    emit("lifecycle", wl, slot, "iter_ns", lc[wl][slot], "ns", "INFO")

    load_rows = list(report.metrics.get("db_load_checks", []))
    if stress := report.metrics.get("depth_1024_stress"):
        load_rows.append({"scenario": "depth_1024_stress", **stress})
    for row in load_rows:
        for key in ("host_loads_delta", "db_loads_delta"):
            emit(
                "zero_db_load", row["scenario"], "B1", key, row[key], "loads",
                "PASS" if row[key] == 0 else "FAIL",
            )

    for bench_id, timing in sorted(report.metrics.get("criterion_estimates", {}).items()):
        for key in ("median_ns", "ci_low_ns", "ci_high_ns"):
            emit("criterion", bench_id, "raw", key, timing[key], "ns", "INFO")

    return buf.getvalue()


def render_json(report: EvaluationReport) -> str:
    """Render deterministic JSON verdict (rejecting NaN/Inf)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"


def write_safe_text(
    path: str | Path,
    content: str,
    *,
    allowed_root: Path | None = None,
) -> Path:
    """Write UTF-8 output without following symlinks at any component."""
    safe_path = validate_safe_path(
        path, allowed_root=allowed_root, must_exist=False, expect_dir=False
    )
    # Keep the caller's lexical root so an ancestor of allowed_root is checked too.
    output = ((allowed_root or Path.cwd()) / Path(path)).absolute()
    if os.name != "posix":
        raise PathSafetyError("report files require POSIX no-follow path traversal")
    # Older Python releases on Darwin do not expose the SDK's O_SEARCH constant.
    if sys.platform == "darwin":
        access = getattr(os, "O_SEARCH", 0x40100000)
    else:
        access = getattr(os, "O_SEARCH", getattr(os, "O_PATH", os.O_RDONLY))
    dir_flags = access | os.O_DIRECTORY | os.O_NOFOLLOW
    parent_fd = os.open(output.anchor, dir_flags)
    try:
        for component in output.parts[1:-1]:
            try:
                child_fd = os.open(component, dir_flags, dir_fd=parent_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(component, dir_fd=parent_fd)
                except FileExistsError:
                    pass
                child_fd = os.open(component, dir_flags, dir_fd=parent_fd)
            os.close(parent_fd)
            parent_fd = child_fd

        flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        out_fd = os.open(output.name, flags, 0o666, dir_fd=parent_fd)
        with os.fdopen(out_fd, "w", encoding="utf-8") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise PathSafetyError(f"expected regular output file: {output.name}")
            handle.truncate(0)
            handle.write(content)
    except OSError as exc:
        raise PathSafetyError(f"cannot safely write {output.name}: {exc.strerror}") from exc
    finally:
        os.close(parent_fd)
    return safe_path


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate B0-B4 revm/Criterion benchmarks for EIP-SPROTECT and emit "
            "deterministic Markdown, CSV, and JSON gate reports."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to structured B0-B4 benchmark summary/metadata JSON",
    )
    parser.add_argument(
        "--criterion-dir",
        default=None,
        help="Optional Criterion output directory containing <bench>/new/estimates.json",
    )
    parser.add_argument(
        "--allowed-root",
        default=None,
        help="Optional root directory confining all input and output paths",
    )
    parser.add_argument("--out-md", default=None, help="Output Markdown report path")
    parser.add_argument("--out-csv", default=None, help="Output CSV report path")
    parser.add_argument("--out-json", default=None, help="Output JSON verdict path")
    parser.add_argument(
        "--max-overhead-pct",
        type=float,
        default=15.0,
        help="Maximum allowed mgas/s regression %% from B0 to B1 (default: 15.0)",
    )
    parser.add_argument(
        "--min-mgas-per-s",
        type=float,
        default=None,
        help="Absolute throughput floor (mgas/s) for B1 k=8 and 15-segment runs. Required for real runs",
    )
    parser.add_argument(
        "--max-implied-surcharge-gas",
        type=float,
        default=float(PROVISIONAL_SSTORE_BOUND_SURCHARGE),
        help="Maximum implied SSTORE surcharge in gas (default: %(default)s)",
    )
    parser.add_argument(
        "--max-implied-sprotect-gas",
        type=float,
        default=float(PROVISIONAL_SPROTECT_GAS),
        help="Maximum implied SPROTECT declaration cost in gas (default: 100.0)",
    )
    parser.add_argument(
        "--max-tstore-overhead-pct",
        type=float,
        default=3.0,
        help="Maximum absolute TSTORE control throughput change %% (default: 3.0)",
    )
    parser.add_argument(
        "--max-non-user-overhead-pct",
        type=float,
        default=2.0,
        help="Maximum allowed non-user regression %% (default: 2.0)",
    )
    parser.add_argument(
        "--max-depth-linearity-ratio",
        type=float,
        default=1.5,
        help="Maximum max/min per-frame ns ratio across depths 1..1024 (default: 1.5)",
    )
    parser.add_argument(
        "--max-frame-k-drift-ns",
        type=float,
        default=5.0,
        help="Maximum B1-B0 per-frame delta spread across k=0,2,4,8 (default: 5.0)",
    )
    parser.add_argument(
        "--max-implied-frame-gas",
        type=float,
        default=5.0,
        help="Maximum implied extra gas per frame transition (default: 5.0)",
    )
    parser.add_argument(
        "--max-create2-collision-k8-overhead-pct",
        type=float,
        default=5.0,
        help="Maximum CREATE2 collision regression %% from B1 k=0 to B1 k=8 (default: 5.0)",
    )
    parser.add_argument(
        "--require-real-revm",
        action="store_true",
        help="Fail the release gate if run_kind is not 'real_revm'",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        allowed_root = Path(args.allowed_root) if args.allowed_root is not None else None
        payload = load_json_strict(args.input, allowed_root=allowed_root)
        if args.criterion_dir is not None:
            estimates = load_criterion_directory(
                args.criterion_dir, allowed_root=allowed_root
            )
            payload = merge_criterion_into_payload(payload, estimates)

        thresholds = GateThresholds(
            max_mgas_overhead_pct=args.max_overhead_pct,
            min_mgas_per_s=args.min_mgas_per_s,
            max_implied_surcharge_gas=args.max_implied_surcharge_gas,
            max_implied_sprotect_gas=args.max_implied_sprotect_gas,
            max_tstore_overhead_pct=args.max_tstore_overhead_pct,
            max_non_user_overhead_pct=args.max_non_user_overhead_pct,
            max_depth_linearity_ratio=args.max_depth_linearity_ratio,
            max_frame_k_drift_ns=args.max_frame_k_drift_ns,
            max_implied_frame_gas=args.max_implied_frame_gas,
            max_create2_collision_k8_overhead_pct=args.max_create2_collision_k8_overhead_pct,
            require_real_revm=args.require_real_revm,
        )
        report = evaluate_benchmark(payload, thresholds=thresholds)

        if args.out_md is not None:
            write_safe_text(
                args.out_md, render_markdown(report), allowed_root=allowed_root
            )
        if args.out_csv is not None:
            write_safe_text(
                args.out_csv, render_csv(report), allowed_root=allowed_root
            )
        if args.out_json is not None:
            write_safe_text(
                args.out_json, render_json(report), allowed_root=allowed_root
            )
        if args.out_md is None and args.out_csv is None and args.out_json is None:
            sys.stdout.write(render_json(report))
    except (PathSafetyError, ValidationError, OSError, UnicodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
