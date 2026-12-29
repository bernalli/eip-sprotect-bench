# SPDX-License-Identifier: MIT
"""Reproducibility, cross-implementation parity and fail-closed fixture checks."""

from __future__ import annotations

import json
import re
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import check_eest_vectors as checker
import check_eip_sprotect as spec
from generate_eest_vectors import VECTORS, render


class VectorTests(unittest.TestCase):
    def setUp(self):
        self.document = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.vectors = self.document["vectors"]
        self.by_id = {v["id"]: v for v in self.vectors}

    def reject(self, document, message):
        with tempfile.TemporaryDirectory(dir=VECTORS.parent) as temp:
            path = Path(temp) / "mutated.json"
            text = document if isinstance(document, str) else json.dumps(document)
            path.write_text(text, encoding="utf-8")
            with self.assertRaisesRegex((ValueError, TypeError), message):
                checker.check(path)

    def test_exact_regeneration_and_spec_coverage(self):
        self.assertEqual(render().encode(), VECTORS.read_bytes())
        self.assertEqual(self.document["license"], "CC0-1.0")
        self.assertEqual(len(self.vectors), 52)
        self.assertEqual(len(self.vectors), len(self.by_id))
        with patch.object(checker, "run_rust", side_effect=AssertionError("unexpected Rust replay")):
            self.assertEqual(checker.check(python_only=True), len(self.vectors))
        draft = (VECTORS.parents[1] / "EIPS" / "eip-8592.md").read_text(encoding="utf-8")
        cases = draft.split("## Test Cases\n")[1].split("\n## ")[0]
        rows = [int(n) for n in re.findall(r"^\| (\d+) \|", cases, re.MULTILINE)]
        self.assertEqual(rows, list(range(1, 23)))
        self.assertEqual(sorted({v["case"] for v in self.vectors}), rows)

    def test_every_vector_matches_both_models(self):
        self.assertEqual(checker.check(), len(self.vectors))

    def test_missing_duplicate_or_relabelled_vector(self):
        self.reject({**self.document, "vectors": self.vectors[1:]}, "count")
        self.vectors[1] = self.vectors[0]
        self.reject(self.document, "unexpected vector input")
        self.vectors[0]["case"] = True
        self.reject(self.document, "inclusive_10")

    def test_invalid_metadata_and_json(self):
        self.reject({**self.document, "license": "MIT"}, "metadata")
        self.reject('{"vectors":[],"vectors":[]}', "duplicate JSON key")
        self.reject('{"vectors":[', "Expecting value")
        self.reject({"vectors": None}, "vectors array")
        self.vectors[0].pop("post")
        self.reject(self.document, "missing post")

    def test_broken_programs_even_after_a_halt(self):
        for op in (
            ["UNKNOWN"],
            ["SSTORE", "-0x1", "0x1"],
            ["SPROTECT", "0x0", hex(2**256)],
            ["TSTORE", "0x0"],
        ):
            with self.subTest(op=op):
                document = deepcopy(self.document)
                child = document["vectors"][0]["transaction"]["frames"][0]["code"][1][2]
                child.append(op)
                self.reject(document, "unexpected vector input")

    def test_wrong_exit_status_or_reason(self):
        for name, row in (
            ("delegatecall", [1, 1, "RETURN"]),
            ("callcode", [1, 1, "HALT", "STATIC_WRITE"]),
            ("root_revert", [0, 1, "HALT", "BAD_RANGE"]),
            ("inverted", [0, 1, "REVERT"]),
            ("create_nested_protection", [2, 1, "HALT", "PROTECTED_SLOT"]),
        ):
            with self.subTest(name=name):
                post = self.by_id[name]["post"]
                index = -1 if name == "root_revert" else 0
                original = post["exits"][index]
                post["exits"][index] = row
                self.reject(self.document, f"{name} Python exits")
                post["exits"][index] = original

    def test_wrong_post_state_or_access_observation(self):
        for name, field, wrong in (
            ("outside_9", "storage", []),
            ("transient_allowed", "transient", []),
            ("transient_rollback", "transient", [[1, "0xf", "0x7"]]),
            ("noop_cold", "warmSlots", [[1, "0xf"]]),
            ("noop_warm", "warmSlots", []),
            ("selfdestruct_guard", "warmAccounts", [0, 1, 4]),
            ("duplicates", "sprotectGas", 800),
            ("cold_then_warm", "sloadGas", [100, 100]),
            ("outside_9", "persistentAccesses", True),
            ("create_isolated_storage", "storage", [[1, "0xf", "0x1"]]),
            ("creation_failures_preserve_ranges", "warmAccounts", [0, 1, 5]),
            ("halt_discards_storage_refund", "refund", 9600),
            ("halt_burns_capped_gas", "frameGas", [[5000, 1, 0], [12_600, 0, 0], [20_000, 101, 0]]),
        ):
            with self.subTest(name=name, field=field):
                post = self.by_id[name]["post"]
                original = post[field]
                post[field] = wrong
                self.reject(self.document, f"{name} Python {field}")
                post[field] = original

    def test_missing_and_extra_post_fields(self):
        post = self.vectors[0]["post"]
        post["unknown"] = None
        self.reject(self.document, "Python unknown")
        del post["unknown"], post["storage"]
        self.reject(self.document, "Python storage")

    def test_premature_warming_detected_before_rollback(self):
        original_sstore = spec.FrameContext.sstore

        def warm_slot_first(frame, slot, value):
            frame.evm.warm_slots.add((frame.address, slot))
            original_sstore(frame, slot, value)

        with patch.object(spec.FrameContext, "sstore", warm_slot_first), self.assertRaisesRegex(
            ValueError, "blocked SSTORE"
        ):
            checker.run_python(self.by_id["noop_cold"])

        original_sd = spec.FrameContext.selfdestruct

        def warm_beneficiary_first(frame, beneficiary):
            frame.evm.warm_accounts.add(beneficiary)
            original_sd(frame, beneficiary)

        with patch.object(spec.FrameContext, "selfdestruct", warm_beneficiary_first), self.assertRaisesRegex(
            ValueError, "blocked SELFDESTRUCT"
        ):
            checker.run_python(self.by_id["selfdestruct_guard"])

        original_sprotect = spec.FrameContext.sprotect

        def warm_on_sprotect(frame, first, last):
            frame.evm.warm_slots.add((frame.address, first))
            original_sprotect(frame, first, last)

        with patch.object(spec.FrameContext, "sprotect", warm_on_sprotect), self.assertRaisesRegex(
            ValueError, "SPROTECT changed access sets"
        ):
            checker.run_python(self.by_id["cold_then_warm"])

    def test_real_rust_rejects_mutated_postconditions(self):
        rust_results = checker.run_rust(self.vectors)
        self.assertEqual(set(rust_results), set(self.by_id))
        for name, field, wrong in (
            ("delegatecall", "exits", [[1, 1, "RETURN"], [0, 1, "RETURN"]]),
            ("outside_9", "storage", []),
            ("transient_rollback", "transient", [[1, "0xf", "0x7"]]),
            ("noop_cold", "warmSlots", [[1, "0xf"]]),
            ("selfdestruct_guard", "warmAccounts", [0, 1, 4]),
            ("cold_then_warm", "sloadGas", [100, 100]),
            ("duplicates", "sprotectGas", 800),
            ("outside_9", "persistentAccesses", 0),
            ("create_reentry", "exits", [[2, 5, "RETURN"], [1, 5, "RETURN"], [0, 1, "RETURN"]]),
            ("creation_failures_preserve_ranges", "exits", []),
            (
                "halt_discards_storage_refund",
                "frameGas",
                [[10_000, 4980, 4800], [10_000, 0, 0], [40_000, 24_880, 4800]],
            ),
            ("halt_discards_storage_refund", "refund", 9600),
            ("halt_burns_capped_gas", "frameGas", []),
        ):
            with self.subTest(name=name, field=field):
                mutated = deepcopy(self.by_id[name])
                mutated["post"][field] = wrong
                with self.assertRaisesRegex(ValueError, f"{name} Rust {field}"):
                    checker.compare(mutated, rust_results[name], "Rust")

    def test_missing_or_disagreeing_rust_results(self):
        missing = patch.object(checker, "run_rust", return_value={})
        with missing, self.assertRaisesRegex(ValueError, "Rust results"):
            checker.check()
        results = {v["id"]: v["post"] for v in self.vectors}
        results["cold_then_warm"]["sloadGas"] = [100, 100]
        wrong = patch.object(checker, "run_rust", return_value=results)
        with wrong, self.assertRaisesRegex(ValueError, "cold_then_warm Rust sloadGas"):
            checker.check()

    def test_unavailable_rust_is_not_a_pass(self):
        missing = patch.object(checker.subprocess, "run", side_effect=FileNotFoundError("rustc"))
        with missing, patch("sys.stderr") as stderr:
            self.assertEqual(checker.main([]), 1)
            self.assertIn("rustc", str(stderr.write.call_args_list))

    def test_depth_rejection_preserves_forwarded_gas_and_trace_alignment(self):
        # A compact recursive program reaches the real limit without a deeply nested JSON input.
        lines = ["sender 0", "gas 63", "entry 1 1 f10100", "entry 2 2 f10000", "run", "end depth"]
        with patch.object(checker, "rust_input", return_value=lines):
            post = checker.run_rust([{"id": "depth"}])["depth"]
        self.assertEqual(post["exits"][0], [1025, 2, "HALT", "DEPTH_LIMIT"])
        self.assertEqual(post["exits"][1], [1024, 1, "RETURN"])
        self.assertEqual(post["exits"][-1], [0, 1, "RETURN"])
        self.assertEqual(len(post["exits"]), 1026)
        self.assertEqual(post["frameGas"], [[63, 63, 0]] * 1026)

        vm = checker.Replay(meter_gas=True)

        def reenter(frame, _data):
            frame.call(3 - frame.address)

        vm.deploy(1, reenter)
        vm.deploy(2, reenter)
        recursion_limit = sys.getrecursionlimit()
        try:
            sys.setrecursionlimit(max(recursion_limit, 12_000))
            self.assertTrue(vm.run_tx(1, caller=0, gas=63).success)
        finally:
            sys.setrecursionlimit(recursion_limit)
        self.assertEqual(post["exits"], vm.exits)
        self.assertEqual(post["frameGas"], vm.frame_gas)

    def test_creation_makes_inline_runtime_callable_only_after_success(self):
        code = [
            ["CALL", 5, [["SSTORE", "0x1", "0x1"]]],
            ["CREATE2", 5, [["REVERT"]]],
            ["CALL", 4, [["CREATE2", 5, [["STOP"]]], ["REVERT"]]],
            ["CALL", 5, [["SSTORE", "0x2", "0x1"]]],
            ["CREATE2", 5, [["CALL", 5, [["SSTORE", "0x3", "0x1"]]]]],
            ["CALL", 5, [["SSTORE", "0x4", "0x1"]]],
        ]
        vector = {
            "id": "created_runtime",
            "pre": {"storage": [], "delegations": []},
            "transaction": {"sender": 0, "frames": [{"to": 1, "code": code}]},
        }
        rust = checker.run_rust([vector])[vector["id"]]
        python = checker.run_python(vector)
        for model, post in (("Python", python), ("Rust", rust)):
            with self.subTest(model=model):
                self.assertEqual(post["storage"], [[5, "0x4", "0x1"]])
                self.assertEqual(post["persistentAccesses"], 1)
                self.assertEqual(post["exits"], [
                    [1, 5, "RETURN"], [1, 5, "REVERT"], [2, 5, "RETURN"], [1, 4, "REVERT"], [1, 5, "RETURN"],
                    [2, 5, "RETURN"], [1, 5, "RETURN"], [1, 5, "RETURN"], [0, 1, "RETURN"],
                ])
        self.assertEqual(python, rust)

    def test_create_collision_records_halt_burns_gas_and_static_create_halts(self):
        evm = spec.SprotectEvm(meter_gas=True)
        created = 5
        static_target = 6

        def root(frame, _data):
            self.assertTrue(frame.create(created, lambda _f, _d: None).success)
            before = frame.gas
            collision = frame.create(created, lambda _f, _d: None)
            self.assertEqual(collision.halt_reason, spec.HALT_CREATE_COLLISION)
            self.assertEqual(collision.gas_left, 0)
            self.assertEqual(frame.gas, before // 64)
            static_res = frame.staticcall(
                1, b"static_create"
            )
            self.assertEqual(static_res.halt_reason, spec.HALT_STATIC_WRITE)

        def dispatch(frame, data):
            if data == b"static_create":
                frame.create(static_target, lambda _f, _d: None)
                return
            root(frame, data)

        evm.deploy(1, dispatch)
        self.assertTrue(evm.run_tx(1, gas=64_000).success)
        self.assertIn(
            spec.HaltEvent(depth=1, account=created, reason=spec.HALT_CREATE_COLLISION),
            evm.halts,
        )
        self.assertIn(created, evm.warm_accounts)
        self.assertNotIn(static_target, evm.warm_accounts)

    def test_delegated_eoa_has_no_local_code_and_dirty_refund_restores(self):
        seen_accounts = {}
        original_run_tx = checker.Replay.run_tx

        def capture(vm, *args, **kwargs):
            seen_accounts.update(vm.accounts)
            return original_run_tx(vm, *args, **kwargs)

        with patch.object(checker.Replay, "run_tx", capture):
            checker.run_python(self.by_id["shared_delegate"])
        self.assertIsNone(seen_accounts[1].code)
        self.assertEqual(seen_accounts[1].delegate_to, 3)
        self.assertIsNone(seen_accounts[2].code)
        self.assertEqual(seen_accounts[2].delegate_to, 3)
        self.assertIsNotNone(seen_accounts[3].code)

        # EIP-2200/3529 dirty-slot restore (7 -> 0 -> 7) nets +2800 refund and rolls back on revert.
        evm = spec.SprotectEvm(meter_gas=True)

        def dirty_restore(frame, data):
            frame.sstore(9, 0)
            frame.sstore(9, 7)
            if data == b"revert":
                frame.revert()

        def caller(frame, _data):
            self.assertTrue(frame.delegatecall(2, b"commit").success)
            self.assertEqual(evm.refund, 2800)
            rev = frame.delegatecall(2, b"revert")
            self.assertTrue(rev.reverted)
            self.assertEqual(evm.refund, 2800)

        evm.deploy(1, caller, storage={9: 7})
        evm.deploy(2, dirty_restore)
        self.assertTrue(evm.run_tx(1, gas=50_000).success)
        self.assertEqual(evm.storage_of(1, 9), 7)
        self.assertEqual(evm.refund, 2800)


if __name__ == "__main__":
    unittest.main()
