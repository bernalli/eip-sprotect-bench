# SPDX-License-Identifier: CC0-1.0
"""Verify canonical coverage, rendering and sandbox-safe file handling."""

import ast
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import export_eest_suite as suite


class CanonicalVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = suite.SOURCE.read_bytes()

    def assert_rejected(self, change, message="canonical vector schema and content"):
        document = json.loads(self.raw)
        change(document)
        with self.assertRaisesRegex(ValueError, message):
            suite.decode_vectors(json.dumps(document).encode())

    def test_exact_case_distribution(self):
        vectors = suite.decode_vectors(self.raw)
        cases = [sum(vector["case"] == case for vector in vectors) for case in range(1, 23)]
        self.assertEqual(len(vectors), 52)
        self.assertEqual(len({vector["id"] for vector in vectors}), 52)
        self.assertEqual(cases, [3, 2, 2, 1, 2, 2, 3, 2, 1, 2, 4, 2, 3, 1, 2, 7, 5, 2, 2, 1, 2, 1])

    def test_json_spacing_and_key_order_do_not_affect_input(self):
        rebuilt = json.dumps(json.loads(self.raw), sort_keys=True).encode()
        self.assertEqual(suite.render(suite.decode_vectors(rebuilt)), suite.render(suite.decode_vectors(self.raw)))

    def test_duplicate_root_key_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            suite.decode_vectors(self.raw.replace(b'"version": 1,', b'"version": 1, "version": 1,'))

    def test_duplicate_nested_key_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            suite.decode_vectors(self.raw.replace(b'"sender": 0,', b'"sender": 0, "sender": 0,', 1))

    def test_non_object_rejected(self):
        with self.assertRaisesRegex(ValueError, "unexpected suite fields"):
            suite.decode_vectors(b"[]")

    def test_unknown_root_field_rejected(self):
        self.assert_rejected(lambda doc: doc.update(extra=True), "unexpected suite fields")

    def test_wrong_version_rejected(self):
        self.assert_rejected(lambda doc: doc.update(version=True), "unexpected suite metadata")

    def test_wrong_license_rejected(self):
        self.assert_rejected(lambda doc: doc.update(license="MIT"), "unexpected suite metadata")

    def test_missing_vector_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"].pop(), "exactly 52 vectors")

    def test_extra_vector_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"].append(doc["vectors"][0]), "exactly 52 vectors")

    def test_duplicate_vector_at_same_count_rejected(self):
        def duplicate(doc):
            doc["vectors"][-1] = doc["vectors"][0]

        self.assert_rejected(duplicate)

    def test_reordered_vectors_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"].reverse())

    def test_wrong_case_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"][0].update(case=2))

    def test_unknown_nested_field_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"][0]["pre"].update(unknown=[]))

    def test_missing_postcondition_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"][0]["post"].pop("sprotectGas"))

    def test_tampered_halt_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"][0]["post"]["exits"][0].pop())

    def test_tampered_program_rejected(self):
        def change_operand(doc):
            doc["vectors"][0]["transaction"]["frames"][0]["code"][0][1] = "0xb"

        self.assert_rejected(change_operand)

    def test_false_cannot_replace_zero(self):
        self.assert_rejected(lambda doc: doc["vectors"][0]["transaction"].update(sender=False))

    def test_float_cannot_replace_integer(self):
        self.assert_rejected(lambda doc: doc["vectors"][0]["post"].update(sprotectGas=100.0))

    def test_nonfinite_value_rejected(self):
        self.assert_rejected(lambda doc: doc["vectors"][0]["post"].update(sprotectGas=float("nan")),
                             "Out of range float")

    def test_invalid_utf8_rejected(self):
        with self.assertRaises(UnicodeDecodeError):
            suite.decode_vectors(b"\xff")


class RenderedArtifacts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = json.loads(suite.SOURCE.read_bytes())["vectors"]
        cls.artifacts = suite.render(cls.vectors)
        cls.manifest = json.loads(cls.artifacts[suite.JSON_NAME])
        cls.fixtures = cls.manifest["fixtures"]
        cls.module = ast.parse(cls.artifacts[suite.PYTHON_NAME])

    def assignment(self, name):
        return next(
            ast.literal_eval(node.value) for node in self.module.body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == name
        )

    def test_render_is_byte_deterministic(self):
        self.assertEqual(self.artifacts, suite.render(self.vectors))

    def test_manifest_keeps_every_input_and_expectation(self):
        self.assertEqual(list(self.fixtures), [vector["id"] for vector in self.vectors])
        self.assertEqual(self.manifest["vector_count"], 52)
        self.assertEqual(self.manifest["case_count"], 22)
        for vector in self.vectors:
            with self.subTest(vector=vector["id"]):
                row = self.fixtures[vector["id"]]
                for key in ("id", "case", "pre", "transaction"):
                    self.assertEqual(row[key], vector[key])
                self.assertIn("currentGasLimit", row["env"])
                self.assertEqual(list(row["post"]), [row["fork"]])
                self.assertEqual(row["post"][row["fork"]], [{
                    "indexes": {"data": 0, "gas": 0, "value": 0}, "expect": vector["post"],
                }])

    def test_python_table_matches_all_manifest_rows(self):
        self.assertEqual(self.assignment("VECTORS"), list(self.fixtures.values()))

    def test_generated_module_compiles(self):
        compile(self.module, suite.PYTHON_NAME, "exec")

    def test_generated_test_parametrizes_filler(self):
        test = next(
            node for node in self.module.body if isinstance(node, ast.FunctionDef)
            and node.name == "test_sprotect"
        )
        decorator = test.decorator_list[0]
        self.assertEqual(ast.unparse(decorator.func), "pytest.mark.parametrize")
        self.assertEqual([ast.unparse(arg) for arg in decorator.args], ["'vector'", "VECTORS"])
        self.assertEqual(ast.unparse(decorator.keywords[0].value), "[vector['id'] for vector in VECTORS]")
        self.assertEqual(test.args.args[0].annotation.id, "StateTestFiller")
        filler = test.body[-1].value
        self.assertEqual(filler.func.id, "state_test")
        self.assertEqual([keyword.arg for keyword in filler.keywords], ["env", "pre", "tx", "post"])

    def test_pending_opcode_disclosed_per_vector_and_in_python(self):
        self.assertEqual(self.manifest["experimental_opcode"], "TBD")
        self.assertEqual(self.assignment("EXPERIMENTAL_OPCODE"), "TBD")
        self.assertIsNone(self.assignment("UPSTREAM_FORK"))
        for row in self.fixtures.values():
            self.assertEqual(row["experimental_opcode"], "TBD")
        self.assertIn(b'EXPERIMENTAL_OPCODE == "TBD"', self.artifacts[suite.PYTHON_NAME])

    def test_storage_and_halt_expectations_are_distinct(self):
        expected = self.fixtures["inclusive_15"]["post"][suite.FORK][0]["expect"]
        self.assertEqual(expected["storage"], [])
        self.assertEqual(expected["exits"], [[1, 1, "HALT", "PROTECTED_SLOT"], [0, 1, "RETURN"]])

    def test_call_depth_limits_and_exact_observations(self):
        for vector in self.vectors:
            observed = sorted({row[0] for row in vector["post"]["exits"]})
            depth = self.fixtures[vector["id"]]["assertions"]["call_depth"]
            self.assertEqual(depth, {"min": 0, "max": 1024, "observed": observed})
            self.assertTrue(all(0 <= value <= 1024 for value in observed))
        self.assertEqual({row[0] for vector in self.vectors for row in vector["post"]["exits"]}, {0, 1, 2})

    def test_gas_and_refund_remain_model_observations(self):
        row = self.fixtures["halt_discards_storage_refund"]
        expected = row["post"][suite.FORK][0]["expect"]
        self.assertEqual(row["transaction"]["gas"], 40_000)
        self.assertEqual(expected["frameGas"][1], [10_000, 0, 4_800])
        self.assertEqual(expected["refund"], 4_800)
        self.assertNotIn("frameGas", self.fixtures["inclusive_15"]["post"][suite.FORK][0]["expect"])

    def test_warm_accounts_omission_of_call_targets_is_disclosed(self):
        row = self.fixtures["shared_quota"]
        code = row["transaction"]["frames"][0]["code"]
        self.assertEqual({op[1] for op in code if op[0] in suite.CALLS}, {2, 3})
        self.assertEqual(row["post"][suite.FORK][0]["expect"]["warmAccounts"], [0, 1])
        self.assertIn(b"warmAccounts omits CALL-family targets", self.artifacts[suite.PYTHON_NAME])

    def test_pytest_does_not_collect_generated_modules(self):
        settings = runpy.run_path(str(suite.HERE / "conftest.py"))
        self.assertIn(suite.OUTPUT.name, settings["collect_ignore"])

    def test_create_and_create2_sites_keep_distinct_attempts(self):
        create = self.fixtures["create_isolated_storage"]["assertions"]["creation_sites"]
        self.assertEqual(create, [{"location": [0, 1], "depth": 1, "opcode": "CREATE", "creator": 1, "target": 5}])
        row = self.fixtures["creation_failures_preserve_ranges"]
        sites = row["assertions"]["creation_sites"]
        self.assertEqual([site["opcode"] for site in sites], ["CREATE2"] * 3)
        self.assertEqual([site["location"] for site in sites], [[0, 1], [0, 3], [0, 4]])
        self.assertIn([1, 5, "HALT", "CREATE_COLLISION"], row["post"][suite.FORK][0]["expect"]["exits"])

    def test_indirect_reentry_reports_storage_accounts_and_opcodes(self):
        for vector, accounts, operations, location in (
            ("indirect_reentry", [1, 2, 1], ["CALL", "CALL"], [0, 1, 1]),
            ("create_reentry", [1, 5, 1], ["CREATE2", "CALL"], [0, 1, 0]),
        ):
            sites = self.fixtures[vector]["assertions"]["indirect_reentry_sites"]
            self.assertEqual(sites, [{
                "depth": 2, "location": location, "storage_accounts": accounts, "opcodes": operations,
            }])
        self.assertEqual(self.fixtures["module_reentry"]["assertions"]["indirect_reentry_sites"], [])


class FileSafety(unittest.TestCase):
    def setUp(self):
        # Use the writable checkout because a sandbox can deny the system temp directory.
        temporary = tempfile.TemporaryDirectory(dir=suite.HERE)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "nested" / "generated"
        self.source = self.root / "vectors.json"
        self.source.write_bytes(suite.SOURCE.read_bytes())

    def command(self, *args):
        return subprocess.run(
            [sys.executable, "-B", str(suite.HERE / "export_eest_suite.py"), *map(str, args)],
            cwd=self.root, capture_output=True, text=True, check=False,
        )

    def test_cli_writes_and_checks_from_another_working_directory(self):
        arguments = ("--source", self.source, "--output-dir", "nested/generated")
        result = self.command(*arguments)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("52 SPROTECT vectors across 22 cases", result.stdout)
        before = {path.name: path.stat().st_ino for path in self.output.iterdir()}
        result = self.command(*arguments, "--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before, {path.name: path.stat().st_ino for path in self.output.iterdir()})

    def test_default_check_uses_committed_artifacts(self):
        result = self.command("--check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_check_detects_stale_bytes_and_missing_file_without_writing(self):
        suite.export(self.source, self.output)
        manifest = self.output / suite.JSON_NAME
        manifest.write_bytes(manifest.read_bytes() + b"\n")
        stale = manifest.read_bytes()
        module = self.output / suite.PYTHON_NAME
        module.unlink()
        result = self.command("--check", "--source", self.source, "--output-dir", self.output)
        self.assertEqual(result.returncode, 1)
        self.assertIn(suite.JSON_NAME, result.stderr)
        self.assertIn(suite.PYTHON_NAME, result.stderr)
        self.assertEqual(manifest.read_bytes(), stale)
        self.assertFalse(module.exists())

    def test_check_does_not_create_directories(self):
        with self.assertRaises(FileNotFoundError):
            suite.export(self.source, self.output, check=True)
        self.assertFalse(self.output.parent.exists())

    def test_invalid_source_leaves_existing_artifacts_unchanged(self):
        suite.export(self.source, self.output)
        before = {path.name: path.read_bytes() for path in self.output.iterdir()}
        self.source.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            suite.export(self.source, self.output)
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.output.iterdir()})

    def test_missing_source_leaves_no_output(self):
        self.source.unlink()
        with self.assertRaises(FileNotFoundError):
            suite.export(self.source, self.output)
        self.assertFalse(self.output.parent.exists())

    def test_parent_components_rejected_before_creation(self):
        with self.assertRaisesRegex(ValueError, "unsafe path component"):
            suite.export(self.source, self.root / "absent" / ".." / "escape")
        self.assertFalse((self.root / "absent").exists())

    def test_env_components_rejected_in_output_and_source_paths(self):
        for component in (".env", ".env.local", ".ENVIRONMENT"):
            with self.subTest(component=component):
                with self.assertRaisesRegex(ValueError, "unsafe path component"):
                    suite.export(self.source, self.root / component / "generated")
                with self.assertRaisesRegex(ValueError, "unsafe path component"):
                    suite.export(self.root / component, self.output)

    def test_symlink_directory_at_output_leaf_is_rejected(self):
        real = self.root / "real"
        real.mkdir()
        link = self.root / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            suite.export(self.source, link)
        self.assertEqual(list(real.iterdir()), [])

    def test_symlink_ancestor_does_not_escape_traversal(self):
        real = self.root / "real"
        real.mkdir()
        link = self.root / "link"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaises(OSError):
            suite.export(self.source, link / "nested" / "generated")
        self.assertEqual(list(real.iterdir()), [])

    def test_symlink_source_is_rejected(self):
        link = self.root / "source-link.json"
        link.symlink_to(self.source)
        with self.assertRaises(OSError):
            suite.export(link, self.output)
        self.assertFalse(self.output.parent.exists())

    def test_dangling_output_symlink_is_rejected_before_writing_either_artifact(self):
        self.output.mkdir(parents=True)
        target = self.root / "missing"
        (self.output / suite.PYTHON_NAME).symlink_to(target)
        for check in (False, True):
            with self.assertRaisesRegex(ValueError, "regular output file"):
                suite.export(self.source, self.output, check=check)
        self.assertFalse(target.exists())
        self.assertFalse((self.output / suite.JSON_NAME).exists())

    def test_output_symlink_to_source_is_rejected(self):
        self.output.mkdir(parents=True)
        (self.output / suite.JSON_NAME).symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, "regular output file"):
            suite.export(self.source, self.output)
        self.assertEqual(self.source.read_bytes(), suite.SOURCE.read_bytes())

    def test_hardlink_to_source_is_rejected(self):
        self.output.mkdir(parents=True)
        os.link(self.source, self.output / suite.PYTHON_NAME)
        for check in (False, True):
            with self.assertRaisesRegex(ValueError, "aliases the source"):
                suite.export(self.source, self.output, check=check)
        self.assertFalse((self.output / suite.JSON_NAME).exists())
        self.assertEqual(self.source.read_bytes(), suite.SOURCE.read_bytes())

    def test_source_at_destination_is_rejected(self):
        self.output.mkdir(parents=True)
        source = self.output / suite.JSON_NAME
        self.source.rename(source)
        with self.assertRaisesRegex(ValueError, "aliases the source"):
            suite.export(source, self.output)
        self.assertEqual(source.read_bytes(), suite.SOURCE.read_bytes())

    def test_nonregular_artifact_is_rejected(self):
        self.output.mkdir(parents=True)
        (self.output / suite.PYTHON_NAME).mkdir()
        with self.assertRaisesRegex(ValueError, "regular output file"):
            suite.export(self.source, self.output)
        self.assertFalse((self.output / suite.JSON_NAME).exists())

    def test_failed_replace_preserves_existing_bytes_and_cleans_temp(self):
        suite.export(self.source, self.output)
        manifest = self.output / suite.JSON_NAME
        manifest.write_bytes(b"previous\n")
        with (
            mock.patch.object(suite.os, "replace", side_effect=OSError("injected failure")),
            self.assertRaisesRegex(OSError, "injected failure"),
        ):
            suite.export(self.source, self.output)
        self.assertEqual(manifest.read_bytes(), b"previous\n")
        self.assertEqual(sorted(path.name for path in self.output.iterdir()), sorted((suite.JSON_NAME, suite.PYTHON_NAME)))

    def test_replacement_does_not_modify_open_previous_inode(self):
        suite.export(self.source, self.output)
        manifest = self.output / suite.JSON_NAME
        manifest.write_bytes(b"previous\n")
        with manifest.open("rb") as previous:
            suite.export(self.source, self.output)
            self.assertEqual(previous.read(), b"previous\n")
        self.assertIn(b'"vector_count": 52', manifest.read_bytes())

    def test_traversal_uses_search_flags_from_root_to_destination(self):
        search = getattr(os, "O_SEARCH", getattr(os, "O_PATH", None))
        if sys.platform == "darwin" and search is None:
            search = 0x40100000
        if search is None:
            self.skipTest("OS has neither search-only nor path-only directory descriptors")

        native_open = os.open

        def sandbox_open(path, flags, *args, **kwargs):
            if flags & os.O_DIRECTORY:
                self.assertEqual(flags & (search | os.O_NOFOLLOW), search | os.O_NOFOLLOW)
                if kwargs.get("dir_fd") is not None:
                    self.assertEqual(Path(path).name, path)
            return native_open(path, flags, *args, **kwargs)

        with mock.patch.object(suite.os, "open", side_effect=sandbox_open):
            suite.export(self.source, self.output)
            suite.export(self.source, self.output, check=True)


if __name__ == "__main__":
    unittest.main()
