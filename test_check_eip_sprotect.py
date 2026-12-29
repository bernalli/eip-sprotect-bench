# SPDX-License-Identifier: MIT
"""Conformance and executable reference state-machine tests for EIP-8592.

Run:
    python3 -B -m unittest discover -s . -v
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import check_eip_sprotect as spec
from check_eip_sprotect import (
    HALT_BAD_RANGE,
    HALT_DEPTH_LIMIT,
    HALT_OUT_OF_GAS,
    HALT_PROTECTED_ACCOUNT,
    HALT_PROTECTED_SLOT,
    HALT_RANGE_CAP,
    HALT_STATIC_WRITE,
    MAX_LIVE_RANGES,
    MAX_SLOT,
    FrameContext,
    SprotectEvm,
)

ROOT = Path(__file__).resolve().parent

ACC_A = 0xA11CE
ACC_B = 0xB0B
MOD_1 = 0x30D1
MOD_2 = 0x30D2
VICTIM = 0x51C
BENEFICIARY = 0xBEEF
EOA_1 = 0xE0A1
EOA_2 = 0xE0A2
DELEGATE_IMPL = 0xDE1E


class ConformanceCheckerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.eip_text = (ROOT / "EIPS" / "eip-8592.md").read_text(encoding="utf-8")

    def test_01_workspace_conformance_passes(self) -> None:
        self.assertEqual(spec.check_workspace(ROOT), [])
        metadata, _, _ = spec.parse_frontmatter(self.eip_text)
        self.assertEqual((metadata or {}).get("eip"), "8592")

    def test_02_negative_missing_frontmatter_and_invalid_headers(self) -> None:
        no_fm = "## Abstract\nMissing frontmatter.\n"
        errs = spec.check_eip_document(no_fm, "no_fm.md")
        self.assertTrue(any("frontmatter" in e for e in errs))

        long_title = re.sub(
            r"^title: .*$",
            "title: " + "A" * 45,
            self.eip_text,
            count=1,
            flags=re.MULTILINE,
        )
        errs = spec.check_eip_document(long_title, "long_title.md")
        self.assertTrue(any("44-char" in e for e in errs))

        bad_req = re.sub(
            r"^requires: .*$",
            "requires: 7702, 214",
            self.eip_text,
            count=1,
            flags=re.MULTILINE,
        )
        errs = spec.check_eip_document(bad_req, "bad_req.md")
        self.assertTrue(any("sorted ascending" in e for e in errs))

        bad_desc = re.sub(
            r"^description: .*$",
            "description: Ends with a period.",
            self.eip_text,
            count=1,
            flags=re.MULTILINE,
        )
        errs = spec.check_eip_document(bad_desc, "bad_desc.md")
        self.assertTrue(any("period" in e for e in errs))

    def test_03_negative_missing_or_reordered_sections(self) -> None:
        missing_sec = self.eip_text.replace("## Security Considerations", "## Notes")
        errs = spec.check_eip_document(missing_sec, "missing_sec.md")
        self.assertTrue(any("Security Considerations" in e for e in errs))

        swapped = self.eip_text.replace("## Motivation", "## TEMP_SPEC", 1)
        swapped = swapped.replace("## Specification", "## Motivation", 1)
        swapped = swapped.replace("## TEMP_SPEC", "## Specification", 1)
        errs = spec.check_eip_document(swapped, "swapped.md")
        self.assertTrue(any("canonical EIP-1 order" in e for e in errs))

    def test_04_negative_missing_cc0_footer(self) -> None:
        no_cc0 = self.eip_text.replace(
            spec.COPYRIGHT,
            "All rights reserved.",
        )
        errs = spec.check_eip_document(no_cc0, "no_cc0.md")
        self.assertTrue(any("CC0" in e for e in errs))

    def test_strict_metadata_and_sections(self) -> None:
        for old, new, diagnostic in (
            ("---\neip:", "---\nextraneous: field\neip:", "frontmatter keys"),
            ("status: Draft\ntype: Standards Track", "type: Standards Track\nstatus: Draft", "frontmatter keys"),
            ("created: 2026-12-24", "created: 2026-02-29", "valid YYYY-MM-DD"),
            ("requires: 214", "requires: ²", "positive EIP integers"),
            ("requires: 214", "requires: 0", "positive EIP integers"),
            ("discussions-to: https://ethereum-magicians.org/",
             "discussions-to: https://example.org/", "discussions-to"),
            ("(@bernalli)", "(@someone)", "author"),
            ("## Copyright", "## Extra\n\ntext\n\n## Copyright", "canonical EIP-1 order"),
            ("/rfc8174", "/rfc8173", "linked RFC 2119 and RFC 8174"),
            (spec.COPYRIGHT, spec.COPYRIGHT.replace("/LICENSE.md", "/missing.md"), "CC0 copyright waiver"),
        ):
            with self.subTest(diagnostic=diagnostic, mutation=new):
                self.assertIn(old, self.eip_text)
                self.assertIn(diagnostic, "\n".join(spec.check_eip_document(self.eip_text.replace(old, new))))

    def test_05_negative_leak_scanner_catches_all_classes(self) -> None:
        samples = [
            ("internal ID", "Tracking ref " + "D-" + "0001 in prose"),
            ("short internal ID", "F-" + "0"),
            ("co-author trailer", "Co-Authored-" + "By: Example"),
            ("tool attribution", "A" + "I"),
            ("model attribution", "LL" + "M"),
            ("local path", "See /Us" + "ers/alice/repo/file.md"),
            ("email", "Contact user" + "@example.com for details"),
        ]
        for label, sample in samples:
            with self.subTest(label=label):
                leaks = spec.scan_for_leaks(sample, f"synthetic_{label}")
                self.assertTrue(leaks, f"expected leak detection for {label}")

        allowed = spec.SECURITY_CONTACT_EMAIL
        self.assertEqual(spec.scan_for_leaks(f"Report to {allowed}", "SECURITY.md", allowed_emails=(allowed,)), [])
        self.assertTrue(spec.scan_for_leaks(f"Report to {allowed}", "README.md"))
        other = "other" + "@example.com"
        mixed = spec.scan_for_leaks(f"Report to {allowed} or {other}", "SECURITY.md", allowed_emails=(allowed,))
        self.assertEqual(len(mixed), 1)
        self.assertIn(other, mixed[0])

    def test_06_cross_artifact_limits_and_call_depth_boundary(self) -> None:
        rust_text = (ROOT / "bench-sprotect" / "src" / "lib.rs").read_text(encoding="utf-8")
        self.assertIn(f"pub const DEFAULT_MAX_LIVE_RANGES: usize = {MAX_LIVE_RANGES};", rust_text)
        self.assertIn(f"pub const DEFAULT_MAX_CALL_DEPTH: usize = {spec.MAX_CALL_DEPTH};", rust_text)
        surcharge = spec.SSTORE_BOUND_SURCHARGE
        self.assertEqual(surcharge, 20)
        self.assertIn(f"pub const SSTORE_BOUND_SURCHARGE: u64 = {surcharge};", rust_text)
        self.assertIn(f"| `SSTORE_BOUND_SURCHARGE` | `{surcharge}` |", self.eip_text)
        self.assertIn(f"SSTORE_BOUND_SURCHARGE = {surcharge}", self.eip_text)

        # Same boundary as the Rust tests: depths 0..=1024 run and depth 1025 is rejected.
        # Enter at the boundary directly, since 1025 nested callbacks exceed Python's recursion limit.
        evm = SprotectEvm()
        ran: list[int] = []
        evm.deploy(ACC_A, lambda f, _d: ran.append(f.depth))
        outcomes = [
            evm._execute_frame(
                storage_account=ACC_A,
                code_account=ACC_A,
                caller=ACC_B,
                depth=depth,
                static=False,
                data=b"",
                gas=0,
            )
            for depth in (0, 1024, 1025)
        ]
        self.assertEqual([o.success for o in outcomes], [True, True, False])
        self.assertEqual(outcomes[-1].halt_reason, HALT_DEPTH_LIMIT)
        self.assertEqual(ran, [0, 1024])

        # Nested A -> B -> A calls reach the limit through the normal call path.
        nested = SprotectEvm(max_call_depth=8)
        depths: list[int] = []
        rejected: list[str | None] = []

        def bounce(f: FrameContext, _d: bytes) -> None:
            depths.append(f.depth)
            out = f.call(ACC_B if f.address == ACC_A else ACC_A)
            if not out.success:
                rejected.append(out.halt_reason)

        nested.deploy(ACC_A, bounce)
        nested.deploy(ACC_B, bounce)
        self.assertTrue(nested.run_tx(ACC_A).success)
        self.assertEqual(depths, list(range(9)))
        self.assertEqual(rejected, [HALT_DEPTH_LIMIT])

        self.assertIn(f"| `MAX_LIVE_RANGES` | `{MAX_LIVE_RANGES}` |", self.eip_text)
        self.assertIn(f"| `SPROTECT_GAS` | `{spec.SPROTECT_GAS}` |", self.eip_text)
        self.assertIn(f"SPROTECT_GAS = {spec.SPROTECT_GAS}", self.eip_text)

    def test_specification_has_no_process_notes_client_names_or_stale_expiry(self) -> None:
        specification = self.eip_text.split("\n## Specification\n")[1].split("\n## Rationale\n")[0]
        # The whole document includes Specification; neither phrase belongs anywhere.
        for phrase in ("TBD before Review", "expires on module exit"):
            with self.subTest(phrase=phrase):
                self.assertNotIn(phrase, self.eip_text)
        self.assertNotRegex(specification, r"(?i)\b(geth|reth|nethermind|besu|revm|benchmarks?)\b")

    def test_rejects_transient_storage_persistence_between_transaction_frames(self) -> None:
        correct = "Like transient storage (`TSTORE` / `TLOAD`), which is cleared between EIP-8141 transaction frames,"
        self.assertIn(correct, self.eip_text)
        for stale in (
            "Unlike transient storage (`TSTORE` / `TLOAD`), which is transaction-scoped across EIP-8141 transaction frames,",
            "Transient storage persists across\nEIP-8141 transaction frames. " + correct,
            "Transient storage is shared between EIP-8141 transaction frames. " + correct,
        ):
            with self.subTest(stale=stale):
                errors = spec.check_eip_document(self.eip_text.replace(correct, stale, 1))
                self.assertEqual(errors, [
                    "EIPS/eip-8592.md: transient storage is cleared between EIP-8141 transaction frames",
                ])

    def test_eipw_heading_links_first_mention_and_local_refs(self) -> None:
        for old, new, diagnostic in (
            (
                "### Interaction with EIP-7702",
                "### Interaction with [EIP-7702](./eip-7702.md)",
                "heading must not contain Markdown links",
            ),
            (
                "[ERC-1271](./eip-1271.md)",
                "ERC-1271",
                "first prose mention of ERC-1271",
            ),
            (
                "[ERC-20](./eip-20.md)",
                "ERC-20",
                "first prose mention of ERC-20",
            ),
            (
                "[ERC-4337](./eip-4337.md)",
                "ERC-4337",
                "first prose mention of ERC-4337",
            ),
            (
                "[EIP-7928](./eip-7928.md)",
                "EIP-7928",
                "first prose mention of EIP-7928",
            ),
            (
                "[EIP-7928](./eip-7928.md)",
                "[EIP-7928](https://eips.ethereum.org/EIPS/eip-7928)",
                "relative './eip-N.md'",
            ),
            (
                "Userspace micro-benchmarks of the interval table alone",
                "Userspace micro-benchmarks in `bench-sprotect/`",
                "local workspace file or directory",
            ),
        ):
            with self.subTest(diagnostic=diagnostic, mutation=new):
                self.assertIn(old, self.eip_text)
                errs = spec.check_eip_document(self.eip_text.replace(old, new, 1), "mutated.md")
                self.assertIn(diagnostic, "\n".join(errs))


class ReferenceStateMachineTests(unittest.TestCase):
    def test_07_inclusive_bounds_extremes_and_window_exclusion(self) -> None:
        evm = SprotectEvm()

        def writer(f: FrameContext, data: bytes) -> None:
            slot = int.from_bytes(data, "big")
            f.sstore(slot, 1)

        def account(f: FrameContext, _data: bytes) -> None:
            f.sprotect(0, 99)
            f.sprotect(110, MAX_SLOT)
            for slot in (0, 99, 100, 109, 110, MAX_SLOT):
                f.delegatecall(MOD_1, slot.to_bytes(32, "big"))

        evm.deploy(MOD_1, writer)
        evm.deploy(ACC_A, account)
        out = evm.run_tx(ACC_A)
        self.assertTrue(out.success)
        # Only window [100, 109] is writable.
        self.assertEqual(evm.storage_of(ACC_A, 0), 0)
        self.assertEqual(evm.storage_of(ACC_A, 99), 0)
        self.assertEqual(evm.storage_of(ACC_A, 100), 1)
        self.assertEqual(evm.storage_of(ACC_A, 109), 1)
        self.assertEqual(evm.storage_of(ACC_A, 110), 0)
        self.assertEqual(evm.storage_of(ACC_A, MAX_SLOT), 0)
        self.assertEqual(len(evm.halts), 4)
        self.assertTrue(all(h.reason == HALT_PROTECTED_SLOT for h in evm.halts))

    def test_08_first_gt_last_reverts_and_leaves_no_protection(self) -> None:
        for first, last in ((1, 0), (MAX_SLOT, 0), (MAX_SLOT, MAX_SLOT - 1), (20, 10)):
            with self.subTest(first=first, last=last):
                evm = SprotectEvm()

                def bad_child(
                    f: FrameContext,
                    _data: bytes,
                    lo: int = first,
                    hi: int = last,
                ) -> None:
                    f.sstore(7, 99)
                    f.sprotect(lo, hi)

                def probe_child(f: FrameContext, _data: bytes) -> None:
                    f.sstore(0, 1)
                    f.sstore(MAX_SLOT, 2)

                def account(f: FrameContext, _data: bytes) -> None:
                    r1 = f.delegatecall(MOD_1)
                    self.assertFalse(r1.success)
                    self.assertEqual(r1.halt_reason, HALT_BAD_RANGE)
                    r2 = f.delegatecall(MOD_2)
                    self.assertTrue(r2.success)

                evm.deploy(MOD_1, bad_child)
                evm.deploy(MOD_2, probe_child)
                evm.deploy(ACC_A, account)
                out = evm.run_tx(ACC_A)
                self.assertTrue(out.success)
                # Prior write in halted frame rolled back; probe succeeded with no wrap-around.
                self.assertEqual(evm.storage_of(ACC_A, 7), 0)
                self.assertEqual(evm.storage_of(ACC_A, 0), 1)
                self.assertEqual(evm.storage_of(ACC_A, MAX_SLOT), 2)

    def test_09_declaring_frame_writes_before_and_after_descendant(self) -> None:
        evm = SprotectEvm()

        def mod(f: FrameContext, _data: bytes) -> None:
            f.sstore(10, 0xBAD)

        def account(f: FrameContext, _data: bytes) -> None:
            f.sprotect(0, MAX_SLOT)
            f.sstore(10, 1)
            r = f.delegatecall(MOD_1)
            self.assertFalse(r.success)
            self.assertEqual(r.halt_reason, HALT_PROTECTED_SLOT)
            f.sstore(10, 2)

        evm.deploy(MOD_1, mod)
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 10), 2)

    def test_10_nested_delegatecall_monotonic_union_and_child_expiry(self) -> None:
        evm = SprotectEvm()

        def grandchild(f: FrameContext, data: bytes) -> None:
            f.sstore(int.from_bytes(data, "big"), 1)

        def child(f: FrameContext, _data: bytes) -> None:
            f.sprotect(30, 40)
            # Child can still write its own newly declared slot 35,
            # but cannot write parent-protected slot 15.
            f.sstore(35, 7)
            r_gc_parent = f.delegatecall(MOD_2, (15).to_bytes(32, "big"))
            r_gc_child = f.delegatecall(MOD_2, (35).to_bytes(32, "big"))
            self.assertEqual(r_gc_parent.halt_reason, HALT_PROTECTED_SLOT)
            self.assertEqual(r_gc_child.halt_reason, HALT_PROTECTED_SLOT)

        def account(f: FrameContext, _data: bytes) -> None:
            f.sprotect(10, 20)
            self.assertTrue(f.delegatecall(MOD_1).success)
            # After child exits, sibling can write 35 (child's range expired),
            # but still cannot write 15 (parent's range survives).
            self.assertTrue(f.delegatecall(MOD_2, (35).to_bytes(32, "big")).success)
            r_sib = f.delegatecall(MOD_2, (15).to_bytes(32, "big"))
            self.assertEqual(r_sib.halt_reason, HALT_PROTECTED_SLOT)

        evm.deploy(MOD_1, child)
        evm.deploy(MOD_2, grandchild)
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 35), 1)
        self.assertEqual(evm.storage_of(ACC_A, 15), 0)

    def test_11_callcode_bound_like_delegatecall(self) -> None:
        evm = SprotectEvm()
        evm.deploy(MOD_1, lambda f, _d: f.sstore(10, 0xBAD))

        def account(f: FrameContext, _d: bytes) -> None:
            f.sprotect(10, 10)
            r = f.callcode(MOD_1)
            self.assertEqual(r.halt_reason, HALT_PROTECTED_SLOT)

        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 10), 0)

    def test_12_direct_self_reentry_via_call_blocked(self) -> None:
        evm = SprotectEvm()
        owner_slot = 0x10

        def malicious_mod(f: FrameContext, _d: bytes) -> None:
            # Re-enters ACC_A via CALL so ACC_A observes msg.sender == ACC_A.
            r = f.call(ACC_A, b"setOwner")
            self.assertEqual(r.halt_reason, HALT_PROTECTED_SLOT)

        def account(f: FrameContext, data: bytes) -> None:
            if data == b"setOwner":
                if f.caller != ACC_A:
                    f.revert()
                f.sstore(owner_slot, 0x666)
                return
            f.sprotect(owner_slot, owner_slot)
            f.delegatecall(MOD_1)

        evm.deploy(MOD_1, malicious_mod)
        evm.deploy(ACC_A, account, storage={owner_slot: 0xC0DE})
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, owner_slot), 0xC0DE)

    def test_13_indirect_reentry_a_to_b_to_a_blocked_while_b_unrestricted(self) -> None:
        evm = SprotectEvm()
        slot = 0x10

        def acc_b(f: FrameContext, _d: bytes) -> None:
            # B writes its own slot 0x10 -> MUST succeed.
            f.sstore(slot, 0xB0B)
            # B calls back into A -> inner A MUST be blocked by outer A's SPROTECT.
            r = f.call(ACC_A, b"write")
            self.assertEqual(r.halt_reason, HALT_PROTECTED_SLOT)

        def acc_a(f: FrameContext, data: bytes) -> None:
            if data == b"write":
                f.sstore(slot, 0xBAD)
                return
            f.sprotect(slot, slot)
            self.assertTrue(f.call(ACC_B).success)

        evm.deploy(ACC_B, acc_b)
        evm.deploy(ACC_A, acc_a, storage={slot: 0xC0DE})
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_B, slot), 0xB0B)
        self.assertEqual(evm.storage_of(ACC_A, slot), 0xC0DE)

    def test_14_write_erc1271_restore_attack_defeated(self) -> None:
        owner_slot = 0x10
        accepted_slot = 0x01
        honest_key = 0xC0DE
        evil_key = 0x666

        def run_scenario(protect: bool) -> tuple[SprotectEvm, bool]:
            evm = SprotectEvm()
            victim_called = False

            def victim(f: FrameContext, data: bytes) -> None:
                nonlocal victim_called
                victim_called = True
                ans = f.staticcall(ACC_A, b"isValid:" + data)
                if not ans.success or ans.output != b"\x01":
                    f.revert()
                f.sstore(accepted_slot, int.from_bytes(data, "big"))

            def attack_module(f: FrameContext, _d: bytes) -> None:
                orig = f.sload(owner_slot)
                f.sstore(owner_slot, evil_key)
                f.call(VICTIM, evil_key.to_bytes(32, "big"))
                f.sstore(owner_slot, orig)

            def account(f: FrameContext, data: bytes) -> bytes | None:
                if data.startswith(b"isValid:"):
                    cand = int.from_bytes(data[8:], "big")
                    return b"\x01" if f.sload(owner_slot) == cand else b"\x00"
                before = f.sload(owner_slot)
                if protect:
                    f.sprotect(owner_slot, owner_slot)
                f.delegatecall(MOD_1)
                # Pre/post snapshot check always passes even in the unprotected control!
                if f.sload(owner_slot) != before:
                    f.revert()
                return None

            evm.deploy(VICTIM, victim)
            evm.deploy(MOD_1, attack_module)
            evm.deploy(ACC_A, account, storage={owner_slot: honest_key})
            self.assertTrue(evm.run_tx(ACC_A).success)
            return evm, victim_called

        # Control (snapshot only): attack succeeds, victim accepts evil_key, owner restored.
        evm_ctrl, called_ctrl = run_scenario(protect=False)
        self.assertTrue(called_ctrl)
        self.assertEqual(evm_ctrl.storage_of(ACC_A, owner_slot), honest_key)
        self.assertEqual(evm_ctrl.storage_of(VICTIM, accepted_slot), evil_key)

        # Protected with SPROTECT: halts on first SSTORE, victim never called.
        evm_prot, called_prot = run_scenario(protect=True)
        self.assertFalse(called_prot)
        self.assertEqual(evm_prot.storage_of(ACC_A, owner_slot), honest_key)
        self.assertEqual(evm_prot.storage_of(VICTIM, accepted_slot), 0)
        self.assertEqual(len(evm_prot.halts), 1)
        self.assertEqual(evm_prot.halts[0].reason, HALT_PROTECTED_SLOT)

    def test_15_revert_rollback_restores_storage_transient_and_releases_ranges(self) -> None:
        evm = SprotectEvm()

        def reverting_child(f: FrameContext, _d: bytes) -> None:
            f.sprotect(50, 60)
            f.sstore(99, 123)
            f.tstore(99, 456)
            f.revert(b"boom")

        def sibling(f: FrameContext, _d: bytes) -> None:
            # Child's [50, 60] range must be gone after REVERT.
            f.sstore(55, 777)

        def account(f: FrameContext, _d: bytes) -> None:
            f.sprotect(10, 20)
            r = f.delegatecall(MOD_1)
            self.assertFalse(r.success)
            self.assertTrue(r.reverted)
            self.assertEqual(r.output, b"boom")
            self.assertEqual(f.tload(99), 0)
            self.assertTrue(f.delegatecall(MOD_2).success)
            # Parent's [10, 20] must still hold.
            r_blocked = f.delegatecall(MOD_2 + 1)
            self.assertEqual(r_blocked.halt_reason, HALT_PROTECTED_SLOT)

        evm.deploy(MOD_1, reverting_child)
        evm.deploy(MOD_2, sibling)
        evm.deploy(MOD_2 + 1, lambda f, _d: f.sstore(15, 1))
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 99), 0)
        self.assertEqual(evm.storage_of(ACC_A, 55), 777)
        self.assertEqual(evm.storage_of(ACC_A, 15), 0)

    def test_16_noop_same_value_write_halts_and_slot_stays_cold(self) -> None:
        evm = SprotectEvm()
        cold_slot = 0x42
        evm.deploy(MOD_1, lambda f, _d: f.sstore(cold_slot, 0xABCD))

        def account(f: FrameContext, _d: bytes) -> None:
            f.sprotect(cold_slot, cold_slot)
            # SPROTECT must not warm the slot.
            self.assertNotIn((ACC_A, cold_slot), evm.warm_slots)
            r = f.delegatecall(MOD_1)
            self.assertEqual(r.halt_reason, HALT_PROTECTED_SLOT)
            # Halted SSTORE must not warm the slot either.
            self.assertNotIn((ACC_A, cold_slot), evm.warm_slots)

        evm.deploy(ACC_A, account, storage={cold_slot: 0xABCD})
        self.assertTrue(evm.run_tx(ACC_A).success)

    def test_17_tstore_not_restricted_by_sprotect_but_rolls_back_on_sstore_halt(self) -> None:
        evm = SprotectEvm()

        def mod_ok(f: FrameContext, _d: bytes) -> None:
            f.tstore(10, 55)
            val = f.tload(10)
            f.sstore(99, val)

        def mod_halt(f: FrameContext, _d: bytes) -> None:
            f.tstore(20, 88)
            f.sstore(10, 1)  # halts -> rolls back tstore(20, 88)

        def account(f: FrameContext, _d: bytes) -> None:
            f.sprotect(10, 20)
            self.assertTrue(f.delegatecall(MOD_1).success)
            self.assertEqual(f.tload(10), 55)
            r = f.delegatecall(MOD_2)
            self.assertEqual(r.halt_reason, HALT_PROTECTED_SLOT)
            self.assertEqual(f.tload(20), 0)

        evm.deploy(MOD_1, mod_ok)
        evm.deploy(MOD_2, mod_halt)
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 99), 55)

    def test_18_staticcall_permits_sprotect_and_enforces_rules(self) -> None:
        evm = SprotectEvm()

        def static_target(f: FrameContext, data: bytes) -> None:
            if data == b"ok":
                f.sprotect(0, MAX_SLOT)
            elif data == b"bad_range":
                f.sprotect(5, 4)
            elif data == b"write":
                f.sprotect(0, 10)
                f.sstore(20, 1)

        def account(f: FrameContext, data: bytes) -> None:
            if data:
                static_target(f, data)
                return
            self.assertTrue(f.staticcall(ACC_A, b"ok").success)
            self.assertEqual(f.staticcall(ACC_A, b"bad_range").halt_reason, HALT_BAD_RANGE)
            self.assertEqual(f.staticcall(ACC_A, b"write").halt_reason, HALT_STATIC_WRITE)
            # Static frame's range expired on exit -> child write succeeds.
            self.assertTrue(f.delegatecall(MOD_1).success)

        evm.deploy(MOD_1, lambda f, _d: f.sstore(5, 1))
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 5), 1)

    def test_19_range_cap_enforced_per_account_including_duplicates_and_freed_on_exit(self) -> None:
        evm = SprotectEvm()

        def fill_3(f: FrameContext, _d: bytes) -> None:
            for _ in range(3):
                # Identical overlapping declarations still consume quota.
                f.sprotect(1, 1)

        def fill_4(f: FrameContext, _d: bytes) -> None:
            for _ in range(4):
                f.sprotect(1, 1)

        def acc_b(f: FrameContext, _d: bytes) -> None:
            for i in range(MAX_LIVE_RANGES):
                f.sprotect(i, i)
            f.sstore(1, 1)

        def account(f: FrameContext, _d: bytes) -> None:
            for i in range(5):
                f.sprotect(i, i)
            self.assertTrue(f.delegatecall(MOD_1).success)  # 5 + 3 = 8 OK
            r_over = f.delegatecall(MOD_2)  # 5 + 4 = 9 -> HALT_RANGE_CAP
            self.assertEqual(r_over.halt_reason, HALT_RANGE_CAP)
            # Account B has an independent 8-range quota.
            self.assertTrue(f.call(ACC_B).success)
            # Parent can still use the remaining 3 after child exit.
            for i in range(3):
                f.sprotect(100 + i, 100 + i)

        evm.deploy(MOD_1, fill_3)
        evm.deploy(MOD_2, fill_4)
        evm.deploy(ACC_B, acc_b)
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_B, 1), 1)

    def test_20_selfdestruct_blocked_for_descendant_and_allowed_for_declarer(self) -> None:
        evm = SprotectEvm()
        evm.deploy(MOD_1, lambda f, _d: f.selfdestruct(BENEFICIARY))

        def account(f: FrameContext, _d: bytes) -> None:
            f.sprotect(1, 1)
            r = f.delegatecall(MOD_1)
            self.assertEqual(r.halt_reason, HALT_PROTECTED_ACCOUNT)
            self.assertNotIn(BENEFICIARY, evm.warm_accounts)

        evm.deploy(ACC_A, account, balance=100)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.accounts[ACC_A].balance, 100)

        # Declaring frame itself is not bound by its own range.
        evm2 = SprotectEvm()

        def self_destroy(f: FrameContext, _d: bytes) -> None:
            f.sprotect(1, 1)
            f.selfdestruct(BENEFICIARY)
            self.fail("SELFDESTRUCT must end the current frame")

        evm2.deploy(ACC_A, self_destroy, storage={1: 19}, balance=100)
        self.assertTrue(evm2.run_tx(ACC_A).success)
        self.assertIs(evm2.accounts[ACC_A].code, self_destroy)
        self.assertEqual(evm2.storage_of(ACC_A, 1), 19)
        self.assertEqual(evm2.accounts[ACC_A].balance, 0)
        self.assertEqual(evm2.accounts[BENEFICIARY].balance, 100)

    def test_selfdestruct_to_self_preserves_balance_and_unwinds_ranges(self) -> None:
        evm = SprotectEvm()

        def terminate(f: FrameContext, _d: bytes) -> None:
            f.sprotect(1, 1)
            f.selfdestruct(f.address)

        evm.deploy(ACC_A, terminate, balance=100)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.accounts[ACC_A].balance, 100)
        self.assertEqual(evm.live_ranges, {})

    def test_21_eip7702_shared_delegate_isolation(self) -> None:
        evm = SprotectEvm()
        slot = 0x10

        def shared_wallet(f: FrameContext, data: bytes) -> None:
            if data == b"run_eoa1":
                f.sprotect(slot, slot)
                # EOA_1 calls EOA_2 (which shares the same EIP-7702 delegate).
                # EOA_2 must be free to write its own slot 0x10.
                self.assertTrue(f.call(EOA_2, b"write").success)
                # Delegated child of EOA_1 cannot write EOA_1's slot 0x10.
                self.assertEqual(
                    f.delegatecall(MOD_1).halt_reason, HALT_PROTECTED_SLOT
                )
            elif data == b"write":
                f.sstore(slot, 0x222)

        evm.deploy(MOD_1, lambda f, _d: f.sstore(slot, 0xBAD))
        evm.deploy(DELEGATE_IMPL, shared_wallet)
        evm.deploy(EOA_1, storage={slot: 0x111}, delegate_to=DELEGATE_IMPL)
        evm.deploy(EOA_2, storage={slot: 0x0}, delegate_to=DELEGATE_IMPL)

        self.assertTrue(evm.run_tx(EOA_1, b"run_eoa1").success)
        self.assertEqual(evm.storage_of(EOA_1, slot), 0x111)
        self.assertEqual(evm.storage_of(EOA_2, slot), 0x222)

    def test_22_eip8141_transaction_frames_reset_live_ranges(self) -> None:
        evm = SprotectEvm()
        owner_slot = 0x10

        def mod(f: FrameContext, _d: bytes) -> None:
            f.sstore(owner_slot, 0x777)

        def account(f: FrameContext, data: bytes) -> None:
            if data == b"VERIFY_FRAME":
                f.sprotect(owner_slot, owner_slot)
                r = f.delegatecall(MOD_1)
                self.assertEqual(r.halt_reason, HALT_STATIC_WRITE)
            elif data == b"SENDER_FRAME_PROTECTED":
                f.sprotect(owner_slot, owner_slot)
                self.assertEqual(f.delegatecall(MOD_1).halt_reason, HALT_PROTECTED_SLOT)
            elif data == b"SENDER_FRAME_UNPROTECTED":
                # The earlier transaction frames' declarations have expired.
                self.assertTrue(f.delegatecall(MOD_1).success)

        evm.deploy(MOD_1, mod)
        evm.deploy(ACC_A, account, storage={owner_slot: 0xC0DE})

        outcomes = evm.run_eip8141_tx(
            [
                (ACC_A, b"VERIFY_FRAME"),
                (ACC_A, b"SENDER_FRAME_PROTECTED"),
                (ACC_A, b"SENDER_FRAME_UNPROTECTED"),
            ],
            verify_frames={0},
        )
        self.assertEqual([o.success for o in outcomes], [True, True, True])
        self.assertEqual(evm.storage_of(ACC_A, owner_slot), 0x777)

    def test_23_sprotect_out_of_gas_halts_without_adding_range(self) -> None:
        evm = SprotectEvm(sprotect_gas=100)
        evm.deploy(ACC_A, lambda f, _d: f.sprotect(0, 10))
        out = evm.run_tx(ACC_A, gas=99)
        self.assertFalse(out.success)
        self.assertEqual(out.halt_reason, HALT_OUT_OF_GAS)
        self.assertEqual(evm.live_ranges, {})

    def test_watermark_is_fixed_at_entry_and_exit_truncates_to_it(self) -> None:
        evm = SprotectEvm()
        seen: list[tuple[bytes, int]] = []

        def stack() -> list[tuple[int, int]]:
            return [(e.first, e.last) for e in evm.live_ranges.get(ACC_A, [])]

        def module(f: FrameContext, data: bytes) -> None:
            seen.append((data, f.watermark))
            f.sprotect(30, 40)
            # A frame's own declaration does not move its watermark.
            self.assertEqual(f.watermark, 2)
            if data == b"revert":
                f.revert()
            elif data == b"halt":
                f.sstore(1, 1)

        def leaf_reader(f: FrameContext, data: bytes) -> None:
            seen.append((data, f.watermark))

        def acc_b(f: FrameContext, _d: bytes) -> None:
            seen.append((b"b", f.watermark))
            f.delegatecall(MOD_2, b"b-child")
            f.call(ACC_A, b"reenter")

        def account(f: FrameContext, data: bytes) -> None:
            seen.append((data, f.watermark))
            if data == b"reenter":
                return
            f.sprotect(1, 1)
            f.sprotect(2, 2)
            before = stack()
            for mode in (b"return", b"revert", b"halt"):
                f.delegatecall(MOD_1, mode)
                self.assertEqual(stack(), before)
            f.delegatecall(MOD_2, b"reader")
            f.call(ACC_B)
            self.assertEqual(stack(), before)
            self.assertEqual(f.watermark, 0)

        evm.deploy(MOD_1, module)
        evm.deploy(MOD_2, leaf_reader)
        evm.deploy(ACC_B, acc_b)
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A, b"root").success)
        self.assertEqual(
            seen,
            [
                (b"root", 0),
                (b"return", 2),
                (b"revert", 2),
                (b"halt", 2),
                (b"reader", 2),
                (b"b", 0),
                (b"b-child", 0),
                (b"reenter", 2),
            ],
        )
        self.assertEqual(evm.live_ranges, {})

    def test_zero_range_cap_leaves_no_account_entry(self) -> None:
        evm = SprotectEvm(max_live_ranges=0)
        evm.deploy(ACC_A, lambda f, _d: f.sprotect(0, 0))
        self.assertEqual(evm.run_tx(ACC_A).halt_reason, HALT_RANGE_CAP)
        self.assertEqual(evm.live_ranges, {})

    def test_sstore_stipend_boundary(self) -> None:
        evm = SprotectEvm()
        evm.deploy(ACC_A, lambda f, _d: f.sstore(1, 2))
        self.assertEqual(evm.run_tx(ACC_A, gas=2300).halt_reason, HALT_OUT_OF_GAS)
        self.assertEqual(evm.warm_slots, set())
        self.assertEqual(evm.storage_of(ACC_A, 1), 0)
        self.assertTrue(evm.run_tx(ACC_A, gas=2301).success)
        self.assertEqual(evm.storage_of(ACC_A, 1), 2)

        metered = SprotectEvm(meter_gas=True)
        cold_clear_cost = spec.SSTORE_RESET + spec.SLOAD_COLD

        def child(f: FrameContext, _d: bytes) -> None:
            self.assertGreater(f.watermark, 0)
            try:
                f.sstore(2, 0)
            except spec.ExceptionalHalt:
                # Check before frame rollback can restore the warm set.
                self.assertNotIn((ACC_A, 2), metered.warm_slots)
                self.assertEqual(metered.refund, spec.SSTORE_CLEAR_REFUND)
                raise

        def parent(f: FrameContext, _d: bytes) -> None:
            f.sprotect(0, 0)
            self.assertEqual(f.watermark, 0)
            gas_before = f.gas
            f.sstore(1, 0)
            self.assertEqual(gas_before - f.gas, cold_clear_cost)
            self.assertEqual(metered.refund, spec.SSTORE_CLEAR_REFUND)

            out = f.delegatecall(MOD_1, gas_cap=cold_clear_cost)
            self.assertEqual(out.halt_reason, HALT_OUT_OF_GAS)
            gas_cap = cold_clear_cost + spec.SSTORE_BOUND_SURCHARGE + 1
            out = f.delegatecall(MOD_1, gas_cap=gas_cap)
            self.assertTrue(out.success)
            self.assertEqual(out.gas_left, 1)
            self.assertEqual(out.refund_delta, spec.SSTORE_CLEAR_REFUND)
            self.assertIn((ACC_A, 2), metered.warm_slots)

        metered.deploy(ACC_A, parent, storage={1: 2, 2: 2})
        metered.deploy(MOD_1, child)
        self.assertTrue(metered.run_tx(ACC_A, gas=20_000).success)

    def test_eip8141_resets_transaction_state_and_frame_transient_storage(self) -> None:
        evm = SprotectEvm()

        def account(f: FrameContext, data: bytes) -> None:
            if data == b"seed":
                f.tstore(91, 1)
                f.sload(91)
                f.sprotect(0, 0)
                self.assertEqual(f.call(MOD_1).halt_reason, HALT_BAD_RANGE)
            elif data == b"first":
                self.assertEqual(f.tload(91), 0)
                self.assertNotIn((ACC_A, 91), evm.warm_slots)
                self.assertEqual(evm.halts, [])
                self.assertEqual(evm.sprotect_gas_charged, 0)
                f.tstore(92, 1)
                f.sload(92)
            else:
                self.assertEqual(f.tload(92), 0)
                self.assertIn((ACC_A, 92), evm.warm_slots)

        evm.deploy(ACC_A, account)
        evm.deploy(MOD_1, lambda f, _d: f.sprotect(1, 0))
        self.assertTrue(evm.run_tx(ACC_A, b"seed").success)
        outcomes = evm.run_eip8141_tx([(ACC_A, b"first"), (ACC_A, b"second")])
        self.assertEqual([o.success for o in outcomes], [True, True])

    def test_full_range_and_overlapping_endpoints_consume_raw_quota(self) -> None:
        evm = SprotectEvm(max_live_ranges=4)

        def child(f: FrameContext, data: bytes) -> None:
            if data == b"cap":
                f.sprotect(0, 0)
            else:
                f.sstore(int.from_bytes(data, "big"), 1)

        def account(f: FrameContext, _d: bytes) -> None:
            f.sprotect(0, MAX_SLOT)
            f.sprotect(0, 0)
            f.sprotect(MAX_SLOT, MAX_SLOT)
            f.sprotect(0, MAX_SLOT)
            # Declaring frame can still write endpoints; child hits cap and blocked slots.
            f.sstore(0, 11)
            f.sstore(MAX_SLOT, 22)
            self.assertEqual(f.delegatecall(MOD_1, b"cap").halt_reason, HALT_RANGE_CAP)
            for slot in (0, 1, MAX_SLOT - 1, MAX_SLOT):
                self.assertEqual(
                    f.delegatecall(MOD_1, slot.to_bytes(32, "big")).halt_reason,
                    HALT_PROTECTED_SLOT,
                )

        evm.deploy(MOD_1, child)
        evm.deploy(ACC_A, account)
        self.assertTrue(evm.run_tx(ACC_A).success)
        self.assertEqual(evm.storage_of(ACC_A, 0), 11)
        self.assertEqual(evm.storage_of(ACC_A, MAX_SLOT), 22)
        self.assertEqual(evm.live_ranges, {})


if __name__ == "__main__":
    unittest.main()
