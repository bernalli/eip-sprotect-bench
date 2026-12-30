# SPDX-License-Identifier: CC0-1.0
"""Exercise the portable EEST package and its emitted bytecode without EEST."""

import json
import os
import re
import runpy
import sys
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import export_eest_suite as export

HERE = Path(__file__).resolve().parent
with patch.object(sys, "path", [str(HERE / "tests/osaka"), str(HERE.parent), *sys.path]):
    from eip8592_sprotect import addresses, builder, spec

    import check_eest_vectors as reference

VECTORS = export.decode_vectors(export.SOURCE.read_bytes())
BY_ID = {vector["id"]: vector for vector in VECTORS}
FIXTURES = json.loads((export.OUTPUT / export.JSON_NAME).read_bytes())["fixtures"]
OPCODE = 0xB0


def validate_suite(vectors):
    """Compare every field, including types and order, with both pinned sources."""
    ids = [row["id"] for row in vectors]
    if len(set(ids)) != 52 or ids != list(FIXTURES):
        raise ValueError("canonical vector IDs differ")
    if not reference.same(vectors, VECTORS):
        raise ValueError("canonical vector contents differ")
    for vector in vectors:
        if not reference.same(export.describe(vector), FIXTURES[vector["id"]]):
            raise ValueError("generated fixture differs")


def required_slots(vector):
    """Enumerate writes and completion slots independently, including unreachable tails."""
    expected = {}

    def visit(account, program):
        for op, *args in program:
            if op == "SSTORE":
                expected[account, int(args[0], 16)] = 0
            elif op in reference.CALLS or op in reference.CREATES:
                owner = account if op in ("CALLCODE", "DELEGATECALL") else args[0]
                visit(owner, args[1])

    roots = [row[2] for row in vector["post"]["exits"] if row[0] == 0]
    for index, frame in enumerate(vector["transaction"]["frames"]):
        visit(frame["to"], frame["code"])
        # SELFDESTRUCT ends the root successfully before its completion write.
        completed = roots[index] == "RETURN" and all(
            row[0] != "SELFDESTRUCT" for row in frame["code"]
        )
        expected[frame["to"], builder.MARKER + index] = int(completed)
    for account, slot, value in vector["post"]["storage"]:
        expected[account, int(slot, 16)] = int(value, 16)
    return expected


def required_accounts(vector):
    """Derive creation and balance outcomes without the compiler. None means absent."""
    post = vector["post"]
    expected = {}
    for site in FIXTURES[vector["id"]]["assertions"]["creation_sites"]:
        created = any(row[1:] == [site["target"], "RETURN"] for row in post["exits"])
        expected[site["target"]] = {"nonce": 1} if created else None
    frames = vector["transaction"]["frames"]
    pending = [row for frame in frames for row in frame["code"]]
    while pending:
        op, *args = pending.pop()
        if op in reference.CALLS or op in reference.CREATES:
            pending.extend(args[1])
        elif op == "SELFDESTRUCT":
            paid = args[0] in post["warmAccounts"]
            expected[frames[0]["to"]] = {"balance": int(not paid)}
            if paid:
                expected[args[0]] = {"balance": 1}
    return expected


def validate_post(vector, inputs):
    for (account, slot), value in required_slots(vector).items():
        slots = inputs.post.get(inputs.addresses[account], {}).get("storage", {})
        if slot not in slots or type(slots[slot]) is not int or slots[slot] != value:
            raise ValueError(f"{inputs.id}: missing or incorrect storage {account}/{slot}")
    for account, fields in required_accounts(vector).items():
        address = inputs.addresses[account]
        actual = inputs.post.get(address)
        if (
            actual is None
            or (address in inputs.absent) != (fields is None)
            or any(actual.get(name) != value for name, value in (fields or {}).items())
        ):
            raise ValueError(f"{inputs.id}: missing or incorrect account {account}")


class Alloc(dict):
    """Minimal mutable pre-allocation with a deterministic signing address."""

    def fund_eoa(self, *, amount):
        sender = bytes.fromhex("11" * 20)
        self[sender] = Account(balance=amount)
        return sender


class Account:
    NONEXISTENT = None

    def __init__(self, *, code=b"", nonce=None, balance=None, storage=None):
        self.code = code
        self.nonce = nonce
        self.balance = balance
        self.storage = storage or {}


TOOLS = SimpleNamespace(
    Address=bytes,
    Account=Account,
    Frame=SimpleNamespace,
    EOA=lambda address: address,
    Environment=SimpleNamespace,
    Transaction=SimpleNamespace,
)


class BytecodeReplay(reference.Replay):
    """Execute the emitted instruction subset on the reference frame journal."""

    def __init__(self, opcode):
        super().__init__(meter_gas=True)
        self.opcode = opcode
        self.nonces = {}
        self.creations = []
        self.call_targets = set()
        self.approved = False
        self.probes = set()

    def program(self, code):
        # Check instruction boundaries even for code after a halt.
        pc = 0
        valid = {
            0x00,
            0x01,
            0x03,
            0x14,
            0x35,
            0x50,
            0x52,
            0x54,
            0x55,
            0x57,
            0x58,
            0x5A,
            0x5B,
            0x5C,
            0x5D,
            0x90,
            0xAA,
            0xF0,
            0xF1,
            0xF2,
            0xF3,
            0xF4,
            0xF5,
            0xFA,
            0xFD,
            0xFE,
            0xFF,
            self.opcode,
        }
        while pc < len(code):
            op = code[pc]
            if 0x60 <= op <= 0x7F:
                pc += op - 0x5F
            elif op not in valid:
                raise ValueError(f"unknown byte {op:#x}")
            pc += 1
        if not code or pc != len(code):
            raise ValueError("empty code or truncated PUSH")
        return lambda frame, data: self.run_code(frame, data, code)

    def run_code(self, frame, data, code):
        stack = []
        pop = stack.pop
        memory = bytearray()
        pc = 0
        for _ in range(4096):
            op = code[pc]
            pc += 1
            if 0x60 <= op <= 0x7F:
                size = op - 0x5F
                frame._charge(3)
                stack.append(int.from_bytes(code[pc : pc + size], "big"))
                pc += size
            elif op == self.opcode:
                frame.sprotect_from_stack(stack)
            elif op == 0x00:
                return
            elif op in (0x01, 0x03, 0x14):
                frame._charge(3)
                a, b = pop(), pop()
                result = {1: a + b, 3: a - b, 0x14: int(a == b)}[op]
                stack.append(result % 2**256)
            elif op == 0x35:
                offset = pop()
                frame._charge(3)
                stack.append(int.from_bytes(data[offset : offset + 32].ljust(32, b"\0"), "big"))
            elif op == 0x50:
                frame._charge(2)
                pop()
            elif op == 0x52:
                offset, value = pop(), pop()
                frame._charge(3 + 3 * max(0, (offset + 32 - len(memory)) // 32))
                memory[offset : offset + 32] = value.to_bytes(32, "big")
            elif op == 0x54:
                gas = frame.gas
                stack.append(frame.sload(pop()))
                self.loads.append(gas - frame.gas)
                self.accesses += 1
            elif op == 0x55:
                slot, value = pop(), pop()
                frame.sstore(slot, value)
                if slot in (builder.MARKER, builder.MARKER + 1):
                    self.probes.add((frame.address, slot))
                else:
                    self.accesses += 1
            elif op == 0x57:
                destination, condition = pop(), pop()
                frame._charge(10)
                if condition:
                    if code[destination] != 0x5B:
                        raise ValueError("invalid jump")
                    pc = destination
            elif op == 0x58:
                frame._charge(2)
                stack.append(pc - 1)
            elif op == 0x5A:
                frame._charge(2)
                stack.append(frame.gas)
            elif op == 0x5B:
                frame._charge(1)
            elif op == 0x5C:
                frame._charge(100)
                stack.append(frame.tload(pop()))
            elif op == 0x5D:
                frame._charge(100)
                frame.tstore(pop(), pop())
            elif op == 0x90:
                frame._charge(3)
                stack[-1], stack[-2] = stack[-2], stack[-1]
            elif op == 0xAA:
                if not frame.static or frame.depth or (pop(), pop(), pop()) != (0, 0, 3):
                    raise ValueError("invalid VERIFY approval")
                self.approved = True
                return
            elif op in reference.CALLS.values():
                gas, target = pop(), pop().to_bytes(20, "big")
                if op in (0xF1, 0xF2) and pop():
                    raise ValueError("unexpected call value")
                offset, size, out, length = pop(), pop(), pop(), pop()
                if out or length or offset + size > len(memory):
                    raise ValueError("invalid calldata slice")
                frame._charge(100 if target in self.call_targets else 2600)
                self.call_targets.add(target)
                name = next(k for k, v in reference.CALLS.items() if v == op)
                outcome = getattr(frame, name.lower())(
                    target,
                    bytes(memory[offset : offset + size]),
                    gas_cap=gas,
                )
                stack.append(int(outcome.success))
            elif op in (0xF0, 0xF5):
                value, offset, size = pop(), pop(), pop()
                init = bytes(memory[offset : offset + size])
                if value or len(init) != size:
                    raise ValueError("invalid initcode slice")
                sender = frame.address
                nonce = self.nonces[sender]
                self.nonces[sender] += 1
                frame._charge(32_000 + ((size + 31) // 32) * (8 if op == 0xF5 else 2))
                if op == 0xF0:
                    # All canonical CREATE sites use nonce one.
                    if nonce != 1:
                        raise ValueError("wrong creator nonce")
                    digest = addresses.keccak256(b"\xd6\x94" + sender + b"\x01")
                else:
                    salt = pop().to_bytes(32, "big")
                    digest = addresses.keccak256(
                        b"\xff" + sender + salt + addresses.keccak256(init)
                    )
                target = digest[-20:]
                self.creations.append((op, sender, target))
                result = frame.create(target, self.program(init))
                if result.success:
                    self.nonces[target] = 1
                stack.append(int.from_bytes(target, "big") if result.success else 0)
            elif op in (0xF3, 0xFD):
                if (pop(), pop()) != (0, 0):
                    raise ValueError("unexpected output")
                if op == 0xFD:
                    frame.revert()
                return
            elif op == 0xFF:
                frame.selfdestruct(pop().to_bytes(20, "big"))
            else:
                raise ValueError(f"failed bytecode probe at {pc - 1} (depth {frame.depth})")
        raise ValueError("instruction limit exceeded")


class StateTestFiller:
    """Strict keyword-only harness for the exact objects passed to the filler."""

    def __init__(self, case, vector, inputs, opcode):
        self.case = case
        self.vector = vector
        self.inputs = inputs
        self.vm = BytecodeReplay(opcode)

    def __call__(self, *, env, pre, tx, post):
        case, vm = self.case, self.vm
        vector = self.vector
        expected = vector["post"]
        addr = self.inputs.addresses.copy()
        addr[0] = tx.sender
        case.assertEqual(len(set(addr.values())), len(addr))
        case.assertEqual(
            vars(env),
            {
                "number": 1,
                "timestamp": 1,
                "gas_limit": 30_000_000,
                "base_fee_per_gas": 7,
                "fee_recipient": bytes(20),
            },
        )
        case.assertIsInstance(pre, Alloc)
        case.assertGreater(pre[tx.sender].balance, 10**15)
        delegates = dict(vector["pre"]["delegations"])
        logical = vector["transaction"]["frames"]
        deployed, _ = reference.program_accounts(logical, delegates, [])
        case.assertEqual(set(pre), {tx.sender} | {addr[a] for a in deployed})
        case.assertEqual(
            {(a, k): v for a, record in pre.items() for k, v in record.storage.items()},
            {(addr[a], int(k, 16)): int(v, 16) for a, k, v in vector["pre"]["storage"]},
        )
        case.assertEqual(set(post), set(self.inputs.post))
        for (owner, slot), value in required_slots(vector).items():
            account = post[addr[owner]]
            if account is None:
                case.assertEqual(value, 0)
            else:
                case.assertEqual(account.storage[slot], value)
        for owner, fields in required_accounts(vector).items():
            account = post[addr[owner]]
            if fields is None:
                case.assertIsNone(account)
            else:
                case.assertEqual({name: getattr(account, name) for name in fields}, fields)
        for account, target in delegates.items():
            case.assertEqual(pre[addr[account]].code, b"\xef\x01\x00" + addr[target])
        for address, account in pre.items():
            case.assertEqual(len(address), 20)
            vm.nonces[address] = account.nonce or 0
            delegate = None
            if account.code.startswith(b"\xef\x01\x00"):
                delegate = account.code[3:]
                case.assertIn(delegate, pre)
                program = None
            elif address == tx.sender and not hasattr(tx, "frames"):
                program = None
            else:
                program = vm.program(account.code)
            vm.deploy(address, program, account.storage, account.balance, delegate)

        if len(logical) == 1:
            case.assertEqual(tx.to, addr[logical[0]["to"]])
            case.assertEqual((tx.nonce, tx.value), (0, 0))
            case.assertGreaterEqual(tx.gas_price, env.base_fee_per_gas)
            case.assertLessEqual(tx.gas_limit, min(env.gas_limit, 2**24))
            intrinsic = 21_000 + sum(16 if x else 4 for x in tx.data)
            vm.run_tx(tx.to, tx.data, caller=tx.sender, gas=tx.gas_limit - intrinsic)
        else:
            case.assertEqual((tx.ty, tx.nonce, tx.prove_sender), (6, 1, False))
            case.assertEqual(pre[tx.sender].nonce, tx.nonce)
            case.assertLessEqual(tx.max_fee, pre[tx.sender].balance)
            gas_budget = sum(f.gas_limit + f.state_gas_limit for f in tx.frames)
            case.assertGreater(
                tx.max_fee, gas_budget * (env.base_fee_per_gas + tx.max_priority_fee_per_gas)
            )
            case.assertEqual((tx.nonce_keys, tx.blob_versioned_hashes), ([], []))
            case.assertEqual([f.mode for f in tx.frames], [1, 2, 2])
            case.assertEqual([f.flags for f in tx.frames], [3, 0, 0])
            case.assertEqual(tx.frames[0].target, tx.sender)
            case.assertEqual([f.target for f in tx.frames[1:]], [addr[f["to"]] for f in logical])
            case.assertNotEqual(tx.frames[1].data, tx.frames[2].data)
            for f in tx.frames:
                case.assertEqual(
                    (f.value, f.gas_limit, f.state_gas_limit), (0, 2_000_000, 1_000_000)
                )
            case.assertLess(sum(f.gas_limit for f in tx.frames), env.gas_limit)
            vm.run_eip8141_tx(
                [(f.target, f.data) for f in tx.frames],
                caller=tx.sender,
                gas=tx.frames[0].gas_limit,
                verify_frames={0},
            )
            case.assertTrue(vm.approved)
            case.assertEqual(vm.exits.pop(0), [0, tx.sender, "RETURN"])

        case.assertEqual(vm.exits, [[d, addr[a], *row] for d, a, *row in expected["exits"]])
        case.assertEqual(vm.loads, expected["sloadGas"])
        case.assertEqual(vm.accesses, expected["persistentAccesses"])
        case.assertEqual(vm.sprotect_gas_charged, expected["sprotectGas"])
        case.assertEqual(
            vm.warm_slots - vm.probes, {(addr[a], int(k, 16)) for a, k in expected["warmSlots"]}
        )
        case.assertEqual(vm.warm_accounts, {addr[a] for a in expected["warmAccounts"]})
        case.assertEqual(
            vm.transient, {(addr[a], int(k, 16)): int(v, 16) for a, k, v in expected["transient"]}
        )
        if "refund" in expected:
            case.assertEqual(vm.refund, expected["refund"])
            case.assertEqual([g[2] for g in vm.frame_gas], [g[2] for g in expected["frameGas"]])
            case.assertEqual(
                [g[0] for g in vm.frame_gas[:-1]], [g[0] for g in expected["frameGas"][:-1]]
            )
        sites = FIXTURES[vector["id"]]["assertions"]["creation_sites"]
        case.assertEqual(
            vm.creations,
            [
                (reference.CREATES[s["opcode"]], addr[s["creator"]], addr[s["target"]])
                for s in sites
            ],
        )
        for address, assertion in post.items():
            if assertion is None:
                case.assertNotIn(address, vm.accounts)
                continue
            case.assertIn(address, vm.accounts)
            if assertion.nonce is not None:
                case.assertEqual(vm.nonces[address], assertion.nonce)
            if assertion.balance is not None:
                case.assertEqual(vm.accounts[address].balance, assertion.balance)
            for slot, value in assertion.storage.items():
                case.assertEqual(vm.storage_of(address, slot), value, (address.hex(), slot))
        case.assertEqual(
            {
                (a, k): v
                for a, account in vm.accounts.items()
                for k, v in account.storage.items()
                if v and (a, k) not in vm.probes
            },
            {(addr[a], int(k, 16)): int(v, 16) for a, k, v in expected["storage"]},
        )


class OsakaSuite(unittest.TestCase):
    def test_upstream_entry_point(self):
        collected = {}

        def parametrize(name, rows, *, ids):
            self.assertEqual(name, "vector")
            for row in rows:
                self.assertNotIn(ids(row), collected)
                collected[ids(row)] = row
            return lambda fn: fn

        pytest = SimpleNamespace(
            fixture=lambda fn: fn,
            skip=Mock(side_effect=unittest.SkipTest),
            mark=SimpleNamespace(
                parametrize=parametrize,
                valid_from=Mock(),
                pre_alloc_mutable=True,
            ),
        )
        tools = SimpleNamespace(**vars(TOOLS), StateTestFiller=StateTestFiller)
        with patch.dict(sys.modules, pytest=pytest, execution_testing=tools):
            hooks = runpy.run_module("eip8592_sprotect.conftest")
            module = runpy.run_module("eip8592_sprotect.test_eip8592_sprotect")
        self.assertEqual(list(collected), list(FIXTURES))
        with patch.object(spec, "SPROTECT_OPCODE", "TBD"), self.assertRaises(unittest.SkipTest):
            hooks["sprotect_opcode"]()
        with patch.multiple(spec, SPROTECT_OPCODE="0xb0", UPSTREAM_FORK="Osaka"):
            opcode = hooks["sprotect_opcode"]()
        self.assertEqual(opcode, OPCODE)
        fork = SimpleNamespace(tx_types=lambda: [0, 1, 2, 3, 4])
        with self.assertRaises(unittest.SkipTest):
            hooks["sprotect_inputs"](collected["frame_rollback"], Alloc(), fork, opcode)
        fork.tx_types = lambda: [0, 1, 2, 3, 4, 6]
        for name, vector in collected.items():
            with self.subTest(id=name):
                inputs = builder.build_state_test_inputs(vector, opcode=opcode)
                filler = Mock(wraps=StateTestFiller(self, vector, inputs, opcode))
                args = hooks["sprotect_inputs"](vector, Alloc(), fork, opcode)
                module["test_sprotect"](filler, args)
                filler.assert_called_once()

    def test_exact_parity(self):
        portable = Path(builder.__file__).with_name("vectors.json")
        self.assertEqual(portable.read_bytes(), export.SOURCE.read_bytes())
        validate_suite(builder.load_vectors())
        self.assertEqual({v["case"] for v in VECTORS}, set(range(1, 23)))
        self.assertEqual(sum(len(v["transaction"]["frames"]) == 2 for v in VECTORS), 2)

    def test_deterministic_inputs_and_explicit_slots(self):
        for vector in builder.load_vectors():
            with self.subTest(id=vector["id"]):
                inputs = builder.build_state_test_inputs(vector, opcode=OPCODE)
                self.assertEqual(inputs.id, vector["id"])
                self.assertEqual(inputs, builder.build_state_test_inputs(vector, opcode=OPCODE))
                validate_post(vector, inputs)

    def test_keccak_and_creation_known_answers(self):
        self.assertEqual(
            addresses.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            addresses.create_address(bytes(20), 0).hex(), "bd770416a3345f91e4b34576cb804a576fa48eb1"
        )
        self.assertEqual(
            addresses.create2_address(bytes(20), 0, b"\0").hex(),
            "4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38",
        )

    def test_alternate_byte_and_invalid_assignments(self):
        for bad in (-1, 0x55, 0x60, 0xAA, 0xFF, 256, "bogus"):
            with self.assertRaises(ValueError):
                spec.opcode_byte(bad)
        vector = next(v for v in VECTORS if v["id"] == "create_reentry")
        inputs = builder.build_state_test_inputs(vector, opcode=0xB7)
        env, pre, tx, post = builder.eest_inputs(inputs, Alloc(), TOOLS)
        StateTestFiller(self, vector, inputs, 0xB7)(env=env, pre=pre, tx=tx, post=post)

    def test_mutated_id(self):
        changed = deepcopy(VECTORS)
        changed[0]["id"] += "_changed"
        with self.assertRaisesRegex(ValueError, "IDs"):
            validate_suite(changed)

    def test_dropped_vector(self):
        with self.assertRaisesRegex(ValueError, "IDs"):
            validate_suite(VECTORS[:-1])

    def test_tampered_protected_storage(self):
        vector = VECTORS[0]
        inputs = builder.build_state_test_inputs(vector)
        storage = inputs.post[inputs.addresses[1]]["storage"]
        for mutation in (1, None):
            if mutation is None:
                del storage[10]
            else:
                storage[10] = mutation
            with self.assertRaisesRegex(ValueError, "incorrect storage"):
                validate_post(vector, inputs)
        changed = deepcopy(VECTORS)
        changed[0]["post"]["storage"] = [[1, "0xa", "0x1"]]
        with self.assertRaisesRegex(ValueError, "contents"):
            validate_suite(changed)

    def test_tampered_completion_slot(self):
        for name in ("inclusive_10", "inverted", "frame_rollback"):
            vector = BY_ID[name]
            for index in range(len(vector["transaction"]["frames"])):
                with self.subTest(id=name, frame=index):
                    inputs = builder.build_state_test_inputs(vector, opcode=OPCODE)
                    del inputs.post[inputs.addresses[1]]["storage"][builder.MARKER + index]
                    with self.assertRaisesRegex(ValueError, "incorrect storage"):
                        validate_post(vector, inputs)

    def test_tampered_account_outcomes(self):
        for name, account, field in (
            ("create_reentry", 5, "nonce"),
            ("selfdestruct_guard", 1, "balance"),
            ("selfdestruct_declarer", 1, "balance"),
            ("selfdestruct_declarer", 4, "balance"),
        ):
            with self.subTest(id=name, account=account):
                inputs = builder.build_state_test_inputs(BY_ID[name], opcode=OPCODE)
                del inputs.post[inputs.addresses[account]][field]
                with self.assertRaisesRegex(ValueError, "incorrect account"):
                    validate_post(BY_ID[name], inputs)
        vector = BY_ID["creation_failures_preserve_ranges"]
        inputs = builder.build_state_test_inputs(vector, opcode=OPCODE)
        inputs.absent.clear()
        with self.assertRaisesRegex(ValueError, "incorrect account"):
            validate_post(vector, inputs)

    def test_bytecode_probes_detect_wrong_semantics(self):
        # Each mutant must trip an INVALID probe emitted into the client bytecode.
        # A None target patches the replay instance.
        model = reference.spec
        for name, target, attribute, wrong in (
            ("inclusive_10", None, "_is_bound_slot", lambda *args: False),
            ("shared_quota", None, "max_live_ranges", spec.MAX_LIVE_RANGES + 1),
            ("cold_then_warm", None, "sprotect_gas", spec.SPROTECT_GAS - 1),
            ("halt_discards_storage_refund", None, "sstore_bound_surcharge", 0),
            ("cold_then_warm", model, "SLOAD_COLD", model.SLOAD_COLD - 1),
            ("unwind_stop", model.FrameContext, "tload", lambda *args: 0),
        ):
            with self.subTest(id=name, mutant=attribute):
                vector = BY_ID[name]
                inputs = builder.build_state_test_inputs(vector, opcode=OPCODE)
                env, pre, tx, post = builder.eest_inputs(inputs, Alloc(), TOOLS)
                filler = StateTestFiller(self, vector, inputs, OPCODE)
                with (
                    patch.object(target or filler.vm, attribute, wrong),
                    self.assertRaisesRegex(ValueError, "failed bytecode probe"),
                ):
                    filler(env=env, pre=pre, tx=tx, post=post)

    def test_spec_parameters_match_draft(self):
        draft = (HERE.parent / "EIPS/eip-8592.md").read_text(encoding="utf-8")
        clean = {k: v for k, v in os.environ.items() if not k.startswith("SPROTECT_")}
        with patch.dict(os.environ, clean, clear=True):
            constants = runpy.run_path(spec.__file__)
        for name in (
            "SPROTECT_OPCODE",
            "SPROTECT_GAS",
            "MAX_LIVE_RANGES",
            "SSTORE_BOUND_SURCHARGE",
        ):
            with self.subTest(constant=name):
                row = re.search(rf"^\| `{name}` \| `(\w+)` \|", draft, re.MULTILINE)
                self.assertIsNotNone(row)
                self.assertEqual(str(constants[name]), row[1])
        self.assertIsNone(constants["UPSTREAM_FORK"])
        self.assertEqual(constants["MAX_CALL_DEPTH"], reference.spec.MAX_CALL_DEPTH)
        self.assertEqual(constants["MAX_SLOT"], reference.spec.MAX_SLOT)

    def test_reject_invalid_contract(self):
        vector = VECTORS[0]
        inputs = builder.build_state_test_inputs(vector)
        inputs.pre[inputs.addresses[3]]["code"] = b"\x7f"
        env, pre, tx, post = builder.eest_inputs(inputs, Alloc(), TOOLS)
        with self.assertRaisesRegex(ValueError, "truncated PUSH"):
            StateTestFiller(self, vector, inputs, OPCODE)(env=env, pre=pre, tx=tx, post=post)


if __name__ == "__main__":
    unittest.main()
