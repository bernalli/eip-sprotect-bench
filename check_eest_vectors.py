# SPDX-License-Identifier: MIT
"""Replay the normative SPROTECT vectors against both implementations offline."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import check_eip_sprotect as spec
from generate_eest_vectors import VECTORS, build_suite

CALLS = {"CALL": 0xF1, "CALLCODE": 0xF2, "DELEGATECALL": 0xF4, "STATICCALL": 0xFA}
CREATES = {"CREATE": 0xF0, "CREATE2": 0xF5}
CALL_WITH_GAS = 0xB5
OPS = {
    "SPROTECT": 0xB0,
    "SSTORE": 0x55,
    "TSTORE": 0x5D,
    "SLOAD": 0x54,
    "STOP": 0x00,
    "RETURN": 0xF3,
    "REVERT": 0xFD,
    "SELFDESTRUCT": 0xFF,
}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def same(left, right):
    # JSON booleans and floating-point values must not compare equal to integers.
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def load_vectors(path=VECTORS):
    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    canonical = build_suite()
    expected = canonical.pop("vectors")
    if not isinstance(document, dict) or not isinstance(document.get("vectors"), list):
        raise TypeError("expected a vectors array")
    vectors = document.pop("vectors")
    if not same(document, canonical) or len(vectors) != len(expected):
        raise ValueError("suite metadata or vector count mismatch")
    for vector, original in zip(vectors, expected):
        # Pin the complete input, including unreachable code and every variant.
        # Compare postconditions separately against actual execution.
        if not isinstance(vector, dict) or not isinstance(vector.get("post"), dict):
            raise TypeError(f"{original['id']}: missing post object")
        if not same({**vector, "post": None}, {**original, "post": None}):
            raise ValueError(f"{original['id']}: unexpected vector input")
    return vectors


class Replay(spec.SprotectEvm):
    """Observe every frame, including failures caught by a successful caller."""

    def __init__(self, meter_gas):
        super().__init__(meter_gas=meter_gas)
        self.exits = []
        self.frame_gas = []
        self.loads = []
        self.accesses = 0

    def _execute_frame(self, **kwargs):
        account = kwargs["storage_account"]
        before = {addr: list(entries) for addr, entries in self.live_ranges.items()}
        outcome = super()._execute_frame(**kwargs)
        if self.live_ranges != before:
            raise ValueError("live ranges changed across a frame boundary")
        row = [kwargs["depth"], account]
        if outcome.success:
            row.append("RETURN")
        elif outcome.reverted:
            row.append("REVERT")
        else:
            row.extend(["HALT", outcome.halt_reason])
        self.exits.append(row)
        if self.meter_gas:
            self.frame_gas.append([kwargs["gas"], outcome.gas_left, outcome.refund_delta])
        return outcome

    def execute(self, frame, code):
        for op, *args in code:
            if op in CALLS:
                target, child, *gas_cap = args
                getattr(frame, op.lower())(
                    target, json.dumps(child).encode(), gas_cap=gas_cap[0] if gas_cap else None,
                )
            elif op in CREATES:
                target, initcode = args
                outcome = frame.create(target, self.dispatch, json.dumps(initcode).encode())
                if outcome.success:
                    # The selected runtime branch is supplied by each later inline call.
                    self.accounts[target].code = self.dispatch
            elif op == "REVERT":
                frame.revert()
            elif op == "STOP":
                raise spec._StopFrame
            elif op == "RETURN":
                return
            elif op == "TSTORE":
                frame.tstore(*(int(arg, 16) for arg in args))
            elif op == "SLOAD":
                gas = frame.gas
                frame.sload(int(args[0], 16))
                self.loads.append(gas - frame.gas)
                self.accesses += 1
            else:
                # Check before the model restores the snapshot on exceptional halt.
                slots, accounts = self.warm_slots.copy(), self.warm_accounts.copy()
                try:
                    if op == "SPROTECT":
                        frame.sprotect_from_stack([int(arg, 16) for arg in reversed(args)])
                    elif op == "SELFDESTRUCT":
                        frame.selfdestruct(args[0])
                    elif op == "SSTORE":
                        frame.sstore(*(int(arg, 16) for arg in args))
                        self.accesses += 1
                    else:
                        raise ValueError(f"unknown instruction {op}")
                except spec.ExceptionalHalt as error:
                    if self.warm_accounts != accounts or self.warm_slots != slots:
                        raise ValueError(f"blocked {op} changed access sets") from error
                    raise
                if op == "SPROTECT" and (self.warm_slots != slots or self.warm_accounts != accounts):
                    raise ValueError("SPROTECT changed access sets")

    def dispatch(self, frame, data):
        self.execute(frame, json.loads(data))


def program_accounts(frames, delegates, predeployed):
    """Distinguish predeployed code from runtime branches reached after creation."""
    deployed = set(predeployed) | set(delegates) | set(delegates.values()) | {frames[0]["to"]}
    called = {frame["to"] for frame in frames}
    created = set()

    def visit(code):
        for op, *args in code:
            if op in CALLS or op in CREATES:
                target, child = args[:2]
                if op in CALLS:
                    called.add(target)
                else:
                    created.add(target)
                visit(child)

    for frame in frames:
        visit(frame["code"])
    return sorted(deployed | (called - created)), sorted(created - deployed)


def run_python(vector):
    tx = vector["transaction"]
    vm = Replay(meter_gas="gas" in tx)
    delegates = dict(vector["pre"]["delegations"])
    storage = {}
    for account, slot, value in vector["pre"]["storage"]:
        storage.setdefault(account, {})[int(slot, 16)] = int(value, 16)

    deployed, _ = program_accounts(tx["frames"], delegates, vector["pre"].get("deployed", []))
    for account in deployed:
        vm.deploy(
            account,
            None if account in delegates else vm.dispatch,
            storage=storage.get(account),
            delegate_to=delegates.get(account),
        )
    frames = [(frame["to"], json.dumps(frame["code"]).encode()) for frame in tx["frames"]]
    for account, slots in storage.items():
        if account not in vm.accounts:
            vm.deploy(account, storage=slots)
    options = {"caller": tx["sender"]}
    if vm.meter_gas:
        options["gas"] = tx["gas"]
    if len(frames) == 1:
        vm.run_tx(*frames[0], **options)
    else:
        vm.run_eip8141_tx(frames, **options)
    post = {
        "exits": vm.exits,
        "storage": [
            [a, hex(s), hex(v)]
            for a, record in sorted(vm.accounts.items())
            for s, v in sorted(record.storage.items())
            if v
        ],
        "transient": [[a, hex(s), hex(v)] for (a, s), v in sorted(vm.transient.items()) if v],
        "warmSlots": [[a, hex(s)] for a, s in sorted(vm.warm_slots)],
        "warmAccounts": sorted(vm.warm_accounts),
        "persistentAccesses": vm.accesses,
        "sloadGas": vm.loads,
        "sprotectGas": vm.sprotect_gas_charged,
    }
    if vm.meter_gas:
        post.update(frameGas=vm.frame_gas, refund=vm.refund)
    return post


def rust_input(vector):
    """Encode only pre-state and programs, never expected results or Python observations."""
    delegates = dict(vector["pre"]["delegations"])
    tx = vector["transaction"]
    yield f"sender {tx['sender']}"
    if "gas" in tx:
        yield f"gas {tx['gas']}"
    deployed, creation_targets = program_accounts(tx["frames"], delegates, vector["pre"].get("deployed", []))
    for account in deployed:
        yield f"deployed {account}"
    for account in creation_targets:
        yield f"creation-target {account}"
    for account, target in delegates.items():
        yield f"delegate {account} {target}"
    for account, slot, value in vector["pre"]["storage"]:
        yield f"seed {account} {int(slot, 16):064x} {int(value, 16):064x}"

    def assemble(target, code):
        index = len(entries)
        buf = bytearray()
        entries.append((target, buf))
        for op, *args in code:
            if op in CALLS:
                target, child, *gas_cap = args
                if gas_cap:
                    buf.append(CALL_WITH_GAS)
                buf.extend([CALLS[op], assemble(target, child)])
                if gas_cap:
                    buf.extend(gas_cap[0].to_bytes(8, "little"))
            elif op in CREATES:
                buf.extend([CREATES[op], assemble(*args)])
            elif op == "SELFDESTRUCT":
                buf.extend([OPS[op], args[0]])
            else:
                for word in reversed(args):
                    buf.append(0x7F)  # PUSH32, top operand last
                    buf.extend(int(word, 16).to_bytes(32, "big"))
                buf.append(OPS[op])
        buf.append(OPS["STOP"])
        return index

    for frame in tx["frames"]:
        entries = []
        assemble(frame["to"], frame["code"])
        for target, buf in entries:
            yield f"entry {target} {delegates.get(target, target)} {buf.hex()}"
        yield "run"
    yield f"end {vector['id']}"


def run_rust(vectors):
    payload = "".join(line + "\n" for v in vectors for line in rust_input(v))
    with tempfile.TemporaryDirectory(dir=VECTORS.parent) as temp:
        binary = Path(temp) / "replay"
        compile_result = subprocess.run(
            ["rustc", "--edition=2021", "--test", str(VECTORS.with_name("replay.rs")), "-o", str(binary)],
            env={**os.environ, "TMPDIR": temp},
            capture_output=True,
            text=True,
            check=False,
        )
        if compile_result.returncode:
            raise ValueError(f"Rust compilation failed\n{compile_result.stderr}")
        result = subprocess.run(
            [str(binary), "--exact", "replay", "--nocapture"],
            input=payload,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            raise ValueError(f"Rust replay failed\n{result.stderr}")
    results = {}
    for line in result.stdout.splitlines():
        if line.startswith("RESULT "):
            _, name, post = line.split(" ", 2)
            if name in results:
                raise ValueError(f"duplicate Rust result for {name}")
            results[name] = json.loads(post, object_pairs_hook=unique_object)
    return results


def compare(vector, actual, model):
    expected = vector["post"]
    if not same(expected, actual):
        fields = sorted(set(expected) | set(actual))
        for field in fields:
            if field not in expected or field not in actual or not same(expected[field], actual[field]):
                raise ValueError(
                    f"{vector['id']} {model} {field}: expected {expected.get(field)!r}, "
                    f"got {actual.get(field)!r}"
                )


def check(path=VECTORS, *, python_only=False):
    vectors = load_vectors(path)
    for vector in vectors:
        compare(vector, run_python(vector), "Python")
    if python_only:
        return len(vectors)
    results = run_rust(vectors)
    expected = {vector["id"] for vector in vectors}
    if results.keys() != expected:
        raise ValueError(f"Rust results differ for {sorted(expected ^ results.keys())}")
    for vector in vectors:
        compare(vector, results[vector["id"]], "Rust")
    return len(vectors)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python-only", action="store_true", help="replay in Python without invoking rustc")
    parser.add_argument("path", nargs="?", type=Path, default=VECTORS)
    args = parser.parse_args(argv)
    try:
        count = check(args.path, python_only=args.python_only)
    except (OSError, TypeError, ValueError, AssertionError) as error:
        print(f"SPROTECT vectors failed: {error}", file=sys.stderr)
        return 1
    backends = "JSON / Python" if args.python_only else "JSON / Python / Rust"
    print(f"PASS ({count} SPROTECT vectors, {backends})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
