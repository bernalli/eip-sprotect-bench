# SPDX-License-Identifier: CC0-1.0
"""Lower the CC0 logical programs to legacy EVM bytecode and state-test inputs."""

import json
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

from . import spec
from .addresses import create2_address, create_address

CALLS = {"CALL": 0xF1, "CALLCODE": 0xF2, "DELEGATECALL": 0xF4, "STATICCALL": 0xFA}
CREATES = {"CREATE": 0xF0, "CREATE2": 0xF5}
EXITS = {"STOP": b"\x00", "RETURN": b"\x60\x00\x60\x00\xf3", "REVERT": b"\x60\x00\x60\x00\xfd"}
ENV = {
    "fee_recipient": bytes(20),
    "gas_limit": 30_000_000,
    "number": 1,
    "timestamp": 1,
    "base_fee_per_gas": 7,
}
FUNDING = 10**20
MARKER = 0x85920000  # Separate completion slot per top-level program.


def load_vectors() -> list[dict]:
    """Read the portable copy pinned by the exporter's offline parity tests."""
    return json.loads(Path(__file__).with_name("vectors.json").read_bytes())["vectors"]


@dataclass(frozen=True)
class Inputs:
    """Constructor arguments keyed by concrete 20-byte addresses."""

    id: str
    env: dict
    pre: dict[bytes, dict]
    tx: dict
    post: dict[bytes, dict]
    addresses: dict[int, bytes]
    absent: set[bytes]


def push(value: int) -> bytes:
    """Use PUSH1 even for zero so all operand pushes cost three gas."""
    size = max(1, (value.bit_length() + 7) // 8)
    if size > 32:
        raise ValueError("operand exceeds one word")
    return bytes([0x5F + size]) + value.to_bytes(size, "big")


def check_top(value: int) -> bytes:
    """EQ, jump to PC + 6 on success, otherwise INVALID. Leave an empty stack."""
    return push(value) + bytes.fromhex("145860060157fe5b")


def measured(code: bytes, gas: int) -> bytes:
    """Compare the GAS delta, including two gas for the second GAS."""
    return b"\x5a" + code + b"\x5a\x90\x03" + check_top(gas + 2)


def dispatch(branches: list[bytes]) -> bytes:
    """Select by the first calldata word, including self-calls and shared code."""
    # Each selector occupies ten bytes. Unknown selectors hit INVALID.
    offset = 10 * len(branches) + 1
    table = bytearray()
    for selector, body in enumerate(branches, 1):
        table += push(0) + b"\x35" + push(selector) + b"\x14\x61"
        table += offset.to_bytes(2, "big") + b"\x57"
        offset += 1 + len(body)
    return bytes(table) + b"\xfe" + b"".join(b"\x5b" + body for body in branches)


class Compiler:
    """Compile branches in postorder, matching the canonical exit sequence."""

    def __init__(self, vector: dict, opcode: int):
        self.opcode = opcode
        self.delegates = dict(vector["pre"]["delegations"])
        self.addresses = {i: (0x85920000 + i).to_bytes(20, "big") for i in range(5)}
        self.branches = defaultdict(list)
        self.nonces = defaultdict(lambda: 1)
        self.slots = defaultdict(dict)
        self.transient_slots = set()
        self.transient = {(a, int(k, 16)): int(v, 16) for a, k, v in vector["post"]["transient"]}
        self.frame_count = len(vector["transaction"]["frames"])
        self.created = set()
        self.failed = set()
        self.exits = deque(vector["post"]["exits"])
        self.loads = iter(vector["post"]["sloadGas"])
        self.budgets = iter(vector["post"].get("frameGas", []))
        self.model_gas = vector["transaction"].get("gas")
        self.warm_calls = set()
        self.beneficiary = None
        for account, slot, _ in vector["pre"]["storage"]:
            self.slots[account][int(slot, 16)] = 0

    def branch(self, target: int, code: bytes) -> int:
        branches = self.branches[self.delegates.get(target, target)]
        branches.append(code)
        return len(branches)

    def call(self, op, args, account, depth):
        target, program, *cap = args
        storage = account if op in spec.SHARED_STORAGE else target
        child, status = self.compile(program, storage, depth + 1)
        selector = self.branch(target, child)
        # Pass one full word from memory[0:32]. Supply zero value and no output.
        code = push(selector) + push(0) + b"\x52"
        stack = push(0) * 2 + push(32) + push(0)
        if op in ("CALL", "CALLCODE"):
            stack += push(0)
        stack += push(int.from_bytes(self.addresses[target], "big"))
        # Retain enough gas after a CREATE2 collision for the final probe.
        gas = 600_000 if any(row[0] in CALLS for row in program) else 100_000
        if cap:
            # The model's EIP-150 budget excludes transaction and probe overhead.
            gas = min(cap[0], self.model_gas - self.model_gas // 64)
            allocated, remaining, _ = next(self.budgets)
            if gas != allocated:
                raise ValueError("inconsistent modeled call budget")
            self.model_gas -= gas - remaining
        invoke = stack + push(gas) + bytes([CALLS[op]])
        if cap and status == "HALT":
            # Keep the result below the delta. Six PUSHes, SWAP1 and GAS cost 23.
            access = 100 if target in self.warm_calls else 2600
            code += b"\x5a" + invoke + b"\x90\x5a\x90\x03" + check_top(gas + access + 23)
        else:
            code += invoke
        self.warm_calls.add(target)
        # The ERC-1271 verifier branch is compiled but unreachable after the halt.
        return code + (check_top(int(status == "RETURN")) if status else b"\x50")

    def create(self, op, args, account, depth):
        target, program = args
        init, status = self.compile(program, target, depth + 1)
        sender = self.addresses[account]
        nonce = self.nonces[account]
        self.nonces[account] += 1
        salt = target
        if op == "CREATE":
            address = create_address(sender, nonce)
        else:
            address = create2_address(sender, salt, init)
        if self.addresses.setdefault(target, address) != address:
            raise ValueError("inconsistent creation target")
        success = status == "RETURN"
        if success:
            self.created.add(target)
        elif target not in self.created:
            self.failed.add(target)
        # Materialize initcode in aligned memory words with right padding.
        code = bytearray()
        for start in range(0, len(init), 32):
            code += b"\x7f" + init[start : start + 32].ljust(32, b"\0") + push(start) + b"\x52"
        if op == "CREATE2":
            code += push(salt)
        code += push(len(init)) + push(0) * 2 + bytes([CREATES[op]])
        return bytes(code) + check_top(int.from_bytes(address, "big") if success else 0)

    def compile(self, program, account, depth=0, frame_index=0):
        """Emit all instructions, including tails after an exceptional exit."""
        code = bytearray()
        if frame_index:
            for slot in sorted(self.transient_slots):
                code += push(slot) + b"\x5c" + check_top(0)
        for op, *args in program:
            if op in CALLS:
                code += self.call(op, args, account, depth)
            elif op in CREATES:
                code += self.create(op, args, account, depth)
            elif op == "SPROTECT":
                raw = b"".join(push(int(x, 16)) for x in reversed(args)) + bytes([self.opcode])
                # GAS must never supply a missing operand to an underflow test.
                code += measured(raw, spec.SPROTECT_GAS + 6) if len(args) == 2 else raw
                if not depth and self.model_gas is not None:
                    self.model_gas -= spec.SPROTECT_GAS
            elif op in ("SSTORE", "TSTORE"):
                slot, value = (int(x, 16) for x in args)
                raw = push(value) + push(slot)
                if op == "SSTORE":
                    self.slots[account][slot] = 0
                    raw += b"\x55"
                    if self.model_gas is not None and depth and value == 0:
                        # Cold reset of an originally nonzero slot in a bound child.
                        raw = measured(raw, 6 + 5000 + spec.SSTORE_BOUND_SURCHARGE)
                    code += raw
                else:
                    self.transient_slots.add(slot)
                    code += raw + b"\x5d"
            elif op == "SLOAD":
                charge = next(self.loads)
                code += measured(push(int(args[0], 16)) + b"\x54\x50", charge + 5)
                if not depth and self.model_gas is not None:
                    self.model_gas -= charge
            elif op == "SELFDESTRUCT":
                self.beneficiary = args[0]
                code += push(int.from_bytes(self.addresses[args[0]], "big")) + b"\xff"
            elif op in EXITS:
                if not depth:
                    code += self.marker(account, frame_index, self.exits[0][2])
                code += EXITS[op]
            else:
                raise ValueError(f"unknown instruction {op}")

        status = None
        if self.exits and self.exits[0][:2] == [depth, account]:
            status = self.exits.popleft()[2]
        if not depth and program[-1][0] not in EXITS:
            code += self.marker(account, frame_index, status)
        if not depth:
            completed = status == "RETURN" and not any(op == "SELFDESTRUCT" for op, *_ in program)
            self.slots[account][MARKER + frame_index] = int(completed)
        return bytes(code) + b"\x00", status

    def marker(self, account, index, status):
        """Make successful execution observable even for no-op writes."""
        code = push(1) + push(MARKER + index) + b"\x55"
        return code + transient_checks(
            account, index, self.frame_count, self.transient_slots, self.transient, status
        )


def transient_checks(account, index, frame_count, transient_slots, transient, status):
    # A failing frame still sees its writes until the exit rolls them back.
    if index != frame_count - 1 or status != "RETURN":
        return b""
    return b"".join(
        push(slot) + b"\x5c" + check_top(transient.get((account, slot), 0))
        for slot in sorted(transient_slots)
    )


def frame(mode: int, target: bytes, data: bytes = b"") -> dict:
    """One EIP-8141 frame with separate execution and state limits."""
    return {
        "mode": mode,
        "target": target,
        "data": data,
        "value": 0,
        "flags": spec.APPROVE_EXECUTION_AND_PAYMENT if mode == spec.VERIFY else 0,
        "gas_limit": spec.FRAME_GAS,
        "state_gas_limit": spec.FRAME_STATE_GAS,
    }


def build_state_test_inputs(vector: dict, *, opcode: int | None = None) -> Inputs:
    """Build portable inputs. Only the offline path defaults to the replay byte."""
    if opcode is None:
        opcode = spec.MODEL_OPCODE if spec.SPROTECT_OPCODE == "TBD" else spec.SPROTECT_OPCODE
    compiler = Compiler(vector, spec.opcode_byte(opcode))
    addresses = compiler.addresses
    transaction = vector["transaction"]
    sender = addresses[transaction["sender"]]
    frames = []
    for index, entry in enumerate(transaction["frames"]):
        target = entry["to"]
        code, status = compiler.compile(entry["code"], target, frame_index=index)
        if not status:
            raise ValueError("missing root outcome")
        selector = compiler.branch(target, code)
        frames.append(frame(spec.SENDER, addresses[target], selector.to_bytes(32, "big")))
    if compiler.exits:
        raise ValueError("unused frame outcomes")
    if compiler.model_gas is not None:
        entry, remaining, _ = next(compiler.budgets)
        if (entry, remaining) != (transaction["gas"], compiler.model_gas):
            raise ValueError("inconsistent modeled root budget")

    pre = {sender: {"balance": FUNDING, "nonce": 0, "storage": {}, "code": b""}}
    for account, branches in compiler.branches.items():
        pre[addresses[account]] = {
            "nonce": 1,
            "balance": 0,
            "storage": {},
            "code": dispatch(branches),
        }
    for account, delegate in compiler.delegates.items():
        pre[addresses[account]] = {
            "nonce": 1,
            "balance": 0,
            "storage": {},
            "code": spec.DELEGATION_PREFIX + addresses[delegate],
        }
    for account, slot, value in vector["pre"]["storage"]:
        pre[addresses[account]]["storage"][int(slot, 16)] = int(value, 16)

    if len(frames) == 1:
        tx = {
            "sender": sender,
            "nonce": 0,
            "to": frames[0]["target"],
            "data": frames[0]["data"],
            "gas_limit": 15_000_000,
            "gas_price": 10,
            "value": 0,
        }
    else:
        # A contract sender authorizes execution and payment before the two
        # canonical SENDER frames. No extra signature proof is required.
        approve = push(spec.APPROVE_EXECUTION_AND_PAYMENT) + push(0) * 2 + bytes([spec.APPROVE])
        pre[sender].update(code=approve, nonce=1)
        tx = {
            "ty": spec.FRAME_TX_TYPE,
            "sender": sender,
            "nonce": 1,
            "nonce_keys": [],
            "frames": [frame(spec.VERIFY, sender), *frames],
            "prove_sender": False,
            "max_fee": 10**15,
            "max_priority_fee_per_gas": 1,
            "blob_versioned_hashes": [],
        }

    # Start every attempted or pre-existing slot at zero, then overlay the
    # nonzero final state. A later write can supersede an earlier failed one.
    for account, slot, value in vector["post"]["storage"]:
        compiler.slots[account][int(slot, 16)] = int(value, 16)
    post = {addresses[a]: {"storage": slots} for a, slots in compiler.slots.items()}
    for account in compiler.created:
        post.setdefault(addresses[account], {})["nonce"] = 1
    if compiler.beneficiary is not None:
        root = frames[0]["target"]
        pre[root]["balance"] = 1
        paid = compiler.beneficiary in vector["post"]["warmAccounts"]
        post[root]["balance"] = int(not paid)
        if paid:
            post[addresses[compiler.beneficiary]] = {"balance": 1}
    absent = {addresses[a] for a in compiler.failed}
    return Inputs(vector["id"], ENV.copy(), pre, tx, post, addresses, absent)


def eest_inputs(inputs: Inputs, pre, tools):
    """Materialize execution_testing objects using the supplied Alloc fixture."""
    fields = inputs.tx.copy()
    sender = fields.pop("sender")
    for address, account in inputs.pre.items():
        if address != sender or "frames" in fields:
            pre[tools.Address(address)] = tools.Account(**account)
    if "frames" in fields:
        fields["frames"] = [tools.Frame(**row) for row in fields["frames"]]
        signer = tools.EOA(address=sender)
    else:
        # Use the fixture's deterministic signing account for ordinary calls.
        signer = pre.fund_eoa(amount=inputs.pre[sender]["balance"])
    tx = tools.Transaction(sender=signer, **fields)
    post = {
        tools.Address(address): (
            tools.Account.NONEXISTENT if address in inputs.absent else tools.Account(**account)
        )
        for address, account in inputs.post.items()
    }
    return tools.Environment(**inputs.env), pre, tx, post
