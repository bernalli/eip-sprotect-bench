# SPDX-License-Identifier: MIT
"""Build the CC0 fixtures from explicit expectations, independently of either VM."""

from __future__ import annotations

import json
import re
from pathlib import Path

VECTORS = Path(__file__).resolve().parent / "eest-vectors" / "sprotect_vectors.json"
MAX = 2**256 - 1
A, B, MODULE, VERIFIER = 1, 2, 3, 4
NEW, REVERTED = 5, 6
RETURN, STOP, REVERT = ["RETURN"], ["STOP"], ["REVERT"]


def protect(first, last):
    return ["SPROTECT", hex(first), hex(last)]


def write(slot, value=1):
    return ["SSTORE", hex(slot), hex(value)]


def transient(slot, value):
    return ["TSTORE", hex(slot), hex(value)]


def call(*code, op="DELEGATECALL", to=MODULE, gas_cap=None):
    return [op, to, list(code)] if gas_cap is None else [op, to, list(code), gas_cap]


def create(*code, op="CREATE", to=NEW):
    return [op, to, list(code)]


def ok(depth=1, account=A):
    return [depth, account, "RETURN"]


def halt(reason="PROTECTED_SLOT", depth=1, account=A):
    return [depth, account, "HALT", reason]


def state(rows):
    return [[account, hex(slot), hex(value)] for account, slot, value in sorted(rows)]


def build_suite():
    vectors = []

    def add(
        case,
        name,
        code,
        exits,
        *,
        pre=(),
        storage=(),
        scratch=(),
        warm=(),
        accesses=0,
        declarations=1,
        loads=(),
        delegates=(),
        next_frame=None,
        warm_accounts=(),
        gas=None,
        frame_gas=(),
        refund=0,
    ):
        frames = [{"to": A, "code": code}]
        if next_frame is not None:
            frames.append({"to": A, "code": next_frame})
        vector = {
            "case": case,
            "id": name,
            "pre": {"storage": state(pre), "delegations": list(delegates)},
            "transaction": {"sender": 0, "frames": frames},
            "post": {
                "exits": exits,
                "storage": state(storage),
                "transient": state(scratch),
                "warmSlots": [[addr, hex(slot)] for addr, slot in sorted(warm)],
                "warmAccounts": [0, A, *warm_accounts],
                "persistentAccesses": accesses,
                "sloadGas": list(loads),
                "sprotectGas": declarations * 100,
            },
        }
        if gas is not None:
            vector["transaction"]["gas"] = gas
            vector["post"].update(frameGas=list(frame_gas), refund=refund)
        vectors.append(vector)

    window = protect(10, 20)
    blocked = [halt(), ok(0)]
    for slot in (10, 15, 20):
        add(1, f"inclusive_{slot}", [window, call(write(slot)), RETURN], blocked)
    for slot in (9, 21):
        add(
            2,
            f"outside_{slot}",
            [window, call(write(slot)), RETURN],
            [ok(), ok(0)],
            storage=[(A, slot, 1)],
            warm=[(A, slot)],
            accesses=1,
        )
    for slot, name in ((0, "zero"), (MAX, "max")):
        add(3, f"singleton_{name}", [protect(slot, slot), call(write(slot))], blocked)
    add(
        4,
        "full_width",
        [protect(0, MAX), call(write(0)), call(write(2**255)), call(write(MAX))],
        [halt(), halt(), halt(), ok(0)],
    )
    add(5, "inverted", [protect(1, 0)], [halt("BAD_RANGE", 0)])
    add(
        5,
        "no_wrap",
        [call(write(7), protect(MAX, 0)), call(write(0), write(MAX, 2))],
        [halt("BAD_RANGE"), ok(), ok(0)],
        storage=[(A, 0, 1), (A, MAX, 2)],
        warm=[(A, 0), (A, MAX)],
        accesses=3,
    )
    for args in ([], ["0x1"]):
        add(6, f"underflow_{len(args)}", [["SPROTECT", *args]], [halt("STACK_UNDERFLOW", 0)], declarations=0)

    disjoint = [protect(i, i) for i in range(8)]
    add(7, "at_cap", disjoint + [call(write(7))], blocked, declarations=8)
    add(7, "over_cap", disjoint + [protect(8, 8)], [halt("RANGE_CAP", 0)], declarations=9)
    add(
        7,
        "shared_quota",
        disjoint + [call(window), call(window, op="CALL", to=B)],
        [halt("RANGE_CAP"), ok(1, B), ok(0)],
        declarations=10,
    )
    add(8, "duplicates", [window] * 9, [halt("RANGE_CAP", 0)], declarations=9)
    add(8, "overlaps", [protect(i, i + 10) for i in range(9)], [halt("RANGE_CAP", 0)], declarations=9)

    add(
        9,
        "declarer_before_after",
        [window, write(10), call(write(10, 3)), write(10, 2)],
        blocked,
        storage=[(A, 10, 2)],
        warm=[(A, 10)],
        accesses=2,
    )
    seed = [(A, 15, 7)]
    add(10, "noop_cold", [window, call(write(15, 7))], blocked, pre=seed, storage=seed)
    add(
        10,
        "noop_warm",
        [["SLOAD", "0xf"], window, call(write(15, 7))],
        blocked,
        pre=seed,
        storage=seed,
        warm=[(A, 15)],
        accesses=1,
        loads=[2100],
    )
    for op in ("DELEGATECALL", "CALLCODE"):
        add(11, op.lower(), [window, call(write(15), op=op)], blocked)
    add(
        11,
        "storage_address",
        [call(window, call(write(15), to=B), call(write(15, 2), op="CALL", to=MODULE))],
        [halt(depth=2), ok(2, MODULE), ok(), ok(0)],
        storage=[(MODULE, 15, 2)],
        warm=[(MODULE, 15)],
        accesses=1,
    )
    reenter = call(write(15), op="CALL", to=A)
    add(12, "self_call", [window, reenter], blocked)
    add(12, "module_reentry", [window, call(reenter)], [halt(depth=2), ok(), ok(0)])
    add(
        13,
        "indirect_reentry",
        [window, call(write(15), reenter, op="CALL", to=B)],
        [halt(depth=2), ok(1, B), ok(0)],
        storage=[(B, 15, 1)],
        warm=[(B, 15)],
        accesses=1,
    )
    verify = call(write(1), op="CALL", to=VERIFIER)
    add(
        14,
        "erc1271_write_verify_restore",
        [window, call(write(15, 8), verify, write(15, 7))],
        blocked,
        pre=seed,
        storage=seed,
    )

    inner = protect(30, 40)
    add(
        15,
        "nested_union",
        [window, call(inner, call(write(35)), call(write(15)))],
        [halt(depth=2), halt(depth=2), ok(), ok(0)],
        declarations=2,
    )
    for end, outcome, commits in (
        (STOP, ok(), True),
        (RETURN, ok(), True),
        (REVERT, [1, A, "REVERT"], False),
        (write(15), halt(), False),
    ):
        name = "halt" if end[0] == "SSTORE" else end[0].lower()
        child = call(inner, write(99), transient(15, 3), end)
        add(
            16,
            f"unwind_{name}",
            [window, child, call(write(35)), call(write(15))],
            [outcome, ok(), halt(), ok(0)],
            declarations=2,
            accesses=2,
            storage=[(A, 35, 1)] + ([(A, 99, 1)] if commits else []),
            scratch=[(A, 15, 3)] if commits else [],
            warm=[(A, 35)] + ([(A, 99)] if commits else []),
        )
    add(
        16,
        "root_revert",
        [window, call(write(35), transient(15, 3)), REVERT],
        [ok(), [0, A, "REVERT"]],
        accesses=1,
    )
    add(
        17,
        "static_cleanup",
        [call(window, op="STATICCALL", to=A), call(write(15))],
        [ok(), ok(), ok(0)],
        storage=[(A, 15, 1)],
        warm=[(A, 15)],
        accesses=1,
    )
    for name, code, reason in (
        ("inverted", [protect(5, 4)], "BAD_RANGE"),
        ("cap", disjoint + [window], "RANGE_CAP"),
        ("write", [window, write(21)], "STATIC_WRITE"),
        ("transient", [window, call(transient(15, 3))], "STATIC_WRITE"),
    ):
        exits = [halt(reason, 2), ok()] if name == "transient" else [halt(reason)]
        add(
            17,
            f"static_{name}",
            [call(*code, op="STATICCALL", to=A)],
            exits + [ok(0)],
            declarations=9 if name == "cap" else 1,
        )
    add(18, "transient_allowed", [window, call(transient(15, 7))], [ok(), ok(0)], scratch=seed)
    add(18, "transient_rollback", [window, call(transient(15, 7), write(15))], blocked)
    add(
        19,
        "selfdestruct_guard",
        [window, call(["SELFDESTRUCT", VERIFIER])],
        [halt("PROTECTED_ACCOUNT"), ok(0)],
        pre=seed,
        storage=seed,
    )
    add(
        19,
        "selfdestruct_declarer",
        [window, ["SELFDESTRUCT", VERIFIER], write(15)],
        [ok(0)],
        pre=seed,
        storage=seed,
        warm_accounts=[VERIFIER],
    )
    add(
        20,
        "shared_delegate",
        [window, call(write(15), op="CALL", to=B), call(write(15), to=VERIFIER)],
        [ok(1, B), halt(), ok(0)],
        delegates=[[A, MODULE], [B, MODULE]],
        pre=seed,
        storage=seed + [(B, 15, 1)],
        warm=[(B, 15)],
        accesses=1,
    )
    add(
        21,
        "transaction_frames",
        [window, transient(15, 3), call(write(15))],
        [halt(), ok(0), ok(), ok(0)],
        next_frame=[call(write(15))],
        storage=[(A, 15, 1)],
        warm=[(A, 15)],
        accesses=1,
    )
    add(
        21,
        "frame_rollback",
        [window, write(15)],
        [ok(0), ok(), [0, A, "REVERT"]],
        next_frame=[["SLOAD", "0xf"], call(write(15, 2), write(35)), REVERT],
        storage=[(A, 15, 1)],
        warm=[(A, 15)],
        accesses=4,
        loads=[100],
    )
    add(
        22,
        "cold_then_warm",
        [protect(15, 15), ["SLOAD", "0xf"], ["SLOAD", "0xf"]],
        [ok(0)],
        warm=[(A, 15)],
        accesses=2,
        loads=[2100, 100],
    )

    add(
        13,
        "create_isolated_storage",
        [window, create(write(15))],
        [ok(1, NEW), ok(0)],
        storage=[(NEW, 15, 1)],
        warm=[(NEW, 15)],
        warm_accounts=[NEW],
        accesses=1,
    )
    add(
        13,
        "create_reentry",
        [window, create(reenter, op="CREATE2")],
        [halt(depth=2), ok(1, NEW), ok(0)],
        warm_accounts=[NEW],
    )
    add(
        15,
        "create_nested_protection",
        [window, create(window, call(write(15)))],
        [halt(depth=2, account=NEW), ok(1, NEW), ok(0)],
        declarations=2,
        warm_accounts=[NEW],
    )
    collision = create(STOP, op="CREATE2")
    add(
        16,
        "creation_failures_preserve_ranges",
        [
            window,
            create(window, write(21), transient(21, 3), REVERT, op="CREATE2", to=REVERTED),
            call(write(15)),
            collision,
            collision,
            call(write(15)),
        ],
        [[1, REVERTED, "REVERT"], halt(), ok(1, NEW), halt("CREATE_COLLISION", account=NEW), halt(), ok(0)],
        declarations=2,
        warm_accounts=[NEW, REVERTED],
        accesses=1,
    )
    add(
        16,
        "halt_discards_storage_refund",
        [window, call(write(21, 0), gas_cap=10_000), call(write(9, 0), write(15, 0), gas_cap=10_000)],
        [ok(), halt(), ok(0)],
        pre=[(A, 9, 7), (A, 15, 7), (A, 21, 7)],
        storage=[(A, 9, 7), (A, 15, 7)],
        warm=[(A, 21)],
        accesses=2,
        gas=40_000,
        frame_gas=[[10_000, 4980, 4800], [10_000, 0, 4800], [40_000, 24_880, 4800]],
        refund=4800,
    )
    add(
        11,
        "halt_burns_capped_gas",
        [
            window,
            call(write(15), gas_cap=5000),
            ["SLOAD", "0xf"],
            call(write(15), gas_cap=30_000),
            ["SLOAD", "0xf"],
        ],
        [halt(), halt(), ok(0)],
        warm=[(A, 15)],
        accesses=2,
        loads=[2100, 100],
        gas=20_000,
        frame_gas=[[5000, 0, 0], [12_600, 0, 0], [20_000, 100, 0]],
    )

    return {"license": "CC0-1.0", "spec": "EIP-SPROTECT", "version": 1, "vectors": vectors}


def render():
    # Keep operand lists on one line, including all 9 explicit declarations.
    text = json.dumps(build_suite(), indent=2)
    return re.sub(r"\[\s+([^\[\]{}]+?)\s+\]", lambda m: json.dumps(json.loads(m[0])), text) + "\n"


if __name__ == "__main__":
    VECTORS.write_text(render(), encoding="utf-8")
