# SPDX-License-Identifier: MIT
"""Offline EIP-1 / eipw conformance checker and executable reference model for EIP-8592.

Python 3.9+, standard library only.

Usage:
    python3 -B check_eip_sprotect.py
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Optional

MAX_SLOT = (1 << 256) - 1
MAX_LIVE_RANGES = 8
SPROTECT_GAS = 100
SSTORE_BOUND_SURCHARGE = 20
MAX_CALL_DEPTH = 1024  # deepest frame; the top-level frame is depth 0, so 1025 frames fit
SSTORE_STIPEND = 2300
SLOAD_WARM = 100
SLOAD_COLD = 2100
SSTORE_SET = 20_000
SSTORE_RESET = 5000 - SLOAD_COLD
SSTORE_CLEAR_REFUND = 4800

REQUIRED_FRONTMATTER_KEYS = (
    "title",
    "description",
    "author",
    "discussions-to",
    "status",
    "type",
    "category",
    "created",
    "requires",
)

# Path relative to `EIPS/` in the ethereum/EIPs repository.
COPYRIGHT = "Copyright and related rights waived via [CC0](../LICENSE.md)."

REQUIRED_SECTIONS = (
    "Abstract",
    "Motivation",
    "Specification",
    "Rationale",
    "Backwards Compatibility",
    "Test Cases",
    "Reference Implementation",
    "Security Considerations",
    "Copyright",
)

VALID_STATUSES = {
    "Draft",
    "Review",
    "Last Call",
    "Final",
    "Stagnant",
    "Withdrawn",
    "Living",
}

REQUIRED_DOMAIN_TERMS = (
    "ERC-7579",
    "Safe",
    "EIP-7702",
    "EIP-8141",
    "DELEGATECALL",
    "CALLCODE",
    "REVERT",
    "SSTORE",
    "TSTORE",
    "Gas Cost Model",
    "revm",
)

# Built from parts so this module does not carry literal leak tokens.
_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("internal decision/finding ID", re.compile(r"\b[DF]-\d+\b")),
    (
        "tool attribution or model mention",
        re.compile(
            r"\b("
            + "|".join(
                (
                    "Co-Authored-" + "By",
                    "A" + "I",
                    "LL" + "M",
                )
            )
            + r")\b",
            re.IGNORECASE,
        ),
    ),
    (
        "local filesystem path",
        re.compile(r"(/Us" + r"ers/|/ho" + r"me/)"),
    ),
    (
        "personal or unapproved email",
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
)

_EIP_LOCAL_REF_RE = re.compile(
    r"\b(bench-sprotect|check_eip_sprotect\.py|REVM_BENCH_PLAN\.md|MAGICIANS_POST\.md|PR_TEMPLATE\.md)\b"
)
_EXTERNAL_EIP_URL_RE = re.compile(r"https?://(?:eips|ercs)\.ethereum\.org/")
_MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\([^)]+\)")
_EIP_MENTION_RE = re.compile(r"\b(EIP|ERC)-([1-9][0-9]*)\b")
_TRANSIENT_STORAGE_PERSISTENCE_RE = re.compile(
    r"\btransient\s+storage(?:\s*\([^)]*\))?(?:,\s+which)?\s+"
    r"(?:is\s+(?:transaction[-\s]scoped|shared|preserved)|persists|carries\s+over)\s+"
    r"(?:across|between)\s+(?:EIP-8141\s+)?transaction\s+frames\b",
    re.IGNORECASE,
)
_AUTHOR_RE = re.compile(r"[A-Z][A-Za-z-]+(?: [A-Z][A-Za-z-]+)+ \(@bernalli\)")
SECURITY_CONTACT_EMAIL = "bernalli@proton.me"


# ---------------------------------------------------------------------------
# Static EIP-1 / eipw conformance checker
# ---------------------------------------------------------------------------


def parse_frontmatter(text: str) -> tuple[dict[str, str] | None, str, list[str]]:
    """Parse YAML-style EIP-1 frontmatter block at the top of `text`."""
    errors: list[str] = []
    lines = text.splitlines()
    if not lines or lines[0] != "---":
        return None, text, ["missing opening '---' frontmatter delimiter on line 1"]

    end_idx: int | None = None
    for i, line in enumerate(lines[1:], start=1):
        if line == "---":
            end_idx = i
            break
    if end_idx is None:
        return None, text, ["missing closing '---' frontmatter delimiter"]

    meta: dict[str, str] = {}
    for line_no, raw in enumerate(lines[1:end_idx], start=2):
        match = re.fullmatch(r"([a-z-]+): (\S(?:.*\S)?)", raw)
        if not match:
            errors.append(f"frontmatter line {line_no}: expected 'key: value'")
            continue
        key, value = match.groups()
        if key in meta:
            errors.append(f"duplicate frontmatter key: {key}")
        meta[key] = value

    body = "\n".join(lines[end_idx + 1 :])
    return meta, body, errors


def scan_for_leaks(
    text: str,
    label: str = "<input>",
    *,
    allowed_emails: Collection[str] = (),
) -> list[str]:
    """Scan `text` for tracking IDs, attribution trailers, local paths, and unapproved emails."""
    allowed_email_set = {email.lower() for email in allowed_emails}
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for kind, pattern in _LEAK_PATTERNS:
            for m in pattern.finditer(line):
                if kind == "personal or unapproved email" and m.group(0).lower() in allowed_email_set:
                    continue
                findings.append(
                    f"{label}:{line_no}: disallowed {kind} matched ({m.group(0)!r})"
                )
    return findings


def check_eip_document(text: str, label: str = "EIPS/eip-8592.md") -> list[str]:
    """Validate an EIP Markdown document against EIP-1 / eipw rules and leak policies."""
    errors: list[str] = []
    meta, body, fm_errors = parse_frontmatter(text)
    errors.extend(f"{label}: {e}" for e in fm_errors)

    if meta is not None:
        keys = tuple(meta)
        if keys not in (REQUIRED_FRONTMATTER_KEYS, ("eip", *REQUIRED_FRONTMATTER_KEYS)):
            errors.append(f"{label}: unexpected or out-of-order frontmatter keys")
        if "eip" in meta and not re.fullmatch(r"[1-9][0-9]*", meta["eip"]):
            errors.append(f"{label}: eip must be a positive integer when assigned")
        for key in REQUIRED_FRONTMATTER_KEYS:
            if not meta.get(key):
                errors.append(f"{label}: missing required frontmatter key '{key}'")

        title = meta.get("title", "")
        if title and len(title) > 44:
            errors.append(f"{label}: title exceeds 44-char EIP-1 limit ({len(title)} chars)")

        desc = meta.get("description", "")
        if desc:
            if len(desc) > 140:
                errors.append(
                    f"{label}: description exceeds 140-char EIP-1 limit ({len(desc)} chars)"
                )
            if desc.endswith("."):
                errors.append(f"{label}: description must not end with a period")

        author = meta.get("author", "")
        if author and not _AUTHOR_RE.fullmatch(author):
            errors.append(f"{label}: author must be 'Full Name (@bernalli)'")

        discussion = meta.get("discussions-to", "")
        if not re.fullmatch(r"https://ethereum-magicians\.org/(?:t/(?:[\w-]+/)?[1-9][0-9]*/?)?", discussion):
            errors.append(f"{label}: invalid discussions-to URL")

        status = meta.get("status", "")
        if status and status not in VALID_STATUSES:
            errors.append(f"{label}: invalid status '{status}'")

        eip_type = meta.get("type", "")
        if eip_type and eip_type != "Standards Track":
            errors.append(f"{label}: expected type 'Standards Track', got '{eip_type}'")

        category = meta.get("category", "")
        if category and category != "Core":
            errors.append(f"{label}: expected category 'Core', got '{category}'")

        created = meta.get("created", "")
        if created:
            try:
                if date.fromisoformat(created).isoformat() != created:
                    raise ValueError
            except ValueError:
                errors.append(f"{label}: created date '{created}' must be a valid YYYY-MM-DD date")

        requires = meta.get("requires", "")
        if requires:
            parts = [p.strip() for p in requires.split(",")]
            if not all(re.fullmatch(r"[1-9][0-9]*", p) for p in parts):
                errors.append(f"{label}: requires must be comma-separated positive EIP integers")
            elif parts != sorted(set(parts), key=lambda number: (len(number), number)):
                errors.append(f"{label}: requires EIP numbers must be unique and sorted ascending")

    # Check level-2 headings in exact canonical order (ignoring fenced code blocks).
    prose = re.sub(r"^ {0,3}(`{3,}|~{3,})[^\n]*\n.*?^ {0,3}\1[ \t]*$", "",
                   body, flags=re.MULTILINE | re.DOTALL)
    parts = re.split(r"^## (.+)$", prose, flags=re.MULTILINE)
    headings = parts[1::2]

    for req in REQUIRED_SECTIONS:
        if req not in headings:
            errors.append(f"{label}: missing required section '## {req}'")

    if tuple(headings) != REQUIRED_SECTIONS:
        errors.append(f"{label}: sections out of canonical EIP-1 order: {headings}")
    if not body.endswith(f"\n## Copyright\n\n{COPYRIGHT}"):
        errors.append(f"{label}: draft must end with the CC0 copyright waiver")
    sections = dict(zip(headings, parts[2::2]))
    if not re.match(r"\n\nThe key words .+"
                    r"\[RFC 2119\]\(https://www\.rfc-editor\.org/rfc/rfc2119\) and "
                    r"\[RFC 8174\]\(https://www\.rfc-editor\.org/rfc/rfc8174\)\.\n",
                    sections.get("Specification", "")):
        errors.append(f"{label}: Specification must begin with linked RFC 2119 and RFC 8174 definitions")

    # Verify required domain terms & explicit Gas Cost Model subsection.
    for term in REQUIRED_DOMAIN_TERMS:
        if term not in body:
            errors.append(f"{label}: missing expected specification term '{term}'")

    if "### Gas Cost Model" not in body:
        errors.append(f"{label}: missing '### Gas Cost Model' subsection")

    if _TRANSIENT_STORAGE_PERSISTENCE_RE.search(prose):
        errors.append(f"{label}: transient storage is cleared between EIP-8141 transaction frames")

    # eipw heading rules: no Markdown links inside headings.
    for line in prose.splitlines():
        if re.match(r"^#{1,6}\s+", line) and _MARKDOWN_LINK_RE.search(line):
            errors.append(f"{label}: heading must not contain Markdown links: {line.strip()!r}")

    # eipw relative link rules: no external eips/ercs URLs and no local workspace refs.
    if _EXTERNAL_EIP_URL_RE.search(prose):
        errors.append(f"{label}: EIP/ERC links in EIP body must use relative './eip-N.md' paths")
    local_ref = _EIP_LOCAL_REF_RE.search(body)
    if local_ref:
        errors.append(
            f"{label}: EIP body must not reference local workspace file or directory ({local_ref.group(0)!r})"
        )

    # eipw first-mention rule: first prose mention of each EIP-N / ERC-N must be linked as ./eip-N.md.
    seen_eips: set[str] = set()
    for match in _EIP_MENTION_RE.finditer(prose):
        tag = match.group(0)
        num = match.group(2)
        if tag in seen_eips:
            continue
        seen_eips.add(tag)
        expected_link = f"[{tag}](./eip-{num}.md)"
        start = match.start()
        if start == 0 or prose[start - 1 : start - 1 + len(expected_link)] != expected_link:
            errors.append(
                f"{label}: first prose mention of {tag} must be linked as {expected_link}"
            )

    errors.extend(scan_for_leaks(text, label))
    return errors


def check_workspace(root: Path) -> list[str]:
    """Run conformance, cross-artifact constant parity, and leak checks on the workspace."""
    errors: list[str] = []
    eip_path = root / "EIPS" / "eip-8592.md"
    if not eip_path.is_file():
        return [f"missing {eip_path}"]

    eip_text = eip_path.read_text(encoding="utf-8")
    eip_label = eip_path.relative_to(root).as_posix()
    errors.extend(check_eip_document(eip_text, eip_label))

    is_standalone = (
        not (root / "MAGICIANS_POST.md").exists()
        and not (root / "PR_TEMPLATE.md").exists()
        and (root / "LICENSE").is_file()
        and (root / "SECURITY.md").is_file()
    )

    # Scan all companion deliverables for leaks.
    companion_files = [
        root / "README.md",
        *([] if is_standalone else [root / "MAGICIANS_POST.md", root / "PR_TEMPLATE.md"]),
        root / "REVM_BENCH_PLAN.md",
        root / "test_check_eip_sprotect.py",
        root / "check_eest_vectors.py",
        root / "test_check_eest_vectors.py",
        root / "generate_eest_vectors.py",
        root / "eest-vectors" / "sprotect_vectors.json",
        root / "eest-vectors" / "replay.rs",
        root / "bench-sprotect" / "Cargo.toml",
        root / "bench-sprotect" / "src" / "lib.rs",
        root / "bench-sprotect" / "src" / "interpreter.rs",
        root / "bench-sprotect" / "src" / "bin" / "bench_sprotect.rs",
        root / "bench-sprotect" / "src" / "bin" / "bench_sprotect" / "interpreter_bench.rs",
    ]
    for path in companion_files:
        if not path.is_file():
            errors.append(f"missing expected deliverable: {path.relative_to(root)}")
            continue
        rel = str(path.relative_to(root))
        errors.extend(scan_for_leaks(path.read_text(encoding="utf-8"), rel))

    security_path = root / "SECURITY.md"
    if is_standalone and security_path.is_file():
        errors.extend(
            scan_for_leaks(
                security_path.read_text(encoding="utf-8"),
                "SECURITY.md",
                allowed_emails=(SECURITY_CONTACT_EMAIL,),
            )
        )

    for name, value in (
        ("SPROTECT_GAS", SPROTECT_GAS),
        ("SSTORE_BOUND_SURCHARGE", SSTORE_BOUND_SURCHARGE),
    ):
        m_gas_table = re.search(rf"\|\s*`{name}`\s*\|\s*`(\d+)`\s*\|", eip_text)
        m_gas_ref = re.search(rf"^{name}\s*=\s*(\d+)\b", eip_text, flags=re.MULTILINE)
        if not m_gas_table or not m_gas_ref:
            errors.append(
                f"{eip_label}: {name} parameter table or reference constant not found"
            )
            continue
        gas_table = int(m_gas_table.group(1))
        gas_ref = int(m_gas_ref.group(1))
        if not (gas_table == gas_ref == value):
            errors.append(f"{name} mismatch: table={gas_table}, ref={gas_ref}, Python={value}")

    m_ranges_ref = re.search(r"^MAX_LIVE_RANGES\s*=\s*(\d+)\b", eip_text, flags=re.MULTILINE)
    if not m_ranges_ref:
        errors.append(f"{eip_label}: MAX_LIVE_RANGES reference constant not found")
    elif int(m_ranges_ref.group(1)) != MAX_LIVE_RANGES:
        errors.append(
            f"MAX_LIVE_RANGES mismatch: ref={m_ranges_ref.group(1)}, Python={MAX_LIVE_RANGES}"
        )

    rust_lib = root / "bench-sprotect" / "src" / "lib.rs"
    if rust_lib.is_file():
        rust_text = rust_lib.read_text(encoding="utf-8")
        m_rust = re.search(r"pub const DEFAULT_MAX_LIVE_RANGES:\s*usize\s*=\s*(\d+);", rust_text)
        m_eip = re.search(r"\|\s*`MAX_LIVE_RANGES`\s*\|\s*`(\d+)`\s*\|", eip_text)
        if not m_rust:
            errors.append("bench-sprotect/src/lib.rs: DEFAULT_MAX_LIVE_RANGES constant not found")
        if not m_eip:
            errors.append(f"{eip_label}: MAX_LIVE_RANGES parameter table entry not found")
        if m_rust and m_eip:
            rust_val = int(m_rust.group(1))
            eip_val = int(m_eip.group(1))
            if not (rust_val == eip_val == MAX_LIVE_RANGES):
                errors.append(
                    f"MAX_LIVE_RANGES mismatch: EIP={eip_val}, Rust={rust_val}, Python={MAX_LIVE_RANGES}"
                )
        m_depth = re.search(r"pub const DEFAULT_MAX_CALL_DEPTH:\s*usize\s*=\s*(\d+);", rust_text)
        if not m_depth:
            errors.append("bench-sprotect/src/lib.rs: DEFAULT_MAX_CALL_DEPTH constant not found")
        elif int(m_depth.group(1)) != MAX_CALL_DEPTH:
            errors.append(
                f"MAX_CALL_DEPTH mismatch: Rust={m_depth.group(1)}, Python={MAX_CALL_DEPTH}"
            )
        m_surcharge = re.search(r"pub const SSTORE_BOUND_SURCHARGE:\s*u64\s*=\s*(\d+);", rust_text)
        if not m_surcharge:
            errors.append("bench-sprotect/src/lib.rs: SSTORE_BOUND_SURCHARGE constant not found")
        elif int(m_surcharge.group(1)) != SSTORE_BOUND_SURCHARGE:
            errors.append(
                f"SSTORE_BOUND_SURCHARGE mismatch: Rust={m_surcharge.group(1)}, "
                f"Python={SSTORE_BOUND_SURCHARGE}"
            )

    return errors


# ---------------------------------------------------------------------------
# Executable reference state machine for SPROTECT(first, last)
# ---------------------------------------------------------------------------

HALT_BAD_RANGE = "BAD_RANGE"
HALT_RANGE_CAP = "RANGE_CAP"
HALT_PROTECTED_SLOT = "PROTECTED_SLOT"
HALT_PROTECTED_ACCOUNT = "PROTECTED_ACCOUNT"
HALT_STATIC_WRITE = "STATIC_WRITE"
HALT_OUT_OF_GAS = "OUT_OF_GAS"
HALT_DEPTH_LIMIT = "DEPTH_LIMIT"
HALT_STACK_UNDERFLOW = "STACK_UNDERFLOW"
HALT_CREATE_COLLISION = "CREATE_COLLISION"


class ExceptionalHalt(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class RevertError(Exception):
    def __init__(self, output: bytes = b"") -> None:
        super().__init__("REVERT")
        self.output = output


class _StopFrame(Exception):
    """Successful termination of the current frame."""


@dataclass(frozen=True)
class RangeEntry:
    first: int
    last: int


@dataclass(frozen=True)
class CallOutcome:
    success: bool
    output: bytes = b""
    halt_reason: str | None = None
    reverted: bool = False
    gas_left: int = 0
    refund_delta: int = 0


@dataclass(frozen=True)
class HaltEvent:
    depth: int
    account: int
    reason: str


# The type alias is evaluated at import time, including on Python 3.9.
CodeFn = Callable[["FrameContext", bytes], Optional[bytes]]  # noqa: UP045


@dataclass
class AccountRecord:
    code: CodeFn | None = None
    storage: dict[int, int] = field(default_factory=dict)
    balance: int = 0
    delegate_to: int | None = None  # EIP-7702 delegation designator target
    created: bool = False

    def blocks_creation(self) -> bool:
        return (
            self.created
            or self.code is not None
            or self.delegate_to is not None
            or any(self.storage.values())
        )


class SprotectEvm:
    """Reference state machine implementing EIP-8592 semantics."""

    def __init__(
        self,
        max_live_ranges: int = MAX_LIVE_RANGES,
        max_call_depth: int = MAX_CALL_DEPTH,
        sprotect_gas: int = SPROTECT_GAS,
        *,
        sstore_bound_surcharge: int = SSTORE_BOUND_SURCHARGE,
        meter_gas: bool = False,
    ) -> None:
        self.max_live_ranges = max_live_ranges
        self.max_call_depth = max_call_depth
        self.sprotect_gas = sprotect_gas
        self.sstore_bound_surcharge = sstore_bound_surcharge
        self.meter_gas = meter_gas
        self.accounts: dict[int, AccountRecord] = {}
        self._reset_tx_state()

    def _reset_tx_state(self) -> None:
        self.transient: dict[tuple[int, int], int] = {}
        self.warm_slots: set[tuple[int, int]] = set()
        self.warm_accounts: set[int] = set()
        self.live_ranges: dict[int, list[RangeEntry]] = {}
        self.halts: list[HaltEvent] = []
        self.sprotect_gas_charged: int = 0
        self.refund = 0
        self.original_storage = {}
        if self.meter_gas:
            self.original_storage = {
                (address, slot): value
                for address, account in self.accounts.items()
                for slot, value in account.storage.items()
            }

    def deploy(
        self,
        address: int,
        code: CodeFn | None = None,
        storage: dict[int, int] | None = None,
        balance: int = 0,
        delegate_to: int | None = None,
    ) -> int:
        self.accounts[address] = AccountRecord(
            code=code,
            storage=dict(storage or {}),
            balance=balance,
            delegate_to=delegate_to,
        )
        return address

    def _account(self, address: int) -> AccountRecord:
        return self.accounts.setdefault(address, AccountRecord())

    def storage_of(self, address: int, slot: int) -> int:
        return self._account(address).storage.get(slot, 0)

    def _resolve_code(self, address: int) -> CodeFn | None:
        account = self.accounts.get(address)
        if account is not None and account.delegate_to is not None:
            account = self.accounts.get(account.delegate_to)
        return account.code if account is not None else None

    def _snapshot(self) -> tuple:
        accounts_copy = {
            addr: AccountRecord(
                code=acc.code,
                storage=dict(acc.storage),
                balance=acc.balance,
                delegate_to=acc.delegate_to,
                created=acc.created,
            )
            for addr, acc in self.accounts.items()
        }
        return (
            accounts_copy,
            dict(self.transient),
            set(self.warm_slots),
            set(self.warm_accounts),
            self.refund,
        )

    def _restore(self, snap: tuple) -> None:
        (
            self.accounts,
            self.transient,
            self.warm_slots,
            self.warm_accounts,
            self.refund,
        ) = snap

    def _declare_range(self, account: int, first: int, last: int) -> None:
        if not (0 <= first <= MAX_SLOT and 0 <= last <= MAX_SLOT) or first > last:
            raise ExceptionalHalt(HALT_BAD_RANGE)
        entries = self.live_ranges.get(account, ())
        if len(entries) >= self.max_live_ranges:
            raise ExceptionalHalt(HALT_RANGE_CAP)
        self.live_ranges.setdefault(account, []).append(RangeEntry(first=first, last=last))

    def _watermark(self, account: int) -> int:
        """Stack length recorded at frame entry; the only per-frame range state."""
        return len(self.live_ranges.get(account, ()))

    def _release_ranges(self, account: int, watermark: int) -> None:
        """Truncate to the exiting frame's watermark."""
        entries = self.live_ranges.get(account)
        if entries is None:
            return
        del entries[watermark:]
        if not entries:
            del self.live_ranges[account]

    def _is_bound_slot(self, account: int, slot: int, watermark: int) -> bool:
        entries = self.live_ranges.get(account, [])
        return any(e.first <= slot <= e.last for e in entries[:watermark])

    def _execute_frame(
        self,
        *,
        storage_account: int,
        code_account: int,
        caller: int,
        depth: int,
        static: bool,
        data: bytes,
        gas: int,
        initcode: CodeFn | None = None,
    ) -> CallOutcome:
        if depth > self.max_call_depth:
            return CallOutcome(success=False, halt_reason=HALT_DEPTH_LIMIT, gas_left=gas)

        if initcode is not None:
            # The fixture supplies the resolved destination of CREATE or CREATE2.
            self.warm_accounts.add(storage_account)
            account = self.accounts.get(storage_account)
            if account is not None and account.blocks_creation():
                self.halts.append(
                    HaltEvent(depth=depth, account=storage_account, reason=HALT_CREATE_COLLISION)
                )
                return CallOutcome(success=False, halt_reason=HALT_CREATE_COLLISION)

        code = initcode if initcode is not None else self._resolve_code(code_account)
        if code is None:
            return CallOutcome(success=True, gas_left=gas)

        snap = self._snapshot()
        refund_before = self.refund
        watermark = self._watermark(storage_account)
        ctx = FrameContext(
            evm=self,
            address=storage_account,
            caller=caller,
            depth=depth,
            static=static,
            gas=gas,
            watermark=watermark,
        )
        if initcode is not None:
            self._account(storage_account).created = True
        try:
            out = code(ctx, data)
        except _StopFrame:
            out = b""
        except RevertError as rev:
            refund_delta = self.refund - refund_before
            self._restore(snap)
            return CallOutcome(
                success=False, output=rev.output, reverted=True,
                gas_left=ctx.gas, refund_delta=refund_delta,
            )
        except ExceptionalHalt as halt:
            refund_delta = self.refund - refund_before
            self._restore(snap)
            self.halts.append(HaltEvent(depth=depth, account=storage_account, reason=halt.reason))
            return CallOutcome(success=False, halt_reason=halt.reason, refund_delta=refund_delta)
        finally:
            self._release_ranges(storage_account, watermark)
        return CallOutcome(
            success=True, output=out or b"", gas_left=ctx.gas,
            refund_delta=self.refund - refund_before,
        )

    def run_tx(
        self,
        to: int,
        data: bytes = b"",
        caller: int = 0xE0A,
        gas: int = 10_000_000,
    ) -> CallOutcome:
        """Execute a single top-level call frame at depth 0."""
        self._reset_tx_state()
        self.warm_accounts.add(caller)
        self.warm_accounts.add(to)
        outcome = self._execute_frame(
            storage_account=to,
            code_account=to,
            caller=caller,
            depth=0,
            static=False,
            data=data,
            gas=gas,
        )
        assert not self.live_ranges, "live_ranges must be empty after top-level call"
        return outcome

    def run_eip8141_tx(
        self,
        tx_frames: Sequence[tuple[int, bytes]],
        caller: int = 0xE0A,
        gas: int = 10_000_000,
        *,
        verify_frames: Collection[int] = (),
    ) -> list[CallOutcome]:
        """Execute sequential EIP-8141 frames, marking VERIFY indices as static."""
        self._reset_tx_state()
        outcomes: list[CallOutcome] = []
        for index, (target, data) in enumerate(tx_frames):
            self.transient.clear()
            self.warm_accounts.add(caller)
            self.warm_accounts.add(target)
            out = self._execute_frame(
                storage_account=target,
                code_account=target,
                caller=caller,
                depth=0,
                static=index in verify_frames,
                data=data,
                gas=gas,
            )
            assert not self.live_ranges, "live_ranges must be empty after each transaction frame"
            outcomes.append(out)
        return outcomes


class FrameContext:
    """Execution handle passed to contract callables in `SprotectEvm`."""

    def __init__(
        self,
        *,
        evm: SprotectEvm,
        address: int,
        caller: int,
        depth: int,
        static: bool,
        gas: int,
        watermark: int,
    ) -> None:
        self.evm = evm
        self.address = address
        self.caller = caller
        self.depth = depth
        self.static = static
        self.gas = gas
        self.watermark = watermark

    def sprotect_from_stack(self, stack: list[int]) -> None:
        if len(stack) < 2:
            raise ExceptionalHalt(HALT_STACK_UNDERFLOW)
        self.sprotect(stack.pop(), stack.pop())

    def sprotect(self, first: int, last: int) -> None:
        self._charge(self.evm.sprotect_gas)
        self.evm.sprotect_gas_charged += self.evm.sprotect_gas
        self.evm._declare_range(self.address, first, last)

    def sload(self, slot: int) -> int:
        self._charge(SLOAD_WARM if (self.address, slot) in self.evm.warm_slots else SLOAD_COLD)
        self.evm.warm_slots.add((self.address, slot))
        return self.evm.storage_of(self.address, slot)

    def _charge(self, cost: int) -> None:
        if self.gas < cost:
            raise ExceptionalHalt(HALT_OUT_OF_GAS)
        self.gas -= cost

    def _meter_sstore(self, slot: int, value: int) -> None:
        key = (self.address, slot)
        original = self.evm.original_storage.get(key, 0)
        account = self.evm.accounts.get(self.address)
        current = account.storage.get(slot, 0) if account is not None else 0
        cost = SLOAD_WARM
        refund = 0
        if value != current:
            if original == current:
                cost = SSTORE_SET if original == 0 else SSTORE_RESET
                if original != 0 and value == 0:
                    refund = SSTORE_CLEAR_REFUND
            else:
                if original != 0:
                    refund += SSTORE_CLEAR_REFUND * ((value == 0) - (current == 0))
                if value == original:
                    refund += (SSTORE_SET if original == 0 else SSTORE_RESET) - SLOAD_WARM
        cold_surcharge = 0 if key in self.evm.warm_slots else SLOAD_COLD
        bound_surcharge = self.evm.sstore_bound_surcharge if self.watermark > 0 else 0
        self._charge(cost + cold_surcharge + bound_surcharge)
        self.evm.refund += refund

    def sstore(self, slot: int, value: int) -> None:
        if self.static:
            raise ExceptionalHalt(HALT_STATIC_WRITE)
        if self.evm._is_bound_slot(self.address, slot, self.watermark):
            raise ExceptionalHalt(HALT_PROTECTED_SLOT)
        if self.gas <= SSTORE_STIPEND:
            raise ExceptionalHalt(HALT_OUT_OF_GAS)
        if self.evm.meter_gas:
            self._meter_sstore(slot, value)
        # Only warm the slot after the SPROTECT check passes.
        self.evm.warm_slots.add((self.address, slot))
        storage = self.evm._account(self.address).storage
        if value == 0:
            storage.pop(slot, None)
        else:
            storage[slot] = value

    def tload(self, slot: int) -> int:
        return self.evm.transient.get((self.address, slot), 0)

    def tstore(self, slot: int, value: int) -> None:
        if self.static:
            raise ExceptionalHalt(HALT_STATIC_WRITE)
        self.evm.transient[(self.address, slot)] = value

    def delegatecall(self, code_account: int, data: bytes = b"", *, gas_cap: int | None = None) -> CallOutcome:
        return self._call_frame(
            storage_account=self.address,
            code_account=code_account,
            caller=self.caller,
            static=self.static,
            data=data,
            gas_cap=gas_cap,
        )

    def callcode(self, code_account: int, data: bytes = b"", *, gas_cap: int | None = None) -> CallOutcome:
        return self._call_frame(
            storage_account=self.address,
            code_account=code_account,
            caller=self.address,
            static=self.static,
            data=data,
            gas_cap=gas_cap,
        )

    def call(self, target: int, data: bytes = b"", *, gas_cap: int | None = None) -> CallOutcome:
        return self._call_frame(
            storage_account=target,
            code_account=target,
            caller=self.address,
            static=self.static,
            data=data,
            gas_cap=gas_cap,
        )

    def staticcall(self, target: int, data: bytes = b"", *, gas_cap: int | None = None) -> CallOutcome:
        return self._call_frame(
            storage_account=target,
            code_account=target,
            caller=self.address,
            static=True,
            data=data,
            gas_cap=gas_cap,
        )

    def create(self, target: int, initcode: CodeFn, data: bytes = b"") -> CallOutcome:
        if self.static:
            raise ExceptionalHalt(HALT_STATIC_WRITE)
        return self._call_frame(
            storage_account=target, code_account=target, caller=self.address,
            static=False, data=data, initcode=initcode,
        )

    def _call_frame(self, *, gas_cap: int | None = None, **kwargs) -> CallOutcome:
        forwarded = self.gas
        if self.evm.meter_gas:
            forwarded -= forwarded // 64
            if gas_cap is not None:
                forwarded = min(forwarded, gas_cap)
        outcome = self.evm._execute_frame(depth=self.depth + 1, gas=forwarded, **kwargs)
        if self.evm.meter_gas:
            self.gas -= forwarded - outcome.gas_left
        return outcome

    def selfdestruct(self, beneficiary: int) -> None:
        if self.static:
            raise ExceptionalHalt(HALT_STATIC_WRITE)
        if self.watermark > 0:
            raise ExceptionalHalt(HALT_PROTECTED_ACCOUNT)
        self.evm.warm_accounts.add(beneficiary)
        # Fixtures exercise SELFDESTRUCT on predeployed accounts.
        if beneficiary != self.address:
            acc = self.evm._account(self.address)
            self.evm._account(beneficiary).balance += acc.balance
            acc.balance = 0
        raise _StopFrame

    def revert(self, output: bytes = b"") -> None:
        raise RevertError(output)


def main(argv: Iterable[str] = ()) -> int:
    _ = argv
    root = Path(__file__).resolve().parent
    errors = check_workspace(root)
    if errors:
        print("EIP-8592 conformance check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    print(
        f"EIP-8592 conformance check PASSED "
        f"(frontmatter, {len(REQUIRED_SECTIONS)} canonical sections, CC0 footer, "
        f"MAX_LIVE_RANGES={MAX_LIVE_RANGES}, "
        f"SSTORE_BOUND_SURCHARGE={SSTORE_BOUND_SURCHARGE} parity, zero leaks)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
