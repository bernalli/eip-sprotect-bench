// SPDX-License-Identifier: MIT
//! Frame-scoped storage-slot interval firewall table for `SPROTECT(first, last)`.
//!
//! Models the EVM call-frame interval stack with:
//! - One append-only declaration stack per storage account, capped by raw declaration count
//!   (`MAX_LIVE_RANGES`)
//! - O(1) frame entry (record the stack length as a watermark) and O(1) frame exit (truncate to
//!   the watermark), with no per-frame copy, sort, or rebuild
//! - One sorted segment index per account, updated only by `SPROTECT`, for binary-search lookup
//! - Call-depth cap enforcement

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;

pub mod interpreter;

/// Per-account cap on live `SPROTECT` declarations.
pub const DEFAULT_MAX_LIVE_RANGES: usize = 8;

/// Additional gas for a passing `SSTORE` in a bound frame.
pub const SSTORE_BOUND_SURCHARGE: u64 = 20;

/// Deepest call frame. The top-level frame has depth `0`, so `1025` frames can be active.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 1024;

/// Largest index length searched by an early-exiting linear scan instead of binary search.
pub const LINEAR_SCAN_CUTOFF: usize = 8;

/// 20-byte Ethereum storage account address.
pub type Address = [u8; 20];

/// Deterministic helper for constructing test/benchmark addresses.
pub const fn addr(id: u64) -> Address {
    let b = id.to_be_bytes();
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]
}

/// Unsigned 256-bit storage slot key stored in big-endian `u64` limbs.
///
/// Big-endian limb ordering (`limbs[0]` = most significant 64 bits) makes derived
/// lexicographical `Ord` identical to unsigned 256-bit integer comparison.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ONE: Self = Self([0, 0, 0, 1]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self([0, 0, 0, v])
    }

    #[inline]
    pub const fn from_u128(v: u128) -> Self {
        Self([0, 0, (v >> 64) as u64, v as u64])
    }

    #[inline]
    pub const fn from_be_bytes(bytes: [u8; 32]) -> Self {
        Self([
            u64::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            u64::from_be_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            u64::from_be_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            u64::from_be_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
        ])
    }

    /// Returns `self + 1`, saturating at `U256::MAX`.
    #[inline]
    pub const fn saturating_add_one(self) -> Self {
        let (l3, c3) = self.0[3].overflowing_add(1);
        let (l2, c2) = self.0[2].overflowing_add(c3 as u64);
        let (l1, c1) = self.0[1].overflowing_add(c2 as u64);
        let (l0, c0) = self.0[0].overflowing_add(c1 as u64);
        if c0 {
            Self::MAX
        } else {
            Self([l0, l1, l2, l3])
        }
    }

    /// Returns `self - 1`, saturating at `U256::ZERO`.
    #[inline]
    pub const fn saturating_sub_one(self) -> Self {
        let (l3, b3) = self.0[3].overflowing_sub(1);
        let (l2, b2) = self.0[2].overflowing_sub(b3 as u64);
        let (l1, b1) = self.0[1].overflowing_sub(b2 as u64);
        let (l0, b0) = self.0[0].overflowing_sub(b1 as u64);
        if b0 {
            Self::ZERO
        } else {
            Self([l0, l1, l2, l3])
        }
    }
}

/// Inclusive storage slot interval `[first, last]`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Interval {
    pub first: U256,
    pub last: U256,
}

impl Interval {
    #[inline]
    pub const fn new(first: U256, last: U256) -> Result<Self, FirewallError> {
        if first.0[0] > last.0[0]
            || (first.0[0] == last.0[0] && first.0[1] > last.0[1])
            || (first.0[0] == last.0[0] && first.0[1] == last.0[1] && first.0[2] > last.0[2])
            || (first.0[0] == last.0[0]
                && first.0[1] == last.0[1]
                && first.0[2] == last.0[2]
                && first.0[3] > last.0[3])
        {
            Err(FirewallError::InvalidRange { first, last })
        } else {
            Ok(Self { first, last })
        }
    }
}

/// Exceptional halt conditions defined by `SPROTECT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallError {
    /// Attempted an operation requiring an active call frame when the stack is empty.
    NoActiveFrame,
    /// Pushing another call frame would exceed the configured call-depth limit.
    CallDepthExceeded { limit: usize },
    /// `SPROTECT(first, last)` called with `first > last` (wrap-around forbidden).
    InvalidRange { first: U256, last: U256 },
    /// Account already holds `MAX_LIVE_RANGES` live declarations.
    RangeCapExceeded { limit: usize },
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveFrame => write!(f, "no active call frame"),
            Self::CallDepthExceeded { limit } => {
                write!(f, "call depth limit ({limit}) exceeded")
            }
            Self::InvalidRange { first, last } => {
                write!(
                    f,
                    "invalid SPROTECT range: first ({first:?}) > last ({last:?})"
                )
            }
            Self::RangeCapExceeded { limit } => {
                write!(f, "per-account live range cap ({limit}) exceeded")
            }
        }
    }
}

impl std::error::Error for FirewallError {}

/// Part of the lookup index: slots whose earliest covering declaration is `declaration`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Segment {
    interval: Interval,
    /// Position of that declaration in `AccountState::declarations`.
    declaration: usize,
}

/// Live ranges of one storage account.
///
/// `declarations` is the consensus state. `index` is derived from it: sorted, disjoint segments,
/// at most `2 * MAX_LIVE_RANGES - 1` of them. A new declaration only fills uncovered gaps, so
/// existing segments never change and a frame with watermark `w` is bound at a slot iff the
/// segment there has `declaration < w`.
///
/// Truncating `declarations` leaves stale segments behind. They cannot match, because every
/// active frame's watermark is at most `declarations.len()`, and `declare` discards them before
/// their positions are reused.
#[derive(Clone, Debug, Default)]
struct AccountState {
    declarations: Vec<Interval>,
    index: Vec<Segment>,
    /// `declarations.len()` when `index` was last updated.
    indexed: usize,
}

impl AccountState {
    /// Appends a declaration and updates the index. All range-dependent maintenance is here.
    fn declare(&mut self, interval: Interval, scratch: &mut Vec<Segment>) {
        let declaration = self.declarations.len();
        if self.indexed > declaration {
            self.index.retain(|seg| seg.declaration < declaration);
        }

        // Rebuild only the run of segments overlapping `interval`, filling the gaps between them.
        let start = self
            .index
            .partition_point(|seg| seg.interval.last < interval.first);
        let mut end = start;
        let mut cursor = interval.first;
        let mut reached_last = false;
        scratch.clear();
        while end < self.index.len() && self.index[end].interval.first <= interval.last {
            let seg = self.index[end];
            if cursor < seg.interval.first {
                scratch.push(Segment {
                    interval: Interval {
                        first: cursor,
                        last: seg.interval.first.saturating_sub_one(),
                    },
                    declaration,
                });
            }
            scratch.push(seg);
            end += 1;
            if seg.interval.last >= interval.last {
                reached_last = true;
                break;
            }
            cursor = seg.interval.last.saturating_add_one();
        }
        if !reached_last {
            scratch.push(Segment {
                interval: Interval {
                    first: cursor,
                    last: interval.last,
                },
                declaration,
            });
        }
        drop(self.index.splice(start..end, scratch.drain(..)));

        self.declarations.push(interval);
        self.indexed = declaration + 1;
    }

    /// Returns `true` iff one of the first `watermark` declarations covers `slot`.
    #[inline]
    fn binds(&self, slot: U256, watermark: usize) -> bool {
        if self.index.len() <= LINEAR_SCAN_CUTOFF {
            for seg in &self.index {
                if slot < seg.interval.first {
                    return false;
                }
                if slot <= seg.interval.last {
                    return seg.declaration < watermark;
                }
            }
            return false;
        }
        let after = self.index.partition_point(|seg| seg.interval.first <= slot);
        if after == 0 {
            return false;
        }
        let seg = &self.index[after - 1];
        slot <= seg.interval.last && seg.declaration < watermark
    }
}

#[derive(Clone, Copy, Debug)]
struct FrameEntry {
    account: Address,
    /// Position in `FirewallTable::accounts`, or `None` if no range was live for `account` at
    /// entry and this frame has declared none.
    state: Option<usize>,
    /// Length of the account's declaration stack at frame entry.
    watermark: usize,
}

/// Transaction-scoped EVM frame-stack interval table for `SPROTECT`.
#[derive(Clone, Debug)]
pub struct FirewallTable {
    frames: Vec<FrameEntry>,
    /// Kept until `reset`, so positions held by frames stay valid.
    accounts: Vec<AccountState>,
    positions: HashMap<Address, usize>,
    total_live_ranges: usize,
    max_live_ranges: usize,
    max_call_depth: usize,
    scratch: Vec<Segment>,
}

impl Default for FirewallTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallTable {
    /// Creates a table with default EIP limits (`MAX_LIVE_RANGES = 8`, `MAX_CALL_DEPTH = 1024`).
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_LIVE_RANGES, DEFAULT_MAX_CALL_DEPTH)
    }

    /// Creates a table with custom per-account range cap and maximum call depth.
    ///
    /// Depths `0..=max_call_depth` are valid, so `max_call_depth + 1` frames can be active.
    pub fn with_limits(max_live_ranges: usize, max_call_depth: usize) -> Self {
        Self {
            frames: Vec::with_capacity(16),
            accounts: Vec::new(),
            positions: HashMap::new(),
            total_live_ranges: 0,
            max_live_ranges,
            max_call_depth,
            scratch: Vec::new(),
        }
    }

    /// Resets the table for a new top-level transaction (or EIP-8141 transaction frame).
    pub fn reset(&mut self) {
        self.frames.clear();
        self.accounts.clear();
        self.positions.clear();
        self.total_live_ranges = 0;
    }

    /// Enters a new call frame for storage account `account`.
    ///
    /// Records one watermark. Cost does not depend on the number of live ranges.
    #[inline]
    pub fn push_frame(&mut self, account: Address) -> Result<(), FirewallError> {
        // `frames.len()` is the zero-based depth of the frame being entered.
        if self.frames.len() > self.max_call_depth {
            return Err(FirewallError::CallDepthExceeded {
                limit: self.max_call_depth,
            });
        }
        let state = if self.total_live_ranges == 0 {
            None
        } else {
            match self.frames.last() {
                // Same storage account as the caller (`DELEGATECALL`, `CALLCODE`, self-call).
                Some(parent) if parent.account == account && parent.state.is_some() => parent.state,
                _ => self.positions.get(&account).copied(),
            }
        };
        let watermark = state.map_or(0, |i| self.accounts[i].declarations.len());
        self.frames.push(FrameEntry {
            account,
            state,
            watermark,
        });
        Ok(())
    }

    /// Exits the current call frame (for `STOP`, `RETURN`, `REVERT`, or exceptional halt),
    /// unconditionally dropping all ranges declared by that frame.
    ///
    /// Truncates one stack of `Copy` values. Cost does not depend on the number of live ranges.
    #[inline]
    pub fn pop_frame(&mut self) -> Result<(), FirewallError> {
        let frame = self.frames.pop().ok_or(FirewallError::NoActiveFrame)?;
        if let Some(i) = frame.state {
            let declarations = &mut self.accounts[i].declarations;
            self.total_live_ranges -= declarations.len() - frame.watermark;
            declarations.truncate(frame.watermark);
        }
        Ok(())
    }

    /// Declares an inclusive protected storage interval `[first, last]` in the active frame.
    ///
    /// Does not bind the declaring frame itself; binds all descendants executing with
    /// the same storage account until this frame exits.
    pub fn sprotect(&mut self, first: U256, last: U256) -> Result<(), FirewallError> {
        let frame = self.frames.last_mut().ok_or(FirewallError::NoActiveFrame)?;
        let interval = Interval::new(first, last)?;
        let live = frame
            .state
            .map_or(0, |i| self.accounts[i].declarations.len());
        if live >= self.max_live_ranges {
            return Err(FirewallError::RangeCapExceeded {
                limit: self.max_live_ranges,
            });
        }

        let i = match frame.state {
            Some(i) => i,
            None => {
                let accounts = &mut self.accounts;
                let i = *self.positions.entry(frame.account).or_insert_with(|| {
                    accounts.push(AccountState::default());
                    accounts.len() - 1
                });
                frame.state = Some(i);
                i
            }
        };
        self.accounts[i].declare(interval, &mut self.scratch);
        self.total_live_ranges += 1;
        Ok(())
    }

    /// Hot-path `SSTORE` firewall check for the active call frame, using the sorted index.
    ///
    /// Returns `true` iff any ancestor frame on the active storage account declared
    /// an interval covering `slot`.
    #[inline]
    pub fn is_protected(&self, slot: U256) -> bool {
        match self.binding_state() {
            Some((state, watermark)) => state.binds(slot, watermark),
            None => false,
        }
    }

    /// Same result as [`Self::is_protected`], computed by scanning the raw declarations.
    ///
    /// This is the simplest conforming check and serves as the baseline for the index.
    #[inline]
    pub fn is_protected_linear(&self, slot: U256) -> bool {
        match self.binding_state() {
            Some((state, watermark)) => state.declarations[..watermark]
                .iter()
                .any(|iv| iv.first <= slot && slot <= iv.last),
            None => false,
        }
    }

    /// Returns `true` iff any ancestor frame protects at least one range on the active account.
    ///
    /// Used by `SELFDESTRUCT` and `SETSELFDELEGATE` guards.
    #[inline]
    pub fn has_ancestor_protection(&self) -> bool {
        self.binding_state().is_some()
    }

    /// Number of active frames (`0` when none, `1` in the top-level frame at EVM depth `0`).
    #[inline]
    pub fn frame_depth(&self) -> usize {
        self.frames.len()
    }

    /// Total live raw declarations across all accounts.
    #[inline]
    pub fn total_live_ranges(&self) -> usize {
        self.total_live_ranges
    }

    /// Number of raw live declarations currently active for `account`.
    pub fn account_live_ranges(&self, account: Address) -> usize {
        self.positions
            .get(&account)
            .map_or(0, |&i| self.accounts[i].declarations.len())
    }

    /// Number of index segments searched by `is_protected` in the active frame.
    pub fn active_index_len(&self) -> usize {
        self.binding_state()
            .map_or(0, |(state, _)| state.index.len())
    }

    /// Account state and watermark of the active frame, or `None` if nothing binds it.
    #[inline]
    fn binding_state(&self) -> Option<(&AccountState, usize)> {
        let frame = self.frames.last()?;
        if frame.watermark == 0 {
            return None;
        }
        frame.state.map(|i| (&self.accounts[i], frame.watermark))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACC_A: Address = addr(0xA11CE);
    const ACC_B: Address = addr(0xB0B);

    fn u(v: u64) -> U256 {
        U256::from_u64(v)
    }

    /// Index of `account` as `(first, last, declaration)` tuples, including stale segments.
    fn index_of(tbl: &FirewallTable, account: Address) -> Vec<(U256, U256, usize)> {
        tbl.accounts[tbl.positions[&account]]
            .index
            .iter()
            .map(|seg| (seg.interval.first, seg.interval.last, seg.declaration))
            .collect()
    }

    #[test]
    fn u256_bounds_and_carry_across_limbs_in_index() {
        let before = U256([0, u64::MAX, u64::MAX, u64::MAX]);
        let after = U256([1, 0, 0, 0]);
        let mut bytes = [0; 32];
        bytes[7] = 1;
        assert_eq!(U256::from_be_bytes(bytes), after);
        assert_eq!(before.saturating_add_one(), after);
        assert_eq!(after.saturating_sub_one(), before);
        assert_eq!(U256::MAX.saturating_add_one(), U256::MAX);
        assert_eq!(U256::ZERO.saturating_sub_one(), U256::ZERO);

        // The gap below an existing segment ends at `first - 1`.
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(after, U256::MAX).unwrap();
        tbl.sprotect(U256::ZERO, U256::MAX).unwrap();
        assert_eq!(
            index_of(&tbl, ACC_A),
            [(U256::ZERO, before, 1), (after, U256::MAX, 0)]
        );

        // The gap above an existing segment starts at `last + 1`.
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(U256::ZERO, before).unwrap();
        tbl.sprotect(U256::ZERO, U256::MAX).unwrap();
        assert_eq!(
            index_of(&tbl, ACC_A),
            [(U256::ZERO, before, 0), (after, U256::MAX, 1)]
        );
    }

    #[test]
    fn empty_table_fast_path() {
        let mut tbl = FirewallTable::new();
        assert!(!tbl.is_protected(U256::ZERO));
        assert!(!tbl.has_ancestor_protection());
        assert_eq!(tbl.pop_frame(), Err(FirewallError::NoActiveFrame));
        assert_eq!(
            tbl.sprotect(U256::ZERO, U256::ONE),
            Err(FirewallError::NoActiveFrame)
        );

        tbl.push_frame(ACC_A).unwrap();
        assert!(!tbl.is_protected(u(42)));
        assert!(!tbl.has_ancestor_protection());
        assert_eq!(tbl.active_index_len(), 0);
        tbl.pop_frame().unwrap();
        assert_eq!(tbl.total_live_ranges(), 0);
    }

    #[test]
    fn wrap_around_first_gt_last_rejected() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();

        let inverted = [
            (U256::ONE, U256::ZERO),
            (U256::MAX, U256::ZERO),
            (U256::MAX, U256::MAX.saturating_sub_one()),
            (u(20), u(10)),
        ];
        for (first, last) in inverted {
            assert_eq!(
                tbl.sprotect(first, last),
                Err(FirewallError::InvalidRange { first, last })
            );
        }
        assert_eq!(tbl.total_live_ranges(), 0);
        assert_eq!(tbl.account_live_ranges(ACC_A), 0);

        // Child frame sees zero protection after rejected declarations.
        tbl.push_frame(ACC_A).unwrap();
        assert!(!tbl.is_protected(U256::ZERO));
        assert!(!tbl.is_protected(U256::MAX));
        assert!(!tbl.has_ancestor_protection());
    }

    #[test]
    fn inclusive_bounds_and_extremes() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(u(10), u(20)).unwrap();
        tbl.sprotect(U256::ZERO, U256::ZERO).unwrap();
        tbl.sprotect(U256::MAX, U256::MAX).unwrap();

        // Declaring frame itself can write everything.
        assert!(!tbl.is_protected(U256::ZERO));
        assert!(!tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(U256::MAX));

        // Child frame is bound inclusively.
        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(U256::ZERO));
        assert!(!tbl.is_protected(U256::ONE));
        assert!(!tbl.is_protected(u(9)));
        assert!(tbl.is_protected(u(10)));
        assert!(tbl.is_protected(u(15)));
        assert!(tbl.is_protected(u(20)));
        assert!(!tbl.is_protected(u(21)));
        assert!(!tbl.is_protected(U256::MAX.saturating_sub_one()));
        assert!(tbl.is_protected(U256::MAX));
    }

    #[test]
    fn overlapping_declarations_fill_only_uncovered_gaps() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();

        // Overlapping + adjacent + duplicate + U256::MAX boundary.
        let max_minus_one = U256::MAX.saturating_sub_one();
        tbl.sprotect(u(21), u(30)).unwrap();
        tbl.sprotect(u(10), u(20)).unwrap();
        tbl.sprotect(u(15), u(35)).unwrap();
        tbl.sprotect(u(10), u(20)).unwrap();
        tbl.sprotect(max_minus_one, max_minus_one).unwrap();
        tbl.sprotect(U256::MAX, U256::MAX).unwrap();

        // Raw quota tracks all 6 declarations, including the one that added no segment.
        assert_eq!(tbl.account_live_ranges(ACC_A), 6);
        assert_eq!(
            index_of(&tbl, ACC_A),
            [
                (u(10), u(20), 1),
                (u(21), u(30), 0),
                (u(31), u(35), 2),
                (max_minus_one, max_minus_one, 4),
                (U256::MAX, U256::MAX, 5),
            ]
        );

        tbl.push_frame(ACC_A).unwrap();
        for (slot, expected) in [(9, false), (10, true), (20, true), (21, true)] {
            assert_eq!(tbl.is_protected(u(slot)), expected, "slot {slot}");
        }
        for (slot, expected) in [(30, true), (31, true), (35, true), (36, false)] {
            assert_eq!(tbl.is_protected(u(slot)), expected, "slot {slot}");
        }
        assert!(tbl.is_protected(max_minus_one));
        assert!(tbl.is_protected(U256::MAX));
    }

    #[test]
    fn binary_search_at_cap_matches_oracle() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();

        // 7 disjoint intervals: [100*i + 10, 100*i + 20] for i in 0..7.
        let mut expected = Vec::new();
        for i in (0u64..7).rev() {
            let first = u(i * 100 + 10);
            let last = u(i * 100 + 20);
            tbl.sprotect(first, last).unwrap();
            expected.push((first, last));
        }

        // The 8th declaration, made by a child, fills the 8 gaps around them. The resulting 15
        // segments exceed `LINEAR_SCAN_CUTOFF`, so every lookup below uses binary search.
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(U256::ZERO, u(650)).unwrap();
        assert_eq!(tbl.account_live_ranges(ACC_A), DEFAULT_MAX_LIVE_RANGES);

        let check = |tbl: &FirewallTable, expected: &[(U256, U256)]| {
            assert_eq!(tbl.active_index_len(), 15);
            assert!(tbl.active_index_len() > LINEAR_SCAN_CUTOFF);
            for i in 0u64..8 {
                let base = i * 100;
                for p in [
                    base,
                    base + 9,
                    base + 10,
                    base + 15,
                    base + 20,
                    base + 21,
                    base + 50,
                    base + 51,
                ] {
                    let slot = u(p);
                    let oracle = expected.iter().any(|&(f, l)| f <= slot && slot <= l);
                    assert_eq!(tbl.is_protected(slot), oracle, "mismatch at slot {p}");
                    assert_eq!(tbl.is_protected_linear(slot), oracle, "linear, slot {p}");
                }
            }
            assert!(!tbl.is_protected(U256::MAX));
        };

        // The child is bound by its parent's 7 intervals only. A grandchild is bound by all 8.
        check(&tbl, &expected);
        tbl.push_frame(ACC_A).unwrap();
        expected.push((U256::ZERO, u(650)));
        check(&tbl, &expected);
    }

    #[test]
    fn frame_transitions_leave_index_untouched_and_next_declaration_prunes() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        for i in 0..7u64 {
            tbl.sprotect(u(i * 100 + 10), u(i * 100 + 20)).unwrap();
        }
        let parent_index = index_of(&tbl, ACC_A);

        // Entering and leaving frames that declare nothing changes neither stack nor index.
        for _ in 0..3 {
            tbl.push_frame(ACC_A).unwrap();
            assert!(tbl.is_protected(u(15)));
            tbl.push_frame(ACC_B).unwrap();
            tbl.pop_frame().unwrap();
            tbl.pop_frame().unwrap();
            assert_eq!(index_of(&tbl, ACC_A), parent_index);
            assert_eq!(tbl.account_live_ranges(ACC_A), 7);
        }

        // A child declares everything, filling 8 gaps: the maximum index of 2 * 8 - 1.
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(U256::ZERO, U256::MAX).unwrap();
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(50)));
        tbl.push_frame(ACC_A).unwrap();
        assert_eq!(tbl.active_index_len(), 2 * DEFAULT_MAX_LIVE_RANGES - 1);
        for slot in [U256::ZERO, u(15), u(50), U256::MAX] {
            assert!(tbl.is_protected(slot));
        }
        tbl.pop_frame().unwrap();
        tbl.pop_frame().unwrap();

        // Exit truncated the stack only. Stale segments remain but do not bind a sibling.
        assert_eq!(tbl.account_live_ranges(ACC_A), 7);
        assert_eq!(index_of(&tbl, ACC_A).len(), 15);
        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(50)));

        // Reusing the freed stack position must not revive them.
        tbl.sprotect(u(5), u(5)).unwrap();
        assert_eq!(index_of(&tbl, ACC_A).len(), 8);
        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(u(5)));
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(50)));
        assert!(!tbl.is_protected(U256::MAX));
    }

    #[test]
    fn random_call_trees_match_linear_scan_and_depth_tagged_oracle() {
        const CAP: usize = 8;
        const DEPTH: usize = 16;

        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = |bound: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % bound
        };

        let mut tbl = FirewallTable::with_limits(CAP, DEPTH);
        let mut frames: Vec<Address> = Vec::new();
        // (account, first, last, declaring depth)
        let mut oracle: Vec<(Address, u64, u64, usize)> = Vec::new();

        for step in 0..20_000 {
            match next(6) {
                0 | 1 => {
                    let account = if next(3) == 0 { ACC_B } else { ACC_A };
                    let pushed = tbl.push_frame(account);
                    if frames.len() <= DEPTH {
                        pushed.unwrap();
                        frames.push(account);
                    } else {
                        assert_eq!(
                            pushed,
                            Err(FirewallError::CallDepthExceeded { limit: DEPTH })
                        );
                    }
                }
                2 | 3 => {
                    if frames.pop().is_some() {
                        let depth = frames.len();
                        oracle.retain(|entry| entry.3 < depth);
                        tbl.pop_frame().unwrap();
                    }
                }
                _ => {
                    if let Some(&account) = frames.last() {
                        let first = next(40);
                        let last = first + next(10);
                        let live = oracle.iter().filter(|entry| entry.0 == account).count();
                        let declared = tbl.sprotect(u(first), u(last));
                        if live < CAP {
                            declared.unwrap();
                            oracle.push((account, first, last, frames.len() - 1));
                        } else {
                            assert_eq!(
                                declared,
                                Err(FirewallError::RangeCapExceeded { limit: CAP })
                            );
                        }
                    }
                }
            }

            assert_eq!(tbl.total_live_ranges(), oracle.len());
            let Some(&account) = frames.last() else {
                continue;
            };
            let depth = frames.len() - 1;
            for slot in 0..51u64 {
                let expected = oracle.iter().any(|&(a, first, last, d)| {
                    a == account && d < depth && first <= slot && slot <= last
                });
                assert_eq!(
                    tbl.is_protected(u(slot)),
                    expected,
                    "step {step}, slot {slot}"
                );
                assert_eq!(
                    tbl.is_protected_linear(u(slot)),
                    expected,
                    "linear, step {step}, slot {slot}"
                );
            }
        }
    }

    #[test]
    fn revert_unwinding_restores_exact_parent_state() {
        let mut tbl = FirewallTable::new();
        // Depth 0: A protects [10, 20].
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(u(10), u(20)).unwrap();

        // Depth 1 (DELEGATECALL): A adds overlapping [15, 35].
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(u(15), u(35)).unwrap();
        // Depth 1 is bound by [10, 20] only, NOT its own [15, 35].
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(25)));

        // Depth 2: bound by the union [10, 35].
        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(u(15)));
        assert!(tbl.is_protected(u(25)));
        assert!(tbl.is_protected(u(35)));

        // Depth 2 reverts -> back to Depth 1 (only [10, 20] binds Depth 1).
        tbl.pop_frame().unwrap();
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(25)));

        // Depth 1 reverts -> its [15, 35] is dropped; Depth 0 has 1 raw declaration.
        tbl.pop_frame().unwrap();
        assert_eq!(tbl.account_live_ranges(ACC_A), 1);
        assert!(!tbl.is_protected(u(15)));

        // Sibling at Depth 1 sees [10, 20], NOT [15, 35].
        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(25)));
    }

    #[test]
    fn reentry_isolation_across_accounts() {
        let mut tbl = FirewallTable::new();
        // Depth 0: A protects [10, 20].
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(u(10), u(20)).unwrap();

        // Depth 1: CALL to B. B is NOT bound by A's ranges.
        tbl.push_frame(ACC_B).unwrap();
        assert!(!tbl.is_protected(u(15)));
        assert!(!tbl.has_ancestor_protection());
        // B protects [50, 60] in B's own namespace.
        tbl.sprotect(u(50), u(60)).unwrap();

        // Depth 2: B calls back into A (re-entry A -> B -> A).
        // Inner A MUST be bound by outer A ([10, 20]), NOT by B ([50, 60]).
        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(u(15)));
        assert!(!tbl.is_protected(u(55)));
        assert!(tbl.has_ancestor_protection());

        // Depth 3: inner A calls B. Inner B MUST be bound by outer B ([50, 60]), NOT A.
        tbl.push_frame(ACC_B).unwrap();
        assert!(tbl.is_protected(u(55)));
        assert!(!tbl.is_protected(u(15)));

        // Unwind all frames cleanly.
        tbl.pop_frame().unwrap();
        tbl.pop_frame().unwrap();
        tbl.pop_frame().unwrap();
        assert_eq!(tbl.account_live_ranges(ACC_B), 0);
        assert_eq!(tbl.account_live_ranges(ACC_A), 1);
        tbl.pop_frame().unwrap();
        assert_eq!(tbl.total_live_ranges(), 0);
    }

    #[test]
    fn range_cap_per_account_and_recovery_on_exit() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        for i in 0..5u64 {
            tbl.sprotect(u(i), u(i)).unwrap();
        }

        // Child on A uses remaining 3 slots (total 8), 9th fails.
        tbl.push_frame(ACC_A).unwrap();
        for i in 5..8u64 {
            tbl.sprotect(u(i), u(i)).unwrap();
        }
        assert_eq!(
            tbl.sprotect(u(999), u(999)),
            Err(FirewallError::RangeCapExceeded {
                limit: DEFAULT_MAX_LIVE_RANGES
            })
        );

        // Account B has its own independent 8-range quota.
        tbl.push_frame(ACC_B).unwrap();
        for i in 0..8u64 {
            tbl.sprotect(u(i), u(i)).unwrap();
        }
        assert_eq!(
            tbl.sprotect(u(8), u(8)),
            Err(FirewallError::RangeCapExceeded {
                limit: DEFAULT_MAX_LIVE_RANGES
            })
        );
        tbl.pop_frame().unwrap(); // B exits -> frees all 8 of B's ranges
        assert_eq!(tbl.account_live_ranges(ACC_B), 0);

        tbl.pop_frame().unwrap(); // Child A exits -> frees 3 of A's ranges
        assert_eq!(tbl.account_live_ranges(ACC_A), 5);
        tbl.sprotect(u(1000), u(1000)).unwrap();
        assert_eq!(tbl.account_live_ranges(ACC_A), 6);
    }

    #[test]
    fn call_depth_cap_enforced() {
        let mut tbl = FirewallTable::with_limits(DEFAULT_MAX_LIVE_RANGES, 8);
        for _ in 0..=8 {
            tbl.push_frame(ACC_A).unwrap();
        }
        assert_eq!(
            tbl.push_frame(ACC_A),
            Err(FirewallError::CallDepthExceeded { limit: 8 })
        );
        assert_eq!(tbl.frame_depth(), 9);
    }

    #[test]
    fn default_limit_allows_1025_frames_with_cross_account_reentry() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(u(10), u(20)).unwrap();

        // Alternate accounts, so every nested frame on A is an `A -> B -> A` re-entry.
        for depth in 1..=1024 {
            let account = if depth % 2 == 0 { ACC_A } else { ACC_B };
            tbl.push_frame(account).unwrap();
            assert_eq!(
                tbl.is_protected(u(15)),
                account == ACC_A,
                "EVM depth {depth}"
            );
        }
        assert_eq!(tbl.frame_depth(), 1025);
        assert_eq!(
            tbl.push_frame(ACC_B),
            Err(FirewallError::CallDepthExceeded { limit: 1024 })
        );

        // The rejected entry created no frame, so exactly 1025 exits unwind the table.
        for _ in 0..1025 {
            tbl.pop_frame().unwrap();
        }
        assert_eq!(tbl.pop_frame(), Err(FirewallError::NoActiveFrame));
        assert_eq!(tbl.total_live_ranges(), 0);
    }

    #[test]
    fn window_exclusion_leaves_only_window_writable() {
        let mut tbl = FirewallTable::new();
        tbl.push_frame(ACC_A).unwrap();
        tbl.sprotect(U256::ZERO, u(99)).unwrap();
        tbl.sprotect(u(110), U256::MAX).unwrap();

        tbl.push_frame(ACC_A).unwrap();
        assert!(tbl.is_protected(U256::ZERO));
        assert!(tbl.is_protected(u(99)));
        assert!(!tbl.is_protected(u(100)));
        assert!(!tbl.is_protected(u(109)));
        assert!(tbl.is_protected(u(110)));
        assert!(tbl.is_protected(U256::MAX));
    }
}
