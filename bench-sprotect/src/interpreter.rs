// SPDX-License-Identifier: MIT
//! Standalone bytecode interpreter for the SPROTECT dispatch benchmark.
//!
//! Calls take a one-byte code entry index. CALL uses the entry's storage account;
//! DELEGATECALL preserves the caller's. Multiple entries may use the same account
//! to model re-entry. This harness models slot values and their rollback. Gas,
//! access-list bookkeeping, and additional vector opcodes are test-only.

#![forbid(unsafe_code)]

use std::collections::HashMap;

use crate::{Address, FirewallError, FirewallTable, DEFAULT_MAX_CALL_DEPTH, U256};
#[cfg(test)]
use crate::SSTORE_BOUND_SURCHARGE;

pub mod opcode {
    #[cfg(test)]
    pub const CREATE: u8 = 0xf0;
    #[cfg(test)]
    pub const CREATE2: u8 = 0xf5;
    #[cfg(test)]
    pub const SLOAD: u8 = 0x54;
    #[cfg(test)]
    pub const CALLCODE: u8 = 0xf2;
    #[cfg(test)]
    pub const STATICCALL: u8 = 0xfa;
    #[cfg(test)]
    pub const SELFDESTRUCT: u8 = 0xff;
    pub const STOP: u8 = 0x00;
    pub const SSTORE: u8 = 0x55;
    pub const TSTORE: u8 = 0x5d;
    pub const PUSH32: u8 = 0x7f;
    pub const CALL: u8 = 0xf1;
    pub const RETURN: u8 = 0xf3;
    pub const DELEGATECALL: u8 = 0xf4;
    pub const REVERT: u8 = 0xfd;

    // Private to this bytecode format. The EIP opcode assignment is pending.
    pub const SPROTECT: u8 = 0xb0;
    pub const POP2: u8 = 0xb1;
    pub const PAUSE: u8 = 0xb2;
    // Followed by little-endian u32 iteration count and absolute loop start.
    pub const REPEAT: u8 = 0xb3;
    // Consume a one-byte operand, for the frame-loop control.
    pub const SKIP: u8 = 0xb4;
    #[cfg(test)]
    pub const CALL_WITH_GAS: u8 = 0xb5;
}

use opcode::*;

pub struct Entry<'a> {
    pub account: Address,
    pub code: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    #[cfg(test)]
    StaticWrite,
    #[cfg(test)]
    ProtectedAccount,
    #[cfg(test)]
    OutOfGas,
    #[cfg(test)]
    CreateCollision,
    BadBytecode,
    StackUnderflow,
    CallDepth,
    Firewall(FirewallError),
    ProtectedSlot(U256),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Success,
    Revert,
    Halt(Halt),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    Paused,
    Exited(Exit),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub account: Address,
    pub depth: usize,
    pub exit: Exit,
}

type Key = (Address, U256);

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct State {
    pub(crate) persistent: HashMap<Key, U256>,
    pub(crate) transient: HashMap<Key, U256>,
}

impl State {
    pub fn seed(&mut self, account: Address, slot: U256, value: U256) {
        self.persistent.insert((account, slot), value);
    }

    pub fn value(&self, account: Address, slot: U256, transient: bool) -> U256 {
        let slots = if transient {
            &self.transient
        } else {
            &self.persistent
        };
        slots.get(&(account, slot)).copied().unwrap_or_default()
    }

    fn slots_mut(&mut self, transient: bool) -> &mut HashMap<Key, U256> {
        if transient {
            &mut self.transient
        } else {
            &mut self.persistent
        }
    }
}

struct Undo {
    key: Key,
    previous: Option<U256>,
    transient: bool,
}

struct Frame<'a> {
    #[cfg(test)]
    read_only: bool,
    #[cfg(test)]
    warm_base: usize,
    #[cfg(test)]
    account_base: usize,
    #[cfg(test)]
    created_base: usize,
    #[cfg(test)]
    is_initcode: bool,
    #[cfg(test)]
    refund_base: i64,
    #[cfg(test)]
    gas: Option<Gas>,
    account: Address,
    code: &'a [u8],
    pc: usize,
    stack_base: usize,
    journal_base: usize,
    repeats_left: u32,
}

impl Frame<'_> {
    #[inline]
    fn read<const N: usize>(&mut self) -> Result<[u8; N], Halt> {
        let end = self.pc + N;
        let bytes = self.code.get(self.pc..end).ok_or(Halt::BadBytecode)?;
        self.pc = end;
        Ok(bytes.try_into().expect("fixed-length operand"))
    }

    #[cfg(test)]
    fn charge(&mut self, cost: u64) -> Result<(), Halt> {
        if let Some(gas) = &mut self.gas {
            gas.left = gas.left.checked_sub(cost).ok_or(Halt::OutOfGas)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn forwarded_gas(&self, cap: u64) -> Option<u64> {
        self.gas.map(|gas| cap.min(gas.left - gas.left / 64))
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct Gas {
    initial: u64,
    left: u64,
}

#[cfg(test)]
impl Gas {
    fn new(initial: u64) -> Self {
        Self {
            initial,
            left: initial,
        }
    }
}

pub struct Counters {
    pub opcodes: [usize; 256],
    pub persistent_accesses: usize,
}

/// Keep vector instrumentation out of both timed benchmark builds.
#[cfg(test)]
#[derive(Default)]
pub struct Trace {
    pub exits: Vec<(usize, Address, Exit)>,
    pub warm_slots: Vec<Key>,
    pub warm_accounts: Vec<Address>,
    pub sload_gas: Vec<usize>,
    pub sprotect_gas: usize,
    pub deployed: Vec<Address>,
    pub creation_targets: Vec<Address>,
    pub frame_gas: Vec<(u64, u64, i64)>,
    pub refund: i64,
    // A creation occupies its address during initcode but has runtime code only after success.
    created: Vec<(Address, bool)>,
    original_slots: HashMap<Key, U256>,
}

#[cfg(test)]
impl Trace {
    pub fn has_runtime_code(&self, account: Address) -> bool {
        !self.creation_targets.contains(&account) || self.created.contains(&(account, true))
    }
}

/// Both builds use the same dispatch loop. Only B1 instantiates the firewall.
/// INSPECT enables counters for untimed validation.
pub struct Interpreter<'a, const PROTECT: bool, const INSPECT: bool = false> {
    #[cfg(test)]
    pub trace: Trace,
    entries: &'a [Entry<'a>],
    frames: Vec<Frame<'a>>,
    stack: Vec<U256>,
    journal: Vec<Undo>,
    firewall: Option<FirewallTable>,
    pub state: State,
    pub failures: Vec<Failure>,
    pub counters: Counters,
}

impl<'a, const PROTECT: bool, const INSPECT: bool> Interpreter<'a, PROTECT, INSPECT> {
    /// Begin a fresh execution at the first code entry.
    pub fn new(entries: &'a [Entry<'a>], state: State) -> Self {
        let root = &entries[0];
        let mut vm = Self {
            #[cfg(test)]
            trace: Trace::default(),
            entries,
            frames: Vec::new(),
            stack: Vec::new(),
            journal: Vec::new(),
            firewall: PROTECT.then(FirewallTable::new),
            state,
            failures: Vec::new(),
            counters: Counters {
                opcodes: [0; 256],
                persistent_accesses: 0,
            },
        };
        vm.enter(root.account, root.code).expect("initial frame");
        vm
    }

    /// Inspect the active firewall table, if `PROTECT` is enabled.
    pub fn firewall(&self) -> Option<&FirewallTable> {
        self.firewall.as_ref()
    }

    /// Preserve earlier transaction frames' accesses across a top-level revert.
    #[cfg(test)]
    pub fn resume_trace(&mut self, trace: Trace) {
        assert_eq!(self.frames.len(), 1);
        self.frames[0].warm_base = trace.warm_slots.len();
        self.frames[0].account_base = trace.warm_accounts.len();
        self.frames[0].created_base = trace.created.len();
        self.frames[0].refund_base = trace.refund;
        self.trace = trace;
    }

    #[cfg(test)]
    pub fn meter_gas(&mut self, gas: u64) {
        self.frames[0].gas = Some(Gas::new(gas));
    }

    /// Run until the program exits or reaches the benchmarking pause opcode.
    pub fn run(&mut self) -> Run {
        loop {
            #[cfg(test)]
            let (warm_before, accounts_before, accesses_before, journal_before, refund_before) = (
                self.trace.warm_slots.len(),
                self.trace.warm_accounts.len(),
                self.counters.persistent_accesses,
                self.journal.len(),
                self.trace.refund,
            );
            let exit = match self.step() {
                Ok(None) => continue,
                Ok(Some(Run::Paused)) => return Run::Paused,
                Ok(Some(Run::Exited(exit))) => exit,
                Err(halt) => {
                    #[cfg(test)]
                    {
                        assert_eq!(
                            self.trace.warm_slots.len(),
                            warm_before,
                            "halted opcode warmed storage slot before rollback: {halt:?}"
                        );
                        assert_eq!(
                            self.trace.warm_accounts.len(),
                            accounts_before,
                            "halted opcode warmed account before rollback: {halt:?}"
                        );
                        assert_eq!(
                            self.counters.persistent_accesses, accesses_before,
                            "halted opcode counted persistent access before rollback: {halt:?}"
                        );
                        assert_eq!(
                            self.journal.len(),
                            journal_before,
                            "halted opcode mutated storage journal before rollback: {halt:?}"
                        );
                        assert_eq!(self.trace.refund, refund_before);
                    }
                    Exit::Halt(halt)
                }
            };
            self.leave(exit);
            if self.frames.is_empty() {
                return Run::Exited(exit);
            }
        }
    }

    #[inline]
    fn step(&mut self) -> Result<Option<Run>, Halt> {
        let frame = self.frames.last_mut().expect("active frame");
        let [opcode] = frame.read()?;
        if INSPECT {
            self.counters.opcodes[opcode as usize] += 1;
        }
        #[cfg(test)]
        let (opcode, capped) = if opcode == CALL_WITH_GAS {
            let [call] = frame.read()?;
            if !matches!(call, CALL | CALLCODE | DELEGATECALL | STATICCALL) {
                return Err(Halt::BadBytecode);
            }
            (call, true)
        } else {
            (opcode, false)
        };
        #[cfg(test)]
        if frame.read_only && matches!(opcode, SSTORE | TSTORE | SELFDESTRUCT | CREATE | CREATE2) {
            return Err(Halt::StaticWrite);
        }
        // CALLCODE shares storage like DELEGATECALL. STATICCALL uses the target
        // account and sets the read-only flag for the entire subtree.
        #[cfg(test)]
        let read_only = frame.read_only || opcode == STATICCALL;
        #[cfg(test)]
        let opcode = match opcode {
            CALLCODE => DELEGATECALL,
            STATICCALL => CALL,
            other => other,
        };
        match opcode {
            STOP | RETURN => return Ok(Some(Run::Exited(Exit::Success))),
            REVERT => return Ok(Some(Run::Exited(Exit::Revert))),
            PAUSE => return Ok(Some(Run::Paused)),
            PUSH32 => self.stack.push(U256::from_be_bytes(frame.read()?)),
            POP2 => {
                self.pop_pair()?;
            }
            SPROTECT if PROTECT => {
                let (first, last) = self.pop_pair()?;
                #[cfg(test)]
                let (warm_before, accounts_before, accesses_before) = (
                    self.trace.warm_slots.len(),
                    self.trace.warm_accounts.len(),
                    self.counters.persistent_accesses,
                );
                #[cfg(test)]
                {
                    self.frames.last_mut().unwrap().charge(100)?;
                    self.trace.sprotect_gas += 100;
                }
                self.firewall
                    .as_mut()
                    .expect("enabled firewall")
                    .sprotect(first, last)
                    .map_err(Halt::Firewall)?;
                #[cfg(test)]
                {
                    assert_eq!(self.trace.warm_slots.len(), warm_before);
                    assert_eq!(self.trace.warm_accounts.len(), accounts_before);
                    assert_eq!(self.counters.persistent_accesses, accesses_before);
                }
            }
            #[cfg(test)]
            SLOAD => {
                if self.stack.len() == frame.stack_base {
                    return Err(Halt::StackUnderflow);
                }
                let slot = self.stack.pop().unwrap();
                let key = (frame.account, slot);
                let warm = self.trace.warm_slots.contains(&key);
                let cost = if warm { SLOAD_WARM } else { SLOAD_COLD };
                frame.charge(cost)?;
                self.trace.sload_gas.push(cost as usize);
                self.trace.warm_slots.push(key);
                self.counters.persistent_accesses += 1;
                self.stack
                    .push(self.state.value(frame.account, slot, false));
            }
            #[cfg(test)]
            SELFDESTRUCT => {
                let [target] = frame.read()?;
                if PROTECT && self.firewall.as_ref().unwrap().has_ancestor_protection() {
                    return Err(Halt::ProtectedAccount);
                }
                self.trace.warm_accounts.push(crate::addr(target.into()));
                return Ok(Some(Run::Exited(Exit::Success)));
            }
            SSTORE => {
                let (slot, value) = self.pop_pair()?;
                if PROTECT
                    && self
                        .firewall
                        .as_ref()
                        .expect("enabled firewall")
                        .is_protected(slot)
                {
                    return Err(Halt::ProtectedSlot(slot));
                }
                #[cfg(test)]
                self.meter_sstore(slot, value)?;
                if INSPECT {
                    self.counters.persistent_accesses += 1;
                }
                #[cfg(test)]
                self.trace
                    .warm_slots
                    .push((self.frames.last().unwrap().account, slot));
                self.store(slot, value, false);
            }
            TSTORE => {
                let (slot, value) = self.pop_pair()?;
                self.store(slot, value, true);
            }
            CALL | DELEGATECALL => {
                let [target] = frame.read()?;
                #[cfg(test)]
                let forwarded = {
                    let cap = if capped {
                        u64::from_le_bytes(frame.read()?)
                    } else {
                        u64::MAX
                    };
                    frame.forwarded_gas(cap)
                };
                let callee = self.entries.get(target as usize).ok_or(Halt::BadBytecode)?;
                let account = if opcode == CALL {
                    callee.account
                } else {
                    frame.account
                };
                #[cfg(test)]
                if self.frames.len() <= DEFAULT_MAX_CALL_DEPTH
                    && !self.trace.has_runtime_code(callee.account)
                {
                    self.trace_skipped_entry(account, Exit::Success, forwarded);
                    return Ok(None);
                }
                if let Err(halt) = self.enter(account, callee.code) {
                    let exit = Exit::Halt(halt);
                    self.failures.push(Failure {
                        account,
                        depth: self.frames.len(),
                        exit,
                    });
                    #[cfg(test)]
                    self.trace_skipped_entry(account, exit, forwarded);
                } else {
                    #[cfg(test)]
                    {
                        self.frames.last_mut().unwrap().read_only = read_only;
                        self.fund_child(forwarded);
                    }
                }
            }
            #[cfg(test)]
            CREATE | CREATE2 => {
                let [target] = frame.read()?;
                let forwarded = frame.forwarded_gas(u64::MAX);
                self.create(target, forwarded)?;
            }
            REPEAT => {
                let count = u32::from_le_bytes(frame.read()?);
                let start = u32::from_le_bytes(frame.read()?) as usize;
                if start >= frame.pc - 9 || count == 0 {
                    return Err(Halt::BadBytecode);
                }
                if frame.repeats_left == 0 {
                    frame.repeats_left = count;
                }
                frame.repeats_left -= 1;
                if frame.repeats_left != 0 {
                    frame.pc = start;
                }
            }
            SKIP => {
                frame.read::<1>()?;
            }
            _ => return Err(Halt::BadBytecode),
        }
        Ok(None)
    }

    #[inline]
    fn pop_pair(&mut self) -> Result<(U256, U256), Halt> {
        let top = self.stack.len();
        let base = self.frames.last().expect("active frame").stack_base;
        if top - base < 2 {
            return Err(Halt::StackUnderflow);
        }
        let pair = (self.stack[top - 1], self.stack[top - 2]);
        self.stack.truncate(top - 2);
        Ok(pair)
    }

    #[inline]
    fn store(&mut self, slot: U256, value: U256, transient: bool) {
        let account = self.frames.last().expect("active frame").account;
        let key = (account, slot);
        let slots = self.state.slots_mut(transient);
        let previous = slots.get(&key).copied();
        if previous.unwrap_or_default() != value {
            self.journal.push(Undo {
                key,
                previous,
                transient,
            });
            slots.insert(key, value);
        }
    }

    #[cfg(test)]
    fn meter_sstore(&mut self, slot: U256, value: U256) -> Result<(), Halt> {
        let bound_surcharge = if PROTECT
            && self
                .firewall
                .as_ref()
                .expect("enabled firewall")
                .has_ancestor_protection()
        {
            SSTORE_BOUND_SURCHARGE
        } else {
            0
        };
        let frame = self.frames.last_mut().unwrap();
        let Some(gas) = frame.gas else { return Ok(()) };
        if gas.left <= 2300 {
            return Err(Halt::OutOfGas);
        }
        let key = (frame.account, slot);
        let current = self.state.value(frame.account, slot, false);
        let original = *self.trace.original_slots.entry(key).or_insert(current);
        let (cost, refund) = sstore_cost(original, current, value);
        let cold_surcharge = if self.trace.warm_slots.contains(&key) {
            0
        } else {
            SLOAD_COLD
        };
        frame.charge(cost + cold_surcharge + bound_surcharge)?;
        self.trace.refund += refund;
        Ok(())
    }

    #[cfg(test)]
    fn fund_child(&mut self, forwarded: Option<u64>) {
        if let Some(forwarded) = forwarded {
            let (child, ancestors) = self.frames.split_last_mut().unwrap();
            ancestors.last_mut().unwrap().gas.as_mut().unwrap().left -= forwarded;
            child.gas = Some(Gas::new(forwarded));
        }
    }

    #[cfg(test)]
    fn trace_skipped_entry(&mut self, account: Address, exit: Exit, forwarded: Option<u64>) {
        self.trace.exits.push((self.frames.len(), account, exit));
        if let Some(gas) = forwarded {
            self.trace.frame_gas.push((gas, gas, 0));
        }
    }

    #[cfg(test)]
    fn create(&mut self, target: u8, forwarded: Option<u64>) -> Result<(), Halt> {
        let entry = self.entries.get(target as usize).ok_or(Halt::BadBytecode)?;
        let account = entry.account;
        if self.frames.len() > DEFAULT_MAX_CALL_DEPTH {
            self.trace_skipped_entry(account, Exit::Halt(Halt::CallDepth), forwarded);
            return Ok(());
        }
        // The destination stays warm in the caller even when initcode fails.
        self.trace.warm_accounts.push(account);
        let occupied = self.trace.deployed.contains(&account)
            || self
                .trace
                .created
                .iter()
                .any(|&(address, _)| address == account)
            || self
                .state
                .persistent
                .iter()
                .any(|(&(owner, _), &value)| owner == account && value != U256::ZERO);
        if occupied {
            let exit = Exit::Halt(Halt::CreateCollision);
            let depth = self.frames.len();
            self.trace.exits.push((depth, account, exit));
            self.failures.push(Failure {
                account,
                depth,
                exit,
            });
            if let Some(gas) = forwarded {
                self.frames
                    .last_mut()
                    .unwrap()
                    .charge(gas)
                    .expect("reserved gas");
                self.trace.frame_gas.push((gas, 0, 0));
            }
        } else {
            self.enter(account, entry.code)
                .expect("creation depth checked");
            self.frames.last_mut().unwrap().is_initcode = true;
            self.trace.created.push((account, false));
            self.fund_child(forwarded);
        }
        Ok(())
    }

    #[inline]
    fn enter(&mut self, account: Address, code: &'a [u8]) -> Result<(), Halt> {
        // `frames.len()` is the zero-based depth of the frame being entered.
        if self.frames.len() > DEFAULT_MAX_CALL_DEPTH {
            return Err(Halt::CallDepth);
        }
        if PROTECT {
            self.firewall
                .as_mut()
                .expect("enabled firewall")
                .push_frame(account)
                .map_err(Halt::Firewall)?;
        }
        self.frames.push(Frame {
            #[cfg(test)]
            read_only: false,
            #[cfg(test)]
            warm_base: self.trace.warm_slots.len(),
            #[cfg(test)]
            account_base: self.trace.warm_accounts.len(),
            #[cfg(test)]
            created_base: self.trace.created.len(),
            #[cfg(test)]
            is_initcode: false,
            #[cfg(test)]
            refund_base: self.trace.refund,
            #[cfg(test)]
            gas: None,
            account,
            code,
            pc: 0,
            stack_base: self.stack.len(),
            journal_base: self.journal.len(),
            repeats_left: 0,
        });
        Ok(())
    }

    #[inline]
    fn leave(&mut self, exit: Exit) {
        let frame = self.frames.pop().expect("active frame");
        #[cfg(test)]
        {
            self.trace
                .exits
                .push((self.frames.len(), frame.account, exit));
            if let Some(gas) = frame.gas {
                let left = if matches!(exit, Exit::Halt(_)) {
                    0
                } else {
                    gas.left
                };
                self.trace.frame_gas.push((
                    gas.initial,
                    left,
                    self.trace.refund - frame.refund_base,
                ));
                if let Some(parent) = self.frames.last_mut() {
                    parent.gas.as_mut().unwrap().left += left;
                }
            }
            if exit != Exit::Success {
                self.trace.warm_slots.truncate(frame.warm_base);
                self.trace.warm_accounts.truncate(frame.account_base);
                self.trace.created.truncate(frame.created_base);
                self.trace.refund = frame.refund_base;
            } else if frame.is_initcode {
                self.trace.created[frame.created_base].1 = true;
            }
        }
        self.stack.truncate(frame.stack_base);
        if PROTECT {
            self.firewall
                .as_mut()
                .expect("enabled firewall")
                .pop_frame()
                .expect("matching firewall frame");
        }
        if exit != Exit::Success {
            self.failures.push(Failure {
                account: frame.account,
                depth: self.frames.len(),
                exit,
            });
            while self.journal.len() > frame.journal_base {
                let undo = self.journal.pop().expect("journal entry");
                let slots = self.state.slots_mut(undo.transient);
                if let Some(value) = undo.previous {
                    slots.insert(undo.key, value);
                } else {
                    slots.remove(&undo.key);
                }
            }
        }
    }
}

#[cfg(test)]
const SLOAD_WARM: u64 = 100;
#[cfg(test)]
const SLOAD_COLD: u64 = 2100;

#[cfg(test)]
fn sstore_cost(original: U256, current: U256, value: U256) -> (u64, i64) {
    const SET: u64 = 20_000;
    const RESET: u64 = 5000 - SLOAD_COLD;
    const CLEAR: i64 = 4800;
    if current == value {
        return (SLOAD_WARM, 0);
    }
    if original == current {
        return if original == U256::ZERO {
            (SET, 0)
        } else {
            (RESET, if value == U256::ZERO { CLEAR } else { 0 })
        };
    }
    let mut refund = 0;
    if original != U256::ZERO {
        refund += CLEAR * (i64::from(value == U256::ZERO) - i64::from(current == U256::ZERO));
    }
    if value == original {
        let clean_cost = if original == U256::ZERO { SET } else { RESET };
        refund += (clean_cost - SLOAD_WARM) as i64;
    }
    (SLOAD_WARM, refund)
}

/// Emit an operation with two word operands. The first operand is on top of the stack.
pub fn emit_pair(code: &mut Vec<u8>, opcode: u8, top: U256, next: U256) {
    for word in [next, top] {
        code.push(PUSH32);
        for limb in word.0 {
            code.extend(limb.to_be_bytes());
        }
    }
    code.push(opcode);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{addr, DEFAULT_MAX_LIVE_RANGES};

    const A: Address = addr(1);
    const B: Address = addr(2);
    const ONE: U256 = U256::ONE;
    const ZERO: U256 = U256::ZERO;

    fn word(n: u64) -> U256 {
        U256::from_u64(n)
    }

    fn pair(code: &mut Vec<u8>, op: u8, top: u64, next: u64) {
        emit_pair(code, op, word(top), word(next));
    }

    fn entry(account: Address, code: &[u8]) -> Entry<'_> {
        Entry { account, code }
    }

    fn run<'a, const PROTECT: bool>(
        entries: &'a [Entry<'a>],
        state: State,
        expected: Exit,
    ) -> Interpreter<'a, PROTECT, true> {
        let mut vm = Interpreter::new(entries, state);
        assert_eq!(vm.run(), Run::Exited(expected));
        if let Some(table) = &vm.firewall {
            assert_eq!(table.frame_depth(), 0);
            assert_eq!(table.total_live_ranges(), 0);
        }
        vm
    }

    fn assert_protected(failure: &Failure, depth: usize, slot: u64) {
        assert_eq!(
            *failure,
            Failure {
                account: A,
                depth,
                exit: Exit::Halt(Halt::ProtectedSlot(word(slot)))
            }
        );
    }

    #[test]
    fn b0_and_b1_agree_when_persistent_writes_miss() {
        let root = |op| {
            let mut code = Vec::new();
            pair(&mut code, op, 10, 20);
            code.extend([DELEGATECALL, 1, STOP]);
            code
        };
        let (b0_root, b1_root) = (root(POP2), root(SPROTECT));
        let mut child = Vec::new();
        pair(&mut child, SSTORE, 9, 1);
        pair(&mut child, SSTORE, 21, 2);
        pair(&mut child, TSTORE, 15, 3);
        child.push(RETURN);
        let b0_entries = [entry(A, &b0_root), entry(B, &child)];
        let b1_entries = [entry(A, &b1_root), entry(B, &child)];
        let b0 = run::<false>(&b0_entries, State::default(), Exit::Success);
        let b1 = run::<true>(&b1_entries, State::default(), Exit::Success);
        assert!(b0.failures.is_empty() && b1.failures.is_empty());
        assert_eq!(b1.state, b0.state);
        assert_eq!(b1.state.value(A, word(9), false), ONE);
        assert_eq!(b1.state.value(A, word(21), false), word(2));
        assert_eq!(b1.state.value(A, word(15), true), word(3));
    }

    #[test]
    fn delegating_declaring_frame_keeps_its_write_permission() {
        let mut root = Vec::new();
        pair(&mut root, SPROTECT, 10, 20);
        pair(&mut root, SSTORE, 10, 1);
        root.extend([DELEGATECALL, 1]);
        pair(&mut root, SSTORE, 20, 2);
        root.push(STOP);
        let mut child = Vec::new();
        // Even a same-value write at an inclusive bound must halt.
        pair(&mut child, SSTORE, 10, 1);
        pair(&mut child, SSTORE, 30, 3);
        child.push(RETURN);
        let entries = [entry(A, &root), entry(B, &child)];
        let vm = run::<true>(&entries, State::default(), Exit::Success);
        assert_eq!(vm.failures.len(), 1);
        assert_protected(&vm.failures[0], 1, 10);
        assert_eq!(vm.counters.opcodes[SSTORE as usize], 3);
        assert_eq!(vm.counters.persistent_accesses, 2);
        assert_eq!(vm.state.value(A, word(10), false), ONE);
        assert_eq!(vm.state.value(A, word(20), false), word(2));
        assert_eq!(vm.state.value(A, word(30), false), ZERO);
    }

    #[test]
    fn call_binds_direct_and_indirect_reentry_by_storage_account() {
        let mut root = Vec::new();
        pair(&mut root, SPROTECT, 10, 20);
        root.extend([CALL, 2, CALL, 1, STOP]);
        let mut intermediary = Vec::new();
        pair(&mut intermediary, SSTORE, 20, 9);
        intermediary.extend([CALL, 2, RETURN]);
        let mut reentry = Vec::new();
        pair(&mut reentry, SSTORE, 20, 1);
        reentry.push(STOP);
        let entries = [entry(A, &root), entry(B, &intermediary), entry(A, &reentry)];
        let vm = run::<true>(&entries, State::default(), Exit::Success);
        assert_eq!(vm.failures.len(), 2);
        assert_protected(&vm.failures[0], 1, 20);
        assert_protected(&vm.failures[1], 2, 20);
        assert_eq!(vm.counters.persistent_accesses, 1);
        assert_eq!(vm.state.value(B, word(20), false), word(9));
        assert_eq!(vm.state.value(A, word(20), false), ZERO);
    }

    #[test]
    fn cross_account_reentry_binds_each_account_by_its_own_ranges() {
        // A -> B -> A -> B, with live ranges on both accounts.
        let mut outer_a = Vec::new();
        pair(&mut outer_a, SPROTECT, 10, 20);
        outer_a.extend([CALL, 1, STOP]);
        let mut outer_b = Vec::new();
        pair(&mut outer_b, SPROTECT, 50, 60);
        pair(&mut outer_b, SSTORE, 15, 7);
        outer_b.extend([CALL, 2, RETURN]);
        let mut inner_a = Vec::new();
        pair(&mut inner_a, SSTORE, 55, 8);
        inner_a.extend([CALL, 3]);
        pair(&mut inner_a, SSTORE, 15, 9);
        inner_a.push(RETURN);
        let mut inner_b = Vec::new();
        pair(&mut inner_b, SSTORE, 15, 6);
        pair(&mut inner_b, SSTORE, 55, 9);
        inner_b.push(RETURN);
        let entries = [
            entry(A, &outer_a),
            entry(B, &outer_b),
            entry(A, &inner_a),
            entry(B, &inner_b),
        ];
        let vm = run::<true>(&entries, State::default(), Exit::Success);
        assert_eq!(vm.failures.len(), 2);
        assert_eq!(
            vm.failures[0],
            Failure {
                account: B,
                depth: 3,
                exit: Exit::Halt(Halt::ProtectedSlot(word(55))),
            }
        );
        assert_protected(&vm.failures[1], 2, 15);
        // The three permitted writes executed. Only outer B's survives the two halts.
        assert_eq!(vm.counters.persistent_accesses, 3);
        assert_eq!(vm.state.value(B, word(15), false), word(7));
        assert_eq!(vm.state.value(B, word(55), false), ZERO);
        assert_eq!(vm.state.value(A, word(15), false), ZERO);
        assert_eq!(vm.state.value(A, word(55), false), ZERO);
    }

    #[test]
    fn call_depth_allows_1025_frames_and_rejects_the_next() {
        let mut root = Vec::new();
        pair(&mut root, SPROTECT, 10, 20);
        root.extend([CALL, 1, STOP]);
        // A and B call each other until the depth limit. A runs at even depths.
        let entries = [
            entry(A, &root),
            entry(B, &[CALL, 2, STOP]),
            entry(A, &[CALL, 1, STOP]),
        ];
        let vm = run::<true>(&entries, State::default(), Exit::Success);
        assert_eq!(
            vm.failures,
            [Failure {
                account: B,
                depth: 1025,
                exit: Exit::Halt(Halt::CallDepth),
            }]
        );
        assert_eq!(vm.trace.exits.len(), 1026);
        assert_eq!(vm.trace.exits[0], (1025, B, Exit::Halt(Halt::CallDepth)));
        assert_eq!(vm.trace.exits[1], (1024, A, Exit::Success));
        assert_eq!(vm.counters.opcodes[CALL as usize], 1025);
    }

    #[test]
    fn child_watermark_unwinds_on_return_revert_and_halt() {
        let mut root = Vec::new();
        pair(&mut root, SPROTECT, 10, 20);
        root.extend([DELEGATECALL, 1, DELEGATECALL, 2, DELEGATECALL, 3, STOP]);
        let mut sibling = Vec::new();
        pair(&mut sibling, SSTORE, 55, 2);
        sibling.push(RETURN);
        let mut blocked = Vec::new();
        pair(&mut blocked, SSTORE, 15, 9);
        blocked.push(STOP);
        for expected in [
            Exit::Success,
            Exit::Revert,
            Exit::Halt(Halt::ProtectedSlot(word(15))),
        ] {
            let mut child = Vec::new();
            pair(&mut child, SPROTECT, 50, 60);
            pair(&mut child, SSTORE, 55, 1);
            pair(&mut child, SSTORE, 99, 3);
            pair(&mut child, TSTORE, 15, 7);
            match expected {
                Exit::Success => child.push(RETURN),
                Exit::Revert => child.push(REVERT),
                Exit::Halt(_) => {
                    pair(&mut child, SSTORE, 15, 0);
                    child.push(STOP);
                }
            }
            let entries = [
                entry(A, &root),
                entry(B, &child),
                entry(B, &sibling),
                entry(B, &blocked),
            ];
            let vm = run::<true>(&entries, State::default(), Exit::Success);
            let committed = expected == Exit::Success;
            assert_eq!(vm.failures.len(), if committed { 1 } else { 2 });
            if !committed {
                assert_eq!(
                    vm.failures[0],
                    Failure {
                        account: A,
                        depth: 1,
                        exit: expected
                    }
                );
            }
            assert_protected(vm.failures.last().unwrap(), 1, 15);
            assert_eq!(vm.state.value(A, word(55), false), word(2));
            assert_eq!(
                vm.state.value(A, word(99), false),
                if committed { word(3) } else { ZERO }
            );
            assert_eq!(
                vm.state.value(A, word(15), true),
                if committed { word(7) } else { ZERO }
            );
            assert_eq!(vm.counters.persistent_accesses, 3);
        }
    }

    #[test]
    fn inverted_range_halts_without_wrapping() {
        let mut code = Vec::new();
        emit_pair(&mut code, SPROTECT, U256::MAX, ZERO);
        code.push(STOP);
        let reason = FirewallError::InvalidRange {
            first: U256::MAX,
            last: ZERO,
        };
        let entries = [entry(A, &code)];
        let vm = run::<true>(
            &entries,
            State::default(),
            Exit::Halt(Halt::Firewall(reason)),
        );
        assert_eq!(vm.counters.opcodes[STOP as usize], 0);
        assert_eq!(vm.counters.persistent_accesses, 0);
    }

    #[test]
    fn raw_quota_allows_8_duplicates_and_halts_on_9() {
        let mut code = Vec::new();
        assert_eq!(DEFAULT_MAX_LIVE_RANGES, 8);
        for _ in 0..DEFAULT_MAX_LIVE_RANGES {
            pair(&mut code, SPROTECT, 10, 10);
        }
        code.push(PAUSE);
        pair(&mut code, SPROTECT, 10, 10);
        code.push(STOP);
        let entries = [entry(A, &code)];
        let mut vm = Interpreter::<true, true>::new(&entries, State::default());
        assert_eq!(vm.run(), Run::Paused);
        assert_eq!(vm.firewall.as_ref().unwrap().account_live_ranges(A), 8);
        let reason = FirewallError::RangeCapExceeded { limit: 8 };
        assert_eq!(vm.run(), Run::Exited(Exit::Halt(Halt::Firewall(reason))));
        assert_eq!(vm.counters.opcodes[SPROTECT as usize], 9);
        assert_eq!(vm.counters.opcodes[STOP as usize], 0);
        assert_eq!(vm.firewall.as_ref().unwrap().total_live_ranges(), 0);
    }

    #[test]
    fn quota_counts_ancestors_but_is_independent_per_account() {
        let mut root = Vec::new();
        for _ in 0..DEFAULT_MAX_LIVE_RANGES {
            pair(&mut root, SPROTECT, 10, 20);
        }
        root.extend([DELEGATECALL, 1, CALL, 1, STOP]);
        let mut child = Vec::new();
        pair(&mut child, SPROTECT, 30, 40);
        pair(&mut child, SSTORE, 10, 1);
        child.push(RETURN);
        let entries = [entry(A, &root), entry(B, &child)];
        let vm = run::<true>(&entries, State::default(), Exit::Success);
        assert_eq!(
            vm.failures,
            [Failure {
                account: A,
                depth: 1,
                exit: Exit::Halt(Halt::Firewall(FirewallError::RangeCapExceeded {
                    limit: 8
                })),
            }]
        );
        assert_eq!(vm.state.value(B, word(10), false), ONE);
    }

    #[test]
    fn b0_rejects_sprotect_as_unassigned_opcode() {
        let mut code = Vec::new();
        pair(&mut code, SPROTECT, 10, 20);
        code.push(STOP);
        let entries = [entry(A, &code)];
        let vm = run::<false>(&entries, State::default(), Exit::Halt(Halt::BadBytecode));
        assert_eq!(vm.counters.opcodes[SPROTECT as usize], 1);
        assert_eq!(vm.counters.opcodes[STOP as usize], 0);
    }

    #[test]
    fn halted_write_and_selfdestruct_do_not_warm_before_rollback() {
        let mut root = Vec::new();
        pair(&mut root, SPROTECT, 10, 20);
        root.extend([DELEGATECALL, 1, DELEGATECALL, 2, STOP]);
        let mut noop_write = Vec::new();
        pair(&mut noop_write, SSTORE, 15, 7);
        noop_write.push(STOP);
        let destruct = [SELFDESTRUCT, 4, STOP];
        let mut state = State::default();
        state.seed(A, word(15), word(7));
        let entries = [entry(A, &root), entry(B, &noop_write), entry(B, &destruct)];
        let vm = run::<true>(&entries, state, Exit::Success);
        assert_eq!(vm.failures.len(), 2);
        assert_protected(&vm.failures[0], 1, 15);
        assert_eq!(
            vm.failures[1],
            Failure {
                account: A,
                depth: 1,
                exit: Exit::Halt(Halt::ProtectedAccount),
            }
        );
        assert!(vm.trace.warm_slots.is_empty());
        assert!(vm.trace.warm_accounts.is_empty());
        assert_eq!(vm.counters.persistent_accesses, 0);
        assert_eq!(vm.state.value(A, word(15), false), word(7));
    }

    #[test]
    fn child_cannot_pop_operands_from_the_callers_stack() {
        let mut root = Vec::new();
        emit_pair(&mut root, POP2, ONE, ZERO);
        root.pop();
        root.extend([DELEGATECALL, 1, POP2, STOP]);
        let entries = [entry(A, &root), entry(B, &[SPROTECT, STOP])];
        let vm = run::<true>(&entries, State::default(), Exit::Success);
        assert_eq!(
            vm.failures,
            [Failure {
                account: A,
                depth: 1,
                exit: Exit::Halt(Halt::StackUnderflow)
            }]
        );
    }
}
