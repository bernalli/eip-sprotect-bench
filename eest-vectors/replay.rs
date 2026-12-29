// SPDX-License-Identifier: MIT
//! Feed the mini-interpreter bytecode and initial state only. The Python checker
//! compares one result per transaction with the independent JSON expectations.

#[path = "../bench-sprotect/src/lib.rs"]
pub mod bench;
pub use bench::*;

use interpreter::{Entry, Exit, Halt, Interpreter, Run, State, Trace};
use std::collections::{BTreeSet, HashMap};
use std::io::{self, BufRead};

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn word(hex: &str) -> U256 {
    U256::from_be_bytes(bytes(hex).try_into().unwrap())
}

fn number(address: Address) -> u64 {
    assert_eq!(address[..12], [0; 12]);
    u64::from_be_bytes(address[12..].try_into().unwrap())
}

fn hex(word: U256) -> String {
    let [a, b, c, d] = word.0;
    let digits = format!("{a:016x}{b:016x}{c:016x}{d:016x}");
    if word == U256::ZERO {
        return "0x0".into();
    }
    format!("0x{}", digits.trim_start_matches('0'))
}

fn slots(map: &HashMap<(Address, U256), U256>) -> String {
    let mut rows: Vec<_> = map.iter().collect();
    rows.sort_unstable();
    rows.into_iter()
        .filter(|(_, value)| **value != U256::ZERO)
        .map(|((a, s), v)| format!("[{}, {:?}, {:?}]", number(*a), hex(*s), hex(*v)))
        .collect::<Vec<_>>()
        .join(",")
}

fn status(exit: Exit) -> &'static str {
    match exit {
        Exit::Success => r#""RETURN""#,
        Exit::Revert => r#""REVERT""#,
        Exit::Halt(Halt::ProtectedSlot(_)) => r#""HALT","PROTECTED_SLOT""#,
        Exit::Halt(Halt::StackUnderflow) => r#""HALT","STACK_UNDERFLOW""#,
        Exit::Halt(Halt::StaticWrite) => r#""HALT","STATIC_WRITE""#,
        Exit::Halt(Halt::ProtectedAccount) => r#""HALT","PROTECTED_ACCOUNT""#,
        Exit::Halt(Halt::OutOfGas) => r#""HALT","OUT_OF_GAS""#,
        Exit::Halt(Halt::CreateCollision) => r#""HALT","CREATE_COLLISION""#,
        Exit::Halt(Halt::CallDepth) => r#""HALT","DEPTH_LIMIT""#,
        Exit::Halt(Halt::Firewall(FirewallError::InvalidRange { .. })) => r#""HALT","BAD_RANGE""#,
        Exit::Halt(Halt::Firewall(FirewallError::RangeCapExceeded { .. })) => {
            r#""HALT","RANGE_CAP""#
        }
        other => panic!("unexpected exit {other:?}"),
    }
}

#[derive(Default)]
struct Transaction {
    state: State,
    trace: Trace,
    accesses: usize,
    gas: Option<u64>,
    accounts: BTreeSet<u64>,
    delegates: HashMap<u64, u64>,
    programs: Vec<(u64, u64, Vec<u8>)>,
}

impl Transaction {
    fn run_frame(&mut self) {
        // Each entry is one selected branch of the resolved code. Delegation
        // changes its source but the entry keeps the original storage account.
        let mut entries: Vec<_> = self
            .programs
            .iter()
            .map(|(target, source, code)| {
                assert_eq!(self.delegates.get(target).unwrap_or(target), source);
                Entry {
                    account: addr(*target),
                    code,
                }
            })
            .collect();
        if !self.trace.has_runtime_code(entries[0].account) {
            entries[0].code = &[];
        }
        self.accounts.insert(number(entries[0].account));
        self.state.transient.clear();
        let mut vm = Interpreter::<true, true>::new(&entries, std::mem::take(&mut self.state));
        vm.resume_trace(std::mem::take(&mut self.trace));
        if let Some(gas) = self.gas {
            vm.meter_gas(gas);
        }
        let Run::Exited(exit) = vm.run() else {
            panic!("unexpected pause")
        };
        assert_eq!(vm.trace.exits.last(), Some(&(0, entries[0].account, exit)));
        let table = vm.firewall().unwrap();
        assert_eq!(table.frame_depth(), 0);
        assert_eq!(table.total_live_ranges(), 0);
        self.accesses += vm.counters.persistent_accesses;
        self.state = vm.state;
        self.trace = vm.trace;
        self.programs.clear();
    }

    fn report(mut self, name: &str) {
        assert!(self.programs.is_empty());
        let exits = self
            .trace
            .exits
            .iter()
            .map(|(d, a, e)| format!("[{d},{},{}]", number(*a), status(*e)))
            .collect::<Vec<_>>()
            .join(",");
        let warm = self
            .trace
            .warm_slots
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|(a, s)| format!("[{},{:?}]", number(a), hex(s)))
            .collect::<Vec<_>>()
            .join(",");
        self.accounts
            .extend(self.trace.warm_accounts.into_iter().map(number));
        let gas = if self.gas.is_some() {
            let frames = self
                .trace
                .frame_gas
                .iter()
                .map(|(initial, left, refund)| format!("[{initial},{left},{refund}]"))
                .collect::<Vec<_>>()
                .join(",");
            format!(",\"frameGas\":[{frames}],\"refund\":{}", self.trace.refund)
        } else {
            String::new()
        };
        println!(
            concat!(
                "\nRESULT {} {{\"exits\":[{}],\"storage\":[{}],\"transient\":[{}],",
                "\"warmSlots\":[{}],\"warmAccounts\":{:?},\"persistentAccesses\":{},",
                "\"sloadGas\":{:?},\"sprotectGas\":{}{}}}"
            ),
            name,
            exits,
            slots(&self.state.persistent),
            slots(&self.state.transient),
            warm,
            self.accounts.into_iter().collect::<Vec<_>>(),
            self.accesses,
            self.trace.sload_gas,
            self.trace.sprotect_gas,
            gas
        );
    }
}

#[test]
fn replay() {
    let mut tx = Transaction::default();
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let fields: Vec<_> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["sender", id] => {
                tx.accounts.insert(id.parse().unwrap());
            }
            ["gas", amount] => tx.gas = Some(amount.parse().unwrap()),
            ["deployed", id] => tx.trace.deployed.push(addr(id.parse().unwrap())),
            ["creation-target", id] => tx.trace.creation_targets.push(addr(id.parse().unwrap())),
            ["seed", id, slot, value] => {
                tx.state
                    .seed(addr(id.parse().unwrap()), word(slot), word(value))
            }
            ["delegate", id, to] => {
                tx.delegates
                    .insert(id.parse().unwrap(), to.parse().unwrap());
            }
            ["entry", target, source, code] => tx.programs.push((
                target.parse().unwrap(),
                source.parse().unwrap(),
                bytes(code),
            )),
            ["run"] => tx.run_frame(),
            ["end", name] => std::mem::take(&mut tx).report(name),
            _ => panic!("invalid input"),
        }
    }
    assert!(tx.accounts.is_empty());
}
