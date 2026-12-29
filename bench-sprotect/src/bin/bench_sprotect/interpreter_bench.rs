// SPDX-License-Identifier: MIT

use std::hint::black_box;
use std::time::Instant;

use bench_sprotect::addr;
use bench_sprotect::interpreter::{emit_pair, opcode::*, Entry, Exit, Interpreter, Run, State};
use bench_sprotect::U256;

/// The draft's full sweep. These ranges are disjoint, so the index has `k` segments and is always
/// searched linearly.
const RANGES: [usize; 7] = [0, 1, 2, 3, 4, 6, 8];
const SAMPLES: usize = 9;
const PROBES: usize = 256;
const STORAGE_WARMUP_BATCHES: u32 = 16;
const FRAME_WARMUP_CHAINS: u32 = 256;
const FINISHED: Run = Run::Exited(Exit::Success);

/// Call chains below the frame that declares the ranges.
#[derive(Clone, Copy)]
enum FrameWorkload {
    /// `CALL` re-entering the declaring account at every level.
    Call,
    /// `DELEGATECALL` to a different code entry at every level.
    DelegateCall,
    /// `CALL` alternating between the declaring account A and an account B without ranges.
    ///
    /// The caller's storage account always differs, so while any range is live each entry
    /// needs an account lookup: a miss for B, a hit for the re-entered A.
    CrossAccount,
}

impl FrameWorkload {
    const ALL: [Self; 3] = [Self::Call, Self::DelegateCall, Self::CrossAccount];

    fn name(self) -> &'static str {
        match self {
            Self::Call => "call_frames",
            Self::DelegateCall => "delegatecall_frames",
            Self::CrossAccount => "cross_account_frames",
        }
    }

    fn opcode(self) -> u8 {
        match self {
            Self::Call | Self::CrossAccount => CALL,
            Self::DelegateCall => DELEGATECALL,
        }
    }

    /// Nested frames per chain. `A -> B -> A` needs an even number.
    fn depths(self) -> [usize; 4] {
        match self {
            Self::Call | Self::DelegateCall => [1, 4, 16, 64],
            Self::CrossAccount => [2, 4, 16, 64],
        }
    }

    /// Account of the code entry at `level`. The declaring frame is level 0.
    fn account(self, level: usize) -> u64 {
        match self {
            Self::Call => 0,
            Self::DelegateCall => level as u64,
            Self::CrossAccount => (level % 2) as u64,
        }
    }
}

struct Program {
    code: Vec<Vec<u8>>,
    state: State,
    /// Account ID of each code entry.
    accounts: Vec<u64>,
    measured_opcode: u8,
    operations: usize,
}

impl Program {
    fn entries(&self) -> Vec<Entry<'_>> {
        assert_eq!(self.code.len(), self.accounts.len());
        self.code
            .iter()
            .zip(&self.accounts)
            .map(|(code, &account)| Entry {
                account: addr(account),
                code,
            })
            .collect()
    }

    fn time<const PROTECT: bool>(&self) -> f64 {
        let entries = self.entries();
        let mut vm = Interpreter::<PROTECT>::new(black_box(&entries), self.state.clone());
        assert_eq!(vm.run(), Run::Paused);
        let start = Instant::now();
        let result = vm.run();
        let elapsed = start.elapsed();
        assert_eq!(result, FINISHED);
        assert!(vm.failures.is_empty(), "{:?}", vm.failures);
        black_box(vm.state);
        elapsed.as_nanos() as f64 / self.operations as f64
    }

    fn verify<const PROTECT: bool>(&self, k: usize, timed_count: usize) {
        let entries = self.entries();
        let mut vm = Interpreter::<PROTECT, true>::new(&entries, self.state.clone());
        assert_eq!(vm.run(), Run::Paused);
        let declarations = if PROTECT { SPROTECT } else { POP2 };
        let expected = if self.measured_opcode == POP2 {
            k + STORAGE_WARMUP_BATCHES as usize * PROBES
        } else {
            k
        };
        assert_eq!(vm.counters.opcodes[declarations as usize], expected);
        if PROTECT {
            let table = vm.firewall().expect("enabled firewall");
            assert_eq!(table.total_live_ranges(), k);
            assert_eq!(table.account_live_ranges(addr(0)), k);
            if matches!(self.measured_opcode, SSTORE | TSTORE) {
                assert_eq!(table.frame_depth(), 2);
                assert_eq!(table.active_index_len(), k);
            } else {
                assert_eq!(table.frame_depth(), 1);
            }
        }
        let before = vm.counters.opcodes[self.measured_opcode as usize];
        let before_accesses = vm.counters.persistent_accesses;
        assert_eq!(vm.run(), FINISHED);
        assert!(vm.failures.is_empty(), "{:?}", vm.failures);
        if PROTECT {
            let table = vm.firewall().expect("enabled firewall");
            assert_eq!(table.frame_depth(), 0);
            assert_eq!(table.total_live_ranges(), 0);
        }
        assert_eq!(
            vm.counters.opcodes[self.measured_opcode as usize] - before,
            timed_count
        );
        if self.measured_opcode == SSTORE {
            assert_eq!(
                vm.counters.persistent_accesses - before_accesses,
                timed_count
            );
            assert_eq!(vm.state, self.state);
        } else {
            assert_eq!(vm.counters.persistent_accesses, 0);
        }
    }
}

fn declare(code: &mut Vec<u8>, opcode: u8, k: usize) {
    for i in 0..k as u64 {
        emit_pair(
            code,
            opcode,
            U256::from_u64(100 * i + 10),
            U256::from_u64(100 * i + 20),
        );
    }
}

fn repeat(code: &mut Vec<u8>, batch: &[u8], iterations: u32) {
    let start = u32::try_from(code.len()).expect("bytecode offset");
    code.extend_from_slice(batch);
    code.push(REPEAT);
    code.extend(iterations.to_le_bytes());
    code.extend(start.to_le_bytes());
}

fn storage(k: usize, declarations: u8, opcode: u8, batches: u32) -> Program {
    let mut parent = Vec::new();
    declare(&mut parent, declarations, k);
    parent.extend([DELEGATECALL, 1, STOP]);

    let mut state = State::default();
    let mut batch = Vec::new();
    for i in 0..PROBES {
        let j = ((i / 4) % k.max(1)) as u64;
        // Include both boundary misses, a gap probe, and slots outside the full index.
        let slot = U256::from_u64(100 * j + [9, 21, 50, 5][i % 4]);
        emit_pair(&mut batch, opcode, slot, U256::ONE);
        state.seed(addr(0), slot, U256::ONE);
    }

    let mut child = Vec::new();
    repeat(&mut child, &batch, STORAGE_WARMUP_BATCHES);
    child.push(PAUSE);
    repeat(&mut child, &batch, batches);
    child.push(RETURN);
    Program {
        code: vec![parent, child],
        state,
        accounts: vec![0, 1],
        measured_opcode: opcode,
        operations: PROBES * batches as usize,
    }
}

/// `opcode` is `workload.opcode()`, or `SKIP` for the loop control.
fn frames(
    k: usize,
    declarations: u8,
    opcode: u8,
    workload: FrameWorkload,
    depth: usize,
    chains: u32,
) -> Program {
    let mut parent = Vec::new();
    declare(&mut parent, declarations, k);
    repeat(&mut parent, &[opcode, 1], FRAME_WARMUP_CHAINS);
    parent.push(PAUSE);
    repeat(&mut parent, &[opcode, 1], chains);
    parent.push(STOP);
    let mut code = vec![parent];
    for level in 1..depth {
        let next = u8::try_from(level + 1).expect("entry index fits in u8");
        code.push(vec![opcode, next, RETURN]);
    }
    code.push(vec![RETURN]);
    Program {
        code,
        state: State::default(),
        accounts: (0..=depth).map(|level| workload.account(level)).collect(),
        measured_opcode: opcode,
        operations: chains as usize * depth,
    }
}

struct Measurement {
    b0: f64,
    b1: f64,
    control: f64,
    delta: f64,
    delta_low: f64,
    delta_high: f64,
}

fn median(samples: &mut [f64; SAMPLES]) -> f64 {
    samples.sort_by(f64::total_cmp);
    samples[SAMPLES / 2]
}

fn measure(b0: &Program, b1: &Program, control: &Program) -> Measurement {
    let mut b0_samples = [0.0; SAMPLES];
    let mut b1_samples = [0.0; SAMPLES];
    let mut controls = [0.0; SAMPLES];
    let mut deltas = [0.0; SAMPLES];
    for i in 0..SAMPLES {
        let (a, b, empty) = if i % 2 == 0 {
            (
                b0.time::<false>(),
                b1.time::<true>(),
                control.time::<false>(),
            )
        } else {
            let empty = control.time::<false>();
            let b = b1.time::<true>();
            (b0.time::<false>(), b, empty)
        };
        b0_samples[i] = a - empty;
        b1_samples[i] = b - empty;
        controls[i] = empty;
        deltas[i] = b - a;
    }
    let delta = median(&mut deltas);
    Measurement {
        b0: median(&mut b0_samples),
        b1: median(&mut b1_samples),
        control: median(&mut controls),
        delta,
        // Second-smallest and second-largest paired delta. Under independent sampling,
        // the order-statistic interval for the median has nominal coverage of 96.09%.
        delta_low: deltas[1],
        delta_high: deltas[SAMPLES - 2],
    }
}

struct Row {
    workload: &'static str,
    k: usize,
    depth: usize,
    ops: usize,
    result: Measurement,
}

pub(super) fn run(check_iters: usize, frame_iters: usize, json: bool) {
    let mut rows = Vec::new();
    let batches = u32::try_from(check_iters.div_ceil(PROBES)).expect("storage iteration count");
    for k in RANGES {
        let control = storage(k, POP2, POP2, batches);
        control.verify::<false>(k, control.operations);
        for (opcode, workload) in [(SSTORE, "sstore_miss"), (TSTORE, "tstore_control")] {
            let mut b0 = storage(k, POP2, opcode, batches);
            // Both builds and the control start with the same keys and hash layout.
            b0.state = control.state.clone();
            let mut b1 = storage(k, SPROTECT, opcode, batches);
            b1.state = control.state.clone();
            b0.verify::<false>(k, b0.operations);
            b1.verify::<true>(k, b1.operations);
            rows.push(Row {
                workload,
                k,
                depth: 1,
                ops: b0.operations,
                result: measure(&b0, &b1, &control),
            });
        }
    }
    for workload in FrameWorkload::ALL {
        let opcode = workload.opcode();
        for depth in workload.depths() {
            let chains = u32::try_from(frame_iters.div_ceil(depth)).expect("frame iteration count");
            for k in RANGES {
                let b0 = frames(k, POP2, opcode, workload, depth, chains);
                let b1 = frames(k, SPROTECT, opcode, workload, depth, chains);
                let control = frames(k, POP2, SKIP, workload, depth, chains);
                b0.verify::<false>(k, b0.operations);
                b1.verify::<true>(k, b1.operations);
                control.verify::<false>(k, chains as usize);
                rows.push(Row {
                    workload: workload.name(),
                    k,
                    depth,
                    ops: b0.operations,
                    result: measure(&b0, &b1, &control),
                });
            }
        }
    }
    print(&rows, json);
}

fn print(rows: &[Row], json: bool) {
    const STATUS: &str = "[PENDING: revm interpreter benchmark]";
    if json {
        println!("{{");
        println!("  \"benchmark\": \"standalone_mini_interpreter\",");
        println!("  \"revm_status\": \"{STATUS}\",");
        println!("  \"arch\": \"{}\",", std::env::consts::ARCH);
        println!("  \"os\": \"{}\",", std::env::consts::OS);
        println!("  \"samples\": {SAMPLES},");
        println!("  \"delta_interval\": \"second through eighth ordered paired sample\",");
        println!("  \"rows\": [");
    } else {
        println!("# SPROTECT Standalone Mini-Interpreter Dispatch Benchmark");
        println!("{STATUS}\n");
        println!(
            "B0 and B1 show median control-subtracted times. Delta is the median paired B1 − B0."
        );
        println!("Units are ns per storage opcode or per nested frame entry and exit.\n");
        println!(
            "| Workload | k | Depth | B0 | B1 | Delta | Loop control | Paired delta interval |"
        );
        println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    }
    for (i, row) in rows.iter().enumerate() {
        let Row {
            workload,
            k,
            depth,
            ops,
            result,
        } = row;
        let Measurement {
            b0,
            b1,
            control,
            delta,
            delta_low,
            delta_high,
        } = result;
        if json {
            let separator = if i + 1 == rows.len() { "" } else { "," };
            println!(
                "    {{\"workload\": \"{workload}\", \"k\": {k}, \"depth\": {depth}, \"ops_per_sample\": {ops}, \"b0_ns\": {b0:.3}, \"b1_ns\": {b1:.3}, \"delta_ns\": {delta:.3}, \"control_ns\": {control:.3}, \"delta_interval_ns\": [{delta_low:.3}, {delta_high:.3}]}}{separator}"
            );
        } else {
            println!("| {workload} | {k} | {depth} | {b0:.3} | {b1:.3} | {delta:.3} | {control:.3} | [{delta_low:.3}, {delta_high:.3}] |");
        }
    }
    if json {
        println!("  ]\n}}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bench_sprotect::interpreter::Halt;

    #[test]
    fn storage_and_frame_workloads_verify_across_all_configurations() {
        for k in RANGES {
            let control = storage(k, POP2, POP2, 2);
            control.verify::<false>(k, control.operations);
            for opcode in [SSTORE, TSTORE] {
                let b0 = storage(k, POP2, opcode, 2);
                let b1 = storage(k, SPROTECT, opcode, 2);
                b0.verify::<false>(k, b0.operations);
                b1.verify::<true>(k, b1.operations);
            }
        }
        for workload in FrameWorkload::ALL {
            let opcode = workload.opcode();
            for depth in workload.depths() {
                for k in RANGES {
                    let b0 = frames(k, POP2, opcode, workload, depth, 2);
                    let b1 = frames(k, SPROTECT, opcode, workload, depth, 2);
                    let control = frames(k, POP2, SKIP, workload, depth, 2);
                    b0.verify::<false>(k, b0.operations);
                    b1.verify::<true>(k, b1.operations);
                    control.verify::<false>(k, 2);
                }
            }
        }
    }

    #[test]
    fn cross_account_chain_binds_reentered_a_but_not_b() {
        let workload = FrameWorkload::CrossAccount;
        // Depth 1 ends on B. The measured depths all end on a re-entered A.
        for depth in [1].into_iter().chain(workload.depths()) {
            let mut program = frames(8, SPROTECT, CALL, workload, depth, 1);
            let mut leaf = Vec::new();
            emit_pair(&mut leaf, SSTORE, U256::from_u64(715), U256::ONE);
            leaf.push(RETURN);
            *program.code.last_mut().unwrap() = leaf;

            let entries = program.entries();
            let mut vm = Interpreter::<true, true>::new(&entries, State::default());
            assert_eq!(vm.run(), Run::Paused);
            assert_eq!(vm.run(), FINISHED);
            let chains = FRAME_WARMUP_CHAINS as usize + 1;
            if depth == 1 {
                assert!(vm.failures.is_empty());
                assert_eq!(vm.counters.persistent_accesses, chains);
                continue;
            }
            assert_eq!(vm.counters.persistent_accesses, 0);
            assert_eq!(vm.failures.len(), chains);
            for failure in &vm.failures {
                assert_eq!(failure.account, addr(0));
                assert_eq!(failure.depth, depth);
                assert_eq!(
                    failure.exit,
                    Exit::Halt(Halt::ProtectedSlot(U256::from_u64(715)))
                );
            }
        }
    }

    #[test]
    fn storage_b1_child_is_bound_and_halts_on_protected_slot() {
        let mut parent = Vec::new();
        declare(&mut parent, SPROTECT, 8);
        parent.extend([DELEGATECALL, 1, STOP]);
        let mut child = Vec::new();
        emit_pair(&mut child, SSTORE, U256::from_u64(715), U256::ONE);
        child.push(RETURN);
        let entries = [
            Entry {
                account: addr(0),
                code: &parent,
            },
            Entry {
                account: addr(1),
                code: &child,
            },
        ];
        let mut vm = Interpreter::<true, true>::new(&entries, State::default());
        assert_eq!(vm.run(), FINISHED);
        assert_eq!(vm.counters.persistent_accesses, 0);
        assert_eq!(vm.failures.len(), 1);
        assert_eq!(
            vm.failures[0].exit,
            Exit::Halt(Halt::ProtectedSlot(U256::from_u64(715)))
        );
    }
}
