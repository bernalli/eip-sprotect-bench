// SPDX-License-Identifier: MIT
//! Standalone micro-benchmark for `SPROTECT` frame-stack interval table hot-path overhead.
//!
//! Benchmarks isolated userspace data-structure costs across `0, 1, 2, 3, 4, 6, 8` active
//! protected ranges and nested call depths (`1, 4, 16, 64, 256`). These figures inform
//! client data-structure design and do not substitute for full `revm` execution benchmarks.

#![forbid(unsafe_code)]

use std::env;
use std::hint::black_box;
use std::time::Instant;

use bench_sprotect::{addr, Address, FirewallTable, LINEAR_SCAN_CUTOFF, U256};

#[path = "bench_sprotect/interpreter_bench.rs"]
mod interpreter_bench;

const ACCOUNT: Address = addr(0xA11CE);
const RANGE_COUNTS: &[usize] = &[0, 1, 2, 3, 4, 6, 8];
const NESTED_DEPTHS: &[usize] = &[1, 4, 16, 64, 256];

fn build_table_with_disjoint_ranges(count: usize, depth: usize) -> FirewallTable {
    let mut tbl = FirewallTable::new();
    tbl.push_frame(ACCOUNT).expect("root frame");
    // Disjoint intervals, so every declaration adds its own index segment.
    for i in 0..count {
        let base = (i as u64) * 100 + 10;
        tbl.sprotect(U256::from_u64(base), U256::from_u64(base + 10))
            .expect("sprotect");
    }
    for _ in 0..depth {
        tbl.push_frame(ACCOUNT).expect("nested frame");
    }
    tbl
}

fn bench_sstore_check(
    tbl: &FirewallTable,
    probes: &[U256],
    iters: usize,
    check: impl Fn(&FirewallTable, U256) -> bool,
) -> (f64, usize) {
    let mask = probes.len() - 1;
    // Warmup
    let mut hits = 0usize;
    for i in 0..4096 {
        if check(tbl, black_box(probes[i & mask])) {
            hits += 1;
        }
    }
    black_box(hits);

    let start = Instant::now();
    let mut acc = 0usize;
    for i in 0..iters {
        if check(tbl, black_box(probes[i & mask])) {
            acc += 1;
        }
    }
    let elapsed = start.elapsed();
    black_box(acc);
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    (ns_per_op, acc)
}

fn bench_frame_cycle(active_ranges: usize, depth: usize, iters: usize) -> f64 {
    let mut tbl = build_table_with_disjoint_ranges(active_ranges, depth.saturating_sub(1));
    // Warmup
    for _ in 0..1024 {
        tbl.push_frame(black_box(ACCOUNT)).unwrap();
        tbl.pop_frame().unwrap();
    }

    let start = Instant::now();
    for _ in 0..iters {
        tbl.push_frame(black_box(ACCOUNT)).unwrap();
        tbl.pop_frame().unwrap();
    }
    let elapsed = start.elapsed();
    elapsed.as_nanos() as f64 / iters as f64
}

fn bench_declare_and_exit(count: usize, iters: usize) -> f64 {
    let mut tbl = FirewallTable::new();
    tbl.push_frame(ACCOUNT).unwrap();
    // Warmup
    for _ in 0..256 {
        tbl.push_frame(ACCOUNT).unwrap();
        for i in 0..count {
            let base = (i as u64) * 100 + 10;
            tbl.sprotect(U256::from_u64(base), U256::from_u64(base + 10))
                .unwrap();
        }
        tbl.pop_frame().unwrap();
    }

    let start = Instant::now();
    for _ in 0..iters {
        tbl.push_frame(black_box(ACCOUNT)).unwrap();
        for i in 0..count {
            let base = (i as u64) * 100 + 10;
            tbl.sprotect(
                black_box(U256::from_u64(base)),
                black_box(U256::from_u64(base + 10)),
            )
            .unwrap();
        }
        tbl.pop_frame().unwrap();
    }
    let elapsed = start.elapsed();
    elapsed.as_nanos() as f64 / iters as f64
}

/// Frame entry, one declaration on top of `live` ranges, and frame exit.
///
/// The declaration covers every slot, so it fills `live + 1` gaps, and each iteration also
/// discards the stale segments left by the previous one.
fn bench_worst_case_declaration(live: usize, iters: usize) -> f64 {
    let mut tbl = build_table_with_disjoint_ranges(live, 0);
    let cycle = |tbl: &mut FirewallTable| {
        tbl.push_frame(black_box(ACCOUNT)).unwrap();
        tbl.sprotect(black_box(U256::ZERO), black_box(U256::MAX))
            .unwrap();
        tbl.pop_frame().unwrap();
    };
    // Warmup
    for _ in 0..256 {
        cycle(&mut tbl);
    }

    let start = Instant::now();
    for _ in 0..iters {
        cycle(&mut tbl);
    }
    let elapsed = start.elapsed();
    elapsed.as_nanos() as f64 / iters as f64
}

fn parse_iters() -> (usize, usize) {
    let mut check_iters = 2_000_000usize;
    let mut frame_iters = 200_000usize;
    let args: Vec<String> = env::args().collect();
    let mut idx = 1;
    while idx < args.len() {
        if args[idx] == "--iters" && idx + 1 < args.len() {
            if let Ok(v) = args[idx + 1].parse::<usize>() {
                check_iters = v.max(1024);
                frame_iters = (v / 10).max(1024);
            }
            idx += 2;
        } else {
            idx += 1;
        }
    }
    (check_iters, frame_iters)
}

fn main() {
    let (check_iters, frame_iters) = parse_iters();
    let args: Vec<_> = env::args().skip(1).collect();
    if args
        .windows(2)
        .any(|pair| pair == ["--mode", "interpreter"])
    {
        interpreter_bench::run(
            check_iters,
            frame_iters,
            args.iter().any(|arg| arg == "--json"),
        );
        return;
    }

    println!("# SPROTECT Frame-Stack Interval Table Micro-Benchmark");
    println!(
        "# Isolated userspace data-structure latency (not full revm execution gas); check_iters={check_iters}, frame_iters={frame_iters}\n"
    );

    println!("## 1. SSTORE Hot-Path Check (`is_protected`) vs. Active Disjoint Ranges (depth = 1)");
    println!("| Ranges | Index search | Miss (ns/op) | Hit (ns/op) | Mixed (ns/op) | Unindexed scan, mixed (ns/op) |");
    println!("| ---: | --- | ---: | ---: | ---: | ---: |");

    for &k in RANGE_COUNTS {
        let tbl = build_table_with_disjoint_ranges(k, 1);
        let mode = match tbl.active_index_len() {
            0 => "none",
            n if n <= LINEAR_SCAN_CUTOFF => "linear",
            _ => "binary",
        };

        // Power-of-two probe tables (256 entries) for branch-free indexing.
        let mut miss_probes = Vec::with_capacity(256);
        let mut hit_probes = Vec::with_capacity(256);
        let mut mixed_probes = Vec::with_capacity(256);

        for i in 0..256usize {
            let miss_slot = if k == 0 {
                U256::from_u64((i as u64) * 7 + 1)
            } else {
                // Lands strictly between disjoint intervals [100*j + 10, 100*j + 20] or above max.
                let j = (i % k) as u64;
                U256::from_u64(j * 100 + 50)
            };
            let hit_slot = if k == 0 {
                miss_slot
            } else {
                let j = (i % k) as u64;
                U256::from_u64(j * 100 + 15)
            };
            miss_probes.push(miss_slot);
            hit_probes.push(hit_slot);
            // Both the hit and miss probes visit every interval in the mixed run.
            mixed_probes.push(if i & 1 == 0 {
                hit_probes[i / 2]
            } else {
                miss_probes[i / 2]
            });
        }

        let indexed = FirewallTable::is_protected;
        let unindexed = FirewallTable::is_protected_linear;
        let (miss_ns, _) = bench_sstore_check(&tbl, &miss_probes, check_iters, indexed);
        let (hit_ns, _) = bench_sstore_check(&tbl, &hit_probes, check_iters, indexed);
        let (mixed_ns, _) = bench_sstore_check(&tbl, &mixed_probes, check_iters, indexed);
        let (scan_ns, _) = bench_sstore_check(&tbl, &mixed_probes, check_iters, unindexed);
        println!("| {k} | {mode} | {miss_ns:.2} | {hit_ns:.2} | {mixed_ns:.2} | {scan_ns:.2} |");
    }

    println!("\n## 2. Nested Call Depth: `push_frame` + `pop_frame` and `is_protected` Latency");
    println!("(O(1) watermark transitions: push/pop should not grow with the number of ranges.)\n");
    println!("| Depth | 0 ranges push/pop (ns) | 4 ranges push/pop (ns) | 8 ranges push/pop (ns) | 8 ranges check miss (ns) |");
    println!("| ---: | ---: | ---: | ---: | ---: |");

    let miss_8: Vec<U256> = (0..256u64)
        .map(|i| U256::from_u64((i % 8) * 100 + 50))
        .collect();
    for &depth in NESTED_DEPTHS {
        let p0 = bench_frame_cycle(0, depth, frame_iters);
        let p4 = bench_frame_cycle(4, depth, frame_iters);
        let p8 = bench_frame_cycle(8, depth, frame_iters);
        let tbl = build_table_with_disjoint_ranges(8, depth);
        let (chk_ns, _) =
            bench_sstore_check(&tbl, &miss_8, check_iters / 4, FirewallTable::is_protected);
        println!("| {depth} | {p0:.2} | {p4:.2} | {p8:.2} | {chk_ns:.2} |");
    }

    println!("\n## 3. Declaration + Frame Exit Cleanup (`sprotect` x K + `pop_frame`)");
    println!("| Declarations (K) | Total per frame (ns) | Amortized per `sprotect` (ns) |");
    println!("| ---: | ---: | ---: |");

    for &k in &[1usize, 4, 8] {
        let ns = bench_declare_and_exit(k, frame_iters / 2);
        println!("| {k} | {ns:.2} | {:.2} |", ns / k as f64);
    }

    println!("\n## 4. Worst-Case Single Declaration (full-range `sprotect` over existing ranges)");
    println!("| Existing live ranges | `push_frame` + `sprotect` + `pop_frame` (ns) |");
    println!("| ---: | ---: |");

    for &live in &[0usize, 3, 7] {
        let ns = bench_worst_case_declaration(live, frame_iters / 2);
        println!("| {live} | {ns:.2} |");
    }
}
