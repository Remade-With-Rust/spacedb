//! What the limit on redb's cached pages costs and saves, one phase per process so that its
//! peak memory is its own. Linux: the peak comes from /proc.
//!
//! `cache_limit <MiB> <write|rewrite|read> <file> <rows>`
//!
//! `write` puts every row in ONE transaction into a new file, `rewrite` replaces every row in one
//! transaction, `read` walks the whole table once and asks for every row once. Rows are 1,000
//! bytes, keys in no order. Each phase prints a checksum, which must be the same for every limit.

use std::time::Instant;

use spacedb_store::{Durability, KvEngine, Readable, RedbEngine, WriteTx};

fn key(n: u32) -> [u8; 4] {
    n.wrapping_mul(2_654_435_761).to_be_bytes()
}

fn fill(v: &mut [u8], n: u32, round: u64) {
    let mut x = (u64::from(n) << 8 | round).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    for c in v.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        c.copy_from_slice(&x.to_le_bytes()[..c.len()]);
    }
}

fn mix(h: u64, bytes: &[u8]) -> u64 {
    bytes.chunks(8).fold(h, |h, c| {
        let mut b = [0u8; 8];
        b[..c.len()].copy_from_slice(c);
        (h ^ u64::from_le_bytes(b)).wrapping_mul(0x0100_0000_01B3).rotate_left(23)
    })
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let [mib, phase, path, rows] = a.as_slice() else { panic!("<MiB> <write|rewrite|read> <file> <rows>") };
    let (mib, rows): (usize, u32) = (mib.parse().unwrap(), rows.parse().unwrap());
    let engine = RedbEngine::open_with_cache(path, mib << 20).unwrap();
    let (mut v, mut sum) = (vec![0u8; 1_000], 0u64);
    let began = Instant::now();
    match phase.as_str() {
        "write" | "rewrite" => {
            let mut w = engine.begin_write(Durability::Immediate).unwrap();
            for n in 0..rows {
                fill(&mut v, n, u64::from(phase == "rewrite"));
                sum = mix(sum, &v);
                w.put_raw("t", &key(n), &v).unwrap();
            }
            w.commit().unwrap();
        }
        "read" => {
            let r = engine.begin_read().unwrap();
            let mut seen = 0u32;
            r.range_with("t", &[], &[0xFF; 5], &mut |k, v| {
                seen += 1;
                sum = mix(mix(sum, k), v);
                Ok(())
            })
            .unwrap();
            assert_eq!(seen, rows);
            for n in 0..rows {
                sum = mix(sum, &r.get_raw("t", &key(n)).unwrap().unwrap());
            }
        }
        other => panic!("no phase {other}"),
    }
    let ms = began.elapsed().as_millis();
    let peak = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()))
        .unwrap_or(0)
        / 1024;
    println!("{mib} {phase} ms {ms} peak_mib {peak} rows {rows} sum {sum:016x}");
}
