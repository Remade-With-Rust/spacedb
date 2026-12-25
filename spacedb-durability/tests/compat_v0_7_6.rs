//! Shards and manifests written by spacedb-durability 0.7.6 rebuild in this
//! version with any two of six missing, and this version encodes the same
//! snapshot to the same bytes. Off-box backups are made of these.
//!
//! `fixtures/v0_7_6/shards-<len>/` holds `manifest` and shards `0`..`5` (4 data
//! + 2 parity) written by the published 0.7.6 (tool: `packages/spacedb/compat`).
//! The lengths are odd on purpose: the last data shard is padded.

use std::path::Path;

use spacedb_durability::{encode_snapshot, reconstruct_snapshot, Manifest, Shard};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/v0_7_6");

fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

#[test]
fn v0_7_6_shards_rebuild_and_encode_identically() {
    for len in [10_001usize, 1, 4_099] {
        let snapshot = noise(len, 77);
        let dir = Path::new(FIXTURE).join(format!("shards-{len}"));
        let manifest = Manifest::decode(&std::fs::read(dir.join("manifest")).unwrap()).unwrap();
        let all: Vec<Shard> = (0..6u16)
            .map(|i| Shard { index: i, bytes: std::fs::read(dir.join(i.to_string())).unwrap() })
            .collect();
        for a in 0..6u16 {
            for b in a + 1..6 {
                let have: Vec<Shard> =
                    all.iter().filter(|s| s.index != a && s.index != b).cloned().collect();
                assert_eq!(
                    reconstruct_snapshot(&manifest, &have).unwrap(),
                    snapshot,
                    "len {len} without shards {a} and {b}"
                );
            }
        }
        let (m, shards) = encode_snapshot(&snapshot, 4, 2).unwrap();
        assert_eq!(m, manifest, "manifest, len {len}");
        assert_eq!(m.encode().unwrap(), std::fs::read(dir.join("manifest")).unwrap());
        assert_eq!(shards, all, "shards, len {len}");
    }
}
