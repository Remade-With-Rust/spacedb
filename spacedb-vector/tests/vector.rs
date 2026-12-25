//! M6-S3: the on-node vector index and capability-gated retrieval.

use spacedb_vector::{Match, Metric, VectorError, VectorIndex};

fn ids(matches: &[Match]) -> Vec<&str> {
    matches.iter().map(|m| m.id.as_str()).collect()
}

#[test]
fn ranks_nearest_first_by_cosine() {
    let mut idx = VectorIndex::new(3, Metric::Cosine);
    idx.insert("x", vec![1.0, 0.0, 0.0]).unwrap();
    idx.insert("y", vec![0.0, 1.0, 0.0]).unwrap();
    idx.insert("z", vec![0.0, 0.0, 1.0]).unwrap();

    let top = idx.search(&[0.9, 0.1, 0.0], 3).unwrap();
    assert_eq!(ids(&top), vec!["x", "y", "z"]); // closest to x, then y, then z
    assert!(top[0].score > top[1].score);
}

#[test]
fn returns_only_top_k() {
    let mut idx = VectorIndex::new(2, Metric::Cosine);
    for (i, v) in [[1.0, 0.0], [0.9, 0.1], [0.0, 1.0], [-1.0, 0.0]].iter().enumerate() {
        idx.insert(format!("v{i}"), v.to_vec()).unwrap();
    }
    let top = idx.search(&[1.0, 0.0], 2).unwrap();
    assert_eq!(top.len(), 2);
    assert_eq!(ids(&top), vec!["v0", "v1"]);
}

#[test]
fn euclidean_ranks_by_distance() {
    let mut idx = VectorIndex::new(1, Metric::Euclidean);
    idx.insert("near", vec![1.0]).unwrap();
    idx.insert("far", vec![5.0]).unwrap();
    let top = idx.search(&[0.0], 2).unwrap();
    assert_eq!(ids(&top), vec!["near", "far"]);
}

#[test]
fn dot_metric_rewards_magnitude_and_alignment() {
    let mut idx = VectorIndex::new(2, Metric::Dot);
    idx.insert("small", vec![1.0, 0.0]).unwrap();
    idx.insert("big", vec![10.0, 0.0]).unwrap();
    let top = idx.search(&[1.0, 0.0], 2).unwrap();
    assert_eq!(ids(&top), vec!["big", "small"]); // dot favors the larger aligned vector
}

#[test]
fn k_larger_than_corpus_returns_all() {
    let mut idx = VectorIndex::new(2, Metric::Cosine);
    idx.insert("a", vec![1.0, 0.0]).unwrap();
    idx.insert("b", vec![0.0, 1.0]).unwrap();
    let top = idx.search(&[1.0, 0.0], 100).unwrap();
    assert_eq!(top.len(), 2);
}

#[test]
fn ties_break_deterministically_by_id() {
    let mut idx = VectorIndex::new(2, Metric::Cosine);
    // identical vectors -> identical scores; order must be deterministic by id
    idx.insert("b", vec![1.0, 0.0]).unwrap();
    idx.insert("a", vec![1.0, 0.0]).unwrap();
    idx.insert("c", vec![1.0, 0.0]).unwrap();
    let top = idx.search(&[1.0, 0.0], 3).unwrap();
    assert_eq!(ids(&top), vec!["a", "b", "c"]);
}

#[test]
fn a_dimension_mismatch_is_rejected() {
    let mut idx = VectorIndex::new(3, Metric::Cosine);
    assert!(matches!(
        idx.insert("x", vec![1.0, 0.0]),
        Err(VectorError::DimMismatch { expected: 3, got: 2 })
    ));
    idx.insert("ok", vec![1.0, 0.0, 0.0]).unwrap();
    assert!(matches!(
        idx.search(&[1.0, 0.0], 1),
        Err(VectorError::DimMismatch { expected: 3, got: 2 })
    ));
}

#[test]
fn the_corpus_stays_on_node_after_a_search() {
    let mut idx = VectorIndex::new(2, Metric::Cosine);
    idx.insert("a", vec![1.0, 0.0]).unwrap();
    idx.insert("b", vec![0.0, 1.0]).unwrap();
    let _top = idx.search(&[1.0, 0.0], 1).unwrap();
    // the search returned ids+scores only; the full corpus is still held
    assert_eq!(idx.len(), 2);
    assert!(idx.remove("a"));
    assert_eq!(idx.len(), 1);
}

// ─── M5 + M6: capability-gated private retrieval ─────────────────────────────

mod gated {
    use spacedb_access::{
        authorize, AccessRequest, Capability, Decision, DenyReason, Did, Identity, MemKeyDirectory,
        Ops, RevocationSet, Scope, SignedCapability,
    };
    use spacedb_vector::{retrieve, Metric, VectorIndex};

    const NOW: u64 = 1_000_000_000;
    const FAR: u64 = 9_000_000_000;

    fn corpus() -> VectorIndex {
        let mut idx = VectorIndex::new(3, Metric::Cosine);
        idx.insert("doc-a", vec![1.0, 0.0, 0.0]).unwrap();
        idx.insert("doc-b", vec![0.0, 1.0, 0.0]).unwrap();
        idx
    }

    #[test]
    fn an_authorized_agent_retrieves_top_k_but_not_the_corpus() {
        let idx = corpus();
        let owner = Identity::generate("did:mata:owner").unwrap();
        let dir = MemKeyDirectory::new();
        dir.publish(&owner).unwrap();
        let agent = Did::from("did:agent:rag");

        // owner grants the agent a compute capability over the vector collection
        let cap = Capability::grant(owner.did().clone(), agent.clone(), Scope::Collection("vectors".into()), Ops::COMPUTE)
            .unwrap()
            .with_expiry(FAR);
        let signed = SignedCapability::sign(cap, &owner).unwrap();
        let scope = Scope::Collection("vectors".into());
        let req = AccessRequest { bearer: &agent, scope: &scope, op: Ops::COMPUTE };
        let decision = authorize(&signed, &req, &dir, NOW, &RevocationSet::new()).unwrap();
        assert!(decision.is_allowed());

        // query embedding in -> top-k out (ids + scores only)
        let matches = retrieve(&idx, &[0.95, 0.05, 0.0], 1, &decision).unwrap();
        assert_eq!(matches[0].id, "doc-a");
    }

    #[test]
    fn an_unauthorized_agent_gets_nothing() {
        let idx = corpus();
        let denied = Decision::Deny(DenyReason::NoCapability);
        assert!(matches!(
            retrieve(&idx, &[0.95, 0.05, 0.0], 1, &denied),
            Err(spacedb_vector::VectorError::Denied)
        ));
    }
}

/// The top-k selection must return exactly what a full sort would: same ids,
/// same scores, same order — including ties, which break by id.
#[test]
fn top_k_matches_a_full_sort_including_ties() {
    for metric in [Metric::Cosine, Metric::Dot, Metric::Euclidean] {
        let mut idx = VectorIndex::new(2, metric);
        let mut all = Vec::new();
        for i in 0..60u32 {
            // Coarse values so many entries tie exactly.
            let v = vec![(i % 5) as f32, ((i * 7) % 3) as f32 - 1.0];
            let id = format!("e{:03}", (i * 37) % 60);
            idx.insert(id.clone(), v.clone()).unwrap();
            all.push((id, v));
        }
        let query = [1.0f32, 0.5];
        let full = idx.search(&query, all.len()).unwrap();
        for k in [0, 1, 2, 7, 30, 59, 60, 61] {
            let top = idx.search(&query, k).unwrap();
            assert_eq!(top, full[..k.min(full.len())].to_vec(), "{metric:?} k={k}");
        }
        // Re-inserting an id replaces it in place; removing keeps the rest.
        idx.insert("e000", vec![9.0, 9.0]).unwrap();
        assert_eq!(idx.len(), 60);
        assert!(idx.remove("e001"));
        assert!(!idx.remove("e001"));
        assert_eq!(idx.len(), 59);
        assert!(idx.search(&query, 59).unwrap().iter().all(|m| m.id != "e001"));
    }
}

/// A small deterministic corpus: ids "a/0".."c/39", vectors from an xorshift.
fn corpus(metric: Metric) -> VectorIndex {
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut idx = VectorIndex::new(8, metric);
    for group in ["a", "b", "c"] {
        for i in 0..40 {
            let v: Vec<f32> = (0..8)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    (seed % 2001) as f32 / 1000.0 - 1.0
                })
                .collect();
            idx.insert(format!("{group}/{i}"), v).unwrap();
        }
    }
    idx
}

#[test]
fn search_where_equals_a_full_search_filtered_afterwards() {
    for metric in [Metric::Cosine, Metric::Dot, Metric::Euclidean] {
        let idx = corpus(metric);
        let q = [0.3, -0.2, 0.9, 0.1, -0.5, 0.4, 0.0, 0.7];
        let keep = |id: &str| id.starts_with("b/");
        let full = idx.search(&q, idx.len()).unwrap();
        for k in [0, 1, 5, 39, 40, 41, 200] {
            let want: Vec<Match> = full.iter().filter(|m| keep(&m.id)).take(k).cloned().collect();
            assert_eq!(idx.search_where(&q, k, keep).unwrap(), want, "{metric:?} k={k}");
        }
        // Keeping everything is exactly `search`.
        assert_eq!(idx.search_where(&q, 7, |_| true).unwrap(), idx.search(&q, 7).unwrap());
        // Keeping nothing returns nothing.
        assert!(idx.search_where(&q, 7, |_| false).unwrap().is_empty());
    }
}

#[test]
fn search_where_still_rejects_a_dimension_mismatch() {
    let idx = corpus(Metric::Cosine);
    assert!(matches!(
        idx.search_where(&[1.0, 2.0], 3, |_| true),
        Err(VectorError::DimMismatch { expected: 8, got: 2 })
    ));
}

#[test]
fn remove_where_drops_matching_ids_and_keeps_lookups_right() {
    let mut idx = corpus(Metric::Cosine);
    let q = [0.3, -0.2, 0.9, 0.1, -0.5, 0.4, 0.0, 0.7];
    let want: Vec<Match> = idx
        .search(&q, idx.len())
        .unwrap()
        .into_iter()
        .filter(|m| !m.id.starts_with("a/"))
        .collect();
    assert_eq!(idx.remove_where(|id| id.starts_with("a/")), 40);
    assert_eq!(idx.len(), 80);
    assert_eq!(idx.search(&q, idx.len()).unwrap(), want);
    // Positions were rebuilt: single removes and re-inserts still find the right entry.
    assert!(idx.remove("c/39"));
    assert!(!idx.remove("a/0"));
    idx.insert("b/0", vec![0.0; 8]).unwrap();
    assert_eq!(idx.len(), 79);
    assert_eq!(idx.remove_where(|_| false), 0);
}

/// `(id, score bits)`: `Match`'s `PartialEq` says NaN != NaN, so tests that
/// carry NaN scores compare the bits instead, every NaN as one (Rust leaves a
/// NaN's sign and payload unspecified).
fn id_bits(matches: &[Match]) -> Vec<(String, u32)> {
    let canonical = |x: f32| if x.is_nan() { f32::NAN.to_bits() } else { x.to_bits() };
    matches.iter().map(|m| (m.id.clone(), canonical(m.score))).collect()
}

/// The order `search` promises, stated independently: higher score first, a
/// NaN below every number, then id.
fn promised_order(a: &Match, b: &Match) -> std::cmp::Ordering {
    match (a.score.is_nan(), b.score.is_nan()) {
        (false, false) => b.score.partial_cmp(&a.score).unwrap(),
        (x, y) => x.cmp(&y),
    }
    .then_with(|| a.id.cmp(&b.id))
}

/// A NaN score used to compare equal to every score, which made the ranking
/// non-transitive: a(1.0) ~ b(NaN) ~ c(2.0) by id, so the full sort kept the
/// insertion order and the top match was a, not c.
#[test]
fn a_nan_score_ranks_below_every_number() {
    let mut idx = VectorIndex::new(1, Metric::Dot);
    idx.insert("a", vec![1.0]).unwrap();
    idx.insert("b", vec![f32::NAN]).unwrap();
    idx.insert("c", vec![2.0]).unwrap();
    assert_eq!(ids(&idx.search(&[1.0], 1).unwrap()), vec!["c"]);
    assert_eq!(ids(&idx.search(&[1.0], 2).unwrap()), vec!["c", "a"]);
    let all = idx.search(&[1.0], 3).unwrap();
    assert_eq!(ids(&all), vec!["c", "a", "b"]);
    assert!(all[2].score.is_nan());
}

/// Mixed NaN, infinite, signed-zero and finite scores over more entries than
/// the sort's small-input path: one order, whatever order the entries were
/// inserted in, for every k, and never a panic.
#[test]
fn mixed_nan_and_infinite_scores_rank_in_one_order_whatever_the_insertion_order() {
    let values = [0.5f32, -2.0, f32::INFINITY, f32::NEG_INFINITY, f32::NAN, 0.0, -0.0];
    let mut corpus = Vec::new();
    for (i, x) in values.iter().enumerate() {
        for (j, y) in values.iter().enumerate() {
            corpus.push((format!("m{i}{j}"), vec![*x, *y]));
        }
    }
    for metric in [Metric::Cosine, Metric::Dot, Metric::Euclidean] {
        let mut forward = VectorIndex::new(2, metric);
        let mut backward = VectorIndex::new(2, metric);
        for (id, v) in &corpus {
            forward.insert(id.clone(), v.clone()).unwrap();
        }
        for (id, v) in corpus.iter().rev() {
            backward.insert(id.clone(), v.clone()).unwrap();
        }
        for query in [[1.0f32, 1.0], [f32::INFINITY, 1.0], [f32::NAN, 0.0], [0.0, 0.0]] {
            let full = forward.search(&query, corpus.len()).unwrap();
            assert_eq!(full.len(), corpus.len());
            for pair in full.windows(2) {
                assert_eq!(
                    promised_order(&pair[0], &pair[1]),
                    std::cmp::Ordering::Less,
                    "{metric:?} {query:?}: {:?} then {:?}",
                    pair[0],
                    pair[1]
                );
            }
            for k in 0..=corpus.len() + 1 {
                let want = id_bits(&full[..k.min(full.len())]);
                assert_eq!(id_bits(&forward.search(&query, k).unwrap()), want, "{metric:?} {query:?} k={k}");
                assert_eq!(id_bits(&backward.search(&query, k).unwrap()), want, "{metric:?} {query:?} k={k}");
            }
        }
    }
}
