//! HNSW correctness, measured rather than assumed.
//!
//! HNSW is approximate: it can miss a true nearest neighbour. How often is
//! **recall**, and it is the property that decides whether the index is
//! usable at all. An index returning 70% of the right answers while
//! claiming to be a nearest-neighbour search is worse than a slow scan.
//!
//! So these tests compute the exact answer by brute force and compare.
//! The thresholds are deliberately specific: if a change drops recall, the
//! test says so instead of passing quietly.

use thalam::hnsw::Hnsw;
use thalam::vector::{Metric, Vector};

/// Deterministic pseudo-random vectors, so a failure is reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) | 1)
    }

    fn next_f32(&mut self) -> f32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let v = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D);
        ((v >> 40) as f32 / (1u32 << 24) as f32) * 2.0 - 1.0
    }

    fn vector(&mut self, dimension: usize) -> Vector {
        Vector::new((0..dimension).map(|_| self.next_f32()).collect()).unwrap()
    }
}

/// The exact answer, for comparison.
fn brute_force(vectors: &[(u64, Vector)], query: &Vector, metric: Metric, k: usize) -> Vec<u64> {
    let mut scored: Vec<(f32, u64)> = vectors
        .iter()
        .map(|(id, v)| (v.distance(query, metric).unwrap(), *id))
        .collect();
    scored.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap().then(a.1.cmp(&b.1)));
    scored.into_iter().take(k).map(|(_, id)| id).collect()
}

/// Fraction of the true nearest neighbours the index actually returned.
fn recall(expected: &[u64], got: &[u64]) -> f64 {
    if expected.is_empty() {
        return 1.0;
    }
    let found = expected.iter().filter(|id| got.contains(id)).count();
    found as f64 / expected.len() as f64
}

fn build(n: usize, dimension: usize, metric: Metric) -> (Hnsw, Vec<(u64, Vector)>) {
    let mut rng = Rng::new(42);
    let mut index = Hnsw::new(metric, dimension);
    let mut vectors = Vec::with_capacity(n);
    for id in 0..n as u64 {
        let v = rng.vector(dimension);
        index.insert(id, v.clone()).unwrap();
        vectors.push((id, v));
    }
    (index, vectors)
}

#[test]
fn empty_index_returns_nothing() {
    let index = Hnsw::new(Metric::L2, 4);
    let query = Vector::new(vec![1.0, 0.0, 0.0, 0.0]).unwrap();
    assert!(index.search(&query, 10).unwrap().is_empty());
    assert!(index.is_empty());
}

#[test]
fn single_vector_is_found() {
    let mut index = Hnsw::new(Metric::L2, 3);
    let v = Vector::new(vec![1.0, 2.0, 3.0]).unwrap();
    index.insert(7, v.clone()).unwrap();

    let found = index.search(&v, 5).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, 7);
    assert!(found[0].1.abs() < 1e-6, "distance to itself should be 0");
}

#[test]
fn exact_match_ranks_first() {
    let (index, vectors) = build(500, 8, Metric::L2);
    for (id, v) in vectors.iter().take(20) {
        let found = index.search(v, 1).unwrap();
        assert_eq!(found[0].0, *id, "a vector did not find itself");
    }
}

/// The headline property. Thresholds are stated so a regression is visible.
#[test]
fn recall_against_brute_force() {
    for (n, dimension, metric, floor) in [
        (1_000usize, 16usize, Metric::L2, 0.95),
        (1_000, 64, Metric::L2, 0.90),
        (1_000, 16, Metric::Cosine, 0.90),
        (5_000, 32, Metric::L2, 0.90),
    ] {
        let (index, vectors) = build(n, dimension, metric);
        let mut rng = Rng::new(999);

        let queries = 50;
        let k = 10;
        let mut total = 0.0;
        for _ in 0..queries {
            let query = rng.vector(dimension);
            let expected = brute_force(&vectors, &query, metric, k);
            let got: Vec<u64> = index
                .search(&query, k)
                .unwrap()
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            total += recall(&expected, &got);
        }
        let average = total / queries as f64;
        assert!(
            average >= floor,
            "recall {average:.3} below {floor} for n={n} d={dimension} {metric:?}"
        );
        println!("recall {average:.3}  n={n} d={dimension} {metric:?}");
    }
}

/// Raising search breadth must raise recall, monotonically. If it does
/// not, the graph is broken in a way a fixed-`ef` test would not reveal.
#[test]
fn wider_search_finds_more() {
    let (index, vectors) = build(2_000, 16, Metric::L2);
    let mut rng = Rng::new(123);

    let queries: Vec<Vector> = (0..20).map(|_| rng.vector(16)).collect();
    let mut previous = 0.0;
    for ef in [16usize, 64, 256] {
        let mut total = 0.0;
        for query in &queries {
            let expected = brute_force(&vectors, query, Metric::L2, 10);
            let got: Vec<u64> = index
                .search_with_breadth(query, 10, ef)
                .unwrap()
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            total += recall(&expected, &got);
        }
        let average = total / queries.len() as f64;
        println!("recall {average:.3}  ef={ef}");
        assert!(
            average >= previous - 0.01,
            "recall fell from {previous:.3} to {average:.3} as ef rose to {ef}"
        );
        previous = average;
    }
    assert!(previous >= 0.95, "widest search only reached {previous:.3}");
}

/// Distances must come back in ascending order — a caller relies on it.
#[test]
fn results_are_ordered_by_distance() {
    let (index, _) = build(1_000, 16, Metric::L2);
    let mut rng = Rng::new(7);
    for _ in 0..20 {
        let query = rng.vector(16);
        let found = index.search(&query, 10).unwrap();
        for pair in found.windows(2) {
            assert!(
                pair[0].1 <= pair[1].1,
                "results out of order: {} then {}",
                pair[0].1,
                pair[1].1
            );
        }
    }
}

#[test]
fn k_larger_than_the_index_is_safe() {
    let (index, _) = build(10, 4, Metric::L2);
    let query = Vector::new(vec![0.0; 4]).unwrap();
    assert_eq!(index.search(&query, 100).unwrap().len(), 10);
    assert_eq!(index.search(&query, 0).unwrap().len(), 0);
}

/// Filtered search: recall against the exact filtered answer, at several
/// selectivities. This is where naive implementations fall apart.
#[test]
fn filtered_recall_by_selectivity() {
    let (index, vectors) = build(2_000, 16, Metric::L2);
    let mut rng = Rng::new(31);

    // Keep every Nth id. Lower N means a less selective predicate.
    for (modulus, floor, label) in [
        (2u64, 0.90, "50% match"),
        (5, 0.80, "20% match"),
        (20, 0.50, "5% match"),
    ] {
        let accept = move |id: u64| id % modulus == 0;
        let matching: Vec<(u64, Vector)> = vectors
            .iter()
            .filter(|(id, _)| accept(*id))
            .cloned()
            .collect();

        let queries = 30;
        let k = 10;
        let mut total = 0.0;
        for _ in 0..queries {
            let query = rng.vector(16);
            let expected = brute_force(&matching, &query, Metric::L2, k);
            let got: Vec<u64> = index
                .search_filtered(&query, k, &accept)
                .unwrap()
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            // Everything returned must satisfy the predicate, whatever the
            // recall: returning a non-matching row is a correctness bug,
            // not an approximation.
            for id in &got {
                assert!(accept(*id), "filtered search returned a non-matching row");
            }
            total += recall(&expected, &got);
        }
        let average = total / queries as f64;
        println!("filtered recall {average:.3}  {label}");
        assert!(
            average >= floor,
            "filtered recall {average:.3} below {floor} for {label}"
        );
    }
}

#[test]
fn removal_unlinks_without_breaking_search() {
    let (mut index, vectors) = build(500, 8, Metric::L2);

    for id in (0..500u64).step_by(2) {
        assert!(index.remove(id));
    }
    assert_eq!(index.len(), 250);
    assert!(!index.remove(0), "removing twice should report false");

    // Surviving vectors must still find themselves.
    let mut found_self = 0;
    for (id, v) in vectors.iter().filter(|(id, _)| id % 2 == 1).take(50) {
        let found = index.search(v, 1).unwrap();
        if found.first().map(|(f, _)| f) == Some(id) {
            found_self += 1;
        }
        assert!(
            found.iter().all(|(f, _)| f % 2 == 1),
            "a removed vector was returned"
        );
    }
    assert!(
        found_self >= 45,
        "only {found_self}/50 vectors found themselves after deletion"
    );
}

#[test]
fn reinserting_replaces_rather_than_duplicates() {
    let mut index = Hnsw::new(Metric::L2, 4);
    index
        .insert(1, Vector::new(vec![1.0, 0.0, 0.0, 0.0]).unwrap())
        .unwrap();
    index
        .insert(1, Vector::new(vec![0.0, 1.0, 0.0, 0.0]).unwrap())
        .unwrap();
    assert_eq!(index.len(), 1);

    // The new vector is what gets found.
    let found = index
        .search(&Vector::new(vec![0.0, 1.0, 0.0, 0.0]).unwrap(), 1)
        .unwrap();
    assert_eq!(found[0].0, 1);
    assert!(found[0].1.abs() < 1e-6, "old vector was still indexed");
}

#[test]
fn dimension_mismatch_is_rejected() {
    let mut index = Hnsw::new(Metric::L2, 4);
    assert!(index
        .insert(1, Vector::new(vec![1.0, 2.0]).unwrap())
        .is_err());

    index.insert(1, Vector::new(vec![0.0; 4]).unwrap()).unwrap();
    assert!(index
        .search(&Vector::new(vec![1.0, 2.0]).unwrap(), 5)
        .is_err());
}

/// Construction must be deterministic, or recall cannot be regression
/// tested at all.
#[test]
fn construction_is_deterministic() {
    let (a, _) = build(300, 8, Metric::L2);
    let (b, _) = build(300, 8, Metric::L2);

    let mut rng = Rng::new(5);
    for _ in 0..10 {
        let query = rng.vector(8);
        assert_eq!(
            a.search(&query, 5).unwrap(),
            b.search(&query, 5).unwrap(),
            "two identically built indexes disagreed"
        );
    }
}

/// Clustered data, which is what real embeddings look like — far from the
/// uniform random the other tests use.
///
/// This test is why `select_neighbours` uses the diversity heuristic.
/// Keeping simply the nearest candidates gave 0.90+ recall on uniform data
/// and 0.55 here, because inside a cluster every nearest neighbour is
/// another cluster member and a node ends up with no edges leading out.
#[test]
fn recall_on_clustered_data() {
    let mut rng = Rng::new(17);
    let dimension = 32;
    let mut index = Hnsw::new(Metric::Cosine, dimension);
    let mut vectors = Vec::new();

    // Ten clusters, each a centre plus noise.
    let centres: Vec<Vector> = (0..10).map(|_| rng.vector(dimension)).collect();
    for id in 0..2_000u64 {
        let centre = &centres[(id % 10) as usize];
        let values: Vec<f32> = centre
            .as_slice()
            .iter()
            .map(|c| c + rng.next_f32() * 0.1)
            .collect();
        let v = Vector::new(values).unwrap();
        index.insert(id, v.clone()).unwrap();
        vectors.push((id, v));
    }

    let queries = 30;
    let k = 10;
    let mut total = 0.0;
    for _ in 0..queries {
        let query = rng.vector(dimension);
        let expected = brute_force(&vectors, &query, Metric::Cosine, k);
        let got: Vec<u64> = index
            .search(&query, k)
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        total += recall(&expected, &got);
    }
    let average = total / queries as f64;
    println!("recall {average:.3}  clustered, cosine");
    // Clustered data is the case that matters, and the one that exposed
    // the neighbour-selection bug: recall here was 0.55 before the
    // diversity heuristic, while uniform random data stayed above 0.90.
    assert!(average >= 0.90, "clustered recall {average:.3} below 0.90");
}
