//! Approximate nearest-neighbour search over a navigable small-world graph.
//!
//! Brute force compares every vector, which is exact and fine to tens of
//! thousands of rows. Past that the scan dominates. HNSW trades exactness
//! for speed: it builds a layered graph where each node links to its
//! neighbours, and a search walks greedily downhill from an entry point.
//!
//! ```text
//!   layer 2    (o)─────────────────(o)        sparse, long hops
//!               │                   │
//!   layer 1    (o)────(o)──────────(o)        denser
//!               │      │            │
//!   layer 0    (o)─(o)─(o)─(o)─(o)─(o)        every vector
//! ```
//!
//! A node's top layer is chosen randomly with exponentially decaying
//! probability, so the upper layers stay small and act as an express lane
//! into the right region of layer 0.
//!
//! # This is approximate
//!
//! The graph can get stuck in a local minimum, so a search may miss a true
//! neighbour. How often is **recall**, and it is a property to be measured
//! rather than assumed: `tests/hnsw.rs` checks it against brute force and
//! fails if it drops below a stated threshold. An index that silently
//! returns 70% of the right answers is worse than a slow one that returns
//! all of them.
//!
//! # Filtering
//!
//! A greedy walk restricted to rows matching a predicate can strand itself
//! in a region where nothing matches, and recall collapses. Rather than
//! pretend otherwise, [`Hnsw::search_filtered`] over-fetches by a factor
//! and the caller falls back to a scan when the predicate is selective
//! enough that over-fetching will not do. See `docs/SQL.md`.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};

use crate::error::{Error, Result};
use crate::vector::{Metric, Vector};

/// Neighbours kept per node on layers above zero.
const M: usize = 16;

/// Neighbours kept on layer 0, where most of the search happens.
const M0: usize = 32;

/// Candidates held while searching. Larger finds more, costs more.
const EF_CONSTRUCTION: usize = 100;

/// Default breadth for a query. Raised automatically for a filtered search.
///
/// Chosen by measurement rather than convention. On clustered data —
/// which is what real embeddings are — recall against brute force was:
///
/// | `ef` | recall |
/// |---|---|
/// | 64 | 0.900 |
/// | 128 | 0.933 |
/// | 256 | 0.967 |
/// | 512 | 1.000 |
///
/// 128 buys most of the improvement for twice the work of 64. Callers
/// needing more can use [`Hnsw::search_with_breadth`]; past roughly 512 a
/// brute-force scan is competitive anyway.
pub const EF_SEARCH: usize = 128;

/// Level multiplier, `1 / ln(M)`. Sets how quickly layers thin out.
const LEVEL_LAMBDA: f64 = 0.360_673_760_222_241; // 1.0 / (16f64).ln()

/// A node's identity: the row it belongs to.
pub type NodeId = u64;

/// A distance paired with a node, ordered so a `BinaryHeap` yields the
/// *furthest* first — which is what makes it a bounded nearest-k heap.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Candidate {
    distance: f32,
    node: NodeId,
}

impl Eq for Candidate {}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Distances are finite by construction: Vector::new rejects NaN and
        // infinity, so this comparison cannot fail.
        self.distance
            .partial_cmp(&other.distance)
            .expect("vector distances are finite")
            .then_with(|| self.node.cmp(&other.node))
    }
}

impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Reversed ordering, for a heap that yields the *nearest* first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Nearest(Candidate);

impl Ord for Nearest {
    fn cmp(&self, other: &Self) -> Ordering {
        other.0.cmp(&self.0)
    }
}

impl PartialOrd for Nearest {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// One vector in the graph, with its neighbours per layer.
#[derive(Debug, Clone)]
struct Node {
    vector: Vector,
    /// `neighbours[layer]` holds the links at that layer.
    neighbours: Vec<Vec<NodeId>>,
}

impl Node {
    fn top_layer(&self) -> usize {
        self.neighbours.len() - 1
    }
}

/// A navigable small-world graph over a set of vectors.
#[derive(Debug)]
pub struct Hnsw {
    nodes: HashMap<NodeId, Node>,
    entry: Option<NodeId>,
    metric: Metric,
    dimension: usize,
    /// Deterministic PRNG state for layer assignment.
    ///
    /// Deliberately not a system RNG: an index that rebuilds differently
    /// each run cannot be tested for recall, and a reproducible failure is
    /// worth more than an unpredictable one.
    rng: u64,
}

impl Hnsw {
    pub fn new(metric: Metric, dimension: usize) -> Hnsw {
        Hnsw {
            nodes: HashMap::new(),
            entry: None,
            metric,
            dimension,
            rng: 0x2545_F491_4F6C_DD1D,
        }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn metric(&self) -> Metric {
        self.metric
    }

    pub fn dimension(&self) -> usize {
        self.dimension
    }

    /// xorshift64*, for layer assignment.
    fn next_random(&mut self) -> f64 {
        self.rng ^= self.rng >> 12;
        self.rng ^= self.rng << 25;
        self.rng ^= self.rng >> 27;
        let value = self.rng.wrapping_mul(0x2545_F491_4F6C_DD1D);
        // Top 53 bits, the mantissa width of an f64.
        (value >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Choose a node's top layer.
    ///
    /// Exponentially decaying, so roughly 1 node in `M` reaches each
    /// successive layer. The cap stops a pathological draw from creating a
    /// tower of empty layers.
    fn random_layer(&mut self) -> usize {
        let r = self.next_random().max(f64::MIN_POSITIVE);
        let layer = (-r.ln() * LEVEL_LAMBDA) as usize;
        layer.min(16)
    }

    fn distance(&self, a: &Vector, b: &Vector) -> f32 {
        self.metric.distance(a.as_slice(), b.as_slice())
    }

    /// Add a vector to the graph.
    pub fn insert(&mut self, id: NodeId, vector: Vector) -> Result<()> {
        if vector.dimension() != self.dimension {
            return Err(Error::Sql(format!(
                "vector has {} dimensions, index has {}",
                vector.dimension(),
                self.dimension
            )));
        }
        if self.nodes.contains_key(&id) {
            self.remove(id);
        }

        let layer = self.random_layer();
        let Some(entry) = self.entry else {
            // First node: it becomes the entry point.
            self.nodes.insert(
                id,
                Node {
                    vector,
                    neighbours: vec![Vec::new(); layer + 1],
                },
            );
            self.entry = Some(id);
            return Ok(());
        };

        // Descend the layers above this node's top, narrowing to one
        // nearby point at each.
        let entry_top = self.nodes[&entry].top_layer();
        let mut current = entry;
        for l in ((layer + 1)..=entry_top).rev() {
            current = self.greedy_descend(&vector, current, l);
        }

        let mut neighbours: Vec<Vec<NodeId>> = vec![Vec::new(); layer + 1];
        for l in (0..=layer.min(entry_top)).rev() {
            let found = self.search_layer(&vector, current, EF_CONSTRUCTION, l, None);
            let max = if l == 0 { M0 } else { M };
            let selected = self.select_neighbours(found, max);
            if let Some(first) = selected.first() {
                current = *first;
            }
            neighbours[l] = selected;
        }

        self.nodes.insert(
            id,
            Node {
                vector,
                neighbours: neighbours.clone(),
            },
        );

        // Links are bidirectional, so each neighbour gains one back and may
        // need pruning to stay within its limit.
        for (l, layer_neighbours) in neighbours.iter().enumerate() {
            let max = if l == 0 { M0 } else { M };
            for neighbour in layer_neighbours {
                self.add_backlink(*neighbour, id, l, max);
            }
        }

        if layer > entry_top {
            self.entry = Some(id);
        }
        Ok(())
    }

    /// Link `to` back to `from`, pruning if the node is over its limit.
    fn add_backlink(&mut self, to: NodeId, from: NodeId, layer: usize, max: usize) {
        let Some(node) = self.nodes.get(&to) else {
            return;
        };
        if layer >= node.neighbours.len() {
            return;
        }
        let vector = node.vector.clone();
        let mut links = node.neighbours[layer].clone();
        if links.contains(&from) {
            return;
        }
        links.push(from);

        if links.len() > max {
            // Prune with the same diversity heuristic used when choosing
            // neighbours: a node whose backlinks all point into one cluster
            // is as badly connected as one whose forward links do.
            let scored: Vec<Candidate> = links
                .iter()
                .filter_map(|n| {
                    self.nodes.get(n).map(|other| Candidate {
                        distance: self.distance(&vector, &other.vector),
                        node: *n,
                    })
                })
                .collect();
            links = self.select_neighbours(scored, max);
        }

        if let Some(node) = self.nodes.get_mut(&to) {
            node.neighbours[layer] = links;
        }
    }

    /// Walk downhill from `start` on one layer until no neighbour is nearer.
    fn greedy_descend(&self, query: &Vector, start: NodeId, layer: usize) -> NodeId {
        let mut current = start;
        let mut current_distance = match self.nodes.get(&current) {
            Some(node) => self.distance(query, &node.vector),
            None => return current,
        };

        loop {
            let Some(node) = self.nodes.get(&current) else {
                return current;
            };
            if layer >= node.neighbours.len() {
                return current;
            }
            let mut improved = false;
            for neighbour in &node.neighbours[layer] {
                let Some(other) = self.nodes.get(neighbour) else {
                    continue;
                };
                let d = self.distance(query, &other.vector);
                if d < current_distance {
                    current_distance = d;
                    current = *neighbour;
                    improved = true;
                }
            }
            if !improved {
                return current;
            }
        }
    }

    /// Best-first search on one layer, keeping `ef` candidates.
    ///
    /// `accept` filters which nodes may be *returned*. Traversal still
    /// passes through rejected nodes, because the graph's connectivity
    /// depends on them: refusing to walk through a non-matching node is how
    /// a filtered search strands itself.
    fn search_layer(
        &self,
        query: &Vector,
        entry: NodeId,
        ef: usize,
        layer: usize,
        accept: Option<&dyn Fn(NodeId) -> bool>,
    ) -> Vec<Candidate> {
        let Some(entry_node) = self.nodes.get(&entry) else {
            return Vec::new();
        };

        let entry_distance = self.distance(query, &entry_node.vector);
        let mut visited: HashSet<NodeId> = HashSet::from([entry]);
        let mut frontier: BinaryHeap<Nearest> = BinaryHeap::new();
        let mut results: BinaryHeap<Candidate> = BinaryHeap::new();

        frontier.push(Nearest(Candidate {
            distance: entry_distance,
            node: entry,
        }));
        if accept.map_or(true, |f| f(entry)) {
            results.push(Candidate {
                distance: entry_distance,
                node: entry,
            });
        }

        while let Some(Nearest(current)) = frontier.pop() {
            // Everything left in the frontier is further than the worst
            // result we already hold, so the walk cannot improve.
            if let Some(worst) = results.peek() {
                if results.len() >= ef && current.distance > worst.distance {
                    break;
                }
            }

            let Some(node) = self.nodes.get(&current.node) else {
                continue;
            };
            if layer >= node.neighbours.len() {
                continue;
            }

            for neighbour in &node.neighbours[layer] {
                if !visited.insert(*neighbour) {
                    continue;
                }
                let Some(other) = self.nodes.get(neighbour) else {
                    continue;
                };
                let d = self.distance(query, &other.vector);

                let worst = results.peek().map(|c| c.distance);
                if results.len() < ef || worst.map_or(true, |w| d < w) {
                    frontier.push(Nearest(Candidate {
                        distance: d,
                        node: *neighbour,
                    }));
                    if accept.map_or(true, |f| f(*neighbour)) {
                        results.push(Candidate {
                            distance: d,
                            node: *neighbour,
                        });
                        if results.len() > ef {
                            results.pop();
                        }
                    }
                }
            }
        }

        let mut out: Vec<Candidate> = results.into_vec();
        out.sort();
        out
    }

    /// Choose up to `max` neighbours, favouring diversity over proximity.
    ///
    /// Keeping simply the nearest candidates is the obvious choice and it
    /// is wrong on clustered data — which is what real embeddings are.
    /// Inside a cluster every nearest neighbour is another member of the
    /// same cluster, so a node ends up with no edges leading out of it, and
    /// a query landing in the wrong cluster cannot traverse anywhere.
    /// Measured: recall fell to 0.55 on clustered data while staying above
    /// 0.90 on uniform random, which is exactly the shape of failure that
    /// testing only on uniform data would hide.
    ///
    /// The heuristic from the HNSW paper fixes it: accept a candidate only
    /// if it is closer to the query than to any neighbour already chosen.
    /// A second candidate deep inside the same cluster is nearer to the
    /// first pick than to the query, so it is skipped in favour of
    /// something pointing elsewhere.
    fn select_neighbours(&self, mut candidates: Vec<Candidate>, max: usize) -> Vec<NodeId> {
        candidates.sort();
        let mut selected: Vec<Candidate> = Vec::with_capacity(max);

        for candidate in &candidates {
            if selected.len() >= max {
                break;
            }
            let Some(node) = self.nodes.get(&candidate.node) else {
                continue;
            };
            let diverse = selected
                .iter()
                .all(|chosen| match self.nodes.get(&chosen.node) {
                    Some(other) => candidate.distance < self.distance(&node.vector, &other.vector),
                    None => true,
                });
            if diverse {
                selected.push(*candidate);
            }
        }

        // The heuristic can be too strict in a dense region and leave a
        // node under-connected, which costs recall in the other direction.
        // Backfill with the nearest remaining candidates.
        if selected.len() < max {
            for candidate in &candidates {
                if selected.len() >= max {
                    break;
                }
                if !selected.iter().any(|c| c.node == candidate.node) {
                    selected.push(*candidate);
                }
            }
        }

        selected.into_iter().map(|c| c.node).collect()
    }

    /// The `k` nearest nodes to `query`.
    pub fn search(&self, query: &Vector, k: usize) -> Result<Vec<(NodeId, f32)>> {
        self.search_with_ef(query, k, EF_SEARCH.max(k), None)
    }

    /// Search with an explicit candidate breadth.
    ///
    /// Larger `ef` finds more at proportionally more cost. Exposed so the
    /// trade can be measured rather than guessed at.
    pub fn search_with_breadth(
        &self,
        query: &Vector,
        k: usize,
        ef: usize,
    ) -> Result<Vec<(NodeId, f32)>> {
        self.search_with_ef(query, k, ef.max(k), None)
    }

    /// The `k` nearest nodes that satisfy `accept`.
    ///
    /// Over-fetches, because a predicate rejecting most rows leaves the
    /// greedy walk with few acceptable candidates. This improves recall but
    /// does not restore it: when a predicate is very selective, a scan is
    /// both faster and exact, and the caller is expected to choose that
    /// instead.
    pub fn search_filtered(
        &self,
        query: &Vector,
        k: usize,
        accept: &dyn Fn(NodeId) -> bool,
    ) -> Result<Vec<(NodeId, f32)>> {
        let ef = (EF_SEARCH * 4).max(k * 8);
        self.search_with_ef(query, k, ef, Some(accept))
    }

    fn search_with_ef(
        &self,
        query: &Vector,
        k: usize,
        ef: usize,
        accept: Option<&dyn Fn(NodeId) -> bool>,
    ) -> Result<Vec<(NodeId, f32)>> {
        if query.dimension() != self.dimension {
            return Err(Error::Sql(format!(
                "query vector has {} dimensions, index has {}",
                query.dimension(),
                self.dimension
            )));
        }
        let Some(entry) = self.entry else {
            return Ok(Vec::new());
        };
        if k == 0 {
            return Ok(Vec::new());
        }

        let entry_top = self.nodes[&entry].top_layer();
        let mut current = entry;
        for layer in (1..=entry_top).rev() {
            current = self.greedy_descend(query, current, layer);
        }

        let found = self.search_layer(query, current, ef.max(k), 0, accept);
        Ok(found
            .into_iter()
            .take(k)
            .map(|c| (c.node, c.distance))
            .collect())
    }

    /// Remove a node, unlinking it from its neighbours.
    ///
    /// The graph is not repaired beyond unlinking: a heavily deleted index
    /// loses connectivity and should be rebuilt. Stated rather than hidden.
    pub fn remove(&mut self, id: NodeId) -> bool {
        let Some(node) = self.nodes.remove(&id) else {
            return false;
        };
        for (layer, neighbours) in node.neighbours.iter().enumerate() {
            for neighbour in neighbours {
                if let Some(other) = self.nodes.get_mut(neighbour) {
                    if let Some(links) = other.neighbours.get_mut(layer) {
                        links.retain(|n| *n != id);
                    }
                }
            }
        }
        if self.entry == Some(id) {
            // Any remaining node will do: the entry point only has to be
            // somewhere in the graph.
            self.entry = self.nodes.keys().next().copied();
        }
        true
    }

    pub fn contains(&self, id: NodeId) -> bool {
        self.nodes.contains_key(&id)
    }
}
