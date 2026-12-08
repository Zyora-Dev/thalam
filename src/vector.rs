//! Vectors and distance metrics.
//!
//! An embedding is a fixed-length array of `f32`. Dimension is part of the
//! column's type, so a vector of the wrong length is rejected at insert
//! rather than producing a meaningless distance at query time.
//!
//! # Storage
//!
//! Little-endian `f32`, four bytes each, no header — the dimension comes
//! from the catalog. A 1536-dimension embedding is 6,144 bytes, larger than
//! a whole 4 KiB page, so vectors always go to overflow pages. They are
//! sealed like any other page: an embedding is derived from its source text
//! and leaks a great deal about it, so storing one in the clear would
//! undo the point of encrypting the text.
//!
//! # Metrics
//!
//! All three return a value where **smaller means closer**, so one
//! comparison works for every metric and a planner needs no special cases.
//! For cosine and dot product, which are naturally similarities, that means
//! returning their negation or complement.

use crate::error::{Error, Result};

/// Largest dimension accepted.
///
/// Beyond this a single vector would need more overflow pages than any
/// realistic model requires; the limit exists to turn a corrupt dimension
/// into an error rather than an enormous allocation.
pub const MAX_DIMENSION: usize = 16_384;

/// How distance between two vectors is measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// Straight-line distance. The default, and what most indexes assume.
    L2,
    /// Angle between vectors, ignoring magnitude. Usual choice for text
    /// embeddings, where length carries little meaning.
    Cosine,
    /// Negated inner product. For embeddings already normalised, this
    /// ranks identically to cosine and costs less.
    Dot,
}

impl Metric {
    pub fn name(self) -> &'static str {
        match self {
            Metric::L2 => "l2",
            Metric::Cosine => "cosine",
            Metric::Dot => "dot",
        }
    }

    pub fn from_name(name: &str) -> Option<Metric> {
        match name.to_ascii_lowercase().as_str() {
            "l2" | "euclidean" => Some(Metric::L2),
            "cosine" | "cos" => Some(Metric::Cosine),
            "dot" | "inner" | "ip" => Some(Metric::Dot),
            _ => None,
        }
    }

    pub fn tag(self) -> u8 {
        match self {
            Metric::L2 => 1,
            Metric::Cosine => 2,
            Metric::Dot => 3,
        }
    }

    pub fn from_tag(b: u8) -> Result<Metric> {
        match b {
            1 => Ok(Metric::L2),
            2 => Ok(Metric::Cosine),
            3 => Ok(Metric::Dot),
            n => Err(Error::Corrupt(format!("unknown metric {n}"))),
        }
    }

    /// Distance between two vectors, smaller meaning closer.
    pub fn distance(self, a: &[f32], b: &[f32]) -> f32 {
        debug_assert_eq!(a.len(), b.len());
        match self {
            Metric::L2 => l2(a, b),
            Metric::Cosine => cosine_distance(a, b),
            Metric::Dot => -dot(a, b),
        }
    }
}

/// Squared Euclidean distance.
///
/// The square root is omitted deliberately: it is monotonic, so it changes
/// no ordering, and skipping it avoids a `sqrt` per comparison in the inner
/// loop of every search.
fn l2(a: &[f32], b: &[f32]) -> f32 {
    a.iter()
        .zip(b)
        .map(|(x, y)| {
            let d = x - y;
            d * d
        })
        .sum()
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

fn norm(v: &[f32]) -> f32 {
    dot(v, v).sqrt()
}

/// Cosine distance: `1 - similarity`, so 0 means identical direction.
///
/// A zero vector has no direction, so its similarity to anything is
/// undefined. Returning the maximum distance keeps it sorted last rather
/// than producing a NaN that would poison comparisons.
fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let denom = norm(a) * norm(b);
    if denom == 0.0 {
        return 2.0;
    }
    1.0 - (dot(a, b) / denom)
}

/// A fixed-dimension embedding.
#[derive(Debug, Clone, PartialEq)]
pub struct Vector {
    values: Vec<f32>,
}

impl Vector {
    /// Wrap values, rejecting anything unusable.
    ///
    /// NaN is refused: it makes every comparison false, so a single NaN
    /// would silently corrupt the ordering of every search that touched it.
    /// Infinities are refused for the same reason — they saturate distance.
    pub fn new(values: Vec<f32>) -> Result<Vector> {
        if values.is_empty() {
            return Err(Error::Sql("a vector needs at least one dimension".into()));
        }
        if values.len() > MAX_DIMENSION {
            return Err(Error::Sql(format!(
                "vector has {} dimensions, maximum is {MAX_DIMENSION}",
                values.len()
            )));
        }
        if let Some(bad) = values.iter().find(|v| !v.is_finite()) {
            return Err(Error::Sql(format!(
                "vector contains {bad}, which has no meaningful distance"
            )));
        }
        Ok(Vector { values })
    }

    pub fn dimension(&self) -> usize {
        self.values.len()
    }

    pub fn as_slice(&self) -> &[f32] {
        &self.values
    }

    pub fn into_vec(self) -> Vec<f32> {
        self.values
    }

    /// Distance to another vector of the same dimension.
    pub fn distance(&self, other: &Vector, metric: Metric) -> Result<f32> {
        if self.dimension() != other.dimension() {
            return Err(Error::Sql(format!(
                "cannot compare a {}-dimension vector with a {}-dimension one",
                self.dimension(),
                other.dimension()
            )));
        }
        Ok(metric.distance(&self.values, &other.values))
    }

    /// Serialize as little-endian `f32`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.values.len() * 4);
        for v in &self.values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    /// Parse `dimension` floats from `buf`.
    pub fn decode(buf: &[u8], dimension: usize) -> Result<Vector> {
        if buf.len() != dimension * 4 {
            return Err(Error::Corrupt(format!(
                "vector is {} bytes, expected {} for {dimension} dimensions",
                buf.len(),
                dimension * 4
            )));
        }
        let values = buf
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        // Goes through `new`, so a corrupt page cannot smuggle in a NaN.
        Vector::new(values)
    }

    /// Bytes this vector occupies on disk.
    pub fn encoded_len(dimension: usize) -> usize {
        dimension * 4
    }
}

impl std::fmt::Display for Vector {
    /// Abbreviated: a 1536-dimension vector printed in full is unreadable
    /// and would flood any log it reached.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[")?;
        for (i, v) in self.values.iter().take(4).enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{v}")?;
        }
        if self.values.len() > 4 {
            write!(f, ", … {} dims", self.values.len())?;
        }
        write!(f, "]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(values: &[f32]) -> Vector {
        Vector::new(values.to_vec()).unwrap()
    }

    #[test]
    fn roundtrips() {
        let a = v(&[1.0, -2.5, 3.25, 0.0]);
        let decoded = Vector::decode(&a.encode(), 4).unwrap();
        assert_eq!(decoded, a);
    }

    #[test]
    fn decode_rejects_wrong_length() {
        let a = v(&[1.0, 2.0, 3.0]);
        assert!(Vector::decode(&a.encode(), 4).is_err());
        assert!(Vector::decode(&a.encode(), 2).is_err());
    }

    #[test]
    fn rejects_nan_and_infinity() {
        assert!(Vector::new(vec![1.0, f32::NAN]).is_err());
        assert!(Vector::new(vec![1.0, f32::INFINITY]).is_err());
        assert!(Vector::new(vec![1.0, f32::NEG_INFINITY]).is_err());
    }

    #[test]
    fn rejects_empty_and_oversized() {
        assert!(Vector::new(vec![]).is_err());
        assert!(Vector::new(vec![0.0; MAX_DIMENSION + 1]).is_err());
    }

    #[test]
    fn identical_vectors_are_closest() {
        let a = v(&[1.0, 2.0, 3.0]);
        for metric in [Metric::L2, Metric::Cosine] {
            let same = a.distance(&a, metric).unwrap();
            let other = a.distance(&v(&[-5.0, 0.0, 7.0]), metric).unwrap();
            assert!(same < other, "{metric:?}: identical was not closest");
        }
    }

    #[test]
    fn l2_is_squared_euclidean() {
        // (3,4) from the origin: 3² + 4² = 25.
        assert_eq!(
            v(&[0.0, 0.0])
                .distance(&v(&[3.0, 4.0]), Metric::L2)
                .unwrap(),
            25.0
        );
    }

    #[test]
    fn cosine_ignores_magnitude() {
        let a = v(&[1.0, 0.0]);
        let scaled = v(&[100.0, 0.0]);
        let d = a.distance(&scaled, Metric::Cosine).unwrap();
        assert!(
            d.abs() < 1e-6,
            "same direction should be distance 0, got {d}"
        );

        // Orthogonal is 1, opposite is 2.
        let orthogonal = a.distance(&v(&[0.0, 1.0]), Metric::Cosine).unwrap();
        assert!((orthogonal - 1.0).abs() < 1e-6);
        let opposite = a.distance(&v(&[-1.0, 0.0]), Metric::Cosine).unwrap();
        assert!((opposite - 2.0).abs() < 1e-6);
    }

    #[test]
    fn zero_vector_does_not_produce_nan() {
        let d = v(&[0.0, 0.0])
            .distance(&v(&[1.0, 1.0]), Metric::Cosine)
            .unwrap();
        assert!(d.is_finite(), "cosine against a zero vector gave {d}");
    }

    #[test]
    fn dot_is_negated_so_smaller_is_closer() {
        let a = v(&[1.0, 1.0]);
        let aligned = a.distance(&v(&[2.0, 2.0]), Metric::Dot).unwrap();
        let opposed = a.distance(&v(&[-2.0, -2.0]), Metric::Dot).unwrap();
        assert!(aligned < opposed, "aligned should rank closer");
    }

    #[test]
    fn mismatched_dimensions_are_rejected() {
        assert!(v(&[1.0, 2.0])
            .distance(&v(&[1.0, 2.0, 3.0]), Metric::L2)
            .is_err());
    }

    #[test]
    fn metric_names_roundtrip() {
        for m in [Metric::L2, Metric::Cosine, Metric::Dot] {
            assert_eq!(Metric::from_name(m.name()), Some(m));
            assert_eq!(Metric::from_tag(m.tag()).unwrap(), m);
        }
        assert_eq!(Metric::from_name("euclidean"), Some(Metric::L2));
        assert_eq!(Metric::from_name("nonsense"), None);
    }

    /// Ordering is what a search depends on, so check it directly.
    #[test]
    fn distances_order_correctly() {
        let query = v(&[1.0, 0.0, 0.0]);
        let candidates = [
            v(&[1.0, 0.0, 0.0]),
            v(&[0.9, 0.1, 0.0]),
            v(&[0.0, 1.0, 0.0]),
            v(&[-1.0, 0.0, 0.0]),
        ];
        for metric in [Metric::L2, Metric::Cosine, Metric::Dot] {
            let mut scored: Vec<(usize, f32)> = candidates
                .iter()
                .enumerate()
                .map(|(i, c)| (i, query.distance(c, metric).unwrap()))
                .collect();
            scored.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap());
            assert_eq!(scored[0].0, 0, "{metric:?}: nearest should be identical");
            assert_eq!(scored[3].0, 3, "{metric:?}: furthest should be opposite");
        }
    }

    #[test]
    fn display_abbreviates_large_vectors() {
        let big = Vector::new(vec![1.0; 1536]).unwrap();
        let shown = big.to_string();
        assert!(shown.contains("1536 dims"));
        assert!(shown.len() < 100, "display was not abbreviated: {shown}");
    }

    #[test]
    fn realistic_embedding_size() {
        // The size that forces overflow pages: 1536 floats is 6 KiB.
        assert_eq!(Vector::encoded_len(1536), 6144);
        assert!(Vector::encoded_len(1536) > crate::page::MAX_PAYLOAD);
    }
}
