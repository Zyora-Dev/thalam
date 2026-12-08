//! B+tree node encoding.
//!
//! A node is the plaintext body of one page: at most [`MAX_PAYLOAD`] bytes,
//! which the pager seals before it reaches disk. Nothing here knows about
//! encryption — that separation is deliberate, and it is why the vector
//! index will be able to reuse this layout later.
//!
//! # Layout
//!
//! ```text
//!   offset  size  field
//!        0     1  node kind        0 = interior, 1 = leaf
//!        1     1  reserved
//!        2     2  entry count      u16 le
//!        4     4  next leaf        u32 le  -- leaves only, 0 = none
//!        8     n  entries
//! ```
//!
//! Entries are stored in sorted order and written back to back, each one
//! length-prefixed. A slot directory would allow binary search without
//! decoding, but entries are decoded once per node read and searched in
//! memory, which is simpler and costs nothing measurable at this page size.
//!
//! **Leaf entry:** `key_len u16 | val_len u32 | key | value`
//! **Interior entry:** `key_len u16 | key`, followed by *n + 1* child
//! pointers as a contiguous `u32` run.
//!
//! An interior node with *n* keys has *n + 1* children — one subtree on
//! each side of every separator. Writing children alongside keys would
//! store only *n* of them and silently drop the last subtree, so they are
//! encoded as their own run. `rightmost` is simply the final pointer in
//! that run; it is kept as a named field because the search path treats it
//! differently from the rest.
//!
//! # Why B+tree
//!
//! Values live only in leaves. Interior nodes hold separator keys alone, so
//! they stay small and a single node covers more of the key space — fewer
//! levels, fewer page reads per lookup. Leaves are chained, so a range scan
//! walks sideways instead of descending repeatedly.

use crate::error::{Error, Result};
use crate::page::MAX_PAYLOAD;

/// Header bytes before the first entry.
pub const NODE_HEADER: usize = 8;

/// Longest key a node will accept inline.
///
/// Keys are not spilled to overflow pages: an interior node must hold at
/// least two separators to split, so an unbounded key could make a node
/// unsplittable. Capping the key removes that failure mode.
pub const MAX_KEY_LEN: usize = 512;

/// A node is split once it exceeds this. Below [`MAX_PAYLOAD`], to leave
/// room for the entry that triggered the split.
pub const SPLIT_THRESHOLD: usize = MAX_PAYLOAD - 256;

/// What a node holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// Separator keys and child pointers.
    Interior,
    /// Keys and values.
    Leaf,
}

/// Read a node's entries without decoding it.
///
/// [`Node::decode`] allocates a `Vec` for every key and value: 236 of them
/// for a full 118-key leaf, measured at 3470 ns against the 33 ns page read
/// that precedes it. A lookup compares against about seven keys and returns
/// one value, so almost all of that work is discarded.
///
/// This walks the encoded bytes instead, borrowing keys in place. It is the
/// read path; [`Node::decode`] remains for the write path, where the node
/// is being modified anyway.
#[derive(Debug)]
pub struct NodeRef<'a> {
    buf: &'a [u8],
    kind: NodeKind,
    count: usize,
    tail: u32,
}

impl<'a> NodeRef<'a> {
    pub fn new(buf: &'a [u8]) -> Result<NodeRef<'a>> {
        if buf.len() < NODE_HEADER {
            return Err(Error::Corrupt("node shorter than its header".into()));
        }
        let kind = match buf[0] {
            0 => NodeKind::Interior,
            1 => NodeKind::Leaf,
            n => return Err(Error::Corrupt(format!("unknown node kind {n}"))),
        };
        Ok(NodeRef {
            buf,
            kind,
            count: u16::from_le_bytes(buf[2..4].try_into().unwrap()) as usize,
            tail: u32::from_le_bytes(buf[4..8].try_into().unwrap()),
        })
    }

    pub fn is_leaf(&self) -> bool {
        self.kind == NodeKind::Leaf
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Next leaf in key order, 0 for the last. Leaves only.
    pub fn next_leaf(&self) -> u32 {
        debug_assert!(self.is_leaf());
        self.tail
    }

    /// Walk entries in order, calling `f` with each key and, for a leaf,
    /// its value.
    ///
    /// Entries are variable-length and written back to back, so reaching
    /// entry *n* means stepping over the ones before it. A slot directory
    /// would allow binary search over the raw bytes; sequential scan of a
    /// node this size costs less than the allocations it replaces, and
    /// keeps the format unchanged.
    fn walk<F>(&self, mut f: F) -> Result<()>
    where
        F: FnMut(usize, &'a [u8], &'a [u8]) -> bool,
    {
        let mut pos = NODE_HEADER;
        for i in 0..self.count {
            if pos + 2 > self.buf.len() {
                return Err(Error::Corrupt("truncated key length".into()));
            }
            let key_len = u16::from_le_bytes(self.buf[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;

            let (key, value, next) = if self.is_leaf() {
                if pos + 4 > self.buf.len() {
                    return Err(Error::Corrupt("truncated value length".into()));
                }
                let val_len =
                    u32::from_le_bytes(self.buf[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + key_len + val_len > self.buf.len() {
                    return Err(Error::Corrupt("entry overruns node".into()));
                }
                (
                    &self.buf[pos..pos + key_len],
                    &self.buf[pos + key_len..pos + key_len + val_len],
                    pos + key_len + val_len,
                )
            } else {
                if pos + key_len > self.buf.len() {
                    return Err(Error::Corrupt("key overruns node".into()));
                }
                (&self.buf[pos..pos + key_len], &[][..], pos + key_len)
            };
            pos = next;
            if !f(i, key, value) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// A leaf value by key, without allocating for the keys compared.
    pub fn leaf_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        debug_assert!(self.is_leaf());
        let mut found = None;
        self.walk(|_, k, v| {
            match k.cmp(key) {
                std::cmp::Ordering::Less => true,
                std::cmp::Ordering::Equal => {
                    found = Some(v.to_vec());
                    false
                }
                // Keys ascend, so anything past the target ends the search.
                std::cmp::Ordering::Greater => false,
            }
        })?;
        Ok(found)
    }

    /// Every entry in this leaf, for a scan.
    pub fn leaf_entries(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        debug_assert!(self.is_leaf());
        let mut out = Vec::with_capacity(self.count);
        self.walk(|_, k, v| {
            out.push((k.to_vec(), v.to_vec()));
            true
        })?;
        Ok(out)
    }

    /// The child to descend into for `key`. Interior nodes only.
    pub fn child_for(&self, key: &[u8]) -> Result<u32> {
        debug_assert!(!self.is_leaf());

        // Find how many separators precede the key: that index selects the
        // subtree. An exact match belongs to the right-hand child, since a
        // separator is the smallest key in the subtree after it.
        let mut index = self.count;
        self.walk(|i, k, _| match k.cmp(key) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Equal => {
                index = i + 1;
                false
            }
            std::cmp::Ordering::Greater => {
                index = i;
                false
            }
        })?;

        // Children follow the keys as a contiguous run of n + 1 pointers.
        let children_at = self.children_offset()?;
        let at = children_at + index * 4;
        if at + 4 > self.buf.len() {
            return Err(Error::Corrupt("child pointer out of range".into()));
        }
        Ok(u32::from_le_bytes(self.buf[at..at + 4].try_into().unwrap()))
    }

    /// The leftmost child, where a full scan begins.
    pub fn first_child(&self) -> Result<u32> {
        debug_assert!(!self.is_leaf());
        let at = self.children_offset()?;
        if at + 4 > self.buf.len() {
            return Err(Error::Corrupt("child pointer out of range".into()));
        }
        Ok(u32::from_le_bytes(self.buf[at..at + 4].try_into().unwrap()))
    }

    /// Byte offset of the child-pointer run, which follows every key.
    fn children_offset(&self) -> Result<usize> {
        let mut end = NODE_HEADER;
        self.walk(|_, k, _| {
            end += 2 + k.len();
            true
        })?;
        Ok(end)
    }
}

/// A decoded B+tree node.
#[derive(Debug, Clone)]
pub struct Node {
    pub kind: NodeKind,
    /// Sorted entries. For an interior node the value is a child page id.
    pub keys: Vec<Vec<u8>>,
    /// Leaf values, empty for interior nodes.
    pub values: Vec<Vec<u8>>,
    /// Interior children, empty for leaves. One per key.
    pub children: Vec<u32>,
    /// Child for keys above every separator. Interior nodes only.
    pub rightmost: u32,
    /// Next leaf in key order, 0 for the last. Leaves only.
    pub next_leaf: u32,
}

impl Node {
    pub fn new_leaf() -> Node {
        Node {
            kind: NodeKind::Leaf,
            keys: Vec::new(),
            values: Vec::new(),
            children: Vec::new(),
            rightmost: 0,
            next_leaf: 0,
        }
    }

    pub fn new_interior() -> Node {
        Node {
            kind: NodeKind::Interior,
            keys: Vec::new(),
            values: Vec::new(),
            children: Vec::new(),
            rightmost: 0,
            next_leaf: 0,
        }
    }

    pub fn is_leaf(&self) -> bool {
        self.kind == NodeKind::Leaf
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Bytes this node occupies once encoded.
    pub fn encoded_len(&self) -> usize {
        let mut n = NODE_HEADER;
        for (i, key) in self.keys.iter().enumerate() {
            n += 2 + key.len();
            if self.is_leaf() {
                n += 4 + self.values[i].len();
            }
        }
        if !self.is_leaf() {
            // n + 1 children, rightmost included.
            n += 4 * (self.keys.len() + 1);
        }
        n
    }

    /// Whether this node should be split before another entry is added.
    pub fn is_overfull(&self) -> bool {
        self.encoded_len() > SPLIT_THRESHOLD
    }

    /// Whether this node is light enough to merge with a sibling.
    pub fn is_underfull(&self) -> bool {
        self.encoded_len() < SPLIT_THRESHOLD / 3
    }

    /// Index of `key`, or where it would be inserted.
    ///
    /// Binary search over sorted keys: a node holds tens to hundreds of
    /// entries, so this is the difference between a few comparisons and a
    /// few hundred.
    pub fn search(&self, key: &[u8]) -> std::result::Result<usize, usize> {
        self.keys
            .binary_search_by(|probe| probe.as_slice().cmp(key))
    }

    /// The child to descend into for `key`. Interior nodes only.
    pub fn child_for(&self, key: &[u8]) -> u32 {
        debug_assert!(!self.is_leaf());
        match self.search(key) {
            // An exact separator match belongs to the right-hand child: the
            // separator is the smallest key in that subtree.
            Ok(i) => {
                if i + 1 < self.children.len() {
                    self.children[i + 1]
                } else {
                    self.rightmost
                }
            }
            Err(i) => {
                if i < self.children.len() {
                    self.children[i]
                } else {
                    self.rightmost
                }
            }
        }
    }

    /// Insert or replace a leaf entry, keeping order.
    pub fn leaf_insert(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        debug_assert!(self.is_leaf());
        if key.len() > MAX_KEY_LEN {
            return Err(Error::KeyTooLong {
                len: key.len(),
                max: MAX_KEY_LEN,
            });
        }
        match self.search(key) {
            Ok(i) => self.values[i] = value.to_vec(),
            Err(i) => {
                self.keys.insert(i, key.to_vec());
                self.values.insert(i, value.to_vec());
            }
        }
        Ok(())
    }

    /// Remove a leaf entry, returning whether it was there.
    pub fn leaf_remove(&mut self, key: &[u8]) -> bool {
        debug_assert!(self.is_leaf());
        match self.search(key) {
            Ok(i) => {
                self.keys.remove(i);
                self.values.remove(i);
                true
            }
            Err(_) => false,
        }
    }

    /// Take every entry from `right`, which must sort entirely after this
    /// node. Used when two siblings are merged.
    pub fn absorb_leaf(&mut self, right: &mut Node) {
        debug_assert!(self.is_leaf() && right.is_leaf());
        debug_assert!(
            self.keys.is_empty() || right.keys.is_empty() || self.keys.last() < right.keys.first()
        );
        self.keys.append(&mut right.keys);
        self.values.append(&mut right.values);
        // The merged node takes over the chain link, so a scan skips the
        // page that is about to be freed.
        self.next_leaf = right.next_leaf;
    }

    /// Merge `right` into this interior node, with `separator` between them.
    ///
    /// The separator comes down from the parent: it is the key that
    /// distinguished the two subtrees, and it becomes an ordinary key here
    /// once they are one node.
    pub fn absorb_interior(&mut self, separator: Vec<u8>, right: &mut Node) {
        debug_assert!(!self.is_leaf() && !right.is_leaf());
        self.keys.push(separator);
        // This node's rightmost subtree is now an ordinary child, since a
        // key follows it.
        self.children.push(self.rightmost);
        self.keys.append(&mut right.keys);
        self.children.append(&mut right.children);
        self.rightmost = right.rightmost;
        debug_assert_eq!(self.children.len(), self.keys.len());
    }

    /// Whether this node and `other` would still fit in one page.
    pub fn can_merge_with(&self, other: &Node, separator_len: usize) -> bool {
        let extra = if self.is_leaf() {
            0
        } else {
            // An interior merge also absorbs the parent's separator and
            // promotes a rightmost pointer into the child run.
            2 + separator_len + 4
        };
        self.encoded_len() + other.encoded_len() - NODE_HEADER + extra <= SPLIT_THRESHOLD
    }

    /// Move the first entry of `right` onto the end of this leaf.
    ///
    /// Returns the key that now separates them, for the parent to store.
    pub fn borrow_first_from(&mut self, right: &mut Node) -> Option<Vec<u8>> {
        debug_assert!(self.is_leaf() && right.is_leaf());
        if right.is_empty() {
            return None;
        }
        self.keys.push(right.keys.remove(0));
        self.values.push(right.values.remove(0));
        right.keys.first().cloned()
    }

    /// Move the last entry of `left` onto the front of this leaf.
    ///
    /// Returns the key that now separates them.
    pub fn borrow_last_from(&mut self, left: &mut Node) -> Option<Vec<u8>> {
        debug_assert!(self.is_leaf() && left.is_leaf());
        if left.is_empty() {
            return None;
        }
        let key = left.keys.pop().unwrap();
        let value = left.values.pop().unwrap();
        self.keys.insert(0, key.clone());
        self.values.insert(0, value);
        Some(key)
    }

    /// Insert a separator and the child to its right.
    pub fn interior_insert(&mut self, key: &[u8], right_child: u32) {
        debug_assert!(!self.is_leaf());
        let i = match self.search(key) {
            Ok(i) => i,
            Err(i) => i,
        };
        self.keys.insert(i, key.to_vec());
        // children[i] stays as the left child; the new one goes after it.
        self.children.insert(i + 1, right_child);
    }

    /// Split this node in half, returning the right half and the separator
    /// key that divides them.
    ///
    /// For a leaf the separator is the first key of the right half, and that
    /// key stays in the leaf — a B+tree keeps every value in a leaf. For an
    /// interior node the separator moves up and is removed from both halves.
    pub fn split(&mut self) -> (Vec<u8>, Node) {
        let mid = self.keys.len() / 2;
        debug_assert!(mid > 0, "cannot split a node with fewer than two keys");

        if self.is_leaf() {
            let mut right = Node::new_leaf();
            right.keys = self.keys.split_off(mid);
            right.values = self.values.split_off(mid);
            right.next_leaf = self.next_leaf;
            let separator = right.keys[0].clone();
            (separator, right)
        } else {
            let mut right = Node::new_interior();
            // The middle key rises to the parent rather than staying here,
            // which is what keeps an interior split balanced.
            let separator = self.keys[mid].clone();
            right.keys = self.keys.split_off(mid + 1);
            self.keys.pop();

            // Subtrees, left to right, are: children[0..=mid] then
            // children[mid+1..] then rightmost. Promoting keys[mid] splits
            // them at mid+1 — everything before stays left, everything from
            // mid+1 on moves right.
            //
            // Each half then holds keys.len() children plus a rightmost, so
            // the left's last child becomes its rightmost.
            right.children = self.children.split_off(mid + 1);
            right.rightmost = self.rightmost;
            self.rightmost = self.children.pop().expect("left half has a child");
            (separator, right)
        }
    }

    /// Encode into the plaintext body of a page.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let len = self.encoded_len();
        if len > MAX_PAYLOAD {
            return Err(Error::NodeTooLarge {
                len,
                max: MAX_PAYLOAD,
            });
        }
        let mut out = Vec::with_capacity(len);
        out.push(match self.kind {
            NodeKind::Interior => 0,
            NodeKind::Leaf => 1,
        });
        out.push(0);
        out.extend_from_slice(&(self.keys.len() as u16).to_le_bytes());
        // Leaves use this for the sibling link; interior nodes carry their
        // rightmost pointer at the end of the child run instead.
        out.extend_from_slice(&if self.is_leaf() {
            self.next_leaf.to_le_bytes()
        } else {
            [0u8; 4]
        });

        for (i, key) in self.keys.iter().enumerate() {
            out.extend_from_slice(&(key.len() as u16).to_le_bytes());
            if self.is_leaf() {
                out.extend_from_slice(&(self.values[i].len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.extend_from_slice(&self.values[i]);
            } else {
                out.extend_from_slice(key);
            }
        }

        if !self.is_leaf() {
            debug_assert_eq!(
                self.children.len(),
                self.keys.len(),
                "children must pair with keys before rightmost is appended"
            );
            for child in &self.children {
                out.extend_from_slice(&child.to_le_bytes());
            }
            out.extend_from_slice(&self.rightmost.to_le_bytes());
        }
        Ok(out)
    }

    /// Decode a node from a page body.
    ///
    /// Every length is checked against the remaining buffer. A page that
    /// reaches here has already passed GCM authentication, so corruption is
    /// not expected — but a decoder that trusts its input is how a bug
    /// becomes a panic in someone's production process.
    pub fn decode(buf: &[u8]) -> Result<Node> {
        if buf.len() < NODE_HEADER {
            return Err(Error::Corrupt("node shorter than its header".into()));
        }
        let kind = match buf[0] {
            0 => NodeKind::Interior,
            1 => NodeKind::Leaf,
            n => return Err(Error::Corrupt(format!("unknown node kind {n}"))),
        };
        let count = u16::from_le_bytes(buf[2..4].try_into().unwrap()) as usize;
        let tail = u32::from_le_bytes(buf[4..8].try_into().unwrap());

        let mut node = Node {
            kind,
            keys: Vec::with_capacity(count),
            values: Vec::new(),
            children: Vec::new(),
            rightmost: 0,
            next_leaf: 0,
        };
        if kind == NodeKind::Leaf {
            node.next_leaf = tail;
            node.values.reserve(count);
        } else {
            node.children.reserve(count + 1);
        }

        let mut pos = NODE_HEADER;
        for _ in 0..count {
            if pos + 2 > buf.len() {
                return Err(Error::Corrupt("truncated key length".into()));
            }
            let key_len = u16::from_le_bytes(buf[pos..pos + 2].try_into().unwrap()) as usize;
            pos += 2;

            if kind == NodeKind::Leaf {
                if pos + 4 > buf.len() {
                    return Err(Error::Corrupt("truncated value length".into()));
                }
                let val_len = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if pos + key_len + val_len > buf.len() {
                    return Err(Error::Corrupt("entry overruns node".into()));
                }
                node.keys.push(buf[pos..pos + key_len].to_vec());
                pos += key_len;
                node.values.push(buf[pos..pos + val_len].to_vec());
                pos += val_len;
            } else {
                if pos + key_len > buf.len() {
                    return Err(Error::Corrupt("key overruns node".into()));
                }
                node.keys.push(buf[pos..pos + key_len].to_vec());
                pos += key_len;
            }
        }

        if kind == NodeKind::Interior {
            // n + 1 pointers follow the keys; the last is rightmost.
            let needed = 4 * (count + 1);
            if pos + needed > buf.len() {
                return Err(Error::Corrupt("truncated child pointers".into()));
            }
            for _ in 0..count {
                node.children
                    .push(u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()));
                pos += 4;
            }
            node.rightmost = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
        }
        Ok(node)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_roundtrips() {
        let mut n = Node::new_leaf();
        n.leaf_insert(b"banana", b"yellow").unwrap();
        n.leaf_insert(b"apple", b"red").unwrap();
        n.leaf_insert(b"cherry", b"dark").unwrap();
        n.next_leaf = 77;

        let decoded = Node::decode(&n.encode().unwrap()).unwrap();
        assert_eq!(decoded.kind, NodeKind::Leaf);
        assert_eq!(
            decoded.keys,
            vec![b"apple".to_vec(), b"banana".to_vec(), b"cherry".to_vec()]
        );
        assert_eq!(decoded.values[0], b"red");
        assert_eq!(decoded.next_leaf, 77);
    }

    #[test]
    fn interior_roundtrips() {
        // Two separators, three subtrees: children [10, 20] plus rightmost.
        let mut n = Node::new_interior();
        n.children.push(10);
        n.interior_insert(b"m", 20);
        n.interior_insert(b"t", 30);
        n.rightmost = 40;
        // interior_insert appended 20 and 30 after the initial 10, so the
        // last one belongs in rightmost.
        n.rightmost = n.children.pop().unwrap();

        let decoded = Node::decode(&n.encode().unwrap()).unwrap();
        assert_eq!(decoded.kind, NodeKind::Interior);
        assert_eq!(decoded.keys, vec![b"m".to_vec(), b"t".to_vec()]);
        assert_eq!(decoded.children, vec![10, 20]);
        assert_eq!(decoded.rightmost, 30);
        assert_eq!(
            decoded.children.len() + 1,
            decoded.keys.len() + 1,
            "n keys must have n+1 subtrees"
        );
    }

    #[test]
    fn insert_keeps_sorted_order() {
        let mut n = Node::new_leaf();
        for k in [b"d", b"a", b"c", b"b"] {
            n.leaf_insert(k, b"v").unwrap();
        }
        assert_eq!(
            n.keys,
            vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()]
        );
    }

    #[test]
    fn insert_replaces_existing_key() {
        let mut n = Node::new_leaf();
        n.leaf_insert(b"k", b"first").unwrap();
        n.leaf_insert(b"k", b"second").unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n.values[0], b"second");
    }

    #[test]
    fn remove_works() {
        let mut n = Node::new_leaf();
        n.leaf_insert(b"a", b"1").unwrap();
        n.leaf_insert(b"b", b"2").unwrap();
        assert!(n.leaf_remove(b"a"));
        assert!(!n.leaf_remove(b"a"));
        assert_eq!(n.keys, vec![b"b".to_vec()]);
    }

    #[test]
    fn leaf_split_keeps_every_value() {
        let mut n = Node::new_leaf();
        for i in 0..10u32 {
            n.leaf_insert(format!("key{i:02}").as_bytes(), b"v")
                .unwrap();
        }
        let (sep, right) = n.split();
        assert_eq!(n.len() + right.len(), 10, "a value was lost in the split");
        assert_eq!(
            sep, right.keys[0],
            "separator must be the right half's first key"
        );
        assert!(n.keys.last().unwrap() < &right.keys[0]);
    }

    #[test]
    fn interior_split_promotes_the_separator() {
        let mut n = Node::new_interior();
        n.children.push(100);
        for i in 0..9u32 {
            n.interior_insert(format!("k{i}").as_bytes(), 200 + i);
        }
        n.rightmost = n.children.pop().unwrap();
        let total_subtrees = n.children.len() + 1;
        assert_eq!(total_subtrees, n.keys.len() + 1);

        let (sep, right) = n.split();
        // The separator rises to the parent, so it is in neither half.
        assert!(!n.keys.contains(&sep));
        assert!(!right.keys.contains(&sep));
        assert_eq!(n.keys.len() + right.keys.len(), 9 - 1);

        // Both halves stay well formed, and no subtree is lost.
        assert_eq!(n.children.len(), n.keys.len());
        assert_eq!(right.children.len(), right.keys.len());
        assert_eq!(
            (n.children.len() + 1) + (right.children.len() + 1),
            total_subtrees
        );
    }

    #[test]
    fn child_for_picks_the_right_subtree() {
        let mut n = Node::new_interior();
        n.children.push(10); // < "m"
        n.interior_insert(b"m", 20); // >= "m", < "t"
        n.interior_insert(b"t", 30); // >= "t"
        n.rightmost = 40;

        assert_eq!(n.child_for(b"a"), 10);
        assert_eq!(n.child_for(b"m"), 20, "exact match goes right");
        assert_eq!(n.child_for(b"q"), 20);
        assert_eq!(n.child_for(b"t"), 30);
        assert_eq!(n.child_for(b"z"), 30);
    }

    #[test]
    fn oversized_key_is_rejected() {
        let mut n = Node::new_leaf();
        let big = vec![b'k'; MAX_KEY_LEN + 1];
        assert!(matches!(
            n.leaf_insert(&big, b"v"),
            Err(Error::KeyTooLong { .. })
        ));
    }

    #[test]
    fn decode_rejects_truncated_input() {
        let mut n = Node::new_leaf();
        n.leaf_insert(b"key", b"value").unwrap();
        let encoded = n.encode().unwrap();
        for cut in NODE_HEADER..encoded.len() {
            assert!(
                Node::decode(&encoded[0..cut]).is_err(),
                "decoded a node truncated at {cut}"
            );
        }
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(Node::decode(&[]).is_err());
        assert!(Node::decode(&[9, 0, 1, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn empty_values_roundtrip() {
        let mut n = Node::new_leaf();
        n.leaf_insert(b"k", b"").unwrap();
        let d = Node::decode(&n.encode().unwrap()).unwrap();
        assert_eq!(d.values[0], b"");
    }

    #[test]
    fn binary_keys_roundtrip() {
        let mut n = Node::new_leaf();
        n.leaf_insert(&[0x00, 0xFF, 0x00], b"nul bytes").unwrap();
        let d = Node::decode(&n.encode().unwrap()).unwrap();
        assert_eq!(d.keys[0], vec![0x00, 0xFF, 0x00]);
    }
}
