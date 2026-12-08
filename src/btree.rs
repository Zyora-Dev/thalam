//! B+tree over encrypted pages.
//!
//! Turns the pager's numbered slots into ordered key→value storage: the
//! difference between a file and a database. Every node is a page, so every
//! node is sealed, logged and recovered by the layers underneath — the tree
//! itself contains no cryptography.
//!
//! ```text
//!              ┌─────────────┐
//!              │  m  │   t   │        interior: separators only
//!              └──┬──┴───┬───┘
//!         ┌───────┘      └───────┐
//!     ┌───▼───┐             ┌────▼────┐
//!     │ a → … │────────────▶│  m → …  │   leaves: values, chained
//!     └───────┘             └─────────┘
//! ```
//!
//! # Insert
//!
//! Descend to a leaf, insert, and if the node is now overfull split it and
//! push a separator into the parent — recursively, so a split can reach the
//! root and grow the tree by one level.
//!
//! Splits are handled on the way *back up* rather than preemptively on the
//! way down. Preemptive splitting divides nodes that did not need it, which
//! wastes space and, here, write-amplifies into the WAL.
//!
//! # Deletes
//!
//! Entries are removed from leaves, and empty leaves are unlinked. Nodes are
//! **not** rebalanced or merged: a tree that sees heavy deletion keeps more
//! pages than it needs until those slots are refilled. Correct, not optimal,
//! and the honest state of a v0 — rebalancing is where B-tree
//! implementations traditionally hide their worst bugs, and it is worth
//! doing with the same crash-injection discipline as the rest.

use crate::db::Db;
use crate::error::{Error, Result};
use crate::node::{Node, NodeRef, MAX_KEY_LEN};
use crate::page::PageType;

/// Deepest descent attempted before a tree is declared cyclic.
///
/// A legitimate tree cannot approach this: it would need more pages than
/// the nonce space allows.
const MAX_DEPTH: usize = 64;

/// A B+tree rooted at a page.
#[derive(Debug)]
pub struct BTree {
    root: u32,
}

/// What a descent found at the leaf.
struct Descent {
    /// Pages from root to leaf.
    path: Vec<u32>,
}

impl BTree {
    /// Create an empty tree, allocating its root leaf.
    pub fn create(db: &mut Db) -> Result<BTree> {
        let root = db.alloc_page()?;
        let node = Node::new_leaf();
        db.write_page(root, PageType::BTreeLeaf, &node.encode()?)?;
        Ok(BTree { root })
    }

    /// Attach to an existing tree.
    pub fn open(root: u32) -> BTree {
        BTree { root }
    }

    /// The tree's root page.
    pub fn root(&self) -> u32 {
        self.root
    }

    fn load(db: &mut Db, page: u32) -> Result<Node> {
        let (_, body) = db.read_page(page)?;
        if body.is_empty() {
            return Err(Error::Corrupt(format!("tree node {page} is empty")));
        }
        Node::decode(&body)
    }

    fn store(db: &mut Db, page: u32, node: &Node) -> Result<()> {
        let kind = if node.is_leaf() {
            PageType::BTreeLeaf
        } else {
            PageType::BTreeInterior
        };
        db.write_page(page, kind, &node.encode()?)
    }

    /// Walk from the root to the leaf that owns `key`, recording the path.
    fn descend(&self, db: &mut Db, key: &[u8]) -> Result<Descent> {
        let mut path = vec![self.root];
        let mut current = self.root;
        // A tree this deep would hold more pages than the nonce space allows,
        // so hitting the bound means a cycle rather than a legitimate tree.
        for _ in 0..MAX_DEPTH {
            let (_, body) = db.read_page(current)?;
            if body.is_empty() {
                return Err(Error::Corrupt(format!("tree node {current} is empty")));
            }
            let node = NodeRef::new(&body)?;
            if node.is_leaf() {
                return Ok(Descent { path });
            }
            current = node.child_for(key)?;
            path.push(current);
        }
        Err(Error::Corrupt(
            "tree depth exceeded; cycle in child pointers".into(),
        ))
    }

    /// Look up a key.
    ///
    /// Reads nodes through [`NodeRef`] rather than decoding them: a decode
    /// allocates a `Vec` per key and value, which measured at 3470 ns
    /// against the 33 ns page read before it, while a lookup needs about
    /// seven comparisons and one value.
    pub fn get(&self, db: &mut Db, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut current = self.root;
        for _ in 0..MAX_DEPTH {
            let (_, body) = db.read_page(current)?;
            if body.is_empty() {
                return Err(Error::Corrupt(format!("tree node {current} is empty")));
            }
            let node = NodeRef::new(&body)?;
            if node.is_leaf() {
                return node.leaf_get(key);
            }
            current = node.child_for(key)?;
        }
        Err(Error::Corrupt(
            "tree depth exceeded; cycle in child pointers".into(),
        ))
    }

    /// Whether a key is present.
    pub fn contains(&self, db: &mut Db, key: &[u8]) -> Result<bool> {
        Ok(self.get(db, key)?.is_some())
    }

    /// Insert or replace a value.
    ///
    /// The tree may grow by one level, in which case the root page changes —
    /// callers holding a root id must re-read [`BTree::root`] afterwards.
    pub fn insert(&mut self, db: &mut Db, key: &[u8], value: &[u8]) -> Result<()> {
        if key.len() > MAX_KEY_LEN {
            return Err(Error::KeyTooLong {
                len: key.len(),
                max: MAX_KEY_LEN,
            });
        }
        let descent = self.descend(db, key)?;
        let leaf_page = *descent.path.last().unwrap();
        let mut leaf = Self::load(db, leaf_page)?;
        leaf.leaf_insert(key, value)?;

        if !leaf.is_overfull() {
            return Self::store(db, leaf_page, &leaf);
        }

        // Split, then push the separator up the path we recorded.
        let new_page = db.alloc_page()?;
        let (separator, mut right) = leaf.split();
        right.next_leaf = leaf.next_leaf;
        leaf.next_leaf = new_page;

        Self::store(db, leaf_page, &leaf)?;
        Self::store(db, new_page, &right)?;

        self.propagate_split(db, &descent.path, separator, new_page)
    }

    /// Insert a separator into the parent, splitting ancestors as needed.
    fn propagate_split(
        &mut self,
        db: &mut Db,
        path: &[u32],
        mut separator: Vec<u8>,
        mut right_page: u32,
    ) -> Result<()> {
        // Walk back up, stopping before the root's own entry.
        for depth in (0..path.len().saturating_sub(1)).rev() {
            let parent_page = path[depth];
            let mut parent = Self::load(db, parent_page)?;
            Self::interior_add(&mut parent, &separator, right_page);

            if !parent.is_overfull() {
                return Self::store(db, parent_page, &parent);
            }
            let new_page = db.alloc_page()?;
            let (sep, right) = parent.split();
            Self::store(db, parent_page, &parent)?;
            Self::store(db, new_page, &right)?;
            separator = sep;
            right_page = new_page;
        }

        // The split reached the root: grow the tree by one level. The root
        // keeps its page id so callers' references stay valid.
        let old_root_copy = db.alloc_page()?;
        let old_root = Self::load(db, self.root)?;
        Self::store(db, old_root_copy, &old_root)?;

        let mut new_root = Node::new_interior();
        new_root.keys.push(separator);
        new_root.children.push(old_root_copy);
        new_root.rightmost = right_page;
        Self::store(db, self.root, &new_root)
    }

    /// Add a separator and its right-hand child to an interior node.
    ///
    /// The node stores `keys.len()` children plus `rightmost`. A separator
    /// appended at the end pushes the previous rightmost into `children`.
    fn interior_add(node: &mut Node, separator: &[u8], right_child: u32) {
        debug_assert!(!node.is_leaf());
        let i = match node.search(separator) {
            Ok(i) | Err(i) => i,
        };
        if i == node.keys.len() {
            node.keys.push(separator.to_vec());
            node.children.push(node.rightmost);
            node.rightmost = right_child;
        } else {
            node.keys.insert(i, separator.to_vec());
            node.children.insert(i + 1, right_child);
        }
        debug_assert_eq!(node.children.len(), node.keys.len());
    }

    /// Remove a key, returning whether it was present.
    ///
    /// A node left under-full is merged with a sibling, or borrows from one
    /// when merging would overflow. Without this a tree that sees heavy
    /// deletion keeps every page it ever allocated: nodes drain to a few
    /// keys and stay that way, so scans walk far more pages than they hold
    /// data and the file never shrinks.
    pub fn remove(&mut self, db: &mut Db, key: &[u8]) -> Result<bool> {
        let descent = self.descend(db, key)?;
        let leaf_page = *descent.path.last().unwrap();
        let mut leaf = Self::load(db, leaf_page)?;
        if !leaf.leaf_remove(key) {
            return Ok(false);
        }
        Self::store(db, leaf_page, &leaf)?;

        if leaf.is_underfull() {
            self.rebalance(db, &descent.path)?;
        }
        Ok(true)
    }

    /// Repair an under-full node by merging with or borrowing from a
    /// sibling, walking up the path as far as the damage reaches.
    ///
    /// A merge touches three nodes -- two siblings and their parent -- which
    /// is why this is the part of a B-tree where data is most often lost
    /// silently. Every step re-reads what it is about to change rather than
    /// trusting a stale copy.
    fn rebalance(&mut self, db: &mut Db, path: &[u32]) -> Result<()> {
        // The root has no sibling to merge with; it is handled separately.
        for depth in (1..path.len()).rev() {
            let page = path[depth];
            let parent_page = path[depth - 1];

            let node = Self::load(db, page)?;
            if !node.is_underfull() {
                break;
            }
            let parent = Self::load(db, parent_page)?;
            let Some(index) = Self::child_index(&parent, page) else {
                // The parent no longer points here, which means an earlier
                // step already merged this node away.
                break;
            };

            let merged = self.repair_child(db, parent_page, index)?;
            if !merged {
                break;
            }
        }

        // A root with one child and no keys is a level the tree no longer
        // needs. Collapsing keeps lookups short, and keeps the root page id
        // stable so callers' references stay valid.
        loop {
            let root = Self::load(db, self.root)?;
            if root.is_leaf() || !root.keys.is_empty() {
                break;
            }
            let only_child = root.rightmost;
            let child = Self::load(db, only_child)?;
            Self::store(db, self.root, &child)?;
            db.free_page(only_child)?;
        }
        Ok(())
    }

    /// Merge or rebalance the child at `index` with a neighbour.
    ///
    /// Returns whether the parent lost a key, which is what might leave the
    /// parent itself under-full.
    fn repair_child(&mut self, db: &mut Db, parent_page: u32, index: usize) -> Result<bool> {
        let parent = Self::load(db, parent_page)?;
        let child_page = Self::child_at(&parent, index);
        let child = Self::load(db, child_page)?;

        // Prefer the left sibling, so a merge always folds rightwards into
        // the lower page and the leaf chain stays in order.
        let (left_index, right_index) = if index > 0 {
            (index - 1, index)
        } else if index < parent.keys.len() {
            (index, index + 1)
        } else {
            return Ok(false); // only child
        };

        let left_page = Self::child_at(&parent, left_index);
        let right_page = Self::child_at(&parent, right_index);
        let mut left = if left_page == child_page {
            child
        } else {
            Self::load(db, left_page)?
        };
        let mut right = Self::load(db, right_page)?;
        let separator = parent.keys[left_index].clone();

        if left.can_merge_with(&right, separator.len()) {
            if left.is_leaf() {
                left.absorb_leaf(&mut right);
            } else {
                left.absorb_interior(separator, &mut right);
            }
            Self::store(db, left_page, &left)?;

            let mut parent = Self::load(db, parent_page)?;
            Self::remove_child(&mut parent, left_index);
            Self::store(db, parent_page, &parent)?;
            db.free_page(right_page)?;
            return Ok(true);
        }

        // Too big to merge: move one entry across instead, which leaves
        // both nodes legal and the parent's key count unchanged.
        if left.is_leaf() {
            let new_separator = if left.len() > right.len() {
                right.borrow_last_from(&mut left)
            } else {
                left.borrow_first_from(&mut right)
            };
            if let Some(sep) = new_separator {
                Self::store(db, left_page, &left)?;
                Self::store(db, right_page, &right)?;
                let mut parent = Self::load(db, parent_page)?;
                parent.keys[left_index] = sep;
                Self::store(db, parent_page, &parent)?;
            }
        }
        Ok(false)
    }

    /// Position of `child` among a parent's subtrees.
    fn child_index(parent: &Node, child: u32) -> Option<usize> {
        if let Some(i) = parent.children.iter().position(|c| *c == child) {
            return Some(i);
        }
        if parent.rightmost == child {
            return Some(parent.keys.len());
        }
        None
    }

    /// The subtree at `index`, counting `rightmost` as the last.
    fn child_at(parent: &Node, index: usize) -> u32 {
        if index < parent.children.len() {
            parent.children[index]
        } else {
            parent.rightmost
        }
    }

    /// Drop the separator at `index` and the subtree to its right.
    fn remove_child(parent: &mut Node, index: usize) {
        parent.keys.remove(index);
        // children[index] stays: it is the merged node. The subtree that
        // followed the separator is the one being removed.
        if index + 1 < parent.children.len() {
            parent.children.remove(index + 1);
        } else {
            // The removed subtree was `rightmost`, so the last ordinary
            // child takes its place.
            parent.rightmost = parent.children.pop().unwrap_or(parent.rightmost);
        }
        debug_assert_eq!(parent.children.len(), parent.keys.len());
    }

    /// The leftmost leaf, where a full scan begins.
    fn first_leaf(&self, db: &mut Db) -> Result<u32> {
        let mut current = self.root;
        for _ in 0..MAX_DEPTH {
            let (_, body) = db.read_page(current)?;
            if body.is_empty() {
                return Err(Error::Corrupt(format!("tree node {current} is empty")));
            }
            let node = NodeRef::new(&body)?;
            if node.is_leaf() {
                return Ok(current);
            }
            current = node.first_child()?;
        }
        Err(Error::Corrupt("tree depth exceeded".into()))
    }

    /// Every entry, in key order.
    pub fn scan(&self, db: &mut Db) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut page = self.first_leaf(db)?;
        let mut visited = 0usize;
        while page != 0 {
            let (_, body) = db.read_page(page)?;
            if body.is_empty() {
                return Err(Error::Corrupt(format!("tree node {page} is empty")));
            }
            let leaf = NodeRef::new(&body)?;
            out.extend(leaf.leaf_entries()?);
            page = leaf.next_leaf();
            visited += 1;
            if visited > db.page_count() as usize {
                return Err(Error::Corrupt("cycle in leaf chain".into()));
            }
        }
        Ok(out)
    }

    /// Entries with keys in `[start, end)`.
    ///
    /// Descends to the leaf holding `start`, then walks the leaf chain — the
    /// reason values live only in leaves.
    pub fn range(&self, db: &mut Db, start: &[u8], end: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        let descent = self.descend(db, start)?;
        let mut page = *descent.path.last().unwrap();
        let mut visited = 0usize;

        while page != 0 {
            let (_, body) = db.read_page(page)?;
            if body.is_empty() {
                return Err(Error::Corrupt(format!("tree node {page} is empty")));
            }
            let leaf = NodeRef::new(&body)?;
            let mut past_end = false;
            for (key, value) in leaf.leaf_entries()? {
                if key.as_slice() < start {
                    continue;
                }
                if key.as_slice() >= end {
                    past_end = true;
                    break;
                }
                out.push((key, value));
            }
            if past_end {
                return Ok(out);
            }
            page = leaf.next_leaf();
            visited += 1;
            if visited > db.page_count() as usize {
                return Err(Error::Corrupt("cycle in leaf chain".into()));
            }
        }
        Ok(out)
    }

    /// Entries whose keys begin with `prefix`.
    ///
    /// This is what makes one tree hold many tables: `users:` and `orders:`
    /// are prefixes in the same key space.
    pub fn prefix(&self, db: &mut Db, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut end = prefix.to_vec();
        // The successor of the prefix: increment the last non-0xFF byte and
        // drop everything after it. Trailing 0xFF bytes have no successor at
        // that position, so they are removed first.
        while let Some(last) = end.pop() {
            if last != 0xFF {
                end.push(last + 1);
                return self.range(db, prefix, &end);
            }
        }
        // An all-0xFF prefix has no upper bound: scan to the end.
        let mut out = Vec::new();
        for (k, v) in self.scan(db)? {
            if k.starts_with(prefix) {
                out.push((k, v));
            }
        }
        Ok(out)
    }

    /// Number of entries. Walks every leaf.
    pub fn len(&self, db: &mut Db) -> Result<usize> {
        Ok(self.scan(db)?.len())
    }

    /// Whether the tree holds no entries.
    pub fn is_empty(&self, db: &mut Db) -> Result<bool> {
        Ok(self.len(db)? == 0)
    }

    /// Check the tree's structural invariants.
    ///
    /// Exposed because a database that cannot verify its own structure
    /// cannot be trusted to report corruption, and because the tests need to
    /// assert the shape of the tree rather than only its contents.
    pub fn verify(&self, db: &mut Db) -> Result<TreeStats> {
        let mut stats = TreeStats::default();
        let mut last_key: Option<Vec<u8>> = None;
        self.verify_node(db, self.root, 0, &mut stats, &mut last_key)?;

        // Leaf chain must visit the same entries, in the same order.
        let scanned = self.scan(db)?;
        if scanned.len() != stats.entries {
            return Err(Error::Corrupt(format!(
                "leaf chain yields {} entries, tree holds {}",
                scanned.len(),
                stats.entries
            )));
        }
        for pair in scanned.windows(2) {
            if pair[0].0 >= pair[1].0 {
                return Err(Error::Corrupt("leaf chain is not sorted".into()));
            }
        }
        Ok(stats)
    }

    fn verify_node(
        &self,
        db: &mut Db,
        page: u32,
        depth: usize,
        stats: &mut TreeStats,
        last_key: &mut Option<Vec<u8>>,
    ) -> Result<()> {
        if depth > 64 {
            return Err(Error::Corrupt("tree too deep".into()));
        }
        let node = Self::load(db, page)?;
        stats.nodes += 1;

        for pair in node.keys.windows(2) {
            if pair[0] >= pair[1] {
                return Err(Error::Corrupt(format!("node {page} keys out of order")));
            }
        }

        if node.is_leaf() {
            stats.leaves += 1;
            stats.entries += node.len();
            stats.depth = stats.depth.max(depth);
            // Keys must ascend across leaves as well as within them.
            for key in &node.keys {
                if let Some(prev) = last_key.as_ref() {
                    if prev >= key {
                        return Err(Error::Corrupt(format!("key order violated at leaf {page}")));
                    }
                }
                *last_key = Some(key.clone());
            }
        } else {
            if node.children.len() != node.keys.len() {
                return Err(Error::Corrupt(format!(
                    "interior {page} has {} children for {} keys",
                    node.children.len(),
                    node.keys.len()
                )));
            }
            for child in &node.children {
                self.verify_node(db, *child, depth + 1, stats, last_key)?;
            }
            self.verify_node(db, node.rightmost, depth + 1, stats, last_key)?;
        }
        Ok(())
    }
}

/// What [`BTree::verify`] found.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TreeStats {
    pub nodes: usize,
    pub leaves: usize,
    pub entries: usize,
    pub depth: usize,
}
