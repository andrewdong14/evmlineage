// src/trie.rs — persistent binary Merkle Patricia trie
//
// The membership structure of the index: a path-compressed binary trie over
// the 256-bit content hashes.
//
//   * nodes are immutable and shared between versions; a write copies a
//     node only if an earlier version still references it (Arc::make_mut),
//     so every sealed epoch keeps a readable version of its own;
//   * labels are computed lazily and cached;
//   * the shape, and hence the root, depends only on the set of
//     (key, leaf) pairs.
//
//   label(leaf node)   = leaf
//   label(branch node) = pair(label(left), label(right))
//
// `pair` is the sorted-pair hash keccak256(min || max). A membership path
// is the list of sibling labels from the leaf to the root; folding it with
// `pair` reproduces the root, which is the loop LineageAnchor.verifyProof
// runs on-chain. The path needs no direction bits: the leaf value commits
// to its own key (node_leaf), so membership does not depend on the position
// at which the leaf hangs.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};

use crate::{hash_pair, keccak256};
use crate::store::VertexHash;

static LIVE_NODES: AtomicI64 = AtomicI64::new(0);

/// Trie nodes currently alive in this process (all versions).
pub fn live_nodes() -> i64 { LIVE_NODES.load(Ordering::Relaxed) }

pub type Link = Arc<Node>;

pub enum Node {
    Leaf { key: VertexHash, leaf: VertexHash },
    /// `bit` is the first bit position (0 = most significant) in which the
    /// keys below `left` and `right` differ; all keys below share the bits
    /// before it.
    Branch { bit: u16, left: Link, right: Link, label: OnceLock<VertexHash> },
}

impl Drop for Node {
    fn drop(&mut self) { LIVE_NODES.fetch_sub(1, Ordering::Relaxed); }
}

impl Clone for Node {
    fn clone(&self) -> Self {
        LIVE_NODES.fetch_add(1, Ordering::Relaxed);
        match self {
            Node::Leaf { key, leaf } => Node::Leaf { key: *key, leaf: *leaf },
            // a copy is about to be changed: it starts without a label
            Node::Branch { bit, left, right, .. } =>
                Node::Branch { bit: *bit, left: left.clone(), right: right.clone(), label: OnceLock::new() },
        }
    }
}

fn new_leaf(key: &VertexHash, leaf: &VertexHash) -> Link {
    LIVE_NODES.fetch_add(1, Ordering::Relaxed);
    Arc::new(Node::Leaf { key: *key, leaf: *leaf })
}

fn new_branch(bit: u16, left: Link, right: Link) -> Link {
    LIVE_NODES.fetch_add(1, Ordering::Relaxed);
    Arc::new(Node::Branch { bit, left, right, label: OnceLock::new() })
}

#[inline]
fn bit_of(key: &VertexHash, i: u16) -> bool {
    key[(i >> 3) as usize] & (0x80 >> (i & 7)) != 0
}

/// First bit position in which `a` and `b` differ, or None if equal.
fn first_diff(a: &VertexHash, b: &VertexHash) -> Option<u16> {
    for i in 0..32 {
        let x = a[i] ^ b[i];
        if x != 0 { return Some((i as u16) * 8 + x.leading_zeros() as u16); }
    }
    None
}

impl Node {
    pub fn label(&self) -> VertexHash {
        match self {
            Node::Leaf { leaf, .. } => *leaf,
            Node::Branch { left, right, label, .. } =>
                *label.get_or_init(|| hash_pair(&left.label(), &right.label())),
        }
    }
}

/// Root of the empty index.
pub fn empty_root() -> VertexHash {
    static S: OnceLock<VertexHash> = OnceLock::new();
    *S.get_or_init(|| keccak256(b"EVM-Lineage/EPLI/empty"))
}

/// Root label of a version.
pub fn root_label(root: &Option<Link>) -> VertexHash {
    root.as_ref().map(|n| n.label()).unwrap_or_else(empty_root)
}

/// Insert `key` or replace its leaf. Returns true if the key was new.
pub fn put(root: &mut Option<Link>, key: &VertexHash, leaf: &VertexHash) -> bool {
    let Some(top) = root.as_ref() else {
        *root = Some(new_leaf(key, leaf));
        return true;
    };
    // Pass 1 (read only): the leaf that the key's bits lead to tells where
    // the key leaves the trie.
    let mut n: &Link = top;
    let near = loop {
        match &**n {
            Node::Leaf { key: k, .. } => break *k,
            Node::Branch { bit, left, right, .. } => n = if bit_of(key, *bit) { right } else { left },
        }
    };
    let diff = first_diff(key, &near);
    // Pass 2 (copy on write): walk down to the place of the change.
    let mut slot: &mut Link = root.as_mut().unwrap();
    loop {
        let stop = match &**slot {
            Node::Leaf { .. } => true,
            Node::Branch { bit, .. } => matches!(diff, Some(d) if d < *bit),
        };
        if stop { break; }
        let node = Arc::make_mut(slot);
        match node {
            Node::Branch { bit, left, right, label } => {
                *label = OnceLock::new();
                slot = if bit_of(key, *bit) { right } else { left };
            }
            Node::Leaf { .. } => unreachable!(),
        }
    }
    match diff {
        None => {                                   // existing key: new leaf value
            match Arc::make_mut(slot) {
                Node::Leaf { leaf: l, .. } => *l = *leaf,
                Node::Branch { .. } => unreachable!(),
            }
            false
        }
        Some(d) => {                                // new key: branch above `slot`
            let old = slot.clone();
            let fresh = new_leaf(key, leaf);
            *slot = if bit_of(key, d) { new_branch(d, old, fresh) } else { new_branch(d, fresh, old) };
            true
        }
    }
}

/// Append the membership path of `key` to `out`, leaf side first, and
/// return its leaf. None if the key is absent.
pub fn path(root: &Option<Link>, key: &VertexHash, out: &mut Vec<VertexHash>) -> Option<VertexHash> {
    let mut n: &Link = root.as_ref()?;
    let start = out.len();
    loop {
        match &**n {
            Node::Leaf { key: k, leaf } => {
                if k != key { out.truncate(start); return None; }
                out[start..].reverse();
                return Some(*leaf);
            }
            Node::Branch { bit, left, right, .. } => {
                if bit_of(key, *bit) { out.push(left.label()); n = right; }
                else { out.push(right.label()); n = left; }
            }
        }
    }
}

/// Fold a leaf with its membership path back to a root label.
pub fn fold(leaf: &VertexHash, path: &[VertexHash]) -> VertexHash {
    path.iter().fold(*leaf, |acc, sib| hash_pair(&acc, sib))
}

/// Heap bytes of one node, including the reference counts of its Arc.
pub fn node_bytes() -> usize { std::mem::size_of::<Node>() + 2 * std::mem::size_of::<usize>() }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256;

    fn kv(i: u32) -> (VertexHash, VertexHash) {
        (sha256(&i.to_be_bytes()), keccak256(&i.to_le_bytes()))
    }

    #[test]
    fn paths_fold_to_the_root() {
        let mut root = None;
        assert_eq!(root_label(&root), empty_root());
        for i in 0..500 { let (k, v) = kv(i); assert!(put(&mut root, &k, &v)); }
        let label = root_label(&root);
        for i in 0..500 {
            let (k, v) = kv(i);
            let mut p = Vec::new();
            assert_eq!(path(&root, &k, &mut p), Some(v));
            assert_eq!(fold(&v, &p), label);
        }
        let mut p = Vec::new();
        assert!(path(&root, &kv(9999).0, &mut p).is_none() && p.is_empty());
    }

    #[test]
    fn root_does_not_depend_on_insertion_order() {
        let (mut a, mut b) = (None, None);
        for i in 0..300 { let (k, v) = kv(i); put(&mut a, &k, &v); }
        for i in (0..300).rev() { let (k, v) = kv(i); put(&mut b, &k, &v); }
        assert_eq!(root_label(&a), root_label(&b));
    }

    #[test]
    fn earlier_versions_stay_readable() {
        let mut root = None;
        for i in 0..200 { let (k, v) = kv(i); put(&mut root, &k, &v); }
        let old = root.clone();
        let old_label = root_label(&old);
        let (k7, v7) = kv(7);
        assert!(!put(&mut root, &k7, &[9u8; 32]));           // update
        let (k, v) = kv(1000);
        assert!(put(&mut root, &k, &v));                      // insert
        assert_ne!(root_label(&root), old_label);
        assert_eq!(root_label(&old), old_label);
        let mut p = Vec::new();
        assert_eq!(path(&old, &k7, &mut p), Some(v7));
        assert_eq!(fold(&v7, &p), old_label);
        p.clear();
        assert!(path(&old, &k, &mut p).is_none());
        assert_eq!(path(&root, &k7, &mut p), Some([9u8; 32]));
        assert_eq!(fold(&[9u8; 32], &p), root_label(&root));
    }

    #[test]
    fn a_changed_sibling_breaks_the_fold() {
        let mut root = None;
        for i in 0..64 { let (k, v) = kv(i); put(&mut root, &k, &v); }
        let (k, v) = kv(3);
        let mut p = Vec::new();
        path(&root, &k, &mut p).unwrap();
        p[0][0] ^= 1;
        assert_ne!(fold(&v, &p), root_label(&root));
    }
}
