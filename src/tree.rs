//! The classic tree over a list.
//!
//! A file is a list of chunks and a folder is a list of entries. This module
//! turns a list into the one hash that its owner is known by, shows a part of a
//! list together with the nodes that stand for the rest, and checks such a
//! showing.
//!
//! The rule, in full:
//!
//! * a leaf stands for one item of the list: the caller hashes the item with
//!   the tree's [`HashAlg`], and says how many bytes of file content it holds;
//! * a fork joins two halves: its hash covers each half's hash, its size and
//!   the number of its items, and in a folder's tree the first name of its
//!   right half; its size is the two sizes added;
//! * a list of more than one item is halved at the largest power of two that
//!   is less than its length.
//!
//! So the shape of a tree follows from the number of its items alone, and the
//! hash on top covers that number: a list cannot be passed off as a longer or
//! a shorter one. Nothing is padded and nothing is repeated, and a place beyond
//! the count does not exist. Forks are hashed from a mark of their own, so a
//! fork cannot be shown as a leaf.

use crate::encoding::Hasher;
use crate::hash::{Hash, HashAlg, MAX_DIGEST_BYTES};
use crate::{Error, Result};

/// The most items a list may hold. It bounds how deep any walk goes.
pub const MAX_LIST_ITEMS: u64 = 1 << 40;

const FILE_FORK: u8 = 0x01;
const FOLDER_FORK: u8 = 0x03;

/// What a list is a list of.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListKind {
    /// A file's chunks, in the file's order.
    File,
    /// A folder's entries, sorted by name. Its forks record names.
    Folder,
}

/// A node of a list's tree: its hash, and the bytes of file content under it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Node {
    pub hash: Hash,
    pub size: u64,
}

/// What an empty list has in place of a tree for the given hash algorithm.
pub const fn empty_list(alg: HashAlg) -> Node {
    Node {
        hash: Hash::zero(alg),
        size: 0,
    }
}

/// One item of a list as its tree sees it: the item's leaf, and for a folder's
/// list the entry's name. A file's list has no names.
#[derive(Clone, Copy, Debug)]
pub struct Leaf<'a> {
    pub node: Node,
    pub name: &'a [u8],
}

/// A node sent in place of the items under it. In a folder's tree it comes
/// with the first name under it, which the fork above it hashes as the first
/// name of its right half.
///
/// One carried node is in no right half: the one that begins with the list's
/// first item. No hash covers a name for it, so it has none, and a checker
/// takes none. That way every byte of a branch is covered by the hash it is
/// held against.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Carried {
    pub node: Node,
    pub first_name: Vec<u8>,
}

/// What a branch shows, once it is rebuilt: the node on top of the list, to
/// hold against the hash and size the list is known by, and how many bytes of
/// file content come before the first opened item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shown {
    pub top: Node,
    pub offset: u64,
}

fn invalid(detail: &str) -> Error {
    Error::InvalidData {
        detail: detail.to_owned(),
    }
}

/// Where a list of `width` items is halved: the largest power of two below it.
fn split(width: u64) -> u64 {
    debug_assert!(width >= 2);
    1 << (63 - (width - 1).leading_zeros())
}

/// Joins two halves using `alg`. `left_items` and `right_items` say how many
/// items of the list are under each.
fn fork(
    alg: HashAlg,
    kind: ListKind,
    left: Node,
    left_items: u64,
    right: Node,
    right_items: u64,
    right_first_name: &[u8],
) -> Result<Node> {
    if left.hash.alg() != alg || right.hash.alg() != alg {
        return Err(invalid("a node uses another hash algorithm than its list"));
    }
    let size = left
        .size
        .checked_add(right.size)
        .ok_or(Error::SizeOverflow { field: "list size" })?;
    if kind == ListKind::File {
        // A file's fork is short and always of one length, so it is written
        // out whole and hashed at once, which takes less time than piece by
        // piece.
        let digest_len = alg.digest_len();
        let mut bytes = [0_u8; 1 + 2 * (MAX_DIGEST_BYTES + 16)];
        bytes[0] = FILE_FORK;
        let mut at = 1;
        for (node, items) in [(&left, left_items), (&right, right_items)] {
            bytes[at..at + digest_len].copy_from_slice(node.hash.as_bytes());
            at += digest_len;
            bytes[at..at + 8].copy_from_slice(&node.size.to_be_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&items.to_be_bytes());
            at += 16;
        }
        return Ok(Node {
            hash: Hash::of(alg, &bytes[..at]),
            size,
        });
    }
    let mut hasher = Hasher::new(alg);
    hasher.update(&[match kind {
        ListKind::File => FILE_FORK,
        ListKind::Folder => FOLDER_FORK,
    }]);
    hasher.update(left.hash.as_bytes());
    hasher.update(&left.size.to_be_bytes());
    hasher.update(&left_items.to_be_bytes());
    hasher.update(right.hash.as_bytes());
    hasher.update(&right.size.to_be_bytes());
    hasher.update(&right_items.to_be_bytes());
    if kind == ListKind::Folder {
        hasher.update(right_first_name);
    }
    Ok(Node {
        hash: hasher.finalize(),
        size,
    })
}

/// A whole list has to be short enough, every leaf has to use `alg`, and a
/// folder's has to be sorted by name with no name twice.
fn check_list(alg: HashAlg, kind: ListKind, leaves: &[Leaf<'_>]) -> Result<()> {
    if leaves.len() as u64 > MAX_LIST_ITEMS {
        return Err(invalid("a list holds more items than the format allows"));
    }
    if leaves.iter().any(|leaf| leaf.node.hash.alg() != alg) {
        return Err(invalid("a leaf uses another hash algorithm than its list"));
    }
    if kind == ListKind::Folder && !names_ascend(leaves) {
        return Err(invalid(
            "a folder's entries are not sorted by name, or a name is there twice",
        ));
    }
    Ok(())
}

fn names_ascend(leaves: &[Leaf<'_>]) -> bool {
    leaves.windows(2).all(|pair| pair[0].name < pair[1].name)
}

/// The node on top of a whole list. An empty list gives [`empty_list`].
pub fn top_of(alg: HashAlg, kind: ListKind, leaves: &[Leaf<'_>]) -> Result<Node> {
    check_list(alg, kind, leaves)?;
    top_unchecked(alg, kind, leaves)
}

/// The leaves of a list, each worked out when it is asked for from what the
/// list holds, so that they need not all be in memory at once.
pub(crate) trait Leaves {
    fn count(&self) -> usize;
    /// The leaf at `index`. `room` is where its bytes are written before they
    /// are hashed, kept from one leaf to the next.
    fn node(&self, index: usize, room: &mut Vec<u8>) -> Node;
    /// The name of the entry at `index`. A file's list has none.
    fn name(&self, index: usize) -> &[u8];
}

impl Leaves for [Leaf<'_>] {
    fn count(&self) -> usize {
        self.len()
    }

    fn node(&self, index: usize, _: &mut Vec<u8>) -> Node {
        self[index].node
    }

    fn name(&self, index: usize) -> &[u8] {
        self[index].name
    }
}

/// Refuses a list that is too long, and a folder's list that is not sorted by
/// name or has a name twice. Every leaf must be of `alg`: the caller sees to it.
fn check_leaves<L: Leaves + ?Sized>(kind: ListKind, leaves: &L) -> Result<()> {
    let count = leaves.count();
    if count as u64 > MAX_LIST_ITEMS {
        return Err(invalid("a list holds more items than the format allows"));
    }
    if kind == ListKind::Folder && !(1..count).all(|at| leaves.name(at - 1) < leaves.name(at)) {
        return Err(invalid(
            "a folder's entries are not sorted by name, or a name is there twice",
        ));
    }
    Ok(())
}

/// As [`top_of`], for leaves that are not kept. They must all be of `alg`.
pub(crate) fn top_over<L: Leaves + ?Sized>(
    alg: HashAlg,
    kind: ListKind,
    leaves: &L,
) -> Result<Node> {
    check_leaves(kind, leaves)?;
    top_unchecked(alg, kind, leaves)
}

fn top_unchecked<L: Leaves + ?Sized>(alg: HashAlg, kind: ListKind, leaves: &L) -> Result<Node> {
    // Two whole trees of one width are joined as soon as they stand side by
    // side, so the stack holds one tree for each 1 bit of the count so far.
    // Each is kept with the place of its first item and its width.
    let mut stack: Vec<(Node, usize, usize)> = Vec::new();
    let mut room = Vec::new();
    for index in 0..leaves.count() {
        let mut right = (leaves.node(index, &mut room), index, 1_usize);
        while let Some(&(left, left_first, left_width)) = stack.last() {
            if left_width != right.2 {
                break;
            }
            stack.pop();
            let name = leaves.name(right.1);
            right = (
                fork(
                    alg,
                    kind,
                    left,
                    left_width as u64,
                    right.0,
                    right.2 as u64,
                    name,
                )?,
                left_first,
                left_width * 2,
            );
        }
        stack.push(right);
    }
    // What is left joins from the right: each is the left half of all after it.
    let Some(mut top) = stack.pop() else {
        return Ok(empty_list(alg));
    };
    while let Some((left, left_first, left_width)) = stack.pop() {
        let name = leaves.name(top.1);
        top = (
            fork(
                alg,
                kind,
                left,
                left_width as u64,
                top.0,
                top.2 as u64,
                name,
            )?,
            left_first,
            left_width + top.2,
        );
    }
    Ok(top.0)
}

/// Nodes of one algorithm, each in as many bytes as its digest and its size
/// take. [`Node`] has room for the longest digest.
#[derive(Clone, Debug)]
enum Nodes {
    Short(Vec<([u8; 32], u64)>),
    Long(Vec<([u8; 64], u64)>),
}

impl Nodes {
    fn with_capacity(alg: HashAlg, count: usize) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Short(Vec::with_capacity(count)),
            HashAlg::Sha3_512 => Self::Long(Vec::with_capacity(count)),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Short(nodes) => nodes.len(),
            Self::Long(nodes) => nodes.len(),
        }
    }

    fn estimated_bytes(&self) -> u64 {
        match self {
            Self::Short(nodes) => (nodes.len() as u64).saturating_mul(40),
            Self::Long(nodes) => (nodes.len() as u64).saturating_mul(72),
        }
    }

    fn push(&mut self, node: &Node) -> Result<()> {
        const OTHER: Error = Error::Invariant {
            detail: "a node of another algorithm than its tree's",
        };
        let digest = node.hash.as_bytes();
        match self {
            Self::Short(nodes) if node.hash.alg() == HashAlg::Sha256 => {
                nodes.push((digest.try_into().map_err(|_| OTHER)?, node.size));
            }
            Self::Long(nodes) if node.hash.alg() == HashAlg::Sha3_512 => {
                nodes.push((digest.try_into().map_err(|_| OTHER)?, node.size));
            }
            _ => return Err(OTHER),
        }
        Ok(())
    }

    fn get(&self, index: usize) -> Node {
        match self {
            Self::Short(nodes) => Node {
                hash: Hash::from_sha256(nodes[index].0),
                size: nodes[index].1,
            },
            Self::Long(nodes) => Node {
                hash: Hash::from_sha3_512(nodes[index].0),
                size: nodes[index].1,
            },
        }
    }
}

/// The nodes of a list's tree that stand over two items or more, for showing
/// parts of the list. The leaves and the names are those of the list itself,
/// which is kept beside this and is given again with each question. A branch
/// carries at most two leaves, so working them out again costs two short
/// hashes.
#[derive(Clone, Debug)]
pub(crate) struct Forks {
    alg: HashAlg,
    kind: ListKind,
    /// `levels[j]` holds, in order, the nodes over `2^(j + 1)` items each.
    levels: Vec<Nodes>,
}

impl Forks {
    /// The leaves must all be of `alg`.
    pub(crate) fn build<L: Leaves + ?Sized>(
        alg: HashAlg,
        kind: ListKind,
        leaves: &L,
    ) -> Result<Self> {
        check_leaves(kind, leaves)?;
        let mut room = Vec::new();
        let mut levels: Vec<Nodes> = Vec::new();
        let mut below_width = 1_usize;
        loop {
            let below_len = levels.last().map_or(leaves.count(), Nodes::len);
            if below_len < 2 {
                break;
            }
            let mut level = Nodes::with_capacity(alg, below_len / 2);
            for pair in 0..below_len / 2 {
                let (left, right) = match levels.last() {
                    None => (
                        leaves.node(pair * 2, &mut room),
                        leaves.node(pair * 2 + 1, &mut room),
                    ),
                    Some(below) => (below.get(pair * 2), below.get(pair * 2 + 1)),
                };
                let name = leaves.name((pair * 2 + 1) * below_width);
                let items = below_width as u64;
                level.push(&fork(alg, kind, left, items, right, items, name)?)?;
            }
            levels.push(level);
            below_width *= 2;
        }
        Ok(Self { alg, kind, levels })
    }

    pub(crate) fn estimated_bytes(&self) -> u64 {
        self.levels.iter().fold(0_u64, |sum, level| {
            sum.saturating_add(level.estimated_bytes())
        })
    }

    /// The node on top of the list.
    pub(crate) fn top<L: Leaves + ?Sized>(&self, leaves: &L) -> Result<Node> {
        match leaves.count() {
            0 => Ok(empty_list(self.alg)),
            count => self.node(leaves, 0, count),
        }
    }

    /// As [`ListTree::node`].
    fn node<L: Leaves + ?Sized>(&self, leaves: &L, offset: usize, width: usize) -> Result<Node> {
        if width == 1 {
            return Ok(leaves.node(offset, &mut Vec::new()));
        }
        if width.is_power_of_two() {
            debug_assert_eq!(offset % width, 0);
            let level = width.trailing_zeros() as usize;
            return Ok(self.levels[level - 1].get(offset >> level));
        }
        let left_width = split(width as u64) as usize;
        let left = self.node(leaves, offset, left_width)?;
        let right = self.node(leaves, offset + left_width, width - left_width)?;
        fork(
            self.alg,
            self.kind,
            left,
            left_width as u64,
            right,
            (width - left_width) as u64,
            leaves.name(offset + left_width),
        )
    }

    /// As [`ListTree::open`].
    pub(crate) fn open<L: Leaves + ?Sized>(
        &self,
        leaves: &L,
        start: u64,
        end: u64,
    ) -> Result<Vec<Carried>> {
        if start >= end || end > leaves.count() as u64 {
            return Err(invalid("the items to open are outside the list"));
        }
        let mut carried = Vec::new();
        let shown = (start as usize, end as usize);
        self.collect(leaves, 0, leaves.count(), shown, &mut carried)?;
        Ok(carried)
    }

    fn collect<L: Leaves + ?Sized>(
        &self,
        leaves: &L,
        offset: usize,
        width: usize,
        (start, end): (usize, usize),
        carried: &mut Vec<Carried>,
    ) -> Result<()> {
        let after = offset + width;
        if after <= start || end <= offset {
            // The node that begins the list is in no right half, and so has
            // no name that a fork hashes.
            let first_name = if offset == 0 {
                Vec::new()
            } else {
                leaves.name(offset).to_vec()
            };
            carried.push(Carried {
                node: self.node(leaves, offset, width)?,
                first_name,
            });
            return Ok(());
        }
        if start <= offset && after <= end {
            return Ok(());
        }
        let left_width = split(width as u64) as usize;
        self.collect(leaves, offset, left_width, (start, end), carried)?;
        self.collect(
            leaves,
            offset + left_width,
            width - left_width,
            (start, end),
            carried,
        )
    }
}

/// A list's tree kept whole, for showing parts of it. It keeps its own copy of
/// the leaves, and of the names in a folder's list.
#[derive(Clone, Debug)]
pub struct ListTree {
    alg: HashAlg,
    kind: ListKind,
    leaves: Vec<Node>,
    /// A folder's names, in the list's order. Empty for a file's list.
    names: Vec<Box<[u8]>>,
    /// `levels[j]` holds, in order, the nodes over `2^(j + 1)` items each.
    levels: Vec<Vec<Node>>,
}

impl ListTree {
    pub fn build(alg: HashAlg, kind: ListKind, leaves: &[Leaf<'_>]) -> Result<Self> {
        check_list(alg, kind, leaves)?;
        Self::build_unchecked(alg, kind, leaves)
    }

    fn build_unchecked(alg: HashAlg, kind: ListKind, leaves: &[Leaf<'_>]) -> Result<Self> {
        if leaves.iter().any(|leaf| leaf.node.hash.alg() != alg) {
            return Err(invalid("a leaf uses another hash algorithm than its list"));
        }
        let mut levels: Vec<Vec<Node>> = Vec::new();
        let mut below_width = 1_usize;
        loop {
            let below_len = levels.last().map_or(leaves.len(), Vec::len);
            if below_len < 2 {
                break;
            }
            let mut level = Vec::with_capacity(below_len / 2);
            for pair in 0..below_len / 2 {
                let (left, right) = match levels.last() {
                    None => (leaves[pair * 2].node, leaves[pair * 2 + 1].node),
                    Some(below) => (below[pair * 2], below[pair * 2 + 1]),
                };
                let name = leaves[(pair * 2 + 1) * below_width].name;
                let items = below_width as u64;
                level.push(fork(alg, kind, left, items, right, items, name)?);
            }
            levels.push(level);
            below_width *= 2;
        }
        Ok(Self {
            alg,
            kind,
            leaves: leaves.iter().map(|leaf| leaf.node).collect(),
            names: match kind {
                ListKind::File => Vec::new(),
                ListKind::Folder => leaves.iter().map(|leaf| leaf.name.into()).collect(),
            },
            levels,
        })
    }

    /// The hash algorithm used by this list tree.
    pub fn alg(&self) -> HashAlg {
        self.alg
    }

    /// The name of the entry at `index`. A file's list has none.
    fn name(&self, index: usize) -> &[u8] {
        match self.kind {
            ListKind::File => &[],
            ListKind::Folder => &self.names[index],
        }
    }

    /// How many items the list holds.
    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// The node on top of the list.
    pub fn top(&self) -> Result<Node> {
        if self.leaves.is_empty() {
            return Ok(empty_list(self.alg));
        }
        self.node(0, self.leaves.len())
    }

    /// The node over the `width` items that start at `offset`. Every node a
    /// walk from the top asks for either has a width that is a power of two
    /// and starts at a multiple of it, and is kept, or it lies on the list's
    /// right edge and is joined from such nodes.
    fn node(&self, offset: usize, width: usize) -> Result<Node> {
        if width.is_power_of_two() {
            debug_assert_eq!(offset % width, 0);
            let level = width.trailing_zeros() as usize;
            return Ok(if level == 0 {
                self.leaves[offset]
            } else {
                self.levels[level - 1][offset >> level]
            });
        }
        let left_width = split(width as u64) as usize;
        let left = self.node(offset, left_width)?;
        let right = self.node(offset + left_width, width - left_width)?;
        fork(
            self.alg,
            self.kind,
            left,
            left_width as u64,
            right,
            (width - left_width) as u64,
            self.name(offset + left_width),
        )
    }

    /// The nodes to send with items `start` up to, not including, `end`: one
    /// for each branch of items that is left out, in the order a checker meets
    /// them.
    pub fn open(&self, start: u64, end: u64) -> Result<Vec<Carried>> {
        if start >= end || end > self.count() {
            return Err(invalid("the items to open are outside the list"));
        }
        let mut carried = Vec::new();
        self.collect(
            0,
            self.leaves.len(),
            start as usize,
            end as usize,
            &mut carried,
        )?;
        Ok(carried)
    }

    fn collect(
        &self,
        offset: usize,
        width: usize,
        start: usize,
        end: usize,
        carried: &mut Vec<Carried>,
    ) -> Result<()> {
        let after = offset + width;
        if after <= start || end <= offset {
            // The node that begins the list is in no right half, and so has
            // no name that a fork hashes.
            let first_name = if offset == 0 {
                Vec::new()
            } else {
                self.name(offset).to_vec()
            };
            carried.push(Carried {
                node: self.node(offset, width)?,
                first_name,
            });
            return Ok(());
        }
        if start <= offset && after <= end {
            return Ok(());
        }
        let left_width = split(width as u64) as usize;
        self.collect(offset, left_width, start, end, carried)?;
        self.collect(offset + left_width, width - left_width, start, end, carried)
    }
}

/// Rebuilds the top of a list of `count` items from the `opened` items, which
/// start at item `start`, and the nodes `carried` for the rest.
///
/// The caller holds the result against the hash and the size that the list is
/// known by. In a folder's list every opened entry must also be where the fork
/// names send its name, so that an entry is never shown at a place where a
/// search for its name would not find it.
pub fn check_branch(
    alg: HashAlg,
    kind: ListKind,
    count: u64,
    start: u64,
    opened: &[Leaf<'_>],
    carried: &[Carried],
) -> Result<Shown> {
    Walk::run(alg, kind, count, start, opened, carried, None)
}

/// Rebuilds the top of a folder's list from the one entry at the place where
/// `name` can be, and says whether that entry has the name. Each fork sends
/// the name left when it sorts before the fork's name and right otherwise, so
/// for one folder and one name there is one place, and one answer.
pub fn check_lookup(
    alg: HashAlg,
    count: u64,
    index: u64,
    entry: Leaf<'_>,
    name: &[u8],
    carried: &[Carried],
) -> Result<(Shown, bool)> {
    let opened = [entry];
    let shown = Walk::run(
        alg,
        ListKind::Folder,
        count,
        index,
        &opened,
        carried,
        Some(name),
    )?;
    Ok((shown, entry.name == name))
}

struct Walk<'a> {
    alg: HashAlg,
    kind: ListKind,
    start: u64,
    end: u64,
    opened: &'a [Leaf<'a>],
    carried: std::slice::Iter<'a, Carried>,
    before: u64,
    lookup: Option<&'a [u8]>,
}

impl<'a> Walk<'a> {
    fn run(
        alg: HashAlg,
        kind: ListKind,
        count: u64,
        start: u64,
        opened: &'a [Leaf<'a>],
        carried: &'a [Carried],
        lookup: Option<&'a [u8]>,
    ) -> Result<Shown> {
        if count > MAX_LIST_ITEMS {
            return Err(invalid("a list holds more items than the format allows"));
        }
        let length = opened.len() as u64;
        let end = start
            .checked_add(length)
            .filter(|end| length > 0 && *end <= count)
            .ok_or_else(|| invalid("the opened items are outside the list"))?;
        if opened.iter().any(|leaf| leaf.node.hash.alg() != alg) {
            return Err(invalid("an opened leaf uses another hash algorithm"));
        }
        if carried.iter().any(|node| node.node.hash.alg() != alg) {
            return Err(invalid("a carried node uses another hash algorithm"));
        }
        match kind {
            ListKind::File => {
                if carried.iter().any(|node| !node.first_name.is_empty()) {
                    return Err(invalid("a node of a file's tree carries a name"));
                }
            }
            ListKind::Folder => {
                if !names_ascend(opened) {
                    return Err(invalid(
                        "opened entries are not sorted by name, or a name is there twice",
                    ));
                }
            }
        }
        let mut walk = Self {
            alg,
            kind,
            start,
            end,
            opened,
            carried: carried.iter(),
            before: 0,
            lookup,
        };
        let (top, _) = walk.node(0, count)?;
        if walk.carried.next().is_some() {
            return Err(invalid("a branch carries more nodes than it needs"));
        }
        Ok(Shown {
            top,
            offset: walk.before,
        })
    }

    fn item(&self, index: u64) -> &Leaf<'a> {
        &self.opened[(index - self.start) as usize]
    }

    /// The node over the `width` items that start at `offset`, and the first
    /// name under it. No more than 41 calls are ever nested, because the list
    /// holds at most 2^40 items.
    fn node(&mut self, offset: u64, width: u64) -> Result<(Node, &'a [u8])> {
        let after = offset + width;
        if after <= self.start || self.end <= offset {
            let carried = self
                .carried
                .next()
                .ok_or_else(|| invalid("a branch carries fewer nodes than it needs"))?;
            // In a folder's tree, the node that begins the list has no name,
            // and every other carried node has one: see `Carried`.
            if self.kind == ListKind::Folder && (offset == 0) != carried.first_name.is_empty() {
                return Err(invalid(if offset == 0 {
                    "the carried node that begins a folder's list has a name"
                } else {
                    "a carried node of a folder's tree has no name"
                }));
            }
            if after <= self.start {
                self.before = self
                    .before
                    .checked_add(carried.node.size)
                    .ok_or(Error::SizeOverflow { field: "list size" })?;
            }
            return Ok((carried.node, carried.first_name.as_slice()));
        }
        if width == 1 {
            let leaf = self.item(offset);
            return Ok((leaf.node, leaf.name));
        }
        let middle = offset + split(width);
        let (left, first_name) = self.node(offset, middle - offset)?;
        let (right, fork_name) = self.node(middle, after - middle)?;
        if self.kind == ListKind::Folder {
            self.check_names(offset, middle, after, fork_name)?;
        }
        let node = fork(
            self.alg,
            self.kind,
            left,
            middle - offset,
            right,
            after - middle,
            fork_name,
        )?;
        Ok((node, first_name))
    }

    /// At a fork of a folder's tree: every opened entry on its left sorts
    /// before the fork's name, and every opened entry on its right sorts after
    /// it, except the right half's own first entry, which has that name. A
    /// name that is looked up takes the same turn as the entry it is shown.
    fn check_names(&self, offset: u64, middle: u64, after: u64, fork_name: &[u8]) -> Result<()> {
        let left_end = self.end.min(middle);
        if self.start.max(offset) < left_end && self.item(left_end - 1).name >= fork_name {
            return Err(invalid(
                "an entry is left of a fork whose name it does not sort before",
            ));
        }
        let right_start = self.start.max(middle);
        if right_start > middle
            && right_start < self.end.min(after)
            && self.item(right_start).name <= fork_name
        {
            return Err(invalid(
                "an entry is right of a fork whose name it does not sort after",
            ));
        }
        if let Some(name) = self.lookup {
            let name_goes_left = name < fork_name;
            let entry_is_left = self.start < middle;
            if name_goes_left != entry_is_left {
                return Err(invalid("the opened entry is not where the name would be"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALGS: [HashAlg; 2] = [HashAlg::Sha256, HashAlg::Sha3_512];

    /// A list for tests: each item's leaf, and its name.
    type Owned = Vec<(Node, Vec<u8>)>;

    fn leaf_node(alg: HashAlg, seed: usize) -> Node {
        Node {
            hash: Hash::of(alg, &(seed as u64).to_be_bytes()),
            size: (seed as u64 % 7) + 1,
        }
    }

    fn file_list(alg: HashAlg, count: usize) -> Owned {
        (0..count)
            .map(|index| (leaf_node(alg, index), Vec::new()))
            .collect()
    }

    fn folder_list(alg: HashAlg, names: &[&str]) -> Owned {
        names
            .iter()
            .enumerate()
            .map(|(index, name)| (leaf_node(alg, index), name.as_bytes().to_vec()))
            .collect()
    }

    fn sorted_folder(alg: HashAlg, count: usize) -> Owned {
        (0..count)
            .map(|index| {
                (
                    leaf_node(alg, index),
                    format!("name-{index:04}").into_bytes(),
                )
            })
            .collect()
    }

    fn leaves(owned: &Owned) -> Vec<Leaf<'_>> {
        owned
            .iter()
            .map(|(node, name)| Leaf { node: *node, name })
            .collect()
    }

    /// The rule as it is written, with no stack and no kept levels.
    fn by_the_rule(
        alg: HashAlg,
        kind: ListKind,
        leaves: &[Leaf<'_>],
        offset: usize,
        width: usize,
    ) -> Node {
        if width == 1 {
            return leaves[offset].node;
        }
        let mut left_width = 1;
        while left_width * 2 < width {
            left_width *= 2;
        }
        let left = by_the_rule(alg, kind, leaves, offset, left_width);
        let right = by_the_rule(alg, kind, leaves, offset + left_width, width - left_width);
        fork(
            alg,
            kind,
            left,
            left_width as u64,
            right,
            (width - left_width) as u64,
            leaves[offset + left_width].name,
        )
        .unwrap()
    }

    /// A small generator of numbers that repeats from run to run.
    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self, below: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % below as u64) as usize
        }
    }

    #[test]
    fn a_list_is_halved_at_the_largest_power_of_two_below_its_length() {
        for (width, left) in [(2, 1), (3, 2), (4, 2), (5, 4), (6, 4), (8, 4), (9, 8)] {
            assert_eq!(split(width), left, "a list of {width}");
        }
        assert_eq!(split(MAX_LIST_ITEMS), MAX_LIST_ITEMS / 2);
        assert_eq!(split(MAX_LIST_ITEMS + 1), MAX_LIST_ITEMS);
    }

    #[test]
    fn a_fork_hashes_exactly_the_bytes_the_format_names() {
        for alg in ALGS {
            let left = leaf_node(alg, 1);
            let right = leaf_node(alg, 2);
            let mut bytes = vec![0x01];
            bytes.extend_from_slice(left.hash.as_bytes());
            bytes.extend_from_slice(&left.size.to_be_bytes());
            bytes.extend_from_slice(&4_u64.to_be_bytes());
            bytes.extend_from_slice(right.hash.as_bytes());
            bytes.extend_from_slice(&right.size.to_be_bytes());
            bytes.extend_from_slice(&3_u64.to_be_bytes());
            assert_eq!(bytes.len(), 33 + 2 * alg.digest_len());
            let file = fork(alg, ListKind::File, left, 4, right, 3, b"ignored").unwrap();
            assert_eq!(file.hash, Hash::of(alg, &bytes));
            assert_eq!(file.size, left.size + right.size);
            // The same two halves over another number of items are another fork.
            let other = fork(alg, ListKind::File, left, 4, right, 2, b"ignored").unwrap();
            assert_ne!(other.hash, file.hash);

            bytes[0] = 0x03;
            bytes.extend_from_slice(b"right-half");
            let folder = fork(alg, ListKind::Folder, left, 4, right, 3, b"right-half").unwrap();
            assert_eq!(folder.hash, Hash::of(alg, &bytes));
            assert_ne!(folder.hash, file.hash);
        }
    }

    #[test]
    fn mixed_hash_algorithms_in_a_list_are_refused() {
        let sha2_leaf = Leaf {
            node: leaf_node(HashAlg::Sha256, 1),
            name: b"a",
        };
        let sha3_leaf = Leaf {
            node: leaf_node(HashAlg::Sha3_512, 2),
            name: b"b",
        };
        assert!(top_of(HashAlg::Sha256, ListKind::File, &[sha2_leaf, sha3_leaf]).is_err());
        assert!(top_of(HashAlg::Sha3_512, ListKind::File, &[sha2_leaf, sha3_leaf]).is_err());
        assert!(
            ListTree::build(HashAlg::Sha256, ListKind::Folder, &[sha2_leaf, sha3_leaf]).is_err()
        );
        let carried = vec![Carried {
            node: sha3_leaf.node,
            first_name: Vec::new(),
        }];
        assert!(check_branch(
            HashAlg::Sha256,
            ListKind::File,
            2,
            0,
            &[sha2_leaf],
            &carried
        )
        .is_err());
    }

    #[test]
    fn the_top_of_a_list_follows_the_rule_at_every_length() {
        for alg in ALGS {
            assert_eq!(top_of(alg, ListKind::File, &[]).unwrap(), empty_list(alg));
            assert_eq!(top_of(alg, ListKind::Folder, &[]).unwrap(), empty_list(alg));
            for count in 1..=70 {
                for (kind, owned) in [
                    (ListKind::File, file_list(alg, count)),
                    (ListKind::Folder, sorted_folder(alg, count)),
                ] {
                    let leaves = leaves(&owned);
                    let expected = by_the_rule(alg, kind, &leaves, 0, count);
                    assert_eq!(
                        top_of(alg, kind, &leaves).unwrap(),
                        expected,
                        "{alg} {kind:?} of {count}"
                    );
                    let tree = ListTree::build(alg, kind, &leaves).unwrap();
                    assert_eq!(
                        tree.top().unwrap(),
                        expected,
                        "kept {alg} {kind:?} of {count}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_list_of_one_is_its_leaf_and_a_longer_list_is_never_one_of_its_leaves() {
        for alg in ALGS {
            let owned = file_list(alg, 3);
            let leaves = leaves(&owned);
            assert_eq!(
                top_of(alg, ListKind::File, &leaves[..1]).unwrap(),
                leaves[0].node
            );
            let top = top_of(alg, ListKind::File, &leaves).unwrap();
            assert!(leaves.iter().all(|leaf| leaf.node.hash != top.hash));
            assert_eq!(
                top.size,
                leaves.iter().map(|leaf| leaf.node.size).sum::<u64>()
            );
        }
    }

    #[test]
    fn the_same_items_in_another_order_or_number_give_another_top() {
        for alg in ALGS {
            let owned = file_list(alg, 6);
            let mut leaves = leaves(&owned);
            let top = top_of(alg, ListKind::File, &leaves).unwrap();
            // A last item that is listed twice is a longer list, not the same one.
            let mut repeated = leaves.clone();
            repeated.push(leaves[5]);
            assert_ne!(
                top_of(alg, ListKind::File, &repeated).unwrap().hash,
                top.hash
            );
            assert_ne!(
                top_of(alg, ListKind::File, &leaves[..5]).unwrap().hash,
                top.hash
            );
            leaves.swap(1, 2);
            assert_ne!(top_of(alg, ListKind::File, &leaves).unwrap().hash, top.hash);
        }
    }

    #[test]
    fn a_folder_list_out_of_order_or_with_a_name_twice_has_no_hash() {
        for alg in ALGS {
            for names in [&["b", "a"][..], &["a", "a"], &["a", "c", "b"]] {
                let owned = folder_list(alg, names);
                let leaves = leaves(&owned);
                assert!(top_of(alg, ListKind::Folder, &leaves).is_err(), "{names:?}");
                assert!(
                    ListTree::build(alg, ListKind::Folder, &leaves).is_err(),
                    "{names:?}"
                );
            }
        }
    }

    #[test]
    fn every_branch_of_every_list_opens_and_rebuilds_to_the_top() {
        for alg in ALGS {
            for count in 1..=33_usize {
                for (kind, owned) in [
                    (ListKind::File, file_list(alg, count)),
                    (ListKind::Folder, sorted_folder(alg, count)),
                ] {
                    let leaves = leaves(&owned);
                    let tree = ListTree::build(alg, kind, &leaves).unwrap();
                    let top = tree.top().unwrap();
                    for start in 0..count {
                        for end in start + 1..=count {
                            let carried = tree.open(start as u64, end as u64).unwrap();
                            let shown = check_branch(
                                alg,
                                kind,
                                count as u64,
                                start as u64,
                                &leaves[start..end],
                                &carried,
                            )
                            .unwrap_or_else(|error| {
                                panic!("{alg} {kind:?} of {count}, {start}..{end}: {error}")
                            });
                            assert_eq!(shown.top, top, "{alg} {kind:?} of {count}, {start}..{end}");
                            let before: u64 =
                                leaves[..start].iter().map(|leaf| leaf.node.size).sum();
                            assert_eq!(
                                shown.offset, before,
                                "{alg} {kind:?} of {count}, {start}..{end}"
                            );
                            // A branch carries a node for each stretch of the list it leaves
                            // out, and never more than two for a level.
                            assert!(carried.len() <= 2 * 6, "{} nodes", carried.len());
                            if start == 0 && end == count {
                                assert!(carried.is_empty());
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_branch_that_is_changed_does_not_rebuild_to_the_top() {
        for alg in ALGS {
            let owned = file_list(alg, 11);
            let leaves = leaves(&owned);
            let tree = ListTree::build(alg, ListKind::File, &leaves).unwrap();
            let top = tree.top().unwrap();
            let carried = tree.open(4, 6).unwrap();
            let rebuilt = |start: u64, opened: &[Leaf<'_>], carried: &[Carried]| {
                check_branch(alg, ListKind::File, 11, start, opened, carried).map(|shown| shown.top)
            };
            assert_eq!(rebuilt(4, &leaves[4..6], &carried).unwrap(), top);

            // Another item in an opened place, and the same items one place on.
            assert_ne!(
                rebuilt(4, &[leaves[4], leaves[7]], &carried).ok(),
                Some(top)
            );
            assert_ne!(rebuilt(5, &leaves[4..6], &carried).ok(), Some(top));
            // The same item with another size.
            let mut resized = leaves[4];
            resized.node.size += 1;
            assert_ne!(rebuilt(4, &[resized, leaves[5]], &carried).ok(), Some(top));
            // A carried node with another size, two carried nodes changed about,
            // one too few and one too many.
            let mut wrong_size = carried.clone();
            wrong_size[0].node.size += 1;
            assert_ne!(rebuilt(4, &leaves[4..6], &wrong_size).ok(), Some(top));
            let mut swapped = carried.clone();
            swapped.swap(0, 1);
            assert_ne!(rebuilt(4, &leaves[4..6], &swapped).ok(), Some(top));
            assert!(rebuilt(4, &leaves[4..6], &carried[1..]).is_err());
            let mut extra = carried.clone();
            extra.push(carried[0].clone());
            assert!(rebuilt(4, &leaves[4..6], &extra).is_err());
            // A list that is said to be longer or shorter.
            for count in [10, 12] {
                let result = check_branch(alg, ListKind::File, count, 4, &leaves[4..6], &carried);
                assert_ne!(
                    result.map(|shown| shown.top).ok(),
                    Some(top),
                    "as {count} items"
                );
            }
            // Items outside the list, and none at all.
            assert!(rebuilt(10, &leaves[4..6], &carried).is_err());
            assert!(rebuilt(4, &[], &carried).is_err());
            assert!(rebuilt(u64::MAX, &leaves[4..6], &carried).is_err());
        }
    }

    #[test]
    fn no_place_exists_beyond_the_count() {
        for alg in ALGS {
            // Trees that fill a level by repeating their last item let that item be
            // shown again at the place after it. Here the place is not there.
            for count in [1_usize, 3, 5, 7] {
                let owned = file_list(alg, count);
                let leaves = leaves(&owned);
                let tree = ListTree::build(alg, ListKind::File, &leaves).unwrap();
                let carried = tree.open(count as u64 - 1, count as u64).unwrap();
                let last = &leaves[count - 1..];
                assert!(check_branch(
                    alg,
                    ListKind::File,
                    count as u64,
                    count as u64,
                    last,
                    &carried
                )
                .is_err());
                assert!(tree.open(count as u64, count as u64 + 1).is_err());
            }
        }
    }

    #[test]
    fn sizes_that_do_not_fit_are_an_error() {
        for alg in ALGS {
            let mut owned = file_list(alg, 2);
            owned[0].0.size = u64::MAX;
            let leaves = leaves(&owned);
            assert!(top_of(alg, ListKind::File, &leaves).is_err());
            assert!(ListTree::build(alg, ListKind::File, &leaves).is_err());
        }
    }

    #[test]
    fn a_name_in_a_sorted_folder_is_found_at_its_one_place_or_shown_missing() {
        for alg in ALGS {
            for count in 1..=20_usize {
                let owned = sorted_folder(alg, count);
                let leaves = leaves(&owned);
                let tree = ListTree::build(alg, ListKind::Folder, &leaves).unwrap();
                let top = tree.top().unwrap();
                let verdict = |name: &[u8], index: usize| {
                    let carried = tree.open(index as u64, index as u64 + 1).unwrap();
                    check_lookup(
                        alg,
                        count as u64,
                        index as u64,
                        leaves[index],
                        name,
                        &carried,
                    )
                    .ok()
                    .filter(|(shown, _)| shown.top == top)
                    .map(|(_, present)| present)
                };
                for (place, leaf) in leaves.iter().enumerate() {
                    // The name itself: there, at its own place and nowhere else.
                    for index in 0..count {
                        let expected = (index == place).then_some(true);
                        assert_eq!(
                            verdict(leaf.name, index),
                            expected,
                            "{alg} {count}: {place} at {index}"
                        );
                    }
                    // A name just after it: missing, shown by the entry before
                    // it, and by no other entry.
                    let mut later = leaf.name.to_vec();
                    later.push(b'!');
                    for index in 0..count {
                        let expected = (index == place).then_some(false);
                        assert_eq!(
                            verdict(&later, index),
                            expected,
                            "{alg} {count}: after {place} at {index}"
                        );
                    }
                }
                // A name before every entry: missing, shown by the first entry.
                for index in 0..count {
                    let expected = (index == 0).then_some(false);
                    assert_eq!(
                        verdict(b"a", index),
                        expected,
                        "{alg} {count}: before all at {index}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_folder_built_out_of_order_cannot_show_one_name_at_two_places() {
        for alg in ALGS {
            // An author is free to hash any list. Whatever it hashed, a name has
            // one place, and an entry anywhere else cannot be shown at all.
            let mut numbers = Numbers(0x5c10_71c5_eed5_eed5);
            let alphabet = ["a", "b", "c", "d", "e", "f"];
            for _ in 0..200 {
                let count = 2 + numbers.next(16);
                let names: Vec<&str> = (0..count)
                    .map(|_| alphabet[numbers.next(alphabet.len())])
                    .collect();
                let owned = folder_list(alg, &names);
                let leaves = leaves(&owned);
                let tree = ListTree::build_unchecked(alg, ListKind::Folder, &leaves).unwrap();
                let top = tree.top().unwrap();
                for name in alphabet {
                    let mut answers = Vec::new();
                    for (index, entry) in leaves.iter().copied().enumerate() {
                        let carried = tree.open(index as u64, index as u64 + 1).unwrap();
                        if let Ok((shown, present)) = check_lookup(
                            alg,
                            count as u64,
                            index as u64,
                            entry,
                            name.as_bytes(),
                            &carried,
                        ) {
                            if shown.top == top {
                                answers.push((index, present));
                            }
                        }
                        // An entry with this name that is shown as a plain branch
                        // passes only at the place a search would reach.
                        if entry.name == name.as_bytes() {
                            let plain = check_branch(
                                alg,
                                ListKind::Folder,
                                count as u64,
                                index as u64,
                                &[entry],
                                &carried,
                            );
                            let found_here = answers.last() == Some(&(index, true));
                            assert_eq!(
                                plain.is_ok_and(|shown| shown.top == top),
                                found_here,
                                "{alg} {names:?}: {name} at {index}"
                            );
                        }
                    }
                    assert!(
                        answers.len() <= 1,
                        "{alg} {names:?}: {name} answered at {answers:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn branches_of_a_folder_built_out_of_order_open_only_where_a_search_agrees() {
        for alg in ALGS {
            // "c" sits left of a fork named "b": it cannot be shown, alone or in a
            // branch, and a search for it is sent to "b", which says it is missing.
            let owned = folder_list(alg, &["a", "c", "b", "d"]);
            let leaves = leaves(&owned);
            let tree = ListTree::build_unchecked(alg, ListKind::Folder, &leaves).unwrap();
            let top = tree.top().unwrap();
            let opens = |start: usize, end: usize| {
                let carried = tree.open(start as u64, end as u64).unwrap();
                check_branch(
                    alg,
                    ListKind::Folder,
                    4,
                    start as u64,
                    &leaves[start..end],
                    &carried,
                )
                .is_ok_and(|shown| shown.top == top)
            };
            assert!(opens(0, 1), "a");
            assert!(!opens(1, 2), "c, alone");
            assert!(!opens(0, 2), "a and c");
            assert!(!opens(1, 3), "c and b");
            assert!(opens(2, 3), "b");
            assert!(opens(2, 4), "b and d");
            assert!(!opens(0, 4), "the whole list");

            let carried = tree.open(2, 3).unwrap();
            let (shown, present) = check_lookup(alg, 4, 2, leaves[2], b"c", &carried).unwrap();
            assert_eq!((shown.top, present), (top, false));
        }
    }

    #[test]
    fn a_carried_name_is_held_to_the_fork_it_enters() {
        for alg in ALGS {
            // The first name under a carried right half is part of the fork above
            // it. Another name there gives another top.
            let owned = sorted_folder(alg, 8);
            let leaves = leaves(&owned);
            let tree = ListTree::build(alg, ListKind::Folder, &leaves).unwrap();
            let top = tree.top().unwrap();
            let mut carried = tree.open(1, 2).unwrap();
            let honest =
                check_branch(alg, ListKind::Folder, 8, 1, &leaves[1..2], &carried).unwrap();
            assert_eq!(honest.top, top);
            let last = carried.len() - 1;
            carried[last].first_name = b"name-9999".to_vec();
            let forged = check_branch(alg, ListKind::Folder, 8, 1, &leaves[1..2], &carried);
            assert_ne!(forged.map(|shown| shown.top).ok(), Some(top));
        }
    }

    #[test]
    fn a_files_tree_carries_no_names() {
        for alg in ALGS {
            let owned = file_list(alg, 4);
            let leaves = leaves(&owned);
            let tree = ListTree::build(alg, ListKind::File, &leaves).unwrap();
            let mut carried = tree.open(0, 1).unwrap();
            carried[0].first_name = b"x".to_vec();
            assert!(check_branch(alg, ListKind::File, 4, 0, &leaves[..1], &carried).is_err());
        }
    }

    #[test]
    fn the_carried_node_that_begins_a_folders_list_has_no_name() {
        for alg in ALGS {
            // A fork hashes the first name of its right half. The node that begins
            // the list is in no right half, so nothing would cover a name for it:
            // it has none, and one that comes with a name is refused. Every other
            // carried node has the name its fork hashes, and no other.
            for count in 2..=20_usize {
                let owned = sorted_folder(alg, count);
                let leaves = leaves(&owned);
                let tree = ListTree::build(alg, ListKind::Folder, &leaves).unwrap();
                let top = tree.top().unwrap();
                for start in 0..count {
                    for end in start + 1..=count {
                        let carried = tree.open(start as u64, end as u64).unwrap();
                        let rebuilds = |carried: &[Carried]| {
                            check_branch(
                                alg,
                                ListKind::Folder,
                                count as u64,
                                start as u64,
                                &leaves[start..end],
                                carried,
                            )
                            .is_ok_and(|shown| shown.top == top)
                        };
                        assert!(rebuilds(&carried), "{alg} {count}: {start}..{end}");
                        for (index, node) in carried.iter().enumerate() {
                            let what =
                                format!("{alg} {count}: {start}..{end}, carried node {index}");
                            let begins_the_list = index == 0 && start > 0;
                            assert_eq!(node.first_name.is_empty(), begins_the_list, "{what}");
                            let mut renamed = carried.clone();
                            renamed[index].first_name = b"name-9999".to_vec();
                            assert!(!rebuilds(&renamed), "{what}, under another name");
                            let mut nameless = carried.clone();
                            nameless[index].first_name.clear();
                            assert_eq!(rebuilds(&nameless), begins_the_list, "{what}, nameless");
                        }
                    }
                }
            }
        }
    }
}
