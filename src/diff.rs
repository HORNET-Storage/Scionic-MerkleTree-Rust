//! What changed between two trees.
//!
//! Two trees are compared folder by folder. Where both have the same hash
//! under a name, everything below it is the same, and nothing below it is
//! read.

use crate::format::{Entry, Kind, Target, MAX_FOLDER_DEPTH};
use crate::hash::Root;
use crate::read::{folder_of, record_of};
use crate::store::Store;
use crate::{Error, Result};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;

/// One difference between an old tree and a new one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Change {
    /// The new tree has this entry, and the old one has nothing there. A
    /// folder that was added is one change: what is in it is not listed.
    Added { path: String, entry: Entry },
    /// The old tree has this entry, and the new one has nothing there.
    Removed { path: String, entry: Entry },
    /// Both trees have an entry here, and it differs: a file's bytes, or an
    /// entry's extra data. A folder is listed here only for its extra data.
    /// What differs inside it is listed by its own path.
    Changed {
        path: String,
        old: Entry,
        new: Entry,
    },
}

impl Change {
    /// Where in the tree the change is: names with `/` between them.
    pub fn path(&self) -> &str {
        match self {
            Self::Added { path, .. } | Self::Removed { path, .. } | Self::Changed { path, .. } => {
                path
            }
        }
    }
}

/// The most changes that [`diff`] lists.
pub const DEFAULT_MAX_CHANGES: usize = 1_000_000;

/// Maximum approximate encoded bytes retained across returned changes (64 MiB)
/// so a DAG repeating large-extra entries cannot exhaust memory within the
/// change-count limit.
const MAX_DIFF_BYTES: u64 = 64 << 20;

/// Maximum approximate bytes retained in the memoized folder-pair diff cache.
const MAX_PAIR_CACHE_BYTES: u64 = 64 << 20;

fn too_many(most: usize, found: usize) -> Error {
    Error::LimitExceeded {
        what: "the changes between two trees",
        limit: most as u64,
        requested: found as u64,
    }
}

fn too_many_bytes(bytes: u64) -> Error {
    Error::LimitExceeded {
        what: "the bytes of changes between two trees",
        limit: MAX_DIFF_BYTES,
        requested: bytes,
    }
}

/// Immediate local differences of one `(old_folder, new_folder)` pair, cached
/// so a repeated pair in a shared DAG is loaded, hashed, and merged at most
/// once.
enum LocalChange {
    Added(Entry),
    Removed(Entry),
    Changed(Entry, Entry),
}

impl LocalChange {
    fn entry_bytes(&self) -> u64 {
        match self {
            Self::Added(e) | Self::Removed(e) => e.encoded_len() as u64,
            Self::Changed(o, n) => (o.encoded_len() + n.encoded_len()) as u64,
        }
    }

    fn name(&self) -> &str {
        match self {
            Self::Added(e) | Self::Removed(e) | Self::Changed(e, _) => e.name(),
        }
    }
}

struct PairDiff {
    local: Vec<LocalChange>,
    subfolders: Vec<(String, Target, Target)>,
    approx_bytes: u64,
}

fn diff_folder_pair(
    store: &dyn Store,
    old_folder: &Target,
    new_folder: &Target,
) -> Result<PairDiff> {
    let old_list = folder_of(store, old_folder)?;
    let new_list = folder_of(store, new_folder)?;
    let (olds, news) = (old_list.entries(), new_list.entries());
    let (mut left, mut right) = (0, 0);
    let mut local = Vec::new();
    let mut subfolders = Vec::new();
    let mut approx_bytes = 0_u64;
    loop {
        let order = match (olds.get(left), news.get(right)) {
            (Some(old), Some(new)) => old.name().as_bytes().cmp(new.name().as_bytes()),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        match order {
            Ordering::Less => {
                let entry = olds[left].clone();
                approx_bytes = approx_bytes.saturating_add(entry.encoded_len() as u64);
                local.push(LocalChange::Removed(entry));
                left += 1;
            }
            Ordering::Greater => {
                let entry = news[right].clone();
                approx_bytes = approx_bytes.saturating_add(entry.encoded_len() as u64);
                local.push(LocalChange::Added(entry));
                right += 1;
            }
            Ordering::Equal => {
                let (old, new) = (&olds[left], &news[right]);
                if old.kind() != new.kind() {
                    approx_bytes =
                        approx_bytes.saturating_add((old.encoded_len() + new.encoded_len()) as u64);
                    local.push(LocalChange::Removed(old.clone()));
                    local.push(LocalChange::Added(new.clone()));
                } else if old.kind() == Kind::File {
                    if old != new {
                        approx_bytes = approx_bytes
                            .saturating_add((old.encoded_len() + new.encoded_len()) as u64);
                        local.push(LocalChange::Changed(old.clone(), new.clone()));
                    }
                } else {
                    if old.target() != new.target() {
                        approx_bytes = approx_bytes.saturating_add(old.name().len() as u64 + 160);
                        subfolders.push((old.name().to_owned(), old.target(), new.target()));
                    }
                    if old.extra() != new.extra() {
                        approx_bytes = approx_bytes
                            .saturating_add((old.encoded_len() + new.encoded_len()) as u64);
                        local.push(LocalChange::Changed(old.clone(), new.clone()));
                    }
                }
                left += 1;
                right += 1;
            }
        }
    }
    Ok(PairDiff {
        local,
        subfolders,
        approx_bytes,
    })
}

/// The differences between two trees that a store holds, sorted by path.
/// Both trees must have a folder on top, or be the same tree.
///
/// A change is listed at every place it has. A tree keeps a folder once,
/// however many places the folder has in it, so two small trees can differ
/// at more places than any list holds. More than [`DEFAULT_MAX_CHANGES`]
/// changes (or more than 64 MiB of change data) are an error, found as soon
/// as the limit is crossed.
pub fn diff(store: &dyn Store, old: &Root, new: &Root) -> Result<Vec<Change>> {
    diff_within(store, old, new, DEFAULT_MAX_CHANGES)
}

/// The differences between two trees, as [`diff`] gives them, where more
/// than `most` changes (or more than 64 MiB of change data) are an error.
pub fn diff_within(store: &dyn Store, old: &Root, new: &Root, most: usize) -> Result<Vec<Change>> {
    let changes = find_changes(store, old, new, most)?;
    if changes.len() > most {
        return Err(too_many(most, changes.len()));
    }
    Ok(changes)
}

/// The differences, sorted by path. Stops as soon as more than `most`
/// changes or more than [`MAX_DIFF_BYTES`] of change data are accumulated,
/// and memoizes unique `(old_folder, new_folder)` pairs so repeated subtrees
/// are decoded once.
fn find_changes(store: &dyn Store, old: &Root, new: &Root, most: usize) -> Result<Vec<Change>> {
    if old.alg() != new.alg() {
        return Err(Error::InvalidData {
            detail: "trees built with different hash algorithms cannot be compared".to_owned(),
        });
    }
    let old_top = record_of(store, old)?.top();
    let new_top = record_of(store, new)?.top();
    if old_top == new_top {
        return Ok(Vec::new());
    }
    if old_top.kind != Kind::Folder || new_top.kind != Kind::Folder {
        return Err(Error::InvalidData {
            detail: "a tree with a file on top has no entries to compare".to_owned(),
        });
    }
    let mut changes = Vec::new();
    let mut change_bytes = 0_u64;
    let mut pair_cache: HashMap<(Target, Target), Rc<PairDiff>> = HashMap::new();
    let mut pair_cache_bytes = 0_u64;
    // The pairs on the way down to the one that is compared, each with how
    // many of its subfolders were entered and how long the path to it is. Only
    // one path is held, however many subfolders are still to come.
    let mut way: Vec<(Rc<PairDiff>, usize, usize)> = Vec::new();
    let mut path = String::new();
    let mut next = Some((old_top, new_top));
    loop {
        if let Some((old_folder, new_folder)) = next.take() {
            if changes.len() > most {
                return Err(too_many(most, changes.len()));
            }
            if way.len() >= MAX_FOLDER_DEPTH {
                return Err(Error::TooDeep {
                    limit: MAX_FOLDER_DEPTH,
                });
            }
            let key = (old_folder, new_folder);
            let pair = if let Some(cached) = pair_cache.get(&key) {
                Rc::clone(cached)
            } else {
                let computed = Rc::new(diff_folder_pair(store, &old_folder, &new_folder)?);
                let bytes = computed.approx_bytes.max(128);
                if bytes <= MAX_PAIR_CACHE_BYTES {
                    if pair_cache_bytes + bytes > MAX_PAIR_CACHE_BYTES {
                        // Full: what was kept makes room, so that a pair that
                        // comes again from here on is read once more, not each
                        // time.
                        pair_cache.clear();
                        pair_cache_bytes = 0;
                    }
                    pair_cache_bytes += bytes;
                    pair_cache.insert(key, Rc::clone(&computed));
                }
                computed
            };
            for item in &pair.local {
                // Exactly as long as it is: `format!` would leave it with
                // up to twice the room, for each change that is given back.
                let mut full = String::with_capacity(path.len() + item.name().len());
                full.push_str(&path);
                full.push_str(item.name());
                let path = full;
                change_bytes = change_bytes
                    .saturating_add(path.len() as u64)
                    .saturating_add(item.entry_bytes());
                if change_bytes > MAX_DIFF_BYTES {
                    return Err(too_many_bytes(change_bytes));
                }
                match item {
                    LocalChange::Added(entry) => changes.push(Change::Added {
                        path,
                        entry: entry.clone(),
                    }),
                    LocalChange::Removed(entry) => changes.push(Change::Removed {
                        path,
                        entry: entry.clone(),
                    }),
                    LocalChange::Changed(old_entry, new_entry) => changes.push(Change::Changed {
                        path,
                        old: old_entry.clone(),
                        new: new_entry.clone(),
                    }),
                }
                if changes.len() > most {
                    return Err(too_many(most, changes.len()));
                }
            }
            way.push((pair, 0, path.len()));
        }
        let Some((pair, entered, length)) = way.last_mut() else {
            break;
        };
        path.truncate(*length);
        if let Some((name, old_child, new_child)) = pair.subfolders.get(*entered) {
            *entered += 1;
            path.push_str(name);
            path.push('/');
            next = Some((*old_child, *new_child));
        } else {
            way.pop();
        }
    }
    changes.sort_by(|left, right| left.path().cmp(right.path()));
    Ok(changes)
}
