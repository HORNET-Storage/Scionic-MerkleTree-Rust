//! Maps that hold the hashes of one tree, each in as many bytes as its digest
//! takes.
//!
//! Every hash in a tree is of the tree's one algorithm, so a map says once
//! which one that is. [`Hash`] itself has room for the longest digest and says
//! its algorithm: kept a million times, that is 65 bytes for each digest of 32.
//!
//! A hash of another algorithm is in no such map, and cannot be put into one.

use crate::hash::{Hash, HashAlg};
use crate::{Error, Result};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};

/// Where a chunk is listed first: its file, by the order it was named in, and
/// the chunk's number there.
pub(crate) type At = (u64, u64);

const OTHER_ALGORITHM: Error = Error::Invariant {
    detail: "a hash of another algorithm than the tree's",
};

/// The digest of `hash`, if its algorithm matches `expected` and its width is `N`.
fn digest<const N: usize>(hash: &Hash, expected: HashAlg) -> Option<&[u8; N]> {
    if hash.alg() != expected {
        return None;
    }
    hash.as_bytes().try_into().ok()
}

/// A map by hash.
pub(crate) enum DigestMap<V> {
    Short(HashMap<[u8; 32], V>),
    Long(HashMap<[u8; 64], V>),
}

impl<V> DigestMap<V> {
    pub(crate) fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Short(HashMap::new()),
            HashAlg::Sha3_512 => Self::Long(HashMap::new()),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Short(map) => map.len(),
            Self::Long(map) => map.len(),
        }
    }

    pub(crate) fn reserve(&mut self, more: usize) {
        match self {
            Self::Short(map) => map.reserve(more),
            Self::Long(map) => map.reserve(more),
        }
    }

    pub(crate) fn get(&self, hash: &Hash) -> Option<&V> {
        match self {
            Self::Short(map) => map.get(digest(hash, HashAlg::Sha256)?),
            Self::Long(map) => map.get(digest(hash, HashAlg::Sha3_512)?),
        }
    }

    pub(crate) fn get_mut(&mut self, hash: &Hash) -> Option<&mut V> {
        match self {
            Self::Short(map) => map.get_mut(digest(hash, HashAlg::Sha256)?),
            Self::Long(map) => map.get_mut(digest(hash, HashAlg::Sha3_512)?),
        }
    }

    pub(crate) fn insert(&mut self, hash: &Hash, value: V) -> Result<()> {
        match self {
            Self::Short(map) => map.insert(
                *digest(hash, HashAlg::Sha256).ok_or(OTHER_ALGORITHM)?,
                value,
            ),
            Self::Long(map) => map.insert(
                *digest(hash, HashAlg::Sha3_512).ok_or(OTHER_ALGORITHM)?,
                value,
            ),
        };
        Ok(())
    }

    /// What is kept under `hash`. If nothing is, what `make` gives is kept
    /// there from now on, and None is the answer.
    pub(crate) fn find_or_insert(
        &mut self,
        hash: &Hash,
        make: impl FnOnce() -> Result<V>,
    ) -> Result<Option<&V>> {
        match self {
            Self::Short(map) => find_or_insert(map, HashAlg::Sha256, hash, make),
            Self::Long(map) => find_or_insert(map, HashAlg::Sha3_512, hash, make),
        }
    }
}

fn find_or_insert<'m, const N: usize, V>(
    map: &'m mut HashMap<[u8; N], V>,
    expected: HashAlg,
    hash: &Hash,
    make: impl FnOnce() -> Result<V>,
) -> Result<Option<&'m V>> {
    match map.entry(*digest(hash, expected).ok_or(OTHER_ALGORITHM)?) {
        Entry::Occupied(there) => Ok(Some(there.into_mut())),
        Entry::Vacant(free) => {
            free.insert(make()?);
            Ok(None)
        }
    }
}

/// The hashes of the chunks that are wanted, by where they were first listed.
pub(crate) enum Wanted {
    Short(BTreeMap<At, [u8; 32]>),
    Long(BTreeMap<At, [u8; 64]>),
}

impl Wanted {
    pub(crate) fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Short(BTreeMap::new()),
            HashAlg::Sha3_512 => Self::Long(BTreeMap::new()),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Short(map) => map.len(),
            Self::Long(map) => map.len(),
        }
    }

    pub(crate) fn insert(&mut self, at: At, hash: &Hash) -> Result<()> {
        match self {
            Self::Short(map) => {
                map.insert(at, *digest(hash, HashAlg::Sha256).ok_or(OTHER_ALGORITHM)?);
            }
            Self::Long(map) => {
                map.insert(at, *digest(hash, HashAlg::Sha3_512).ok_or(OTHER_ALGORITHM)?);
            }
        }
        Ok(())
    }

    pub(crate) fn remove(&mut self, at: &At) {
        match self {
            Self::Short(map) => {
                map.remove(at);
            }
            Self::Long(map) => {
                map.remove(at);
            }
        }
    }

    pub(crate) fn get(&self, at: &At) -> Option<Hash> {
        match self {
            Self::Short(map) => map.get(at).copied().map(Hash::from_sha256),
            Self::Long(map) => map.get(at).copied().map(Hash::from_sha3_512),
        }
    }

    pub(crate) fn first(&self) -> Option<Hash> {
        match self {
            Self::Short(map) => map.values().next().copied().map(Hash::from_sha256),
            Self::Long(map) => map.values().next().copied().map(Hash::from_sha3_512),
        }
    }

    /// Where they were first listed, in order.
    pub(crate) fn places(&self) -> Box<dyn Iterator<Item = At> + '_> {
        match self {
            Self::Short(map) => Box::new(map.keys().copied()),
            Self::Long(map) => Box::new(map.keys().copied()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_map_holds_hashes_of_its_own_algorithm_only() {
        for (alg, other) in [
            (HashAlg::Sha256, HashAlg::Sha3_512),
            (HashAlg::Sha3_512, HashAlg::Sha256),
        ] {
            let hash = Hash::of(alg, b"a chunk");
            let foreign = Hash::of(other, b"a chunk");
            let mut map = DigestMap::new(alg);
            map.insert(&hash, 7).unwrap();
            assert!(map.insert(&foreign, 8).is_err());
            assert_eq!(map.get(&hash), Some(&7));
            assert_eq!(map.get(&foreign), None);
            assert_eq!(map.len(), 1);

            let mut wanted = Wanted::new(alg);
            wanted.insert((3, 1), &hash).unwrap();
            assert!(wanted.insert((3, 0), &foreign).is_err());
            assert_eq!(wanted.get(&(3, 1)), Some(hash));
            assert_eq!(wanted.first(), Some(hash));
            assert_eq!(wanted.places().collect::<Vec<_>>(), [(3, 1)]);
            wanted.remove(&(3, 1));
            assert_eq!(wanted.len(), 0);
        }
    }
}
