//! Taking a tree in, and checking a tree that is held.
//!
//! There is one set of checks, and it is here. A tree that arrives from a
//! peer, a tree read from a bundle and a tree that already sits in a store
//! all go through an [`Intake`]:
//!
//! * the record must hash to the root that was asked for;
//! * a list is taken only when a list that is already checked names it, and
//!   only when it has the hash, the size and the chunk lengths it has to;
//! * a chunk is taken only when a file's list that is already checked names
//!   it, and only with the bytes and the length that list gives it;
//! * at the end nothing may be missing, folders may not sit too deep, and
//!   the record's totals must be those of the tree.
//!
//! So parents come first, and nothing is kept before it is tied to the root.
//! A frame never says which hash it belongs under. Its hash is worked out
//! from its bytes.

use crate::digests::{At, DigestMap, Wanted};
use crate::fastcdc::StreamChunker;
use crate::format::{
    ChunkRef, Chunking, FileList, FolderList, Kind, Record, Target, Totals, MAX_CHUNK_BYTES,
    MAX_FOLDER_DEPTH,
};
use crate::hash::{Hash, HashAlg, Root, MAX_DIGEST_BYTES};
use crate::store::{lent, load_record, missing, Store, Stored};
use crate::threads::{cores, on_threads};
use crate::wire::{
    read_next_onto, Next, Request, FRAME_CHUNK, FRAME_FILE_LIST, FRAME_FOLDER_LIST, FRAME_RECORD,
};
use crate::{Error, Result};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// The most chunks one request asks for.
const CHUNKS_PER_REQUEST: u32 = 64;

/// How many chunks one thread looks for in a store before another thread
/// helps. A store on disk looks at a file for each, which takes tens of
/// microseconds, and handing work to another thread takes about one.
const LOOKS_BY_EACH: usize = 64;

/// How many items of a file's list are taken in at once. What is kept about
/// them while the store is asked takes a few bytes for each, whatever the
/// length of the list.
const ITEMS_AT_ONCE: usize = 1 << 14;

fn invalid(detail: &str) -> Error {
    Error::InvalidData {
        detail: detail.to_owned(),
    }
}

/// What a frame turned out to be, once its hash was worked out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Arrived {
    Record,
    FolderList(Hash),
    FileList(Hash),
    Chunk(Hash),
}

/// What became of a frame that an intake accepted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accepted {
    pub what: Arrived,
    /// Whether it was kept now. It is not when it was held already.
    pub kept: bool,
}

/// A tree that is whole and checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Summary {
    pub record: Record,
    /// How many different folders the tree has.
    pub folders: u64,
    /// How many different files the tree has.
    pub files: u64,
}

/// Options for taking in or reading a tree from a peer or bundle.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IntakeOptions {
    pub(crate) allow_fixed: bool,
}

impl IntakeOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts trees chunked with `fixed-<n>`, which is for tests and refused
    /// by default.
    pub fn allow_fixed_chunking(mut self, on: bool) -> Self {
        self.allow_fixed = on;
        self
    }
}

/// How a held tree is checked, beyond what is always checked.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VerifyOptions {
    rechunk: bool,
    discard: bool,
    workers: usize,
    allow_fixed: bool,
}

impl VerifyOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Also chunks every file's bytes again, and refuses a file whose list is
    /// not the one the chunker gives. With this, the same bytes always have
    /// the same file hash. It costs one more pass over the bytes.
    pub fn rechunk(mut self, on: bool) -> Self {
        self.rechunk = on;
        self
    }

    /// Removes from the store what is damaged there: a chunk, a list or a
    /// record whose bytes are not what its hash says. The check then ends
    /// with one of them as missing, and a fetch of the tree brings them all
    /// again. Without this the check stops at a damaged thing and names it,
    /// and the store is left as it is.
    pub fn discard_damaged(mut self, on: bool) -> Self {
        self.discard = on;
        self
    }

    /// How many threads check the tree at once: they hash its chunks, and look
    /// in the store for the chunks of a long list. Zero is one for each core.
    pub fn workers(mut self, workers: usize) -> Self {
        self.workers = workers;
        self
    }

    /// Accepts trees chunked with `fixed-<n>`, which is for tests and refused
    /// by default.
    pub fn allow_fixed_chunking(mut self, on: bool) -> Self {
        self.allow_fixed = on;
        self
    }
}

#[derive(Clone, Copy, Default)]
struct Mode {
    /// Chunk again the files that are held whole.
    rechunk: bool,
    /// Remove from the store what is damaged there, and want it again.
    discard: bool,
    /// How many threads look in the store at once for the chunks of a list.
    /// Zero is one for each core.
    threads: usize,
    /// Whether `fixed-<n>` test chunking is accepted.
    allow_fixed: bool,
}

/// Constant-memory keyed multiset accumulator verifying that a streamed
/// `SCIONIC\x02` bundle's sorted index matches the exact `(tag, digest,
/// frame_offset, frame_len)` of every unique first-occurrence frame seen on
/// the stream.
pub(crate) struct BundleStreamCheck {
    key: [u8; 32],
    acc: [u64; 4],
    unique_frames: u64,
    record_frame_len: Option<u32>,
}

impl BundleStreamCheck {
    pub(crate) fn new() -> Self {
        let mut key = [0_u8; 32];
        for i in 0..4 {
            let state = RandomState::new();
            let mut hasher = state.build_hasher();
            hasher.write_u64(0x5343_494f_4e49_4332_u64.wrapping_add(i as u64));
            key[i * 8..(i + 1) * 8].copy_from_slice(&hasher.finish().to_le_bytes());
        }
        Self {
            key,
            acc: [0; 4],
            unique_frames: 0,
            record_frame_len: None,
        }
    }

    fn row_words(&self, tag: u8, digest: &[u8], offset: u64, frame_len: u32) -> [u64; 4] {
        let mut buf = [0_u8; 32 + 1 + MAX_DIGEST_BYTES + 8 + 4];
        let dlen = digest.len();
        buf[..32].copy_from_slice(&self.key);
        buf[32] = tag;
        buf[33..33 + dlen].copy_from_slice(digest);
        buf[33 + dlen..41 + dlen].copy_from_slice(&offset.to_be_bytes());
        buf[41 + dlen..45 + dlen].copy_from_slice(&frame_len.to_be_bytes());
        let h = Hash::of(HashAlg::Sha256, &buf[..45 + dlen]);
        let b = h.as_bytes();
        [
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
            u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
        ]
    }

    fn add_frame(&mut self, tag: u8, digest: &[u8], offset: u64, frame_len: u32) {
        let words = self.row_words(tag, digest, offset, frame_len);
        let mut carry = false;
        for (slot, word) in self.acc.iter_mut().zip(words) {
            let (s1, c1) = slot.overflowing_add(word);
            let (s2, c2) = s1.overflowing_add(u64::from(carry));
            *slot = s2;
            carry = c1 || c2;
        }
        self.unique_frames += 1;
    }

    pub(crate) fn sub_index(&mut self, tag: u8, digest: &[u8], offset: u64, frame_len: u32) {
        let words = self.row_words(tag, digest, offset, frame_len);
        let mut borrow = false;
        for (slot, word) in self.acc.iter_mut().zip(words) {
            let (d1, b1) = slot.overflowing_sub(word);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            *slot = d2;
            borrow = b1 || b2;
        }
    }

    pub(crate) fn unique_frames(&self) -> u64 {
        self.unique_frames
    }

    pub(crate) fn record_frame_len(&self) -> Option<u32> {
        self.record_frame_len
    }

    pub(crate) fn is_balanced(&self) -> bool {
        self.acc == [0; 4]
    }
}

struct FolderSlot {
    size: u64,
    order: u64,
    held: bool,
    streamed: bool,
    /// The folders directly inside this one.
    inside: Vec<Hash>,
}

struct FileSlot {
    size: u64,
    order: u64,
    held: bool,
    streamed: bool,
}

struct ChunkSlot {
    length: u32,
    streamed: bool,
    /// Where the chunk was first listed, while it is not held: the file, by
    /// the order it was named in, and the chunk's number there. [`HELD`] in
    /// place of the file says that it is held.
    order: u64,
    number: u64,
}

/// No file is named in this place: it would be the last of 2^64.
const HELD: u64 = u64::MAX;

impl ChunkSlot {
    fn wanted_at(&self) -> Option<At> {
        (self.order != HELD).then_some((self.order, self.number))
    }

    fn want(&mut self, (order, number): At) {
        (self.order, self.number) = (order, number);
    }

    fn hold(&mut self) {
        self.order = HELD;
    }
}

/// Takes one tree into a store, checking every part as it arrives.
///
/// An intake is given frames in any order that puts parents first. What the
/// store holds already is found when it is named, and is not asked for.
///
/// A frame that is refused at the door leaves the intake as it was: one that
/// nothing names, one that is malformed, one that was not asked for. A list
/// that is named and then fails a check shows that the tree itself is wrong.
/// The list is not kept, and the intake is done: every later call gives
/// [`Error::IntakeFailed`]. A new intake picks up from what the store holds.
///
/// What the store holds under a hash and is not what the hash says is
/// damaged. An intake removes it from the store and wants it again, so a tree
/// that was harmed where it is kept is made whole by fetching it once more.
/// Nothing a peer sends can make an intake remove what is sound.
pub struct Intake<'s> {
    store: &'s dyn Store,
    root: Root,
    mode: Mode,
    record: Option<Record>,
    /// How the files are chunked, for a tree that has no record yet.
    measuring: Option<Chunking>,
    folders: DigestMap<FolderSlot>,
    files: DigestMap<FileSlot>,
    chunks: DigestMap<ChunkSlot>,
    /// Lists that are named and not held, in the order they were named.
    wanted_lists: BTreeMap<u64, Target>,
    /// Chunks that are named and not held, by where they were first listed.
    wanted_chunks: Wanted,
    file_by_order: HashMap<u64, Hash>,
    next_order: u64,
    counted: Totals,
    pending: Vec<Target>,
    /// The files to chunk again, once their chunks are hashed.
    to_rechunk: Vec<Hash>,
    chunker: Option<StreamChunker>,
    /// A step that changes what the intake knows failed half way.
    failed: bool,
    /// Constant-memory index-to-frame check active during streaming bundle import.
    bundle_check: Option<BundleStreamCheck>,
}

impl<'s> Intake<'s> {
    /// Starts taking in the tree with this root. If the store holds the
    /// tree's record, everything else it holds of the tree is found now.
    pub fn new(store: &'s dyn Store, root: Root) -> Result<Self> {
        Self::with_options(store, root, IntakeOptions::new())
    }

    /// Starts taking in the tree with this root and explicit options.
    pub fn with_options(store: &'s dyn Store, root: Root, options: IntakeOptions) -> Result<Self> {
        let mode = Mode {
            discard: true,
            allow_fixed: options.allow_fixed,
            ..Mode::default()
        };
        Self::with_mode(store, root, mode)
    }

    fn bare(store: &'s dyn Store, root: Root, mode: Mode) -> Self {
        let alg = root.alg();
        Self {
            store,
            root,
            mode,
            record: None,
            measuring: None,
            folders: DigestMap::new(alg),
            files: DigestMap::new(alg),
            chunks: DigestMap::new(alg),
            wanted_lists: BTreeMap::new(),
            wanted_chunks: Wanted::new(alg),
            file_by_order: HashMap::new(),
            next_order: 0,
            counted: Totals::default(),
            pending: Vec::new(),
            to_rechunk: Vec::new(),
            chunker: None,
            failed: false,
            bundle_check: None,
        }
    }

    pub(crate) fn enable_bundle_check(&mut self) {
        self.bundle_check = Some(BundleStreamCheck::new());
    }

    pub(crate) fn take_bundle_check(&mut self) -> Option<BundleStreamCheck> {
        self.bundle_check.take()
    }

    fn with_mode(store: &'s dyn Store, root: Root, mode: Mode) -> Result<Self> {
        let mut intake = Self::bare(store, root, mode);
        match load_record(store, &root) {
            Ok(Some(record)) => intake.begin(record)?,
            Ok(None) => {}
            // A record that is damaged where it is kept is fetched again.
            Err(Error::Corrupt { .. }) if mode.discard => {
                store.remove(Stored::Record, root.as_hash())?;
            }
            Err(error) => return Err(error),
        }
        Ok(intake)
    }

    /// Checks every list under `top` as an intake checks it, for a tree that
    /// has no record yet, and counts what its record has to say: each
    /// different chunk and each different list, once. The store must hold
    /// every list. This is how a builder comes by a record's totals, so a
    /// tree that is built has passed the checks of a tree that is taken in.
    /// Up to `threads` threads look in the store at once.
    pub(crate) fn measure(
        store: &'s dyn Store,
        top: Target,
        chunking: Chunking,
        threads: usize,
    ) -> Result<Totals> {
        let mode = Mode {
            threads,
            allow_fixed: true,
            ..Mode::default()
        };
        let mut intake = Self::bare(store, Root::from_hash(Hash::zero(top.alg())), mode);
        intake.measuring = Some(chunking);
        intake.refer(top)?;
        intake.drain()?;
        intake.lists_held()?;
        intake.check_depth(&top)?;
        Ok(intake.counted)
    }

    pub fn root(&self) -> &Root {
        &self.root
    }

    /// The tree's record, once it is in. Its totals say how much the tree
    /// will take before any of it is taken, and an intake stops as soon as a
    /// tree turns out to hold more than its record says.
    pub fn record(&self) -> Option<&Record> {
        self.record.as_ref()
    }

    /// How many lists and chunks are named and not held yet. The record
    /// counts as one while it is not in.
    pub fn outstanding(&self) -> usize {
        usize::from(self.record.is_none()) + self.wanted_lists.len() + self.wanted_chunks.len()
    }

    /// How many bytes of lists the record still leaves room for.
    fn lists_left(&self) -> usize {
        let Some(record) = &self.record else {
            return 0;
        };
        let left = record
            .totals()
            .list_bytes
            .saturating_sub(self.counted.list_bytes);
        usize::try_from(left).unwrap_or(usize::MAX)
    }

    /// The longest chunk the tree's way of chunking allows.
    fn longest_chunk(&self) -> usize {
        self.record.as_ref().map_or(MAX_CHUNK_BYTES, |record| {
            record.chunking().max_chunk_bytes()
        })
    }

    /// The longest frame that a stream of this tree can hold, whatever comes
    /// next: for a reader of a stream that was not asked frame by frame, as
    /// a bundle is. Before the record it is the longest record. After it,
    /// it is the longest of a record, a chunk, and all the bytes of lists
    /// that the record gives the tree. What the store holds already may
    /// come too, and is passed over, so this does not shrink as lists come.
    pub fn frame_limit(&self) -> usize {
        let record_max = self.root.alg().max_record_bytes();
        let Some(record) = &self.record else {
            return record_max;
        };
        usize::try_from(record.totals().list_bytes)
            .unwrap_or(usize::MAX)
            .max(self.longest_chunk())
            .saturating_add(1)
            .max(record_max)
    }

    /// The longest frame that can answer one of this intake's requests. A
    /// peer that sends a longer one is not answering what was asked, and its
    /// frame need not be read: a file's list is no longer than the file's
    /// size allows, no list is longer than the record leaves room for, and a
    /// chunk is no longer than the tree's way of chunking allows.
    pub fn answer_limit(&self, request: &Request) -> usize {
        let limit = match request {
            Request::Record(_) => self.root.alg().max_record_bytes(),
            Request::Folder(_) => self.lists_left().saturating_add(1),
            Request::File(file) => {
                let most = match (&self.record, self.files.get(file)) {
                    (Some(record), Some(slot)) => record.chunking().count_bounds(slot.size).1,
                    _ => 0,
                };
                usize::try_from(most)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(self.root.alg().list_item_bytes())
                    .min(self.lists_left())
                    .saturating_add(1)
            }
            Request::Chunks { .. } | Request::Chunk(_) => self.longest_chunk() + 1,
            _ => 0,
        };
        // A refusal takes two bytes, and is always let through.
        limit.max(2)
    }

    fn check_chunking_allowed(&self, chunking: Chunking) -> Result<()> {
        if !self.mode.allow_fixed && !chunking.is_content_defined() {
            return Err(invalid("fixed chunking is for tests and is not enabled"));
        }
        Ok(())
    }

    fn begin(&mut self, record: Record) -> Result<()> {
        self.check_chunking_allowed(record.chunking())?;
        let top = record.top();
        self.record = Some(record);
        self.refer(top)?;
        self.drain()
    }

    fn recorded(&self) -> Result<&Record> {
        self.record.as_ref().ok_or(Error::NotWanted {
            what: "a frame that comes before the record",
        })
    }

    /// How the tree's files are chunked.
    fn chunking(&self) -> Result<Chunking> {
        match self.measuring {
            Some(chunking) => Ok(chunking),
            None => Ok(self.recorded()?.chunking()),
        }
    }

    /// Every list that is named has to be held.
    fn lists_held(&self) -> Result<()> {
        match self.wanted_lists.values().next() {
            Some(target) => Err(missing(
                match target.kind {
                    Kind::Folder => "the list of the folder",
                    Kind::File => "the list of the file",
                },
                &target.hash,
            )),
            None => Ok(()),
        }
    }

    /// The store holds, under `hash`, bytes that are not what the hash says.
    /// They are removed when this intake may do that, so that they are
    /// wanted again. Otherwise they are an error that names them.
    fn damaged(&self, kind: Stored, hash: &Hash, what: &'static str) -> Result<()> {
        if self.mode.discard {
            self.store.remove(kind, hash)
        } else {
            Err(Error::Corrupt { what, hash: *hash })
        }
    }

    /// Marks in `held` which of the `items` at the places `fresh` name a chunk
    /// that the store holds: asked on several threads at once where there are
    /// enough of them to share. On error, returns the first failing place and
    /// its error (every earlier place in `fresh` has its result stored in `held`).
    fn held_of(
        &self,
        items: &[ChunkRef],
        fresh: &[u32],
        held: &[AtomicBool],
    ) -> std::result::Result<(), (u32, Error)> {
        let look = |place: u32| {
            let here = self.holds(&items[place as usize])?;
            held[place as usize].store(here, Ordering::Relaxed);
            Ok(())
        };
        // Only a list with chunks to share out asks how many cores there are:
        // the system is asked each time, and on Linux that reads files.
        let workers = match (fresh.len() / LOOKS_BY_EACH, self.mode.threads) {
            (0 | 1, _) => 1,
            (enough, 0) => enough.min(cores()),
            (enough, threads) => enough.min(threads),
        };
        if workers == 1 {
            for &place in fresh {
                if let Err(error) = look(place) {
                    return Err((place, error));
                }
            }
            return Ok(());
        }
        let next = AtomicUsize::new(0);
        let work = || loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let &place = fresh.get(index)?;
            if let Err(error) = look(place) {
                // Every place before this one is with a thread by now, so the
                // first error is among what the threads give.
                next.store(fresh.len(), Ordering::Relaxed);
                return Some((place, error));
            }
        };
        on_threads(workers, &work)
            .into_iter()
            .flatten()
            .min_by_key(|(place, _)| *place)
            .map_or(Ok(()), Err)
    }

    /// Whether the store holds the chunk that `item` names. The chunk's
    /// bytes are counted here, not hashed.
    fn holds(&self, item: &ChunkRef) -> Result<bool> {
        let size = match self.store.size(Stored::Chunk, &item.hash)? {
            None => return Ok(false),
            Some(size) if size == u64::from(item.length) => return Ok(true),
            Some(size) => size,
        };
        // Either the store's bytes are damaged, or the list gives the chunk
        // a length it does not have. Only damaged bytes are ever removed: a
        // list that names a sound chunk wrongly must not cost the store it.
        match self.store.get(Stored::Chunk, &item.hash)? {
            None => Ok(false),
            Some(bytes) if Hash::of(item.hash.alg(), &bytes) == item.hash => {
                Err(Error::SizeMismatch {
                    what: "a held chunk",
                    expected: u64::from(item.length),
                    actual: size,
                })
            }
            Some(_) => {
                self.damaged(Stored::Chunk, &item.hash, "a stored chunk")?;
                Ok(false)
            }
        }
    }

    /// Notes that a checked parent names `target`.
    fn refer(&mut self, target: Target) -> Result<()> {
        let known = match target.kind {
            Kind::Folder => self.folders.get(&target.hash).map(|slot| slot.size),
            Kind::File => self.files.get(&target.hash).map(|slot| slot.size),
        };
        if let Some(size) = known {
            return if size == target.size {
                Ok(())
            } else {
                Err(Error::SizeMismatch {
                    what: "a file or folder that is named twice",
                    expected: size,
                    actual: target.size,
                })
            };
        }
        let order = self.next_order;
        self.next_order += 1;
        match target.kind {
            Kind::Folder => {
                self.folders.insert(
                    &target.hash,
                    FolderSlot {
                        size: target.size,
                        order,
                        held: false,
                        streamed: false,
                        inside: Vec::new(),
                    },
                )?;
            }
            Kind::File => {
                self.files.insert(
                    &target.hash,
                    FileSlot {
                        size: target.size,
                        order,
                        held: false,
                        streamed: false,
                    },
                )?;
                self.file_by_order.insert(order, target.hash);
            }
        }
        self.pending.push(target);
        Ok(())
    }

    /// Looks in the store for every list that was newly named. A list that
    /// is there is checked like one that arrives, and the lists it names are
    /// looked for in turn. A list that is not there is wanted, and so is one
    /// that is damaged there.
    fn drain(&mut self) -> Result<()> {
        let alg = self.root.alg();
        while let Some(target) = self.pending.pop() {
            if let Some(record) = &self.record {
                let stored = match target.kind {
                    Kind::Folder => Stored::FolderList,
                    Kind::File => Stored::FileList,
                };
                if let Some(size) = self.store.size(stored, &target.hash)? {
                    let recorded = record.totals().list_bytes;
                    if size > recorded {
                        return Err(Error::TotalsMismatch {
                            field: "list bytes",
                            recorded,
                            counted: self.counted.list_bytes.saturating_add(size),
                        });
                    }
                }
            }
            match target.kind {
                Kind::Folder => {
                    let held = self.store.get(Stored::FolderList, &target.hash)?;
                    let list = held.as_deref().map(|bytes| {
                        FolderList::decode(alg, bytes)
                            .ok()
                            .filter(|list| *list.hash() == target.hash)
                    });
                    match list {
                        Some(Some(list)) => self.admit_folder(&list)?,
                        Some(None) => {
                            let what = "a stored folder's list";
                            self.damaged(Stored::FolderList, &target.hash, what)?;
                            self.want(target);
                        }
                        None => self.want(target),
                    }
                }
                Kind::File => {
                    let held = self.store.get(Stored::FileList, &target.hash)?;
                    let list = held.as_deref().map(|bytes| {
                        FileList::decode(alg, bytes)
                            .ok()
                            .filter(|list| *list.hash() == target.hash)
                    });
                    match list {
                        Some(Some(list)) => self.admit_file(&list)?,
                        Some(None) => {
                            let what = "a stored file's list";
                            self.damaged(Stored::FileList, &target.hash, what)?;
                            self.want(target);
                        }
                        None => self.want(target),
                    }
                }
            }
        }
        Ok(())
    }

    fn want(&mut self, target: Target) {
        let order = match target.kind {
            Kind::Folder => self.folders.get(&target.hash).map(|slot| slot.order),
            Kind::File => self.files.get(&target.hash).map(|slot| slot.order),
        };
        if let Some(order) = order {
            self.wanted_lists.insert(order, target);
        }
    }

    fn count_list_bytes(&mut self, bytes: u64) -> Result<()> {
        self.counted.list_bytes =
            self.counted
                .list_bytes
                .checked_add(bytes)
                .ok_or(Error::SizeOverflow {
                    field: "list bytes",
                })?;
        // A tree that is being measured has no record to be held to yet.
        let Some(record) = &self.record else {
            return Ok(());
        };
        let recorded = record.totals().list_bytes;
        if self.counted.list_bytes > recorded {
            return Err(Error::TotalsMismatch {
                field: "list bytes",
                recorded,
                counted: self.counted.list_bytes,
            });
        }
        Ok(())
    }

    /// Takes a folder's list that is named, and notes what it names.
    fn admit_folder(&mut self, list: &FolderList) -> Result<()> {
        let slot = self.folders.get_mut(list.hash()).ok_or(Error::Invariant {
            detail: "a folder is admitted before it is named",
        })?;
        if slot.size != list.size() {
            return Err(Error::SizeMismatch {
                what: "a folder",
                expected: slot.size,
                actual: list.size(),
            });
        }
        slot.held = true;
        slot.inside = list
            .entries()
            .iter()
            .filter(|entry| entry.kind() == Kind::Folder)
            .map(|entry| *entry.hash())
            .collect();
        slot.inside.sort_unstable();
        slot.inside.dedup();
        let order = slot.order;
        self.wanted_lists.remove(&order);
        self.count_list_bytes(list.encoded_len())?;
        for entry in list.entries() {
            self.refer(entry.target())?;
        }
        Ok(())
    }

    /// Takes a file's list that is named, and notes the chunks it names.
    fn admit_file(&mut self, list: &FileList) -> Result<()> {
        let chunking = self.chunking()?;
        list.check_chunking(chunking)?;
        let slot = self.files.get_mut(list.hash()).ok_or(Error::Invariant {
            detail: "a file is admitted before it is named",
        })?;
        if slot.size != list.size() {
            return Err(Error::SizeMismatch {
                what: "a file",
                expected: slot.size,
                actual: list.size(),
            });
        }
        slot.held = true;
        let order = slot.order;
        self.wanted_lists.remove(&order);
        self.count_list_bytes(list.encoded_len())?;
        let items = list.items();
        // Room for the chunks is taken once, so that the map never holds an
        // old table beside a new one. The list in hand and the record both
        // bound it: neither alone takes memory that nothing stands for. A tree
        // that has no record yet may list one chunk over and over, so its map
        // grows with the chunks that are different.
        if let Some(record) = &self.record {
            let left = record.totals().chunks.saturating_sub(self.counted.chunks);
            let left = usize::try_from(left).unwrap_or(usize::MAX);
            self.chunks.reserve(items.len().min(left));
        }
        let mut fresh = Vec::new();
        let mut held = Vec::new();
        let mut number = 0_u64;
        for items in items.chunks(ITEMS_AT_ONCE) {
            // The chunks that these items name for the first time are counted
            // in their order, up to the first that is wrong.
            fresh.clear();
            let named = self.name_chunks(items, (order, number), &mut fresh);
            // Whether the store holds each of them is asked on several threads
            // at once: a store on disk looks at a file for each, and a list
            // can name a great many. Only the chunks before the first that is
            // wrong are asked about, and the answers are taken in their order,
            // so the error is that of the first chunk that is wrong, as it
            // would be if each were asked about in turn.
            held.clear();
            held.resize_with(items.len(), AtomicBool::default);
            let held_result = self.held_of(items, &fresh, &held);
            let commit_up_to = match &held_result {
                Ok(()) => u32::MAX,
                Err((err_place, _)) => *err_place,
            };
            for &place in &fresh {
                if place >= commit_up_to {
                    break;
                }
                let hash = &items[place as usize].hash;
                if !held[place as usize].load(Ordering::Relaxed) {
                    self.wanted_chunks
                        .insert((order, number + u64::from(place)), hash)?;
                } else if let Some(slot) = self.chunks.get_mut(hash) {
                    slot.hold();
                }
            }
            if let Err((_, error)) = held_result {
                return Err(error);
            }
            named?;
            number += items.len() as u64;
        }
        if self.mode.rechunk && chunking.is_content_defined() {
            self.to_rechunk.push(*list.hash());
        }
        Ok(())
    }

    /// Hashes again every chunk of this tree that the store holds, several
    /// at once. A chunk whose bytes are not what its hash says is damaged.
    fn rehash_held(&self, workers: usize) -> Result<()> {
        match &self.chunks {
            DigestMap::Short(chunks) => self.rehash(chunks, Hash::from_sha256, workers),
            DigestMap::Long(chunks) => self.rehash(chunks, Hash::from_sha3_512, workers),
        }
    }

    fn rehash<const N: usize>(
        &self,
        chunks: &HashMap<[u8; N], ChunkSlot>,
        hash_of: fn([u8; N]) -> Hash,
        workers: usize,
    ) -> Result<()> {
        // In the order of their hashes. The first eight bytes of a hash settle
        // nearly every comparison, and the rest is read where it is kept, so a
        // chunk takes 24 bytes here however long its hash is.
        let mut held: Vec<(u64, &[u8; N], u32)> = Vec::with_capacity(chunks.len());
        held.extend(
            chunks
                .iter()
                .filter(|(_, slot)| slot.wanted_at().is_none())
                .map(|(digest, slot)| (first_word(digest), digest, slot.length)),
        );
        held.sort_unstable();
        let hash_at = |index: usize| hash_of(*held[index].1);
        let store = self.store;
        let next = AtomicUsize::new(0);
        // Gives the places, in `held`, of the chunks that are damaged.
        let work = || -> Result<Vec<usize>> {
            let mut spoiled = Vec::new();
            loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(_, digest, length)) = held.get(index) else {
                    return Ok(spoiled);
                };
                let item = ChunkRef {
                    hash: hash_of(*digest),
                    length,
                };
                let mut sound = false;
                let found = lent(store, Stored::Chunk, &item.hash, &mut |bytes| {
                    sound = item.matches(bytes);
                    Ok(())
                })
                .and_then(|held| {
                    if held {
                        Ok(())
                    } else {
                        Err(missing("the chunk", &item.hash))
                    }
                });
                match found {
                    Ok(()) if sound => {}
                    Ok(()) => spoiled.push(index),
                    Err(error) => {
                        next.store(held.len(), Ordering::Relaxed);
                        return Err(error);
                    }
                }
            }
        };
        let workers = match workers {
            0 => std::thread::available_parallelism().map_or(1, usize::from),
            workers => workers,
        }
        .min(held.len());
        let results: Vec<Result<Vec<usize>>> = on_threads(workers, &work);
        let mut spoiled = Vec::new();
        for result in results {
            spoiled.extend(result?);
        }
        spoiled.sort_unstable();
        for &index in &spoiled {
            self.damaged(Stored::Chunk, &hash_at(index), "a stored chunk")?;
        }
        match spoiled.first() {
            Some(&index) => Err(missing("the chunk", &hash_at(index))),
            None => Ok(()),
        }
    }

    /// Notes the chunks that `items` name for the first time, as wanted, and
    /// counts them, up to the first that is wrong. The first item is at `at`.
    /// The places of those chunks among `items` go to `fresh`.
    fn name_chunks(&mut self, items: &[ChunkRef], at: At, fresh: &mut Vec<u32>) -> Result<()> {
        for (place, item) in (0_u32..).zip(items) {
            let slot = ChunkSlot {
                length: item.length,
                streamed: false,
                order: at.0,
                number: at.1 + u64::from(place),
            };
            let (counted, record) = (&mut self.counted, self.record.as_ref());
            match self.chunks.find_or_insert(&item.hash, || {
                count_chunk(counted, record, item.length).map(|()| slot)
            })? {
                None => fresh.push(place),
                Some(known) if known.length == item.length => {}
                Some(known) => {
                    return Err(Error::SizeMismatch {
                        what: "a chunk that is listed with two lengths",
                        expected: u64::from(known.length),
                        actual: u64::from(item.length),
                    });
                }
            }
        }
        Ok(())
    }

    /// Chunks again every file that is held whole, and holds the result
    /// against the file's list. The chunks were hashed before this.
    fn rechunk_held(&mut self) -> Result<()> {
        let alg = self.root.alg();
        for file in std::mem::take(&mut self.to_rechunk) {
            let Some(bytes) = self.store.get(Stored::FileList, &file)? else {
                continue;
            };
            let list = FileList::decode(alg, &bytes)?;
            let whole = list.items().iter().all(|item| {
                self.chunks
                    .get(&item.hash)
                    .is_some_and(|slot| slot.wanted_at().is_none())
            });
            if whole {
                self.rechunk(&list)?;
            }
        }
        Ok(())
    }

    /// Chunks a file's bytes again, and holds the result against its list.
    fn rechunk(&mut self, list: &FileList) -> Result<()> {
        let chunking = self.chunking()?;
        let store = self.store;
        let chunker = self.chunker.get_or_insert_with(StreamChunker::new);
        let mut unread = list.items().iter();
        let mut current: Option<(Arc<[u8]>, usize)> = None;
        let mut unchunked = list.items().iter();
        let mischunked = || invalid("the chunks of a file do not end where its bytes say they end");
        chunker.cut(
            chunking,
            2 * chunking.max_chunk_bytes(),
            |buffer| loop {
                if let Some((bytes, at)) = &mut current {
                    if *at < bytes.len() {
                        let count = buffer.len().min(bytes.len() - *at);
                        buffer[..count].copy_from_slice(&bytes[*at..*at + count]);
                        *at += count;
                        return Ok(count);
                    }
                }
                match unread.next() {
                    Some(item) => {
                        let bytes = store
                            .get(Stored::Chunk, &item.hash)?
                            .filter(|bytes| bytes.len() == item.length as usize)
                            .ok_or_else(|| missing("the chunk", &item.hash))?;
                        current = Some((bytes, 0));
                    }
                    None => return Ok(0),
                }
            },
            |chunks| {
                for chunk in chunks {
                    match unchunked.next() {
                        Some(item) if item.length as usize == chunk.len() => {}
                        _ => return Err(mischunked()),
                    }
                }
                Ok(())
            },
        )?;
        if unchunked.next().is_some() {
            return Err(mischunked());
        }
        Ok(())
    }

    /// Takes one frame: a record, a whole list, or a chunk.
    ///
    /// A frame is accepted when it is what a checked parent names. A frame
    /// that is named and held already is accepted and not kept again. Any
    /// other frame is an error: one that nothing names, one that is
    /// malformed, and one that does not have the size it was given.
    pub fn accept(&mut self, frame: &[u8]) -> Result<Accepted> {
        self.accept_inner(frame, None, None)
    }

    pub(crate) fn accept_at(&mut self, frame: &[u8], offset: u64) -> Result<Accepted> {
        self.accept_inner(frame, None, Some(offset))
    }

    /// Takes one frame, which has to be exactly `expected`: the answer to
    /// what was asked. Anything else is refused, and nothing of it is kept.
    pub fn accept_expected(&mut self, frame: &[u8], expected: Arrived) -> Result<Accepted> {
        self.accept_inner(frame, Some(expected), None)
    }

    /// Takes chunk frames that come one after another, each as
    /// [`Intake::accept`] takes it, or as [`Intake::accept_expected`] does
    /// where it comes with what it has to be, with up to `workers` threads
    /// hashing and keeping them at once. The error is that of the first frame,
    /// in their order, that is refused or cannot be kept. A frame after it
    /// may have been kept, as it would have been had it come first.
    fn accept_chunks(
        &mut self,
        frames: &[(&[u8], Option<Arrived>, u64)],
        workers: usize,
    ) -> Result<()> {
        if self.failed {
            return Err(Error::IntakeFailed);
        }
        if frames.is_empty() {
            return Ok(());
        }
        self.recorded()?;
        // As for one chunk: a store that falls over leaves the intake done.
        self.failed = true;
        let store = self.store;
        let alg = self.root.alg();
        let slots = Mutex::new(&mut self.chunks);
        let next = AtomicUsize::new(0);
        let work = || {
            let mut settled = Vec::new();
            loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(frame, expected, offset)) = frames.get(index) else {
                    return settled;
                };
                settled.push((
                    index,
                    offset,
                    frame.len() as u32,
                    take_chunk(store, alg, &slots, frame, expected),
                ));
            }
        };
        let workers = workers.clamp(1, frames.len());
        let mut settled: Vec<_> = on_threads(workers, &work).into_iter().flatten().collect();
        self.failed = false;
        let mut first: Option<(usize, Error)> = None;
        let track_bundle = self.bundle_check.is_some();
        if track_bundle {
            settled.sort_unstable_by_key(|(index, _, _, _)| *index);
        }
        for (index, offset, frame_len, taken) in settled {
            match taken {
                Ok((hash, maybe_at)) => {
                    if let Some(at) = maybe_at {
                        self.wanted_chunks.remove(&at);
                    }
                    if track_bundle && first.is_none() {
                        if let Some(slot) = self.chunks.get_mut(&hash) {
                            if !slot.streamed {
                                slot.streamed = true;
                                if let Some(check) = &mut self.bundle_check {
                                    check.add_frame(
                                        FRAME_CHUNK,
                                        hash.as_bytes(),
                                        offset,
                                        frame_len,
                                    );
                                }
                            }
                        }
                    }
                }
                Err(error) => {
                    if first.as_ref().is_none_or(|(before, _)| index < *before) {
                        first = Some((index, error));
                    }
                }
            }
        }
        first.map_or(Ok(()), |(_, error)| Err(error))
    }

    /// Runs a step that changes what the intake knows of its tree. If the
    /// step fails, the intake knows half of something, and is done.
    fn taking(&mut self, step: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let done = step(self);
        self.failed |= done.is_err();
        done
    }

    fn accept_inner(
        &mut self,
        frame: &[u8],
        expected: Option<Arrived>,
        frame_offset: Option<u64>,
    ) -> Result<Accepted> {
        if self.failed {
            return Err(Error::IntakeFailed);
        }
        let (&tag, body) = frame
            .split_first()
            .ok_or_else(|| invalid("a frame is empty"))?;
        let as_asked = |arrived: Arrived, what: &'static str| match expected {
            Some(expected) if expected != arrived => Err(Error::NotWanted { what }),
            _ => Ok(()),
        };
        let alg = self.root.alg();
        match tag {
            FRAME_RECORD => {
                let what = Arrived::Record;
                as_asked(what, "a record")?;
                if Root::of_record(alg, frame) != self.root {
                    return Err(Error::HashMismatch { what: "a record" });
                }
                let kept = if self.record.is_some() {
                    false
                } else {
                    let record = Record::decode(frame)?;
                    if record.alg() != alg {
                        return Err(invalid(
                            "a record uses another hash algorithm than its root",
                        ));
                    }
                    self.check_chunking_allowed(record.chunking())?;
                    self.store.put(Stored::Record, self.root.as_hash(), frame)?;
                    self.taking(|intake| intake.begin(record))?;
                    true
                };
                if let (Some(offset), Some(check)) = (frame_offset, &mut self.bundle_check) {
                    if check.record_frame_len.is_none() {
                        let frame_len = frame.len() as u32;
                        check.record_frame_len = Some(frame_len);
                        check.add_frame(
                            FRAME_RECORD,
                            self.root.as_hash().as_bytes(),
                            offset,
                            frame_len,
                        );
                    }
                }
                Ok(Accepted { what, kept })
            }
            FRAME_FOLDER_LIST => {
                self.recorded()?;
                let list = FolderList::decode(alg, body)?;
                let what = Arrived::FolderList(*list.hash());
                as_asked(what, "a folder's list")?;
                let kept = match self.folders.get(list.hash()) {
                    None => {
                        return Err(Error::NotWanted {
                            what: "a folder's list",
                        })
                    }
                    Some(slot) if slot.held => false,
                    Some(slot) if slot.size != list.size() => {
                        return Err(Error::SizeMismatch {
                            what: "a folder",
                            expected: slot.size,
                            actual: list.size(),
                        })
                    }
                    Some(_) => {
                        // The list is kept only once all it says has passed.
                        self.taking(|intake| {
                            intake.admit_folder(&list)?;
                            intake.store.put(Stored::FolderList, list.hash(), body)?;
                            intake.drain()
                        })?;
                        true
                    }
                };
                if let Some(offset) = frame_offset {
                    if let Some(slot) = self.folders.get_mut(list.hash()) {
                        if !slot.streamed {
                            slot.streamed = true;
                            if let Some(check) = &mut self.bundle_check {
                                check.add_frame(
                                    FRAME_FOLDER_LIST,
                                    list.hash().as_bytes(),
                                    offset,
                                    frame.len() as u32,
                                );
                            }
                        }
                    }
                }
                Ok(Accepted { what, kept })
            }
            FRAME_FILE_LIST => {
                self.recorded()?;
                let list = FileList::decode(alg, body)?;
                let what = Arrived::FileList(*list.hash());
                as_asked(what, "a file's list")?;
                let kept = match self.files.get(list.hash()) {
                    None => {
                        return Err(Error::NotWanted {
                            what: "a file's list",
                        })
                    }
                    Some(slot) if slot.held => false,
                    Some(slot) if slot.size != list.size() => {
                        return Err(Error::SizeMismatch {
                            what: "a file",
                            expected: slot.size,
                            actual: list.size(),
                        })
                    }
                    Some(_) => {
                        // The list is kept only once all it says has passed.
                        self.taking(|intake| {
                            intake.admit_file(&list)?;
                            intake.store.put(Stored::FileList, list.hash(), body)
                        })?;
                        true
                    }
                };
                if let Some(offset) = frame_offset {
                    if let Some(slot) = self.files.get_mut(list.hash()) {
                        if !slot.streamed {
                            slot.streamed = true;
                            if let Some(check) = &mut self.bundle_check {
                                check.add_frame(
                                    FRAME_FILE_LIST,
                                    list.hash().as_bytes(),
                                    offset,
                                    frame.len() as u32,
                                );
                            }
                        }
                    }
                }
                Ok(Accepted { what, kept })
            }
            FRAME_CHUNK => {
                self.recorded()?;
                // Until the chunk is settled the intake counts as failed: a
                // store that falls over while it keeps the chunk leaves the
                // intake done, never holding a chunk as kept that is not.
                self.failed = true;
                let taken = take_chunk(
                    self.store,
                    alg,
                    &Mutex::new(&mut self.chunks),
                    frame,
                    expected,
                );
                self.failed = false;
                let (hash, kept) = taken?;
                if let Some(at) = kept {
                    self.wanted_chunks.remove(&at);
                }
                if let Some(offset) = frame_offset {
                    if let Some(slot) = self.chunks.get_mut(&hash) {
                        if !slot.streamed {
                            slot.streamed = true;
                            if let Some(check) = &mut self.bundle_check {
                                check.add_frame(
                                    FRAME_CHUNK,
                                    hash.as_bytes(),
                                    offset,
                                    frame.len() as u32,
                                );
                            }
                        }
                    }
                }
                Ok(Accepted {
                    what: Arrived::Chunk(hash),
                    kept: kept.is_some(),
                })
            }
            _ => Err(invalid("a frame that no tree is taken in by")),
        }
    }

    /// What to ask a peer for next: at most `limit` requests. The record
    /// comes first, then lists, then chunks by their file and their numbers.
    /// Nothing is asked for twice while it is still wanted, so the caller
    /// asks again only after the answers have come, or have failed to.
    pub fn requests(&self, limit: usize) -> Vec<Request> {
        if self.failed {
            return Vec::new();
        }
        if self.record.is_none() {
            return vec![Request::Record(self.root)];
        }
        let mut requests: Vec<Request> = self
            .wanted_lists
            .values()
            .take(limit)
            .map(|target| match target.kind {
                Kind::Folder => Request::Folder(target.hash),
                Kind::File => Request::File(target.hash),
            })
            .collect();
        let mut span: Option<(u64, u64, u32)> = None;
        for (order, number) in self.wanted_chunks.places() {
            if let Some((span_order, start, count)) = &mut span {
                if *span_order == order
                    && *start + u64::from(*count) == number
                    && *count < CHUNKS_PER_REQUEST
                {
                    *count += 1;
                    continue;
                }
            }
            if let Some(done) = span.take() {
                self.push_chunks(&mut requests, done);
            }
            if requests.len() >= limit {
                break;
            }
            span = Some((order, number, 1));
        }
        if let Some(done) = span {
            if requests.len() < limit {
                self.push_chunks(&mut requests, done);
            }
        }
        requests
    }

    fn push_chunks(&self, requests: &mut Vec<Request>, (order, start, count): (u64, u64, u32)) {
        if let Some(file) = self.file_by_order.get(&order) {
            requests.push(Request::Chunks {
                file: *file,
                start,
                count,
            });
        }
    }

    /// What the answer to one of this intake's requests has to be: the
    /// frames, in order. A peer may send fewer chunks than were asked for,
    /// and never anything else.
    pub fn expected(&self, request: &Request) -> Vec<Arrived> {
        match request {
            Request::Record(_) => vec![Arrived::Record],
            Request::Folder(folder) => vec![Arrived::FolderList(*folder)],
            Request::File(file) => vec![Arrived::FileList(*file)],
            Request::Chunks { file, start, count } => {
                let Some(order) = self.files.get(file).map(|slot| slot.order) else {
                    return Vec::new();
                };
                (*start..start.saturating_add(u64::from(*count)))
                    .map_while(|number| self.wanted_chunks.get(&(order, number)))
                    .map(Arrived::Chunk)
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// No path from the top may pass through more folders than the format
    /// allows. A folder that sits at several places is measured once.
    fn check_depth(&self, top: &Target) -> Result<()> {
        if top.kind != Kind::Folder {
            return Ok(());
        }
        let too_deep = || Error::TooDeep {
            limit: MAX_FOLDER_DEPTH,
        };
        // How many folders the longest path down from a folder passes
        // through, that folder counted.
        let mut heights: HashMap<Hash, usize> = HashMap::new();
        let mut path: Vec<(Hash, usize)> = vec![(top.hash, 0)];
        while let Some(&(folder, next)) = path.last() {
            let inside = self
                .folders
                .get(&folder)
                .map_or(&[][..], |slot| slot.inside.as_slice());
            if let Some(child) = inside.get(next) {
                if let Some(last) = path.last_mut() {
                    last.1 += 1;
                }
                match heights.get(child) {
                    Some(height) if path.len() + height > MAX_FOLDER_DEPTH => {
                        return Err(too_deep());
                    }
                    Some(_) => {}
                    None if path.len() >= MAX_FOLDER_DEPTH => return Err(too_deep()),
                    None => path.push((*child, 0)),
                }
            } else {
                let height = 1 + inside
                    .iter()
                    .filter_map(|child| heights.get(child))
                    .max()
                    .copied()
                    .unwrap_or(0);
                heights.insert(folder, height);
                path.pop();
            }
        }
        Ok(())
    }

    /// Ends the intake. The tree must be whole: the record in, every list
    /// and every chunk held, no folder too deep, and the record's totals
    /// right.
    pub fn finish(self) -> Result<Summary> {
        if self.failed {
            return Err(Error::IntakeFailed);
        }
        if let Some(hash) = self.wanted_chunks.first() {
            if self.record.is_some() && self.wanted_lists.is_empty() {
                return Err(missing("the chunk", &hash));
            }
        }
        self.finish_lists()
    }

    /// Ends the intake as [`Intake::finish`] does, without asking that the
    /// chunks are held: every list must be there and right, and the totals
    /// are counted from the lists.
    pub(crate) fn finish_lists(self) -> Result<Summary> {
        if self.failed {
            return Err(Error::IntakeFailed);
        }
        let Some(record) = &self.record else {
            return Err(missing("the record of", self.root.as_hash()));
        };
        self.lists_held()?;
        self.check_depth(&record.top())?;
        let recorded = record.totals();
        for (field, recorded, counted) in [
            ("chunks", recorded.chunks, self.counted.chunks),
            (
                "chunk bytes",
                recorded.chunk_bytes,
                self.counted.chunk_bytes,
            ),
            ("list bytes", recorded.list_bytes, self.counted.list_bytes),
        ] {
            if recorded != counted {
                return Err(Error::TotalsMismatch {
                    field,
                    recorded,
                    counted,
                });
            }
        }
        Ok(Summary {
            folders: self.folders.len() as u64,
            files: self.files.len() as u64,
            record: record.clone(),
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The first eight bytes of a digest, in the order that digests sort in.
fn first_word<const N: usize>(digest: &[u8; N]) -> u64 {
    digest
        .first_chunk()
        .map_or(0, |bytes| u64::from_be_bytes(*bytes))
}

/// Counts a chunk that is named for the first time, and holds the count to
/// the record, if there is one yet.
fn count_chunk(counted: &mut Totals, record: Option<&Record>, length: u32) -> Result<()> {
    counted.chunks = counted
        .chunks
        .checked_add(1)
        .ok_or(Error::SizeOverflow { field: "chunks" })?;
    counted.chunk_bytes =
        counted
            .chunk_bytes
            .checked_add(u64::from(length))
            .ok_or(Error::SizeOverflow {
                field: "chunk bytes",
            })?;
    let Some(record) = record else {
        return Ok(());
    };
    let recorded = record.totals();
    if counted.chunks > recorded.chunks {
        return Err(Error::TotalsMismatch {
            field: "chunks",
            recorded: recorded.chunks,
            counted: counted.chunks,
        });
    }
    if counted.chunk_bytes > recorded.chunk_bytes {
        return Err(Error::TotalsMismatch {
            field: "chunk bytes",
            recorded: recorded.chunk_bytes,
            counted: counted.chunk_bytes,
        });
    }
    Ok(())
}

/// Takes one chunk frame in, on whichever thread: hashes it, finds the slot
/// of the chunk in `slots`, and keeps the chunk, with the checks of
/// [`Intake::accept`], in its order. Gives the chunk's hash, and where it
/// was wanted if it is kept now. A chunk that a slot names is claimed under
/// the lock before it is kept, so that two frames of one chunk keep it once.
fn take_chunk(
    store: &dyn Store,
    alg: HashAlg,
    slots: &Mutex<&mut DigestMap<ChunkSlot>>,
    frame: &[u8],
    expected: Option<Arrived>,
) -> Result<(Hash, Option<(u64, u64)>)> {
    let body = match frame.split_first() {
        Some((&FRAME_CHUNK, body)) => body,
        _ => {
            return Err(Error::Invariant {
                detail: "a frame taken in as a chunk is not a chunk",
            })
        }
    };
    if body.is_empty() || body.len() > MAX_CHUNK_BYTES {
        return Err(invalid("a chunk does not hold 1 byte to 8 MiB"));
    }
    let hash = Hash::of(alg, body);
    if expected.is_some_and(|expected| expected != Arrived::Chunk(hash)) {
        return Err(Error::NotWanted { what: "a chunk" });
    }
    let at = {
        let mut slots = lock(slots);
        let slot = slots
            .get_mut(&hash)
            .ok_or(Error::NotWanted { what: "a chunk" })?;
        let Some(at) = slot.wanted_at() else {
            return Ok((hash, None));
        };
        if slot.length as usize != body.len() {
            return Err(Error::SizeMismatch {
                what: "a chunk",
                expected: u64::from(slot.length),
                actual: body.len() as u64,
            });
        }
        slot.hold();
        at
    };
    match store.put(Stored::Chunk, &hash, body) {
        Ok(()) => Ok((hash, Some(at))),
        Err(error) => {
            // Not kept, so it is wanted still.
            if let Some(slot) = lock(slots).get_mut(&hash) {
                slot.want(at);
            }
            Err(error)
        }
    }
}

/// The most bytes of chunk frames that wait to be taken in together. One
/// batch is taken in while the next comes. Batches of 16 MiB, about eight
/// chunks of the default chunking, are taken in sooner after they come than
/// larger ones, and both stay in a processor's cache more often; smaller
/// ones leave too few chunks to share among threads.
const CHUNK_FRAMES_BYTES: usize = 16 << 20;

/// The most chunk frames that wait to be taken in together, however short.
const CHUNK_FRAMES_COUNT: usize = 1024;

/// The least bytes of chunk frames that are worth a thread of their own.
const CHUNK_BYTES_BY_EACH: usize = 1 << 20;

/// Chunk frames that come one after another, held to be taken in together,
/// so that several threads hash and keep them at once. They are held one
/// after another in one stretch of memory, which serves one batch after
/// another: memory that is used again costs much less than fresh memory,
/// which a system has to find and clear first. It holds room for one batch
/// and the frame that ends it, and no more, whatever the lengths of the
/// frames of the batches before.
pub(crate) struct ChunkFrames {
    /// The frames that are held, and after them the frame that was read
    /// last, until it is held or taken out.
    memory: Vec<u8>,
    /// Where each frame that is held ends in `memory`.
    ends: Vec<usize>,
    expected: Vec<Option<Arrived>>,
    offsets: Vec<u64>,
    cores: usize,
}

impl ChunkFrames {
    pub(crate) fn new() -> Self {
        Self {
            memory: Vec::new(),
            ends: Vec::new(),
            expected: Vec::new(),
            offsets: Vec::new(),
            cores: std::thread::available_parallelism().map_or(1, usize::from),
        }
    }

    /// How many bytes the frames that are held take.
    fn held_bytes(&self) -> usize {
        self.ends.last().copied().unwrap_or(0)
    }

    /// Takes room for a whole batch and the frame that ends it, once: memory
    /// that grew a step at a time would be moved, and fresh memory taken,
    /// at every step. Room that is not used is not touched.
    fn make_room(&mut self) {
        let batch = CHUNK_FRAMES_BYTES + MAX_CHUNK_BYTES + 1;
        if self.memory.capacity() < batch {
            self.memory.reserve_exact(batch - self.memory.len());
        }
    }

    /// Reads what comes next on `input`, as `wire::read_next` does: a frame is
    /// read after the frames that are held, and is held only once
    /// [`ChunkFrames::hold`] is called.
    pub(crate) fn read_next(&mut self, input: &mut dyn Read, limit: usize) -> Result<Next> {
        self.make_room();
        self.memory.truncate(self.held_bytes());
        read_next_onto(input, limit, &mut self.memory)
    }

    /// Whether the frame that was read last is a chunk's.
    pub(crate) fn next_is_chunk(&self) -> bool {
        self.memory.get(self.held_bytes()) == Some(&FRAME_CHUNK)
    }

    /// Byte length of the frame that was read last (excluding its 4-byte
    /// length prefix).
    pub(crate) fn next_frame_len(&self) -> usize {
        self.memory.len().saturating_sub(self.held_bytes())
    }

    /// Moves the frame that was read last into `frame`, which is emptied
    /// first.
    pub(crate) fn take_next(&mut self, frame: &mut Vec<u8>) {
        let held = self.held_bytes();
        frame.clear();
        frame.extend_from_slice(&self.memory[held..]);
        self.memory.truncate(held);
    }

    /// Holds the frame that was read last. It has to be `expected`, when
    /// that is given.
    pub(crate) fn hold(&mut self, expected: Option<Arrived>) {
        self.hold_at(expected, 0);
    }

    pub(crate) fn hold_at(&mut self, expected: Option<Arrived>, offset: u64) {
        self.ends.push(self.memory.len());
        self.expected.push(expected);
        self.offsets.push(offset);
    }

    /// Holds a copy of `frame`, which is lent for the call only.
    pub(crate) fn hold_copy(&mut self, frame: &[u8], expected: Option<Arrived>) {
        self.make_room();
        self.memory.truncate(self.held_bytes());
        self.memory.extend_from_slice(frame);
        self.hold(expected);
    }

    /// Whether enough frames are held to take them in now.
    pub(crate) fn full(&self) -> bool {
        self.held_bytes() >= CHUNK_FRAMES_BYTES || self.ends.len() >= CHUNK_FRAMES_COUNT
    }

    /// Takes the frames that are held into `intake`, and holds none after.
    /// With none held, the intake is not asked anything: an intake that
    /// failed has given its failure already.
    pub(crate) fn take_in(&mut self, intake: &mut Intake<'_>) -> Result<()> {
        if self.ends.is_empty() {
            return Ok(());
        }
        let mut start = 0;
        let frames: Vec<(&[u8], Option<Arrived>, u64)> = self
            .ends
            .iter()
            .zip(&self.expected)
            .zip(&self.offsets)
            .map(|((&end, &expected), &offset)| {
                let frame = &self.memory[start..end];
                start = end;
                (frame, expected, offset)
            })
            .collect();
        let workers = self.cores.min(self.held_bytes() / CHUNK_BYTES_BY_EACH + 1);
        let taken = intake.accept_chunks(&frames, workers);
        self.memory.clear();
        self.ends.clear();
        self.expected.clear();
        self.offsets.clear();
        taken
    }

    /// How many bytes of memory this holds for frames.
    #[cfg(test)]
    fn memory_held(&self) -> usize {
        self.memory.capacity()
    }
}

/// What a batch of chunk frames that other threads took in gives back.
type TakenIn<'a, 's> = (&'a mut Intake<'s>, &'a mut ChunkFrames, Result<()>);

/// Where an intake is while chunk frames are taken in.
enum Away<'scope, 'a, 's> {
    /// Here, with the frames that the next batch will be held in after this
    /// one.
    Here(&'a mut Intake<'s>, &'a mut ChunkFrames),
    /// With other threads, which take in a batch of chunk frames.
    Taking(std::thread::ScopedJoinHandle<'scope, TakenIn<'a, 's>>),
}

/// Chunk frames that are taken in by other threads while more come: one
/// batch is held while the one before it is taken in. Anything else that is
/// done with the intake waits until every frame before it is in, so the
/// frames are taken in in their order, and the error is that of the first
/// frame that is refused or cannot be kept.
pub(crate) struct TakingIn<'scope, 'env, 'a, 's> {
    scope: &'scope std::thread::Scope<'scope, 'env>,
    held: &'a mut ChunkFrames,
    /// None once a batch has failed: its failure is what was given.
    away: Option<Away<'scope, 'a, 's>>,
}

impl<'scope, 'env, 'a: 'scope, 's: 'scope> TakingIn<'scope, 'env, 'a, 's> {
    pub(crate) fn new(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        intake: &'a mut Intake<'s>,
        frames: &'a mut [ChunkFrames; 2],
    ) -> Self {
        let [held, spare] = frames;
        Self {
            scope,
            held,
            away: Some(Away::Here(intake, spare)),
        }
    }

    /// Reads what comes next on `input`, as [`ChunkFrames::read_next`]
    /// does.
    pub(crate) fn read_next(&mut self, input: &mut dyn Read, limit: usize) -> Result<Next> {
        self.held.read_next(input, limit)
    }

    /// Moves the frame that was read last into `frame`, as
    /// [`ChunkFrames::take_next`] does.
    pub(crate) fn take_next(&mut self, frame: &mut Vec<u8>) {
        self.held.take_next(frame);
    }

    /// Whether the frame that was read last is a chunk's.
    pub(crate) fn next_is_chunk(&self) -> bool {
        self.held.next_is_chunk()
    }

    /// Byte length of the frame that was read last (excluding its 4-byte
    /// length prefix).
    pub(crate) fn next_frame_len(&self) -> usize {
        self.held.next_frame_len()
    }

    /// Holds the frame that was read last at `offset`, as [`ChunkFrames::hold_at`] does.
    pub(crate) fn hold_at(&mut self, expected: Option<Arrived>, offset: u64) -> Result<()> {
        self.held.hold_at(expected, offset);
        self.hand_over_when_full()
    }

    /// Holds a copy of `frame`, which is lent for the call only.
    pub(crate) fn hold_copy(&mut self, frame: &[u8], expected: Option<Arrived>) -> Result<()> {
        self.held.hold_copy(frame, expected);
        self.hand_over_when_full()
    }

    /// Once enough frames are held, hands them to other threads to take in,
    /// as soon as the batch before them is in.
    fn hand_over_when_full(&mut self) -> Result<()> {
        if !self.held.full() {
            return Ok(());
        }
        let (intake, spare) = self.back()?;
        let full = std::mem::replace(&mut self.held, spare);
        let handle = self.scope.spawn(move || {
            let taken = full.take_in(intake);
            (intake, full, taken)
        });
        self.away = Some(Away::Taking(handle));
        Ok(())
    }

    /// Waits until the batch that other threads take in is in, and gives the
    /// intake and the frames that the next batch is to be held in.
    fn back(&mut self) -> Result<(&'a mut Intake<'s>, &'a mut ChunkFrames)> {
        match self.away.take() {
            Some(Away::Here(intake, spare)) => Ok((intake, spare)),
            Some(Away::Taking(handle)) => match handle.join() {
                Ok((intake, spare, Ok(()))) => Ok((intake, spare)),
                Ok((_, _, Err(error))) => Err(error),
                Err(payload) => std::panic::resume_unwind(payload),
            },
            None => Err(Error::IntakeFailed),
        }
    }

    /// The intake, once every frame held is in.
    pub(crate) fn intake(&mut self) -> Result<&mut Intake<'s>> {
        let (intake, spare) = self.back()?;
        let taken = self.held.take_in(intake);
        let away = self.away.insert(Away::Here(intake, spare));
        taken?;
        match away {
            Away::Here(intake, _) => Ok(&mut **intake),
            Away::Taking(_) => Err(Error::Invariant {
                detail: "an intake that was here is away",
            }),
        }
    }

    /// Takes in every frame that is held, and gives the failure of the first
    /// that is refused or cannot be kept. A failure that was given already
    /// is not given again.
    pub(crate) fn finish(mut self) -> Result<()> {
        if self.away.is_none() {
            return Ok(());
        }
        self.intake().map(|_| ())
    }
}

/// Checks a whole tree that a store holds: every list, every chunk's bytes,
/// the depth of its folders and the totals in its record. It is the same
/// set of checks that a tree goes through when it is taken in.
pub fn verify(store: &dyn Store, root: &Root) -> Result<Summary> {
    verify_with(store, root, VerifyOptions::default())
}

/// Checks a whole tree that a store holds, with more checks switched on.
///
/// The lists are checked first. Then every chunk is hashed again, several at
/// once, and last, when that is asked for, every file is chunked again.
pub fn verify_with(store: &dyn Store, root: &Root, options: VerifyOptions) -> Result<Summary> {
    let mode = Mode {
        rechunk: options.rechunk,
        discard: options.discard,
        threads: options.workers,
        allow_fixed: options.allow_fixed,
    };
    let mut intake = Intake::with_mode(store, *root, mode)?;
    intake.rehash_held(options.workers)?;
    intake.rechunk_held()?;
    intake.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    #[test]
    fn chunk_frames_take_no_more_memory_than_one_batch_needs() {
        // In each batch a long frame comes after short ones, at another place
        // each time. Memory that each place kept for the longest frame it
        // held would come to all of them: 128 MiB.
        let store = MemoryStore::new();
        let mut intake =
            Intake::new(&store, Root::of_record(HashAlg::Sha256, b"no such tree")).unwrap();
        let long = vec![FRAME_CHUNK; (1 << 20) + 1];
        let short = [FRAME_CHUNK, 1];
        let places = 128;
        // Room for a batch and the frame that ends it.
        let most = CHUNK_FRAMES_BYTES + MAX_CHUNK_BYTES + 1;
        assert!(places * (1 << 20) > most);
        // Held as a fetch holds them.
        let mut frames = ChunkFrames::new();
        for place in 0..places {
            for _ in 0..place {
                frames.hold_copy(&short, None);
            }
            frames.hold_copy(&long, None);
            // The intake has no record and takes no chunk, and the batch is
            // let go all the same.
            assert!(frames.take_in(&mut intake).is_err());
        }
        assert!(
            frames.memory_held() <= most,
            "{} bytes",
            frames.memory_held()
        );
        // Read as an import reads them.
        let mut frames = ChunkFrames::new();
        for place in 0..places {
            let mut stream = Vec::new();
            for frame in std::iter::repeat_n(&short[..], place).chain([&long[..]]) {
                stream.extend_from_slice(&(frame.len() as u32).to_be_bytes());
                stream.extend_from_slice(frame);
            }
            let mut input = stream.as_slice();
            while let Next::Frame = frames.read_next(&mut input, long.len()).unwrap() {
                assert!(frames.next_is_chunk());
                frames.hold(None);
            }
            assert_eq!(frames.ends.len(), place + 1);
            assert!(frames.take_in(&mut intake).is_err());
        }
        assert!(
            frames.memory_held() <= most,
            "{} bytes",
            frames.memory_held()
        );
    }
}
