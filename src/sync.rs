//! Syncing by file hash and chunk number.
//!
//! * A [`Responder`] answers a receiver's requests from a store.
//! * [`fetch`] takes a whole tree from a peer into a store, from the top
//!   down, and skips whatever the store holds already.
//! * A [`Remote`] reads parts of a tree straight from a peer: one name in a
//!   folder, a branch of entries, or a stretch of a file's bytes. It needs no
//!   store, and takes nothing but the parts it is asked for.
//! * [`export`] and [`import`] carry a whole tree as one stream of frames.
//! * [`serve`] answers requests on a connection, and a [`StreamPeer`] asks
//!   them there.
//!
//! Nothing is compared between the two sides. The receiver walks down from
//! the root it trusts, and every answer is checked as it arrives against a
//! hash that is already checked. An answer that is forged, that belongs
//! somewhere else, or that was not asked for is refused. With each request
//! goes the longest frame that can answer it, so a peer cannot make a
//! receiver set aside more memory than the tree it trusts calls for.

use crate::bundle::validate_frame_bounds;
use crate::digests::DigestMap;
use crate::fastcdc::{FASTCDC_256K_MIN_SIZE, FASTCDC_MIN_SIZE};
use crate::format::{
    check_name, ChunkRef, Chunking, Entry, FileList, FolderBranch, Kind, OpenFile, OpenFolder,
    Record, Target, MAX_CARRIED_NODES, MAX_FOLDER_DEPTH, MAX_NAME_BYTES,
};
use crate::hash::{Hash, HashAlg, Root, MAX_DIGEST_BYTES};
use crate::intake::{
    Arrived, BundleStreamCheck, ChunkFrames, Intake, IntakeOptions, Summary, TakingIn,
};
use crate::read::{file_of, folder_of, record_of};
use crate::store::{check_chunk, damaged, lent, load_file, ChunksAhead, Store, Stored};
use crate::tree::MAX_LIST_ITEMS;
use crate::wire::{
    bundle_entry_bytes, file_branch_frame, file_list_frame, folder_branch_frame, folder_list_frame,
    have_frame, is_known_request_tag, read_next, refused_frame, write_end, write_frame,
    write_framed, Frame, HaveMap, Next, Refusal, Request, BUNDLE_INDEX_MAGIC, BUNDLE_MAGIC,
    BUNDLE_TRAILER_BYTES, FRAME_CHUNK, FRAME_FILE_LIST, FRAME_FOLDER_LIST, FRAME_RECORD,
    FRAME_REFUSED, MAX_REQUEST_BYTES,
};
use crate::{Error, Result};
use std::collections::{HashSet, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::sync::{Arc, Mutex, TryLockError};

/// The most requests [`fetch`] sends before it looks at what is still wanted.
const REQUESTS_PER_ROUND: usize = 64;

/// How many items of a file's list [`export`] looks at before it writes the
/// chunks among them that are new.
const EXPORTED_AT_ONCE: usize = 1 << 12;
/// The most items of a list that one answer shows.
const MAX_BRANCH_ITEMS: u64 = 16_384;
/// The most chunks that one answer sends.
const MAX_CHUNKS_PER_ANSWER: u64 = 256;

fn invalid(detail: &str) -> Error {
    Error::InvalidData {
        detail: detail.to_owned(),
    }
}

fn peer_error(detail: &str) -> Error {
    Error::Peer {
        detail: detail.to_owned(),
    }
}

const OTHER_KIND: Error = Error::NotWanted {
    what: "an answer of another kind than was asked for",
};
const TOO_MUCH: Error = Error::NotWanted {
    what: "more than was asked for",
};

/// The bytes of a branch's frame that are there whatever it shows: its first
/// byte, the hash algorithm byte, the list's count, the branch's start, how
/// many items it shows, and how many nodes it carries.
const BRANCH_FIXED_BYTES: usize = 24;

/// How many bytes of requests a [`StreamPeer`] sends ahead of their answers.
/// It is small on purpose. The other end answers one request before it reads
/// the next, so requests that are sent ahead wait in the connection, and a
/// connection that could not hold them would leave both ends waiting for
/// each other. Every connection holds this much.
pub const REQUESTS_AHEAD_BYTES: usize = 2048;

/// Refuses a frame that is longer than its asker takes.
fn within(limit: usize, frame: &[u8]) -> Result<()> {
    if frame.len() > limit {
        return Err(Error::LimitExceeded {
            what: "a frame",
            limit: limit as u64,
            requested: frame.len() as u64,
        });
    }
    Ok(())
}

/// The longest frame that shows `entries` entries of a folder.
fn folder_branch_limit(alg: HashAlg, entries: u64) -> usize {
    let carried = MAX_CARRIED_NODES * (alg.digest_len() + 10 + MAX_NAME_BYTES);
    usize::try_from(entries)
        .unwrap_or(usize::MAX)
        .saturating_mul(alg.max_entry_bytes())
        .saturating_add(BRANCH_FIXED_BYTES + carried)
}

/// The longest frame that shows `items` items of a file's list.
fn file_branch_limit(alg: HashAlg, items: u64) -> usize {
    let carried = MAX_CARRIED_NODES * (alg.digest_len() + 8);
    usize::try_from(items)
        .unwrap_or(usize::MAX)
        .saturating_mul(alg.list_item_bytes())
        .saturating_add(BRANCH_FIXED_BYTES + carried)
}

/// The most chunks that `length` bytes of a file can lie in. All of them but
/// the first and the last lie in the stretch whole, and no chunk but a
/// file's last is shorter than the tree's way of chunking allows.
fn most_chunks_in(chunking: Chunking, length: u64) -> u64 {
    let shortest = match chunking {
        Chunking::FastCdcV1 => FASTCDC_MIN_SIZE as u64 + 1,
        Chunking::FastCdc256kV1 => FASTCDC_256K_MIN_SIZE as u64 + 1,
        Chunking::Fixed(chunk) => u64::from(chunk.get()),
    };
    (length / shortest).saturating_add(2).min(MAX_LIST_ITEMS)
}

/// Something that answers requests: a connection to another machine, or a
/// [`Responder`] in this one.
pub trait Peer {
    /// Sends one request, and hands each frame of the answer to `on_frame`
    /// in the order the frames come. An error from `on_frame` ends the
    /// answer, and is what `ask` returns.
    ///
    /// `limit` is the longest frame the asker takes in answer. A frame that
    /// is longer is an error, and a peer on a connection refuses it by its
    /// length, before any of it is read.
    fn ask(
        &mut self,
        request: &[u8],
        limit: usize,
        on_frame: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()>;

    /// Sends several requests, each with its limit, and hands each frame to
    /// `on_frame` with the place of the request that it answers. Answers
    /// come in the order of the requests.
    ///
    /// This asks one at a time. A peer on a connection sends requests ahead
    /// of their answers, and saves the waiting between them.
    fn ask_all(
        &mut self,
        requests: &[(Vec<u8>, usize)],
        on_frame: &mut dyn FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        for (place, (request, limit)) in requests.iter().enumerate() {
            self.ask(request, *limit, &mut |frame| on_frame(place, frame))?;
        }
        Ok(())
    }
}

/// Approximate decoded bytes a responder keeps between requests, for each of
/// the three kinds it keeps, unless it is told otherwise: 64 MiB.
const RECENT_BYTES: u64 = 64 << 20;

/// The most lists of one kind that a responder keeps, however short.
const RECENT_LISTS: usize = 64;

/// The lists that were used last. Reading a list from the store and hashing
/// it takes a pass over the whole of it, so a list that was asked about is
/// kept for the next request. Lists are weighed by their estimated decoded
/// byte size, and the ones used longest ago go first.
struct Recent<T> {
    kept: Vec<(Hash, Arc<T>, u64)>,
}

impl<T> Recent<T> {
    fn new() -> Self {
        Self { kept: Vec::new() }
    }

    fn get(&mut self, hash: &Hash) -> Option<Arc<T>> {
        let at = self.kept.iter().position(|(kept, _, _)| kept == hash)?;
        let found = self.kept.remove(at);
        let value = Arc::clone(&found.1);
        self.kept.push(found);
        Some(value)
    }

    /// Keeps `value`, and lets go of older ones while the estimated decoded
    /// size exceeds `most` bytes or too many lists are kept. The newest one
    /// always stays.
    fn keep(&mut self, hash: Hash, value: Arc<T>, bytes: u64, most: u64) {
        self.kept.retain(|(kept, _, _)| *kept != hash);
        self.kept.push((hash, value, bytes.max(1)));
        let mut total: u64 = self
            .kept
            .iter()
            .fold(0_u64, |sum, (_, _, bytes)| sum.saturating_add(*bytes));
        while self.kept.len() > 1 && (total > most || self.kept.len() > RECENT_LISTS) {
            total = total.saturating_sub(self.kept.remove(0).2);
        }
    }
}

/// Answers requests from a store.
///
/// It answers for whatever the store holds, by hash. It gives what it has and
/// says so when it has nothing: a receiver never has to trust it, because a
/// receiver checks every answer.
///
/// One responder serves many threads at once.
pub struct Responder<'s> {
    store: &'s dyn Store,
    /// The files whose lists were read last.
    lists: Mutex<Recent<FileList>>,
    /// The files and the folders whose trees were built last. Showing a
    /// part of a long list needs its tree.
    files: Mutex<Recent<OpenFile>>,
    folders: Mutex<Recent<OpenFolder>>,
    /// The frame that the last chunk was sent in, filled again for the next.
    frame: Mutex<Vec<u8>>,
    /// Reads the chunks of an answer ahead of sending them, into frames
    /// that are filled again for the next answer.
    ahead: Mutex<ChunksAhead>,
    threads: usize,
    recent: u64,
    have: bool,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Fills `frame` with the frame of a chunk, from its start.
fn refill(frame: &mut Vec<u8>, chunk: &[u8]) {
    frame.clear();
    frame.push(FRAME_CHUNK);
    frame.extend_from_slice(chunk);
}

impl<'s> Responder<'s> {
    pub fn new(store: &'s dyn Store) -> Self {
        Self {
            store,
            lists: Mutex::new(Recent::new()),
            files: Mutex::new(Recent::new()),
            folders: Mutex::new(Recent::new()),
            frame: Mutex::new(Vec::new()),
            ahead: Mutex::new(ChunksAhead::new()),
            threads: 0,
            recent: RECENT_BYTES,
            have: true,
        }
    }

    /// Approximate decoded bytes of lists kept between requests, for each of
    /// the three kinds: files' lists, files' trees and folders' trees. A list
    /// that is not kept is read from the store and hashed again when it is
    /// next asked about, which takes a pass over the whole of it. The list
    /// that was used last is kept whatever its size. Defaults to 64 MiB.
    pub fn recent(mut self, bytes: u64) -> Self {
        self.recent = bytes;
        self
    }

    /// Whether a peer is told which chunks of a file are held here. Telling
    /// takes a look into the store for every chunk of the file, so a
    /// responder that serves strangers may leave it off. It then answers
    /// such a request as it does for a file it does not hold.
    pub fn have(mut self, on: bool) -> Self {
        self.have = on;
        self
    }

    /// How many threads read the chunks of one answer from the store, ahead
    /// of sending them: 1 is the thread that answers alone, and zero, the
    /// default, is one for each core. Several are worth it when reading a
    /// chunk takes longer than sending it, as from a disk to a fast
    /// receiver. With several, a responder keeps up to 64 MiB of memory
    /// between answers, to read the chunks of the next one into. A responder
    /// that serves many peers at once may give each answer one thread, which
    /// keeps memory for one chunk.
    pub fn threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self.ahead = Mutex::new(ChunksAhead::with_threads(threads));
        self
    }

    fn file_list(&self, file: &Hash) -> Result<Option<Arc<FileList>>> {
        if let Some(list) = lock(&self.lists).get(file) {
            return Ok(Some(list));
        }
        if let Some(open) = lock(&self.files).get(file) {
            return Ok(Some(open.shared_list()));
        }
        let Some(bytes) = self.store.get(Stored::FileList, file)? else {
            return Ok(None);
        };
        let list = FileList::decode(file.alg(), &bytes)
            .ok()
            .filter(|list| list.hash() == file)
            .ok_or_else(|| damaged("a stored file's list", file))?;
        let list = Arc::new(list);
        lock(&self.lists).keep(
            *file,
            Arc::clone(&list),
            list.estimated_bytes(),
            self.recent,
        );
        Ok(Some(list))
    }

    fn open_file(&self, file: &Hash) -> Result<Option<Arc<OpenFile>>> {
        if let Some(open) = lock(&self.files).get(file) {
            return Ok(Some(open));
        }
        // Looked up on a line of its own: the lock is let go before the
        // list is hashed, so that other threads are not kept waiting.
        let listed = lock(&self.lists).get(file);
        let open = match listed {
            Some(list) => OpenFile::shared(list)?,
            None => {
                let Some(bytes) = self.store.get(Stored::FileList, file)? else {
                    return Ok(None);
                };
                // Read and hashed once, for the list and for its tree.
                OpenFile::decode(file.alg(), &bytes)
                    .ok()
                    .filter(|open| open.list().hash() == file)
                    .ok_or_else(|| damaged("a stored file's list", file))?
            }
        };
        let open = Arc::new(open);
        let bytes = open.estimated_bytes();
        lock(&self.files).keep(*file, Arc::clone(&open), bytes, self.recent);
        Ok(Some(open))
    }

    fn open_folder(&self, folder: &Hash) -> Result<Option<Arc<OpenFolder>>> {
        if let Some(open) = lock(&self.folders).get(folder) {
            return Ok(Some(open));
        }
        let Some(bytes) = self.store.get(Stored::FolderList, folder)? else {
            return Ok(None);
        };
        let open = OpenFolder::decode(folder.alg(), &bytes)
            .ok()
            .filter(|open| open.list().hash() == folder)
            .ok_or_else(|| damaged("a stored folder's list", folder))?;
        let open = Arc::new(open);
        let bytes = open.estimated_bytes();
        lock(&self.folders).keep(*folder, Arc::clone(&open), bytes, self.recent);
        Ok(Some(open))
    }

    /// Hands `with` a frame to send chunks in. It is the responder's own,
    /// filled again for each chunk and from one request to the next: memory
    /// that is used again costs much less than fresh memory for every chunk,
    /// which a system has to find and clear first. A thread that finds it in
    /// use, by another thread or by an answer that this one is still giving,
    /// is given a frame of its own, and nobody waits for it.
    fn with_frame(&self, with: impl FnOnce(&mut Vec<u8>) -> Result<()>) -> Result<()> {
        match self.frame.try_lock() {
            Ok(mut kept) => with(&mut kept),
            // The frame is filled from its start each time, so nothing that a
            // thread left in it when it panicked is ever sent.
            Err(TryLockError::Poisoned(poisoned)) => with(&mut poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => with(&mut Vec::new()),
        }
    }

    /// Hands `with` what reads the chunks of an answer ahead of sending
    /// them. As with [`Responder::with_frame`], a thread that finds it in use
    /// is given one of its own.
    fn with_ahead(&self, with: impl FnOnce(&mut ChunksAhead) -> Result<()>) -> Result<()> {
        match self.ahead.try_lock() {
            Ok(mut kept) => with(&mut kept),
            // Each frame is filled from its start each time.
            Err(TryLockError::Poisoned(poisoned)) => with(&mut poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => with(&mut ChunksAhead::with_threads(self.threads)),
        }
    }

    /// Answers one request. Each frame of the answer is handed to
    /// `on_frame`. A request that is malformed is an error. A request for
    /// something the store does not hold is answered with a refusal.
    pub fn answer(
        &self,
        request: &[u8],
        on_frame: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let Some(&tag) = request.first() else {
            return Err(invalid("a request is empty"));
        };
        if request.len() > MAX_REQUEST_BYTES {
            return Err(Error::LimitExceeded {
                what: "a request",
                limit: MAX_REQUEST_BYTES as u64,
                requested: request.len() as u64,
            });
        }
        if !is_known_request_tag(tag) {
            return on_frame(&refused_frame(Refusal::NotSupported));
        }
        let not_held = refused_frame(Refusal::NotHeld);
        let out_of_range = refused_frame(Refusal::OutOfRange);
        match Request::decode(request)? {
            Request::Record(root) => match self.store.get(Stored::Record, root.as_hash())? {
                Some(bytes) => on_frame(&bytes),
                None => on_frame(&not_held),
            },
            Request::Folder(folder) => match self.store.get(Stored::FolderList, &folder)? {
                Some(bytes) => on_frame(&folder_list_frame(&bytes)),
                None => on_frame(&not_held),
            },
            Request::File(file) => match self.store.get(Stored::FileList, &file)? {
                Some(bytes) => on_frame(&file_list_frame(&bytes)),
                None => on_frame(&not_held),
            },
            Request::Chunk(chunk) => self.with_frame(|frame| {
                let held = lent(self.store, Stored::Chunk, &chunk, &mut |bytes| {
                    refill(frame, bytes);
                    Ok(())
                })?;
                on_frame(if held {
                    frame.as_slice()
                } else {
                    not_held.as_slice()
                })
            }),
            Request::FolderBranch {
                folder,
                start,
                count,
            } => {
                let Some(open) = self.open_folder(&folder)? else {
                    return on_frame(&not_held);
                };
                let total = open.list().count();
                if total == 0 {
                    return on_frame(&folder_branch_frame(&FolderBranch::empty(folder.alg())));
                }
                if start >= total {
                    return on_frame(&out_of_range);
                }
                let end = total.min(start + u64::from(count).min(MAX_BRANCH_ITEMS));
                on_frame(&folder_branch_frame(&open.open(start, end)?))
            }
            Request::FolderName { folder, name } => match self.open_folder(&folder)? {
                Some(open) => on_frame(&folder_branch_frame(&open.open_name(&name)?)),
                None => on_frame(&not_held),
            },
            Request::FileBranch { file, start, count } => {
                let Some(open) = self.open_file(&file)? else {
                    return on_frame(&not_held);
                };
                let total = open.list().count();
                if start >= total {
                    return on_frame(&out_of_range);
                }
                let end = total.min(start + u64::from(count).min(MAX_BRANCH_ITEMS));
                on_frame(&file_branch_frame(&open.open(start, end)?))
            }
            Request::FileBytes {
                file,
                offset,
                length,
            } => {
                let Some(open) = self.open_file(&file)? else {
                    return on_frame(&not_held);
                };
                let size = open.list().size();
                if offset >= size {
                    return on_frame(&out_of_range);
                }
                let (first, after) = open.chunks_for(offset, length.min(size - offset))?;
                let after = after.min(first + MAX_BRANCH_ITEMS);
                on_frame(&file_branch_frame(&open.open(first, after)?))
            }
            Request::Chunks { file, start, count } => {
                let Some(list) = self.file_list(&file)? else {
                    return on_frame(&not_held);
                };
                if start >= list.count() {
                    return on_frame(&out_of_range);
                }
                let count = u64::from(count).min(MAX_CHUNKS_PER_ANSWER) as usize;
                let items = &list.items()[start as usize..];
                let items = &items[..count.min(items.len())];
                // The chunks are read ahead, several at once, and sent in
                // their order. A frame is lent to `on_frame` for the call
                // only: the next chunk is read into it. A chunk that the
                // store holds with another length than the list gives cannot
                // be it, and is refused as one that is not held.
                self.with_ahead(|ahead| {
                    ahead.frames(self.store, items, &mut |frame| {
                        on_frame(frame.unwrap_or(not_held.as_slice()))
                    })
                })
            }
            Request::Have(file) => {
                if !self.have {
                    return on_frame(&not_held);
                }
                let Some(list) = self.file_list(&file)? else {
                    return on_frame(&not_held);
                };
                let mut map = HaveMap::new(list.count())?;
                for (number, item) in (0_u64..).zip(list.items()) {
                    if self.store.has(Stored::Chunk, &item.hash)? {
                        map.set(number)?;
                    }
                }
                on_frame(&have_frame(&map))
            }
        }
    }
}

impl Peer for Responder<'_> {
    fn ask(
        &mut self,
        request: &[u8],
        limit: usize,
        on_frame: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.answer(request, &mut |frame| {
            within(limit, frame)?;
            on_frame(frame)
        })
    }
}

/// Asks for one frame. A refusal, no frame and more than one frame are
/// errors.
fn ask_one(peer: &mut dyn Peer, request: &Request, limit: usize) -> Result<Vec<u8>> {
    let mut answer: Option<Vec<u8>> = None;
    peer.ask(&request.encode(), limit, &mut |frame| {
        if answer.is_some() {
            return Err(TOO_MUCH);
        }
        answer = Some(frame.to_vec());
        Ok(())
    })?;
    let frame = answer.ok_or_else(|| peer_error("gave no answer"))?;
    if frame.first() == Some(&FRAME_REFUSED) {
        return Err(match Frame::decode(&frame)? {
            Frame::Refused(Refusal::OutOfRange) => {
                peer_error("says that what was asked for lies outside the list or the file")
            }
            Frame::Refused(Refusal::NotSupported) => {
                peer_error("does not support what was asked for")
            }
            _ => peer_error("does not hold what was asked for"),
        });
    }
    Ok(frame)
}

/// Takes the whole tree with this root from a peer into a store.
///
/// It goes from the top down: the record, then each folder's entries and
/// each file's list, then the chunks, by their file and their numbers in it.
/// Whatever the store holds already is skipped by its hash, be it a chunk,
/// a file or a whole folder, and wherever it came from. Every answer has to
/// be exactly what was asked for, and is checked before it is kept.
///
/// A fetch that fails can be started again: it goes on from what the store
/// holds.
pub fn fetch(store: &dyn Store, root: &Root, peer: &mut dyn Peer) -> Result<Summary> {
    fetch_with(store, root, peer, IntakeOptions::new())
}

/// As [`fetch`], with explicit [`IntakeOptions`].
pub fn fetch_with(
    store: &dyn Store,
    root: &Root,
    peer: &mut dyn Peer,
    options: IntakeOptions,
) -> Result<Summary> {
    let mut intake = Intake::with_options(store, *root, options)?;
    // Chunks that come one after another are held, and taken in together
    // by several threads while the next ones come.
    let mut frames = [ChunkFrames::new(), ChunkFrames::new()];
    loop {
        let requests = intake.requests(REQUESTS_PER_ROUND);
        if requests.is_empty() {
            break;
        }
        // What each answer has to be is settled before anything is sent.
        // Nothing that comes in one round changes it: a round asks for each
        // thing once.
        let expected: Vec<Vec<Arrived>> = requests
            .iter()
            .map(|request| intake.expected(request))
            .collect();
        let asks: Vec<(Vec<u8>, usize)> = requests
            .iter()
            .map(|request| (request.encode(), intake.answer_limit(request)))
            .collect();
        let mut taken = vec![0_usize; requests.len()];
        let mut refused = vec![false; requests.len()];
        std::thread::scope(|scope| {
            let mut taking = TakingIn::new(scope, &mut intake, &mut frames);
            let asked = peer.ask_all(&asks, &mut |place, frame| {
                let (Some(expected), Some(taken), Some(refused)) = (
                    expected.get(place),
                    taken.get_mut(place),
                    refused.get_mut(place),
                ) else {
                    return Err(peer_error("answered a request that was not sent"));
                };
                if *refused {
                    return Err(peer_error("sent more after it refused"));
                }
                if frame.first() == Some(&FRAME_REFUSED) {
                    Frame::decode(frame)?;
                    *refused = true;
                    return Ok(());
                }
                let Some(expected) = expected.get(*taken) else {
                    return Err(TOO_MUCH);
                };
                if matches!(expected, Arrived::Chunk(_)) && frame.first() == Some(&FRAME_CHUNK) {
                    taking.hold_copy(frame, Some(*expected))?;
                } else {
                    // What came before is taken in first.
                    taking.intake()?.accept_expected(frame, *expected)?;
                }
                *taken += 1;
                Ok(())
            });
            // What came before a failure is taken in first, and its own
            // failure is the one given.
            taking.finish().and(asked)
        })?;
        if taken.contains(&0) {
            return Err(peer_error("does not hold what the tree needs"));
        }
    }
    intake.finish()
}

/// The most chunks one [`fetch_file`] request asks for.
const FILE_CHUNKS_PER_REQUEST: u32 = 64;

/// Fetches one file and all of its missing chunks from a peer into `store`,
/// given only the file's [`Target`] and its [`Chunking`] mode.
///
/// This is designed for workflows where an outer protocol (such as Nostr
/// Negentropy or a folder lookup) already knows which file targets are wanted
/// and needs verified chunk-level transfer without walking a full tree.
/// Chunks already held in `store` are skipped by hash, and every list and chunk
/// is verified before it is stored.
pub fn fetch_file(
    store: &dyn Store,
    file: &Target,
    chunking: Chunking,
    peer: &mut dyn Peer,
) -> Result<FileList> {
    fetch_file_with(store, file, chunking, peer, IntakeOptions::new())
}

/// As [`fetch_file`], with explicit [`IntakeOptions`].
pub fn fetch_file_with(
    store: &dyn Store,
    file: &Target,
    chunking: Chunking,
    peer: &mut dyn Peer,
    options: IntakeOptions,
) -> Result<FileList> {
    file.require(Kind::File)?;
    chunking.check()?;
    if !options.allow_fixed && !chunking.is_content_defined() {
        return Err(invalid("fixed chunking is for tests and is not enabled"));
    }

    // 1. Obtain and verify the FileList from the store or peer.
    let (list, fetched) = match load_file(store, file) {
        Ok(Some(list)) => {
            list.check_chunking(chunking)?;
            (list, None)
        }
        Ok(None) => fetch_file_list(file, chunking, peer)?,
        Err(Error::Corrupt { .. }) => {
            store.remove(Stored::FileList, &file.hash)?;
            fetch_file_list(file, chunking, peer)?
        }
        Err(error) => return Err(error),
    };

    // 2. Determine which unique chunks are missing from `store`.
    let mut seen: DigestMap<u32> = DigestMap::new(file.alg());
    let mut missing: Vec<(u64, ChunkRef)> = Vec::new();
    for (index, item) in list.items().iter().enumerate() {
        match seen.find_or_insert(&item.hash, || Ok(item.length))? {
            Some(&known_len) if known_len == item.length => continue,
            Some(&known_len) => {
                return Err(Error::SizeMismatch {
                    what: "a chunk that is listed with two lengths",
                    expected: u64::from(known_len),
                    actual: u64::from(item.length),
                });
            }
            None => {}
        }
        match store.size(Stored::Chunk, &item.hash)? {
            None => missing.push((index as u64, *item)),
            Some(size) if size == u64::from(item.length) => {}
            Some(size) => match store.get(Stored::Chunk, &item.hash)? {
                None => missing.push((index as u64, *item)),
                Some(bytes) if Hash::of(item.hash.alg(), &bytes) == item.hash => {
                    return Err(Error::SizeMismatch {
                        what: "a held chunk",
                        expected: u64::from(item.length),
                        actual: size,
                    });
                }
                Some(_) => {
                    store.remove(Stored::Chunk, &item.hash)?;
                    missing.push((index as u64, *item));
                }
            },
        }
    }

    // The list has passed its last check, so now it may be kept.
    if let Some(frame) = fetched {
        store.put(Stored::FileList, &file.hash, &frame[1..])?;
    }

    // 3. Fetch missing chunks in pipelined contiguous ranges, verifying every
    //    chunk against the verified FileList before storing it.
    let mut head = 0_usize;
    let mut retry: VecDeque<(u64, ChunkRef)> = VecDeque::new();
    while !retry.is_empty() || head < missing.len() {
        let mut runs: Vec<(u64, Vec<ChunkRef>)> = Vec::new();
        while runs.len() < REQUESTS_PER_ROUND {
            let first = if let Some(pair) = retry.pop_front() {
                pair
            } else if head < missing.len() {
                let pair = missing[head];
                head += 1;
                pair
            } else {
                break;
            };
            let (start, first_item) = first;
            let mut items = vec![first_item];
            while items.len() < FILE_CHUNKS_PER_REQUEST as usize {
                let want = start + items.len() as u64;
                if retry.front().is_some_and(|&(idx, _)| idx == want) {
                    if let Some((_, item)) = retry.pop_front() {
                        items.push(item);
                    }
                } else if retry.is_empty() && missing.get(head).is_some_and(|&(idx, _)| idx == want)
                {
                    items.push(missing[head].1);
                    head += 1;
                } else {
                    break;
                }
            }
            runs.push((start, items));
        }

        let asks: Vec<(Vec<u8>, usize)> = runs
            .iter()
            .map(|(start, items)| {
                let req = Request::Chunks {
                    file: file.hash,
                    start: *start,
                    count: items.len() as u32,
                };
                let longest = items
                    .iter()
                    .map(|item| item.length as usize)
                    .max()
                    .unwrap_or(0);
                (req.encode(), (longest + 1).max(2))
            })
            .collect();

        let mut taken = vec![0_usize; runs.len()];
        let mut refused = vec![false; runs.len()];
        peer.ask_all(&asks, &mut |place, frame| {
            let (Some((_, items)), Some(got), Some(was_refused)) = (
                runs.get(place),
                taken.get_mut(place),
                refused.get_mut(place),
            ) else {
                return Err(peer_error("answered a request that was not sent"));
            };
            if *was_refused {
                return Err(peer_error("sent more after it refused"));
            }
            match Frame::decode(frame)? {
                Frame::Refused(_) => {
                    *was_refused = true;
                }
                Frame::Chunk(bytes) => {
                    let item = items.get(*got).ok_or(TOO_MUCH)?;
                    check_chunk(item, bytes, "a chunk")?;
                    store.put(Stored::Chunk, &item.hash, bytes)?;
                    *got += 1;
                }
                _ => return Err(OTHER_KIND),
            }
            Ok(())
        })?;

        if taken.contains(&0) {
            return Err(peer_error("does not hold what the file needs"));
        }

        let mut leftovers: Vec<(u64, ChunkRef)> = Vec::new();
        for ((start, items), (got, was_refused)) in
            runs.into_iter().zip(taken.into_iter().zip(refused))
        {
            if got < items.len() {
                if was_refused {
                    return Err(peer_error("does not hold what the file needs"));
                }
                for (offset, item) in items.into_iter().enumerate().skip(got) {
                    leftovers.push((start + offset as u64, item));
                }
            }
        }
        if !leftovers.is_empty() {
            for item in leftovers.into_iter().rev() {
                retry.push_front(item);
            }
        }
    }

    Ok(list)
}

/// Asks for a file's list. It is not kept here: [`fetch_file_with`] still has
/// to hold it against itself and against the chunks that are held.
fn fetch_file_list(
    file: &Target,
    chunking: Chunking,
    peer: &mut dyn Peer,
) -> Result<(FileList, Option<Vec<u8>>)> {
    let most = chunking.count_bounds(file.size).1.min(MAX_LIST_ITEMS);
    let limit = usize::try_from(most)
        .unwrap_or(usize::MAX)
        .saturating_mul(file.alg().list_item_bytes())
        .saturating_add(1)
        .max(2);
    let frame = ask_one(peer, &Request::File(file.hash), limit)?;
    let Frame::FileList(body) = Frame::decode(&frame)? else {
        return Err(OTHER_KIND);
    };
    let list = FileList::decode(file.alg(), body)?;
    if *list.hash() != file.hash {
        return Err(Error::HashMismatch {
            what: "a file's list",
        });
    }
    if list.size() != file.size {
        return Err(Error::SizeMismatch {
            what: "a file's list",
            expected: file.size,
            actual: list.size(),
        });
    }
    list.check_chunking(chunking)?;
    Ok((list, Some(frame)))
}

/// A branch of a folder's entries, as a peer showed it and as it was checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entries {
    /// How many entries the folder has in all.
    pub total: u64,
    /// The place of the first entry here.
    pub start: u64,
    pub entries: Vec<Entry>,
}

/// Reads parts of one tree straight from a peer, with nothing kept.
///
/// It starts from a root that the caller trusts. Each thing it hands back
/// was shown by the peer and checked against that root: an entry by its
/// place in its folder, and bytes by their place in their file.
pub struct Remote<'p> {
    peer: &'p mut dyn Peer,
    root: Root,
    record: Record,
}

impl<'p> Remote<'p> {
    /// Asks the peer for the record of `root`, and checks it.
    pub fn open(peer: &'p mut dyn Peer, root: &Root) -> Result<Self> {
        Self::open_with(peer, root, IntakeOptions::new())
    }

    /// As [`Remote::open`], with explicit [`IntakeOptions`].
    pub fn open_with(peer: &'p mut dyn Peer, root: &Root, options: IntakeOptions) -> Result<Self> {
        let frame = ask_one(peer, &Request::Record(*root), root.alg().max_record_bytes())?;
        if Root::of_record(root.alg(), &frame) != *root {
            return Err(Error::HashMismatch { what: "a record" });
        }
        let record = Record::decode(&frame)?;
        if record.alg() != root.alg() {
            return Err(invalid(
                "a record uses another hash algorithm than its root",
            ));
        }
        if !options.allow_fixed && !record.chunking().is_content_defined() {
            return Err(invalid("fixed chunking is for tests and is not enabled"));
        }
        Ok(Self {
            peer,
            root: *root,
            record,
        })
    }

    pub fn root(&self) -> &Root {
        &self.root
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    /// What is under `name` in `folder`, or nothing when the folder has no
    /// such name. Either answer is proven by the one entry the peer shows.
    pub fn entry(&mut self, folder: &Target, name: &str) -> Result<Option<Entry>> {
        check_name(name)?;
        folder.require(Kind::Folder)?;
        folder.require_alg(self.root.alg())?;
        let frame = ask_one(
            self.peer,
            &Request::FolderName {
                folder: folder.hash,
                name: name.to_owned(),
            },
            folder_branch_limit(folder.alg(), 1),
        )?;
        let Frame::FolderBranch(branch) = Frame::decode(&frame)? else {
            return Err(OTHER_KIND);
        };
        Ok(branch.check_name(folder, name)?.cloned())
    }

    /// What is at `path` in the tree: names with `/` between them. One
    /// question is asked for each name on the way.
    pub fn lookup(&mut self, path: &str) -> Result<Option<Entry>> {
        let mut current = self.record.top();
        let mut found = None;
        for (folders_passed, name) in path.split('/').enumerate() {
            check_name(name)?;
            if current.kind != Kind::Folder {
                return Ok(None);
            }
            if folders_passed >= MAX_FOLDER_DEPTH {
                return Err(Error::TooDeep {
                    limit: MAX_FOLDER_DEPTH,
                });
            }
            let Some(entry) = self.entry(&current, name)? else {
                return Ok(None);
            };
            current = entry.target();
            found = Some(entry);
        }
        Ok(found)
    }

    /// Up to `count` entries of a folder, from place `start`. Fewer come
    /// back when the folder ends first, or when the peer gives fewer at a
    /// time. An empty folder gives none.
    pub fn entries(&mut self, folder: &Target, start: u64, count: u32) -> Result<Entries> {
        folder.require(Kind::Folder)?;
        folder.require_alg(self.root.alg())?;
        let request = Request::FolderBranch {
            folder: folder.hash,
            start,
            count,
        };
        let frame = ask_one(
            self.peer,
            &request,
            folder_branch_limit(folder.alg(), u64::from(count)),
        )?;
        let Frame::FolderBranch(branch) = Frame::decode(&frame)? else {
            return Err(OTHER_KIND);
        };
        branch.check(folder)?;
        if branch.count() != 0
            && (branch.start() != start || branch.entries().len() > count as usize)
        {
            return Err(Error::NotWanted {
                what: "a branch that was not asked for",
            });
        }
        Ok(Entries {
            total: branch.count(),
            start: branch.start(),
            entries: branch.entries().to_vec(),
        })
    }

    /// Writes `length` bytes of a file, from byte `offset`, to `out`.
    ///
    /// The peer shows the branch of the file's list that holds the stretch, and
    /// that proves each chunk's number and the byte it starts at. Then the
    /// chunks are asked for by their numbers, and each is checked against
    /// the list before any of its bytes is written. Nothing else of the file
    /// is taken.
    pub fn read(
        &mut self,
        file: &Target,
        offset: u64,
        length: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        file.require(Kind::File)?;
        file.require_alg(self.root.alg())?;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= file.size)
            .ok_or_else(|| invalid("a stretch of bytes is outside the file"))?;
        let chunking = self.record.chunking();
        let mut at = offset;
        while at < end {
            let request = Request::FileBytes {
                file: file.hash,
                offset: at,
                length: end - at,
            };
            let branch_limit = file_branch_limit(file.alg(), most_chunks_in(chunking, end - at));
            let frame = ask_one(self.peer, &request, branch_limit)?;
            let Frame::FileBranch(branch) = Frame::decode(&frame)? else {
                return Err(OTHER_KIND);
            };
            let branch_start = branch.check(file, Some(chunking))?;
            let items = branch.items();
            // The branch has to begin with the chunk that holds the first byte
            // still due, and may not reach past the chunk that holds the last.
            let before_last: u64 = items[..items.len() - 1]
                .iter()
                .map(|item| u64::from(item.length))
                .sum();
            let holds_first = branch_start <= at && at < branch_start + u64::from(items[0].length);
            if !holds_first || branch_start + before_last >= end {
                return Err(Error::NotWanted {
                    what: "a branch that does not hold the bytes asked for",
                });
            }
            let chunks = Request::Chunks {
                file: file.hash,
                start: branch.start(),
                count: items.len() as u32,
            };
            // No chunk that is due is longer than the longest in the branch.
            let longest = items
                .iter()
                .map(|item| item.length as usize)
                .max()
                .unwrap_or(0);
            let mut taken = 0_usize;
            let mut chunk_start = branch_start;
            let mut refused = false;
            self.peer.ask(&chunks.encode(), longest + 1, &mut |frame| {
                if refused {
                    return Err(peer_error("sent more after it refused"));
                }
                match Frame::decode(frame)? {
                    Frame::Refused(_) => refused = true,
                    Frame::Chunk(bytes) => {
                        let item = items.get(taken).ok_or(TOO_MUCH)?;
                        check_chunk(item, bytes, "a chunk")?;
                        let chunk_end = chunk_start + u64::from(item.length);
                        let from = (at - chunk_start) as usize;
                        let to = (end.min(chunk_end) - chunk_start) as usize;
                        out.write_all(&bytes[from..to])
                            .map_err(|source| Error::Stream {
                                operation: "write a file's bytes",
                                source,
                            })?;
                        at = end.min(chunk_end);
                        chunk_start = chunk_end;
                        taken += 1;
                    }
                    _ => return Err(OTHER_KIND),
                }
                Ok(())
            })?;
            if taken == 0 {
                return Err(peer_error("does not hold the chunks asked for"));
            }
        }
        Ok(())
    }

    /// Which chunks of a file the peer says it holds, one bit a chunk. This
    /// is what the peer says about itself: nothing proves it, and a chunk it
    /// claims is still checked when it comes. Only the number of chunks is
    /// held to what the file's size allows.
    pub fn have(&mut self, file: &Target) -> Result<HaveMap> {
        file.require(Kind::File)?;
        file.require_alg(self.root.alg())?;
        let chunking = self.record.chunking();
        let most = chunking.count_bounds(file.size).1.min(MAX_LIST_ITEMS);
        let limit = usize::try_from(most.div_ceil(8))
            .unwrap_or(usize::MAX)
            .saturating_add(9);
        let frame = ask_one(self.peer, &Request::Have(file.hash), limit)?;
        let Frame::Have(map) = Frame::decode(&frame)? else {
            return Err(OTHER_KIND);
        };
        chunking.check_count(file.size, map.count())?;
        Ok(map)
    }
}

/// Compact in-memory index entries accumulated during [`export`], specialized
/// by digest width so SHA-256 bundles never allocate 64-byte digest slots.
enum ExportIndex {
    Short(Vec<(u8, [u8; 32], u64, u32)>),
    Long(Vec<(u8, [u8; 64], u64, u32)>),
}

impl ExportIndex {
    fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => Self::Short(Vec::new()),
            HashAlg::Sha3_512 => Self::Long(Vec::new()),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Short(v) => v.len(),
            Self::Long(v) => v.len(),
        }
    }

    fn push(&mut self, tag: u8, hash: &Hash, offset: u64, frame_len: u32) {
        match self {
            Self::Short(v) => {
                let mut d = [0_u8; 32];
                d.copy_from_slice(hash.as_bytes());
                v.push((tag, d, offset, frame_len));
            }
            Self::Long(v) => {
                let mut d = [0_u8; 64];
                d.copy_from_slice(hash.as_bytes());
                v.push((tag, d, offset, frame_len));
            }
        }
    }

    fn write_sorted(self, out: &mut dyn Write) -> Result<()> {
        let failed = |source| Error::Stream {
            operation: "write a bundle index",
            source,
        };
        match self {
            Self::Short(mut entries) => {
                entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let mut buf = [0_u8; 1 + 32 + 8 + 4];
                for (tag, digest, offset, len) in entries {
                    buf[0] = tag;
                    buf[1..33].copy_from_slice(&digest);
                    buf[33..41].copy_from_slice(&offset.to_be_bytes());
                    buf[41..45].copy_from_slice(&len.to_be_bytes());
                    out.write_all(&buf).map_err(failed)?;
                }
            }
            Self::Long(mut entries) => {
                entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
                let mut buf = [0_u8; 1 + 64 + 8 + 4];
                for (tag, digest, offset, len) in entries {
                    buf[0] = tag;
                    buf[1..65].copy_from_slice(&digest);
                    buf[65..73].copy_from_slice(&offset.to_be_bytes());
                    buf[73..77].copy_from_slice(&len.to_be_bytes());
                    out.write_all(&buf).map_err(failed)?;
                }
            }
        }
        Ok(())
    }
}

/// Writes a whole tree to `out` as one deterministic stream: the `SCIONIC\x02`
/// header, the record, every list and chunk once (in preorder depth-first
/// parent-first order), a zero-length end-of-frames sentinel, a sorted
/// fixed-width lookup index, and a 28-byte `SCIONIDX` trailer, then flushes
/// `out`.
///
/// [`import`] streams and verifies the bundle sequentially without seeking;
/// [`crate::BundleStore`] seeks directly into the sorted index for O(log N)
/// random-access reads per lookup without unpacking. Wrap a bare `File` in a
/// [`std::io::BufWriter`] for best throughput on trees with many small files.
pub fn export(store: &dyn Store, root: &Root, out: &mut dyn Write) -> Result<()> {
    let alg = root.alg();
    let record = record_of(store, root)?;
    let write_err = |source| Error::Stream {
        operation: "write a bundle",
        source,
    };
    out.write_all(&BUNDLE_MAGIC).map_err(write_err)?;
    let mut offset = BUNDLE_MAGIC.len() as u64;
    let mut index = ExportIndex::new(alg);

    let record_bytes = record.encode();
    let record_len = u32::try_from(record_bytes.len()).map_err(|_| Error::LimitExceeded {
        what: "a frame",
        limit: u64::from(u32::MAX),
        requested: record_bytes.len() as u64,
    })?;
    write_frame(out, &record_bytes)?;
    index.push(FRAME_RECORD, root.as_hash(), offset, record_len);
    offset = offset
        .checked_add(4 + u64::from(record_len))
        .ok_or(Error::SizeOverflow {
            field: "bundle offset",
        })?;

    let mut lists: HashSet<(Kind, Hash)> = HashSet::new();
    let mut chunks: DigestMap<()> = DigestMap::new(alg);
    let recorded = usize::try_from(record.totals().chunks).unwrap_or(usize::MAX);
    let mut new: Vec<ChunkRef> = Vec::new();
    let mut ahead = ChunksAhead::new();
    let mut pending = vec![record.top()];
    while let Some(target) = pending.pop() {
        if !lists.insert((target.kind, target.hash)) {
            continue;
        }
        match target.kind {
            Kind::Folder => {
                let list = folder_of(store, &target)?;
                let encoded = list.encode();
                let frame_len =
                    u32::try_from(encoded.len() + 1).map_err(|_| Error::LimitExceeded {
                        what: "a frame",
                        limit: u64::from(u32::MAX),
                        requested: encoded.len() as u64 + 1,
                    })?;
                write_framed(out, FRAME_FOLDER_LIST, &encoded)?;
                index.push(FRAME_FOLDER_LIST, &target.hash, offset, frame_len);
                offset =
                    offset
                        .checked_add(4 + u64::from(frame_len))
                        .ok_or(Error::SizeOverflow {
                            field: "bundle offset",
                        })?;
                pending.extend(list.entries().iter().rev().map(Entry::target));
            }
            Kind::File => {
                let list = file_of(store, &target)?;
                let encoded = list.encode();
                let frame_len =
                    u32::try_from(encoded.len() + 1).map_err(|_| Error::LimitExceeded {
                        what: "a frame",
                        limit: u64::from(u32::MAX),
                        requested: encoded.len() as u64 + 1,
                    })?;
                write_framed(out, FRAME_FILE_LIST, &encoded)?;
                index.push(FRAME_FILE_LIST, &target.hash, offset, frame_len);
                offset =
                    offset
                        .checked_add(4 + u64::from(frame_len))
                        .ok_or(Error::SizeOverflow {
                            field: "bundle offset",
                        })?;
                let left = recorded.saturating_sub(chunks.len());
                chunks.reserve(list.items().len().min(left));
                for items in list.items().chunks(EXPORTED_AT_ONCE) {
                    new.clear();
                    for item in items {
                        if chunks.find_or_insert(&item.hash, || Ok(()))?.is_none() {
                            new.push(*item);
                        }
                    }
                    ahead.lend(store, &new, &mut |place, bytes| {
                        let frame_len =
                            u32::try_from(bytes.len() + 1).map_err(|_| Error::LimitExceeded {
                                what: "a frame",
                                limit: u64::from(u32::MAX),
                                requested: bytes.len() as u64 + 1,
                            })?;
                        write_framed(out, FRAME_CHUNK, bytes)?;
                        index.push(FRAME_CHUNK, &new[place].hash, offset, frame_len);
                        offset = offset.checked_add(4 + u64::from(frame_len)).ok_or(
                            Error::SizeOverflow {
                                field: "bundle offset",
                            },
                        )?;
                        Ok(())
                    })?;
                }
            }
        }
    }

    // End-of-frames sentinel (0u32), entry_count (u64 BE), sorted index, and
    // 28-byte trailer.
    write_end(out)?;
    let entry_count = index.len() as u64;
    out.write_all(&entry_count.to_be_bytes())
        .map_err(write_err)?;
    let index_offset = offset.checked_add(12).ok_or(Error::SizeOverflow {
        field: "bundle offset",
    })?;
    index.write_sorted(out)?;

    let mut trailer = [0_u8; BUNDLE_TRAILER_BYTES];
    trailer[0] = alg.code();
    trailer[4..12].copy_from_slice(&entry_count.to_be_bytes());
    trailer[12..20].copy_from_slice(&index_offset.to_be_bytes());
    trailer[20..28].copy_from_slice(&BUNDLE_INDEX_MAGIC);
    out.write_all(&trailer).map_err(write_err)?;
    out.flush().map_err(write_err)
}

/// Reads a bundle that [`export`] wrote, and takes the tree with this root
/// from it into a store. Every frame goes through the same checks as a
/// frame from a peer, and the index and trailer are verified in a single
/// sequential pass without seeking (including full constant-memory
/// verification that every index row matches the streamed frames). A frame
/// for something the store holds already is passed over. A frame that
/// nothing in the tree names is an error. A refused import may leave valid
/// objects verified before the failure in the store.
pub fn import(store: &dyn Store, root: &Root, input: &mut dyn Read) -> Result<Summary> {
    import_with(store, root, input, IntakeOptions::new())
}

/// As [`import`], with explicit [`IntakeOptions`].
pub fn import_with(
    store: &dyn Store,
    root: &Root,
    input: &mut dyn Read,
    options: IntakeOptions,
) -> Result<Summary> {
    let mut magic = [0_u8; 8];
    input
        .read_exact(&mut magic)
        .map_err(|source| Error::Stream {
            operation: "read a bundle",
            source,
        })?;
    if magic != BUNDLE_MAGIC {
        return Err(invalid("a stream does not start as a bundle does"));
    }
    let mut intake = Intake::with_options(store, *root, options)?;
    intake.enable_bundle_check();
    // Chunks that come one after another are held, and taken in together
    // by several threads while the next ones are read, once the record is
    // in. Each frame is read after the chunk frames that are held, and one
    // more buffer takes every other frame of the bundle.
    let mut frames = [ChunkFrames::new(), ChunkFrames::new()];
    let mut frame = Vec::new();
    // What the intake takes changes only when it takes a frame that is not
    // a chunk's, and those are taken here.
    let mut limit = intake.frame_limit();
    let mut recorded = intake.record().is_some();
    let mut offset = BUNDLE_MAGIC.len() as u64;
    let mut frames_seen = 0_u64;
    std::thread::scope(|scope| {
        let mut taking = TakingIn::new(scope, &mut intake, &mut frames);
        let read = loop {
            let next = match taking.read_next(input, limit) {
                Ok(next) => next,
                Err(error) => break Err(error),
            };
            match next {
                Next::Frame => {
                    let frame_offset = offset;
                    let frame_len = taking.next_frame_len() as u64;
                    offset = match offset.checked_add(4 + frame_len) {
                        Some(next_offset) => next_offset,
                        None => {
                            break Err(Error::SizeOverflow {
                                field: "bundle offset",
                            });
                        }
                    };
                    frames_seen += 1;
                    if recorded && taking.next_is_chunk() {
                        if let Err(error) = taking.hold_at(None, frame_offset) {
                            break Err(error);
                        }
                    } else {
                        // What came before is taken in first.
                        taking.take_next(&mut frame);
                        let accepted = taking.intake().and_then(|intake| {
                            intake.accept_at(&frame, frame_offset)?;
                            limit = intake.frame_limit();
                            recorded = intake.record().is_some();
                            Ok(())
                        });
                        if let Err(error) = accepted {
                            break Err(error);
                        }
                    }
                }
                Next::End => break Ok(()),
                Next::Closed => break Err(invalid("a bundle ended before its index")),
            }
        };
        // What came before a failure is taken in first, and its own failure
        // is the one given.
        taking.finish().and(read)
    })?;
    let mut bundle_check = intake.take_bundle_check().ok_or(Error::Invariant {
        detail: "bundle stream check missing after import",
    })?;
    let summary = intake.finish()?;
    verify_stream_bundle_footer(
        input,
        root,
        &summary,
        offset,
        frames_seen,
        &mut bundle_check,
    )?;
    Ok(summary)
}

fn read_bundle_exact(input: &mut dyn Read, buf: &mut [u8]) -> Result<()> {
    input.read_exact(buf).map_err(|source| {
        if source.kind() == ErrorKind::UnexpectedEof {
            invalid("a bundle index or trailer is cut short")
        } else {
            Error::Stream {
                operation: "read a bundle index",
                source,
            }
        }
    })
}

/// Validates the sorted bundle index and 28-byte trailer in O(1) memory on a
/// streaming reader positioned immediately after the `0u32` sentinel, proving
/// that every index entry matches the streamed frames.
fn verify_stream_bundle_footer(
    input: &mut dyn Read,
    root: &Root,
    summary: &Summary,
    frames_end: u64,
    frames_seen: u64,
    bundle_check: &mut BundleStreamCheck,
) -> Result<()> {
    let alg = root.alg();
    let dlen = alg.digest_len();
    let expected_entries = 1_u64
        .checked_add(summary.folders)
        .and_then(|v| v.checked_add(summary.files))
        .and_then(|v| v.checked_add(summary.record.totals().chunks))
        .ok_or(Error::SizeOverflow {
            field: "bundle entries",
        })?;
    let mut count_bytes = [0_u8; 8];
    read_bundle_exact(input, &mut count_bytes)?;
    let entry_count = u64::from_be_bytes(count_bytes);
    if entry_count != expected_entries
        || entry_count > frames_seen
        || bundle_check.unique_frames() != expected_entries
    {
        return Err(invalid(
            "a bundle index entry count does not match the tree",
        ));
    }

    let width = bundle_entry_bytes(alg);
    let mut raw = [0_u8; 1 + MAX_DIGEST_BYTES + 8 + 4];
    let mut prev_tag = 0_u8;
    let mut prev_digest = [0_u8; MAX_DIGEST_BYTES];
    for idx in 0..entry_count {
        read_bundle_exact(input, &mut raw[..width])?;
        let tag = raw[0];
        let digest = &raw[1..1 + dlen];
        let frame_offset = u64::from_be_bytes(raw[1 + dlen..1 + dlen + 8].try_into().unwrap());
        let frame_len = u32::from_be_bytes(raw[1 + dlen + 8..1 + dlen + 12].try_into().unwrap());
        let list_bytes = summary.record.totals().list_bytes;
        validate_frame_bounds(alg, frames_end, list_bytes, tag, frame_offset, frame_len)?;
        if idx == 0 {
            if tag != FRAME_RECORD
                || frame_offset != BUNDLE_MAGIC.len() as u64
                || Some(frame_len) != bundle_check.record_frame_len()
                || digest != root.as_hash().as_bytes()
            {
                return Err(invalid(
                    "a bundle index must begin with the tree record at offset 8",
                ));
            }
        } else {
            if tag == FRAME_RECORD {
                return Err(invalid("a bundle index holds more than one record"));
            }
            if tag < prev_tag || (tag == prev_tag && digest <= &prev_digest[..dlen]) {
                return Err(invalid(
                    "a bundle index is not strictly sorted by kind and digest",
                ));
            }
        }
        bundle_check.sub_index(tag, digest, frame_offset, frame_len);
        prev_tag = tag;
        prev_digest[..dlen].copy_from_slice(digest);
    }
    if !bundle_check.is_balanced() {
        return Err(invalid("a bundle index does not match its frames"));
    }

    let mut trailer = [0_u8; BUNDLE_TRAILER_BYTES];
    read_bundle_exact(input, &mut trailer)?;
    let expected_index_offset = frames_end.checked_add(12).ok_or(Error::SizeOverflow {
        field: "bundle offset",
    })?;
    if trailer[0] != alg.code()
        || trailer[1..4] != [0, 0, 0]
        || u64::from_be_bytes(trailer[4..12].try_into().unwrap()) != entry_count
        || u64::from_be_bytes(trailer[12..20].try_into().unwrap()) != expected_index_offset
        || trailer[20..28] != BUNDLE_INDEX_MAGIC
    {
        return Err(invalid("a bundle trailer does not match its index"));
    }

    // Refuse any trailing bytes after the trailer.
    let mut extra = [0_u8; 1];
    loop {
        match input.read(&mut extra) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(invalid("a bundle has bytes after its trailer")),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(source) => {
                return Err(Error::Stream {
                    operation: "read a bundle trailer",
                    source,
                });
            }
        }
    }
}

/// Answers the requests that come in on a connection, until it ends.
///
/// A request comes as a frame does: its length in four bytes, and then its
/// bytes. The answer goes out as its frames, each with its length before it,
/// and then a length of zero. Requests are answered one at a time, in the
/// order they come.
///
/// A request that is malformed or too long ends the serving with an error.
/// What is not held is answered with a refusal, and the serving goes on.
pub fn serve(store: &dyn Store, input: &mut dyn Read, output: &mut dyn Write) -> Result<()> {
    let responder = Responder::new(store);
    let mut request = Vec::new();
    loop {
        match read_next(input, MAX_REQUEST_BYTES, &mut request)? {
            Next::Frame => {}
            Next::End => return Err(invalid("a request is empty")),
            Next::Closed => return Ok(()),
        }
        responder.answer(&request, &mut |frame| write_frame(output, frame))?;
        write_end(output)?;
        output.flush().map_err(|source| Error::Stream {
            operation: "send an answer",
            source,
        })?;
    }
}

/// A peer at the other end of a connection, where [`serve`] answers.
///
/// `input` is what the other end sends, and `output` is what it reads. An
/// answer that is left half read, because a frame of it was refused, leaves
/// the connection where nobody knows what comes next. Nothing more is asked
/// on it then: open a new one.
pub struct StreamPeer<R, W> {
    input: R,
    output: W,
    broken: bool,
    /// One buffer for every frame that is read, from answer to answer.
    frame: Vec<u8>,
}

impl<R: Read, W: Write> StreamPeer<R, W> {
    pub fn new(input: R, output: W) -> Self {
        Self {
            input,
            output,
            broken: false,
            frame: Vec::new(),
        }
    }
}

impl<R: Read, W: Write> Peer for StreamPeer<R, W> {
    fn ask(
        &mut self,
        request: &[u8],
        limit: usize,
        on_frame: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        self.ask_all(&[(request.to_vec(), limit)], &mut |_, frame| {
            on_frame(frame)
        })
    }

    fn ask_all(
        &mut self,
        requests: &[(Vec<u8>, usize)],
        on_frame: &mut dyn FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.broken {
            return Err(peer_error(
                "is on a connection that an earlier answer left half read",
            ));
        }
        self.broken = true;
        let mut answered = 0;
        while answered < requests.len() {
            // Send ahead what the connection is sure to hold, and one
            // request at the least.
            let mut sent = answered;
            let mut ahead = 0;
            while let Some((request, _)) = requests.get(sent) {
                let bytes = request.len() + 4;
                if sent > answered && ahead + bytes > REQUESTS_AHEAD_BYTES {
                    break;
                }
                write_frame(&mut self.output, request)?;
                ahead += bytes;
                sent += 1;
            }
            self.output.flush().map_err(|source| Error::Stream {
                operation: "send a request",
                source,
            })?;
            for (place, (_, limit)) in requests.iter().enumerate().take(sent).skip(answered) {
                loop {
                    match read_next(&mut self.input, *limit, &mut self.frame)? {
                        Next::Frame => on_frame(place, &self.frame)?,
                        Next::End => break,
                        Next::Closed => {
                            return Err(peer_error("closed the connection inside an answer"));
                        }
                    }
                }
            }
            answered = sent;
        }
        self.broken = false;
        Ok(())
    }
}
