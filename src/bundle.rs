//! Read-only random-access [`Store`] backed directly by a `SCIONIC\x02`
//! indexed bundle.
//!
//! Every bundle written by [`crate::export`] starts with its frames in
//! parent-first order (so [`crate::import`] can stream and verify it without
//! seeking) and ends with a sorted fixed-width lookup index plus a 28-byte
//! trailer. [`BundleStore`] reads that trailer in O(1) seeks and serves any
//! record, list, or chunk straight out of the bundle using a bounded O(1)-memory
//! index block cache (at most O(log N) seeks worst case, typically 0–1 reads on
//! honest trees) without unpacking or loading the full index into memory.
//! File-backed stores use positioned reads (`pread` on Unix, `seek_read` on
//! Windows) so parallel verifiers and readers scale across cores without a
//! shared reader lock.
//!
//! Like any [`Store`], low-level [`Store::get`], [`Store::lend`], and
//! [`Store::read_into`] calls check frame bounds, kind, and length without
//! re-hashing every returned payload; higher-level readers ([`crate::verify`],
//! [`crate::lookup`], [`crate::read_file`], [`crate::Responder`]) verify every
//! hash against a trusted root or target. Callers invoking `Store::get`
//! directly on an untrusted bundle must check the hash themselves.

use crate::format::{Record, MAX_CHUNK_BYTES};
use crate::hash::{Hash, HashAlg, Root, MAX_DIGEST_BYTES};
use crate::store::{Store, Stored};
use crate::wire::{
    bundle_entry_bytes, BUNDLE_INDEX_MAGIC, BUNDLE_MAGIC, BUNDLE_TRAILER_BYTES, FRAME_CHUNK,
    FRAME_FILE_LIST, FRAME_FOLDER_LIST, FRAME_RECORD,
};
use crate::{io_error, Error, Result};
use std::cmp::Ordering;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

const MAX_ENTRY_BYTES: usize = 1 + MAX_DIGEST_BYTES + 8 + 4;
/// Maximum byte size of one cached index block (8 KiB -> 182 SHA-256 entries
/// or 106 SHA3-512 entries per block).
const INDEX_BLOCK_BYTES: usize = 8 * 1024;
/// Number of independently locked cache shards (16 shards x 16 slots = 256
/// blocks = at most ~2 MiB total, strictly O(1) memory).
const INDEX_CACHE_SHARDS: usize = 16;
const INDEX_CACHE_SLOTS_PER_SHARD: usize = 16;
/// Frames up to this payload+tag size are read together with their 4-byte
/// length header in one positioned read even in `get` / `read_into`.
const SINGLE_READ_COPY_LIMIT: usize = 64 * 1024;
/// Pooled reusable scratch buffers for parallel `lend` / small `read_into`
/// calls, capped in both count and total capacity.
const MAX_SCRATCH_BUFS: usize = 16;
const MAX_SCRATCH_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_SCRATCH_BUF_BYTES: usize = MAX_CHUNK_BYTES + 16;

fn invalid(detail: impl Into<String>) -> Error {
    Error::InvalidData {
        detail: detail.into(),
    }
}

fn stream_error(operation: &'static str, source: std::io::Error) -> Error {
    if source.kind() == ErrorKind::UnexpectedEof {
        invalid("a bundle is cut short")
    } else {
        Error::Stream { operation, source }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) const fn stored_frame_tag(kind: Stored) -> u8 {
    match kind {
        Stored::Record => FRAME_RECORD,
        Stored::FileList => FRAME_FILE_LIST,
        Stored::FolderList => FRAME_FOLDER_LIST,
        Stored::Chunk => FRAME_CHUNK,
    }
}

pub(crate) const fn min_frame_len(alg: HashAlg, kind_tag: u8) -> Option<usize> {
    match kind_tag {
        FRAME_RECORD => Some(alg.record_fixed_bytes()),
        FRAME_FILE_LIST | FRAME_FOLDER_LIST => Some(1),
        FRAME_CHUNK => Some(2),
        _ => None,
    }
}

/// No list of a tree is longer than its record says that all of its lists are
/// together, so a longer one is refused before its bytes are read.
pub(crate) const fn max_frame_len(alg: HashAlg, kind_tag: u8, list_bytes: u64) -> Option<u64> {
    match kind_tag {
        FRAME_RECORD => Some(alg.max_record_bytes() as u64),
        FRAME_CHUNK => Some(MAX_CHUNK_BYTES as u64 + 1),
        FRAME_FILE_LIST | FRAME_FOLDER_LIST => Some(list_bytes.saturating_add(1)),
        _ => None,
    }
}

enum Backend<R> {
    #[cfg(any(unix, windows))]
    File(File),
    Seek(Mutex<R>),
}

impl<R: Read + Seek + Send> Backend<R> {
    fn read_exact_at(
        &self,
        offset: u64,
        mut dest: &mut [u8],
        operation: &'static str,
    ) -> Result<()> {
        if dest.is_empty() {
            return Ok(());
        }
        match self {
            #[cfg(unix)]
            Backend::File(file) => {
                use std::os::unix::fs::FileExt;
                let mut pos = offset;
                while !dest.is_empty() {
                    match file.read_at(dest, pos) {
                        Ok(0) => return Err(invalid("a bundle is cut short")),
                        Ok(n) => {
                            pos = pos
                                .checked_add(n as u64)
                                .ok_or_else(|| invalid("a bundle offset overflows"))?;
                            dest = &mut dest[n..];
                        }
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => return Err(stream_error(operation, err)),
                    }
                }
                Ok(())
            }
            #[cfg(windows)]
            Backend::File(file) => {
                use std::os::windows::fs::FileExt;
                let mut pos = offset;
                while !dest.is_empty() {
                    match file.seek_read(dest, pos) {
                        Ok(0) => return Err(invalid("a bundle is cut short")),
                        Ok(n) => {
                            pos = pos
                                .checked_add(n as u64)
                                .ok_or_else(|| invalid("a bundle offset overflows"))?;
                            dest = &mut dest[n..];
                        }
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(err) => return Err(stream_error(operation, err)),
                    }
                }
                Ok(())
            }
            Backend::Seek(reader) => {
                let mut guard = lock(reader);
                guard
                    .seek(SeekFrom::Start(offset))
                    .map_err(|source| stream_error(operation, source))?;
                guard
                    .read_exact(dest)
                    .map_err(|source| stream_error(operation, source))?;
                Ok(())
            }
        }
    }
}

struct CachedBlock {
    block_idx: u64,
    data: Arc<[u8]>,
}

struct IndexCache {
    shards: [Mutex<[Option<CachedBlock>; INDEX_CACHE_SLOTS_PER_SHARD]>; INDEX_CACHE_SHARDS],
}

impl IndexCache {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(std::array::from_fn(|_| None))),
        }
    }

    fn get(&self, block_idx: u64) -> Option<Arc<[u8]>> {
        let shard = (block_idx as usize) & (INDEX_CACHE_SHARDS - 1);
        let slot = ((block_idx as usize) >> 4) & (INDEX_CACHE_SLOTS_PER_SHARD - 1);
        let guard = lock(&self.shards[shard]);
        guard[slot]
            .as_ref()
            .filter(|entry| entry.block_idx == block_idx)
            .map(|entry| Arc::clone(&entry.data))
    }

    fn insert(&self, block_idx: u64, data: Arc<[u8]>) {
        let shard = (block_idx as usize) & (INDEX_CACHE_SHARDS - 1);
        let slot = ((block_idx as usize) >> 4) & (INDEX_CACHE_SLOTS_PER_SHARD - 1);
        let mut guard = lock(&self.shards[shard]);
        guard[slot] = Some(CachedBlock { block_idx, data });
    }
}

#[derive(Default)]
struct ScratchPool {
    bufs: Vec<Vec<u8>>,
    total_cap: usize,
}

enum BlockSearch {
    Found(u64, u32),
    Missing,
    Before(u64),
    After(u64),
}

/// A read-only [`Store`] backed directly by a `SCIONIC\x02` indexed bundle.
///
/// Opening a bundle performs O(1) seeks to validate the magic header, footer
/// trailer, end-of-frames sentinel, and root record. Subsequent lookups search
/// the sorted fixed-width index using a bounded O(1)-memory index block cache
/// (at most O(log N) seeks worst case, typically 0–1 reads on honest trees), so
/// large bundles can be inspected, verified, read by range, or served via
/// [`crate::Responder`] without unpacking them first.
pub struct BundleStore<R = File> {
    backend: Backend<R>,
    index_cache: IndexCache,
    splits_ready: AtomicBool,
    folder_start: AtomicU64,
    chunk_start: AtomicU64,
    scratch: Mutex<ScratchPool>,
    root: Root,
    alg: HashAlg,
    record_frame_len: u32,
    list_bytes: u64,
    frames_end: u64,
    index_offset: u64,
    entry_count: u64,
    entries_per_block: u64,
}

impl BundleStore<File> {
    /// Opens an indexed `SCIONIC\x02` bundle file on disk as a read-only
    /// [`Store`].
    ///
    /// On Unix and Windows, reads use positioned file I/O (`pread` /
    /// `seek_read`) with no shared reader mutex, allowing concurrent verifiers
    /// and readers to run in parallel across CPU cores.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut file = File::open(path).map_err(|error| io_error("open", path, error))?;
        let meta = validate_bundle_header(&mut file)?;
        #[cfg(any(unix, windows))]
        let backend = Backend::File(file);
        #[cfg(not(any(unix, windows)))]
        let backend = Backend::Seek(Mutex::new(file));
        Ok(Self::from_validated(backend, meta))
    }
}

struct ValidatedHeader {
    root: Root,
    alg: HashAlg,
    record_frame_len: u32,
    list_bytes: u64,
    frames_end: u64,
    index_offset: u64,
    entry_count: u64,
}

fn validate_bundle_header<R: Read + Seek>(reader: &mut R) -> Result<ValidatedHeader> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|source| stream_error("seek a bundle", source))?;
    let mut magic = [0_u8; 8];
    reader
        .read_exact(&mut magic)
        .map_err(|source| stream_error("read a bundle header", source))?;
    if magic != BUNDLE_MAGIC {
        return Err(invalid("a stream does not start as a bundle does"));
    }

    let file_len = reader
        .seek(SeekFrom::End(0))
        .map_err(|source| stream_error("seek a bundle", source))?;
    let min_bundle = (BUNDLE_MAGIC.len() + 12 + BUNDLE_TRAILER_BYTES) as u64;
    if file_len < min_bundle {
        return Err(invalid("a bundle is too short to hold its index trailer"));
    }

    reader
        .seek(SeekFrom::Start(file_len - BUNDLE_TRAILER_BYTES as u64))
        .map_err(|source| stream_error("seek a bundle trailer", source))?;
    let mut trailer = [0_u8; BUNDLE_TRAILER_BYTES];
    reader
        .read_exact(&mut trailer)
        .map_err(|source| stream_error("read a bundle trailer", source))?;

    if trailer[20..28] != BUNDLE_INDEX_MAGIC {
        return Err(invalid("a bundle has no valid index trailer magic"));
    }
    if trailer[1..4] != [0, 0, 0] {
        return Err(invalid("a bundle trailer has non-zero reserved bytes"));
    }
    let alg = HashAlg::from_code(trailer[0])
        .ok_or_else(|| invalid("a bundle trailer names an unknown hash algorithm"))?;
    let entry_count = u64::from_be_bytes(trailer[4..12].try_into().unwrap());
    let index_offset = u64::from_be_bytes(trailer[12..20].try_into().unwrap());
    if entry_count == 0 {
        return Err(invalid("a bundle index has no entries"));
    }

    let entry_width = bundle_entry_bytes(alg) as u64;
    let index_bytes = entry_count
        .checked_mul(entry_width)
        .ok_or_else(|| invalid("a bundle index overflows its length"))?;
    let frames_end = index_offset
        .checked_sub(12)
        .ok_or_else(|| invalid("a bundle index offset lies before its header"))?;
    let expected_end = index_offset
        .checked_add(index_bytes)
        .and_then(|v| v.checked_add(BUNDLE_TRAILER_BYTES as u64))
        .ok_or_else(|| invalid("a bundle index overflows the file"))?;
    if expected_end != file_len {
        return Err(invalid("a bundle index geometry does not match its length"));
    }
    let min_frames_end = 8_u64 + 4 + alg.record_fixed_bytes() as u64;
    if frames_end < min_frames_end {
        return Err(invalid("a bundle frame section is too short for a record"));
    }

    // Verify the end-of-frames sentinel (0u32) and entry_count header right
    // before the index entries.
    reader
        .seek(SeekFrom::Start(frames_end))
        .map_err(|source| stream_error("seek a bundle sentinel", source))?;
    let mut sep = [0_u8; 12];
    reader
        .read_exact(&mut sep)
        .map_err(|source| stream_error("read a bundle sentinel", source))?;
    if sep[..4] != [0, 0, 0, 0] {
        return Err(invalid("a bundle is missing its end-of-frames sentinel"));
    }
    let header_count = u64::from_be_bytes(sep[4..12].try_into().unwrap());
    if header_count != entry_count {
        return Err(invalid(
            "a bundle index entry count disagrees with its trailer",
        ));
    }

    // Entry 0 must be the single root Record at offset 8.
    let mut raw = [0_u8; MAX_ENTRY_BYTES];
    let width = entry_width as usize;
    reader
        .read_exact(&mut raw[..width])
        .map_err(|source| stream_error("read a bundle index entry", source))?;
    let (kind0, digest0, offset0, len0) = decode_index_entry(alg, &raw[..width]);
    if kind0 != FRAME_RECORD || offset0 != BUNDLE_MAGIC.len() as u64 {
        return Err(invalid(
            "a bundle index must start with the tree record at offset 8",
        ));
    }
    let len0_usize = len0 as usize;
    if len0_usize < alg.record_fixed_bytes()
        || len0_usize > alg.max_record_bytes()
        || offset0
            .checked_add(4)
            .and_then(|v| v.checked_add(u64::from(len0)))
            .is_none_or(|end| end > frames_end)
    {
        return Err(invalid("a bundle record index entry is out of bounds"));
    }

    // If there is a second entry, it must not be another Record.
    if entry_count > 1 {
        let mut raw1 = [0_u8; MAX_ENTRY_BYTES];
        reader
            .read_exact(&mut raw1[..width])
            .map_err(|source| stream_error("read a bundle index entry", source))?;
        if raw1[0] == FRAME_RECORD {
            return Err(invalid("a bundle index holds more than one record"));
        }
    }

    // Read and verify the root record frame at offset 8.
    let mut record_frame = vec![0_u8; 4 + len0_usize];
    reader
        .seek(SeekFrom::Start(offset0))
        .map_err(|source| stream_error("seek a bundle frame", source))?;
    reader
        .read_exact(&mut record_frame)
        .map_err(|source| stream_error("read a bundle record", source))?;
    check_frame_header(&record_frame, Stored::Record, len0)?;
    let record_bytes = &record_frame[4..];
    let root = Root::of_record(alg, record_bytes);
    if root.as_hash().as_bytes() != digest0 {
        return Err(Error::HashMismatch { what: "a record" });
    }
    let record = Record::decode(record_bytes)?;
    if record.alg() != alg {
        return Err(invalid(
            "a record uses another hash algorithm than its bundle",
        ));
    }

    Ok(ValidatedHeader {
        root,
        alg,
        record_frame_len: len0,
        list_bytes: record.totals().list_bytes,
        frames_end,
        index_offset,
        entry_count,
    })
}

impl<R: Read + Seek + Send> BundleStore<R> {
    /// Opens an indexed `SCIONIC\x02` bundle from any seekable reader.
    pub fn new(mut reader: R) -> Result<Self> {
        let meta = validate_bundle_header(&mut reader)?;
        Ok(Self::from_validated(
            Backend::Seek(Mutex::new(reader)),
            meta,
        ))
    }

    fn from_validated(backend: Backend<R>, meta: ValidatedHeader) -> Self {
        let width = bundle_entry_bytes(meta.alg);
        let entries_per_block = (INDEX_BLOCK_BYTES / width).max(1) as u64;
        Self {
            backend,
            index_cache: IndexCache::new(),
            splits_ready: AtomicBool::new(false),
            folder_start: AtomicU64::new(0),
            chunk_start: AtomicU64::new(0),
            scratch: Mutex::new(ScratchPool::default()),
            root: meta.root,
            alg: meta.alg,
            record_frame_len: meta.record_frame_len,
            list_bytes: meta.list_bytes,
            frames_end: meta.frames_end,
            index_offset: meta.index_offset,
            entry_count: meta.entry_count,
            entries_per_block,
        }
    }

    /// The root of the tree held in this bundle.
    pub const fn root(&self) -> Root {
        self.root
    }

    /// The hash algorithm used by this bundle.
    pub const fn alg(&self) -> HashAlg {
        self.alg
    }

    /// How many unique indexed objects (record, lists, and chunks) this bundle
    /// holds.
    pub const fn entry_count(&self) -> u64 {
        self.entry_count
    }

    fn load_block(&self, block_idx: u64) -> Result<(u64, u64, Arc<[u8]>)> {
        let blk_start = block_idx * self.entries_per_block;
        let blk_end = (blk_start + self.entries_per_block).min(self.entry_count);
        if let Some(cached) = self.index_cache.get(block_idx) {
            return Ok((blk_start, blk_end, cached));
        }
        let width = bundle_entry_bytes(self.alg);
        let byte_len = ((blk_end - blk_start) as usize) * width;
        let byte_pos = self.index_offset + blk_start * width as u64;
        let mut buf = vec![0_u8; byte_len];
        self.backend
            .read_exact_at(byte_pos, &mut buf, "read a bundle index block")?;
        let data: Arc<[u8]> = Arc::from(buf);
        self.index_cache.insert(block_idx, Arc::clone(&data));
        Ok((blk_start, blk_end, data))
    }

    fn entry_tag_at(&self, idx: u64) -> Result<u8> {
        let block_idx = idx / self.entries_per_block;
        let (blk_start, _, data) = self.load_block(block_idx)?;
        let width = bundle_entry_bytes(self.alg);
        let offset = ((idx - blk_start) as usize) * width;
        Ok(data[offset])
    }

    fn lower_bound_tag(&self, want_tag: u8, mut lo: u64, mut hi: u64) -> Result<u64> {
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.entry_tag_at(mid)? < want_tag {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Ok(lo)
    }

    fn tag_bounds(&self, target_tag: u8) -> Result<(u64, u64)> {
        let (folder_start, chunk_start) = if self.splits_ready.load(AtomicOrdering::Acquire) {
            (
                self.folder_start.load(AtomicOrdering::Relaxed),
                self.chunk_start.load(AtomicOrdering::Relaxed),
            )
        } else {
            let fs = self.lower_bound_tag(FRAME_FOLDER_LIST, 1, self.entry_count)?;
            let cs = self.lower_bound_tag(FRAME_CHUNK, fs, self.entry_count)?;
            self.folder_start.store(fs, AtomicOrdering::Relaxed);
            self.chunk_start.store(cs, AtomicOrdering::Relaxed);
            self.splits_ready.store(true, AtomicOrdering::Release);
            (fs, cs)
        };
        Ok(match target_tag {
            FRAME_FILE_LIST => (1, folder_start),
            FRAME_FOLDER_LIST => (folder_start, chunk_start),
            FRAME_CHUNK => (chunk_start, self.entry_count),
            _ => (0, 0),
        })
    }

    fn check_entry(&self, tag: u8, frame_offset: u64, frame_len: u32) -> Result<()> {
        validate_frame_bounds(
            self.alg,
            self.frames_end,
            self.list_bytes,
            tag,
            frame_offset,
            frame_len,
        )
    }

    fn search_block(
        &self,
        block_idx: u64,
        target_tag: u8,
        target_digest: &[u8],
    ) -> Result<BlockSearch> {
        let (blk_start, blk_end, data) = self.load_block(block_idx)?;
        let width = bundle_entry_bytes(self.alg);
        let count = (blk_end - blk_start) as usize;
        if count == 0 {
            return Ok(BlockSearch::Missing);
        }

        // Fast boundary check against first and last entries in this block.
        let first = &data[..width];
        let (f_tag, f_digest, f_off, f_len) = decode_index_entry(self.alg, first);
        match compare_entry_key(f_tag, f_digest, target_tag, target_digest) {
            Ordering::Greater => return Ok(BlockSearch::Before(blk_start)),
            Ordering::Equal => {
                self.check_entry(f_tag, f_off, f_len)?;
                return Ok(BlockSearch::Found(f_off, f_len));
            }
            Ordering::Less => {}
        }
        if count == 1 {
            return Ok(BlockSearch::After(blk_end));
        }

        let last = &data[(count - 1) * width..count * width];
        let (l_tag, l_digest, l_off, l_len) = decode_index_entry(self.alg, last);
        match compare_entry_key(l_tag, l_digest, target_tag, target_digest) {
            Ordering::Less => return Ok(BlockSearch::After(blk_end)),
            Ordering::Equal => {
                self.check_entry(l_tag, l_off, l_len)?;
                return Ok(BlockSearch::Found(l_off, l_len));
            }
            Ordering::Greater => {}
        }

        // Target lies strictly within (first, last): binary search in memory.
        let mut lo = 1_usize;
        let mut hi = count - 1;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let slice = &data[mid * width..(mid + 1) * width];
            let (e_tag, e_digest, e_off, e_len) = decode_index_entry(self.alg, slice);
            match compare_entry_key(e_tag, e_digest, target_tag, target_digest) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => {
                    self.check_entry(e_tag, e_off, e_len)?;
                    return Ok(BlockSearch::Found(e_off, e_len));
                }
            }
        }
        Ok(BlockSearch::Missing)
    }

    fn lookup(&self, kind: Stored, hash: &Hash) -> Result<Option<(u64, u32)>> {
        if hash.alg() != self.alg {
            return Ok(None);
        }
        if kind == Stored::Record {
            return if hash == self.root.as_hash() {
                Ok(Some((BUNDLE_MAGIC.len() as u64, self.record_frame_len)))
            } else {
                Ok(None)
            };
        }
        let target_tag = stored_frame_tag(kind);
        let target_digest = hash.as_bytes();
        let (mut lo, mut hi) = self.tag_bounds(target_tag)?;
        if lo >= hi {
            return Ok(None);
        }

        // Uniform-hash interpolation probe: cryptographic hashes are uniformly
        // distributed across [lo, hi), so one probe (+ at most one adjacent
        // block probe) hits the right 8 KiB block on honest bundles while
        // falling back to strict O(log N) binary search on skewed inputs.
        let prefix = u64::from_be_bytes(target_digest[..8].try_into().unwrap());
        let span = hi - lo;
        let guess = lo + ((u128::from(prefix) * u128::from(span)) >> 64) as u64;
        let guess_block = guess / self.entries_per_block;
        match self.search_block(guess_block, target_tag, target_digest)? {
            BlockSearch::Found(off, len) => return Ok(Some((off, len))),
            BlockSearch::Missing => return Ok(None),
            BlockSearch::Before(blk_start) => {
                hi = blk_start;
                if lo < hi && guess_block > 0 {
                    match self.search_block(guess_block - 1, target_tag, target_digest)? {
                        BlockSearch::Found(off, len) => return Ok(Some((off, len))),
                        BlockSearch::Missing => return Ok(None),
                        BlockSearch::Before(prev_start) => hi = prev_start,
                        BlockSearch::After(prev_end) => lo = lo.max(prev_end),
                    }
                }
            }
            BlockSearch::After(blk_end) => {
                lo = blk_end;
                if lo < hi {
                    match self.search_block(guess_block + 1, target_tag, target_digest)? {
                        BlockSearch::Found(off, len) => return Ok(Some((off, len))),
                        BlockSearch::Missing => return Ok(None),
                        BlockSearch::Before(next_start) => hi = hi.min(next_start),
                        BlockSearch::After(next_end) => lo = next_end,
                    }
                }
            }
        }

        // Guaranteed O(log(N / entries_per_block)) binary search fallback.
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let block_idx = mid / self.entries_per_block;
            match self.search_block(block_idx, target_tag, target_digest)? {
                BlockSearch::Found(off, len) => return Ok(Some((off, len))),
                BlockSearch::Missing => return Ok(None),
                BlockSearch::Before(blk_start) => hi = blk_start,
                BlockSearch::After(blk_end) => lo = blk_end,
            }
        }
        Ok(None)
    }

    fn take_scratch(&self) -> Vec<u8> {
        let mut pool = lock(&self.scratch);
        if let Some(buf) = pool.bufs.pop() {
            pool.total_cap = pool.total_cap.saturating_sub(buf.capacity());
            buf
        } else {
            Vec::new()
        }
    }

    fn return_scratch(&self, buf: Vec<u8>) {
        let cap = buf.capacity();
        if cap == 0 || cap > MAX_SCRATCH_BUF_BYTES {
            return;
        }
        let mut pool = lock(&self.scratch);
        if pool.bufs.len() < MAX_SCRATCH_BUFS
            && pool.total_cap.saturating_add(cap) <= MAX_SCRATCH_TOTAL_BYTES
        {
            pool.total_cap += cap;
            pool.bufs.push(buf);
        }
    }

    fn read_frame_into_buf(
        &self,
        kind: Stored,
        frame_offset: u64,
        frame_len: u32,
        buf: &mut Vec<u8>,
    ) -> Result<usize> {
        let total =
            usize::try_from(u64::from(frame_len) + 4).map_err(|_| Error::AllocationFailed {
                resource: "a bundle frame",
                requested: u64::from(frame_len) + 4,
            })?;
        buf.clear();
        buf.try_reserve_exact(total)
            .map_err(|_| Error::AllocationFailed {
                resource: "a bundle frame",
                requested: total as u64,
            })?;
        buf.resize(total, 0);
        self.backend
            .read_exact_at(frame_offset, buf, "read a bundle frame")?;
        check_frame_header(buf, kind, frame_len)?;
        Ok(header_skip(kind))
    }

    fn read_frame_direct(
        &self,
        kind: Stored,
        frame_offset: u64,
        frame_len: u32,
        dest: &mut [u8],
    ) -> Result<()> {
        let mut head = [0_u8; 5];
        self.backend
            .read_exact_at(frame_offset, &mut head, "read a bundle frame header")?;
        check_frame_header(&head, kind, frame_len)?;
        match kind {
            Stored::Record => {
                if let Some((first, rest)) = dest.split_first_mut() {
                    *first = head[4];
                    if !rest.is_empty() {
                        self.backend.read_exact_at(
                            frame_offset + 5,
                            rest,
                            "read a bundle record",
                        )?;
                    }
                }
            }
            Stored::FileList | Stored::FolderList | Stored::Chunk => {
                if !dest.is_empty() {
                    self.backend
                        .read_exact_at(frame_offset + 5, dest, "read a bundle frame")?;
                }
            }
        }
        Ok(())
    }
}

fn compare_entry_key(e_tag: u8, e_digest: &[u8], target_tag: u8, target_digest: &[u8]) -> Ordering {
    e_tag
        .cmp(&target_tag)
        .then_with(|| e_digest.cmp(target_digest))
}

fn decode_index_entry(alg: HashAlg, raw: &[u8]) -> (u8, &[u8], u64, u32) {
    let dlen = alg.digest_len();
    let tag = raw[0];
    let digest = &raw[1..1 + dlen];
    let offset = u64::from_be_bytes(raw[1 + dlen..1 + dlen + 8].try_into().unwrap());
    let len = u32::from_be_bytes(raw[1 + dlen + 8..1 + dlen + 12].try_into().unwrap());
    (tag, digest, offset, len)
}

pub(crate) fn validate_frame_bounds(
    alg: HashAlg,
    frames_end: u64,
    list_bytes: u64,
    tag: u8,
    frame_offset: u64,
    frame_len: u32,
) -> Result<()> {
    let min_len = min_frame_len(alg, tag)
        .ok_or_else(|| invalid("a bundle index entry has an unknown kind"))?;
    let len_usize = frame_len as usize;
    if len_usize < min_len {
        return Err(invalid("a bundle index entry has an invalid frame length"));
    }
    if let Some(max_len) = max_frame_len(alg, tag, list_bytes) {
        if u64::from(frame_len) > max_len {
            return Err(invalid(
                "a bundle index entry exceeds the maximum frame length",
            ));
        }
    }
    if frame_offset < BUNDLE_MAGIC.len() as u64 {
        return Err(invalid(
            "a bundle index entry points into the bundle header",
        ));
    }
    let frame_end = frame_offset
        .checked_add(4)
        .and_then(|v| v.checked_add(u64::from(frame_len)))
        .ok_or_else(|| invalid("a bundle index entry overflows the frame section"))?;
    if frame_end > frames_end {
        return Err(invalid(
            "a bundle index entry points past the end of the frames",
        ));
    }
    Ok(())
}

const fn header_skip(kind: Stored) -> usize {
    match kind {
        Stored::Record => 4,
        Stored::FileList | Stored::FolderList | Stored::Chunk => 5,
    }
}

fn check_frame_header(head: &[u8], kind: Stored, frame_len: u32) -> Result<()> {
    let on_disk_len = u32::from_be_bytes(head[..4].try_into().unwrap());
    if on_disk_len != frame_len {
        return Err(invalid(
            "a bundle frame length does not match its index entry",
        ));
    }
    if head[4] != stored_frame_tag(kind) {
        return Err(invalid("a bundle frame tag does not match its index entry"));
    }
    Ok(())
}

fn payload_len(kind: Stored, frame_len: u32) -> u64 {
    match kind {
        Stored::Record => u64::from(frame_len),
        Stored::FileList | Stored::FolderList | Stored::Chunk => u64::from(frame_len - 1),
    }
}

impl<R: Read + Seek + Send> Store for BundleStore<R> {
    fn put(&self, _kind: Stored, _hash: &Hash, _bytes: &[u8]) -> Result<()> {
        Err(invalid("a bundle store is read-only"))
    }

    fn get(&self, kind: Stored, hash: &Hash) -> Result<Option<Arc<[u8]>>> {
        let Some((offset, frame_len)) = self.lookup(kind, hash)? else {
            return Ok(None);
        };
        let len =
            usize::try_from(payload_len(kind, frame_len)).map_err(|_| Error::AllocationFailed {
                resource: "a bundle frame",
                requested: payload_len(kind, frame_len),
            })?;
        if (frame_len as usize) <= SINGLE_READ_COPY_LIMIT {
            let mut buf = Vec::new();
            let skip = self.read_frame_into_buf(kind, offset, frame_len, &mut buf)?;
            buf.copy_within(skip.., 0);
            buf.truncate(len);
            Ok(Some(Arc::from(buf)))
        } else {
            let mut buf = Vec::new();
            buf.try_reserve_exact(len)
                .map_err(|_| Error::AllocationFailed {
                    resource: "a bundle frame",
                    requested: len as u64,
                })?;
            buf.resize(len, 0);
            self.read_frame_direct(kind, offset, frame_len, &mut buf)?;
            Ok(Some(Arc::from(buf)))
        }
    }

    fn lend(
        &self,
        kind: Stored,
        hash: &Hash,
        with: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let Some((offset, frame_len)) = self.lookup(kind, hash)? else {
            return Ok(false);
        };
        let mut buf = self.take_scratch();
        let skip = match self.read_frame_into_buf(kind, offset, frame_len, &mut buf) {
            Ok(skip) => skip,
            Err(err) => {
                self.return_scratch(buf);
                return Err(err);
            }
        };
        let res = with(&buf[skip..]);
        self.return_scratch(buf);
        res.map(|()| true)
    }

    fn read_into(&self, kind: Stored, hash: &Hash, into: &mut [u8]) -> Result<Option<u64>> {
        let Some((offset, frame_len)) = self.lookup(kind, hash)? else {
            return Ok(None);
        };
        let len = payload_len(kind, frame_len);
        if len == into.len() as u64 {
            if (frame_len as usize) <= SINGLE_READ_COPY_LIMIT {
                let mut buf = self.take_scratch();
                let res = self.read_frame_into_buf(kind, offset, frame_len, &mut buf);
                match res {
                    Ok(skip) => {
                        into.copy_from_slice(&buf[skip..]);
                        self.return_scratch(buf);
                    }
                    Err(err) => {
                        self.return_scratch(buf);
                        return Err(err);
                    }
                }
            } else {
                self.read_frame_direct(kind, offset, frame_len, into)?;
            }
        }
        Ok(Some(len))
    }

    fn size(&self, kind: Stored, hash: &Hash) -> Result<Option<u64>> {
        let Some((_, frame_len)) = self.lookup(kind, hash)? else {
            return Ok(None);
        };
        Ok(Some(payload_len(kind, frame_len)))
    }

    fn has(&self, kind: Stored, hash: &Hash) -> Result<bool> {
        Ok(self.size(kind, hash)?.is_some())
    }

    fn remove(&self, _kind: Stored, _hash: &Hash) -> Result<()> {
        Err(invalid("a bundle store is read-only"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Builder, Chunking, ExtraData, MemoryStore};
    use std::io::Cursor;

    #[test]
    fn skewed_index_binary_fallback_finds_all_entries_and_misses_cleanly() {
        // Construct a synthetic valid SCIONIC\x02 bundle with 600 Chunk entries
        // whose digests are heavily skewed near 0x0000... (with one near 0xff..)
        // so uniform interpolation probes miss and exercise binary fallback
        // across multiple 8 KiB index blocks.
        let mem = MemoryStore::new();
        let mut builder = Builder::new(&mem, Chunking::FastCdcV1);
        let empty = builder.file_from_bytes(b"").unwrap();
        let root = builder.finish(empty, ExtraData::new()).unwrap();
        let rec_bytes = mem.get(Stored::Record, root.as_hash()).unwrap().unwrap();

        let mut raw = Vec::new();
        raw.extend_from_slice(&BUNDLE_MAGIC);
        let rec_off = raw.len() as u64;
        let rec_len = rec_bytes.len() as u32;
        raw.extend_from_slice(&rec_len.to_be_bytes());
        raw.extend_from_slice(&rec_bytes);

        let chunk_count = 600_u32;
        let mut entries: Vec<(u8, [u8; 32], u64, u32)> =
            Vec::with_capacity(1 + chunk_count as usize);
        let mut rec_digest = [0_u8; 32];
        rec_digest.copy_from_slice(root.as_hash().as_bytes());
        entries.push((FRAME_RECORD, rec_digest, rec_off, rec_len));

        for i in 0..chunk_count {
            let off = raw.len() as u64;
            let payload = i.to_be_bytes();
            let frame_len = (1 + payload.len()) as u32;
            raw.extend_from_slice(&frame_len.to_be_bytes());
            raw.push(FRAME_CHUNK);
            raw.extend_from_slice(&payload);

            let mut digest = [0_u8; 32];
            if i == chunk_count - 1 {
                digest[0] = 0xfe;
            }
            digest[28..32].copy_from_slice(&(i * 2 + 1).to_be_bytes());
            entries.push((FRAME_CHUNK, digest, off, frame_len));
        }

        // End-of-frames sentinel + entry_count + sorted index + 28-byte trailer.
        raw.extend_from_slice(&0_u32.to_be_bytes());
        let entry_count = entries.len() as u64;
        raw.extend_from_slice(&entry_count.to_be_bytes());
        let index_offset = raw.len() as u64;
        for (tag, digest, off, flen) in &entries {
            raw.push(*tag);
            raw.extend_from_slice(digest);
            raw.extend_from_slice(&off.to_be_bytes());
            raw.extend_from_slice(&flen.to_be_bytes());
        }
        raw.push(HashAlg::Sha256.code());
        raw.extend_from_slice(&[0, 0, 0]);
        raw.extend_from_slice(&entry_count.to_be_bytes());
        raw.extend_from_slice(&index_offset.to_be_bytes());
        raw.extend_from_slice(&BUNDLE_INDEX_MAGIC);

        let bs = BundleStore::new(Cursor::new(raw)).unwrap();
        for (i, &(_, digest, _, _)) in entries.iter().skip(1).enumerate() {
            let h = Hash::from_sha256(digest);
            let got = bs.get(Stored::Chunk, &h).unwrap().unwrap();
            assert_eq!(&*got, &(i as u32).to_be_bytes());
            // Check adjacent absent key (even number between odd keys).
            let mut absent = digest;
            let v = u32::from_be_bytes(absent[28..32].try_into().unwrap()) - 1;
            absent[28..32].copy_from_slice(&v.to_be_bytes());
            let h_absent = Hash::from_sha256(absent);
            assert!(bs.get(Stored::Chunk, &h_absent).unwrap().is_none());
        }
        // Key greater than all entries and key smaller than all entries.
        let hi_missing = Hash::from_sha256([0xff; 32]);
        assert!(bs.get(Stored::Chunk, &hi_missing).unwrap().is_none());
        let lo_missing = Hash::from_sha256([0x00; 32]);
        assert!(bs.get(Stored::Chunk, &lo_missing).unwrap().is_none());
    }

    #[test]
    fn index_cache_replaces_colliding_block_cleanly() {
        let cache = IndexCache::new();
        let a: Arc<[u8]> = Arc::from(vec![1_u8; 45]);
        let b: Arc<[u8]> = Arc::from(vec![2_u8; 45]);
        let stride = (INDEX_CACHE_SHARDS * INDEX_CACHE_SLOTS_PER_SHARD) as u64;
        cache.insert(7, Arc::clone(&a));
        assert_eq!(cache.get(7).as_deref(), Some(&[1_u8; 45][..]));
        assert!(cache.get(7 + stride).is_none());
        cache.insert(7 + stride, Arc::clone(&b));
        assert!(cache.get(7).is_none());
        assert_eq!(cache.get(7 + stride).as_deref(), Some(&[2_u8; 45][..]));
    }
}
