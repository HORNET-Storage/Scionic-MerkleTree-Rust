//! Read-only random-access [`Store`] backed directly by a `SCIONIC\x02`
//! indexed bundle.
//!
//! Every bundle written by [`crate::export`] starts with its frames in
//! parent-first order (so [`crate::import`] can stream and verify it without
//! seeking) and ends with a sorted fixed-width lookup index plus a 28-byte
//! trailer. [`BundleStore`] reads that trailer in O(1) seeks and serves any
//! record, list, or chunk straight out of the bundle in O(log N) seeks per
//! lookup without unpacking or loading the index into memory.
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
use std::sync::{Arc, Mutex, TryLockError};

const MAX_ENTRY_BYTES: usize = 1 + MAX_DIGEST_BYTES + 8 + 4;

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

pub(crate) const fn max_frame_len(alg: HashAlg, kind_tag: u8) -> Option<usize> {
    match kind_tag {
        FRAME_RECORD => Some(alg.max_record_bytes()),
        FRAME_CHUNK => Some(MAX_CHUNK_BYTES + 1),
        FRAME_FILE_LIST | FRAME_FOLDER_LIST => None,
        _ => None,
    }
}

/// A read-only [`Store`] backed directly by a `SCIONIC\x02` indexed bundle.
///
/// Opening a bundle performs O(1) seeks to validate the magic header, footer
/// trailer, end-of-frames sentinel, and root record. Subsequent lookups binary
/// search the sorted fixed-width index in O(log N) seeks with O(1) memory, so
/// large bundles can be inspected, verified, read by range, or served via
/// [`crate::Responder`] without unpacking them first.
pub struct BundleStore<R = File> {
    reader: Mutex<R>,
    scratch: Mutex<Vec<u8>>,
    root: Root,
    alg: HashAlg,
    frames_end: u64,
    index_offset: u64,
    entry_count: u64,
}

impl BundleStore<File> {
    /// Opens an indexed `SCIONIC\x02` bundle file on disk as a read-only
    /// [`Store`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = File::open(path).map_err(|error| io_error("open", path, error))?;
        Self::new(file)
    }
}

impl<R: Read + Seek + Send> BundleStore<R> {
    /// Opens an indexed `SCIONIC\x02` bundle from any seekable reader.
    pub fn new(mut reader: R) -> Result<Self> {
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
        let mut record_bytes = vec![0_u8; len0_usize];
        read_frame_payload(
            &mut reader,
            Stored::Record,
            offset0,
            len0,
            &mut record_bytes,
        )?;
        let root = Root::of_record(alg, &record_bytes);
        if root.as_hash().as_bytes() != digest0 {
            return Err(Error::HashMismatch { what: "a record" });
        }
        let record = Record::decode(&record_bytes)?;
        if record.alg() != alg {
            return Err(invalid(
                "a record uses another hash algorithm than its bundle",
            ));
        }

        Ok(Self {
            reader: Mutex::new(reader),
            scratch: Mutex::new(Vec::new()),
            root,
            alg,
            frames_end,
            index_offset,
            entry_count,
        })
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

    fn lookup_locked(
        &self,
        reader: &mut R,
        kind: Stored,
        hash: &Hash,
    ) -> Result<Option<(u64, u32)>> {
        if hash.alg() != self.alg {
            return Ok(None);
        }
        let target_tag = stored_frame_tag(kind);
        let target_digest = hash.as_bytes();
        let width = bundle_entry_bytes(self.alg);
        let mut raw = [0_u8; MAX_ENTRY_BYTES];
        let mut lo = 0_u64;
        let mut hi = self.entry_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let pos = self.index_offset + mid * width as u64;
            reader
                .seek(SeekFrom::Start(pos))
                .map_err(|source| stream_error("seek a bundle index", source))?;
            reader
                .read_exact(&mut raw[..width])
                .map_err(|source| stream_error("read a bundle index entry", source))?;
            let (entry_tag, entry_digest, frame_offset, frame_len) =
                decode_index_entry(self.alg, &raw[..width]);
            match entry_tag
                .cmp(&target_tag)
                .then_with(|| entry_digest.cmp(target_digest))
            {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => {
                    validate_frame_bounds(
                        self.alg,
                        self.frames_end,
                        entry_tag,
                        frame_offset,
                        frame_len,
                    )?;
                    return Ok(Some((frame_offset, frame_len)));
                }
            }
        }
        Ok(None)
    }

    fn take_scratch(&self) -> Vec<u8> {
        match self.scratch.try_lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(TryLockError::Poisoned(poisoned)) => std::mem::take(&mut *poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => Vec::new(),
        }
    }

    fn return_scratch(&self, buf: Vec<u8>) {
        // Keep only a reasonable reusable buffer (up to one max chunk).
        if buf.capacity() > MAX_CHUNK_BYTES {
            return;
        }
        match self.scratch.try_lock() {
            Ok(mut guard) => {
                if guard.capacity() < buf.capacity() {
                    *guard = buf;
                }
            }
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut guard = poisoned.into_inner();
                if guard.capacity() < buf.capacity() {
                    *guard = buf;
                }
            }
            Err(TryLockError::WouldBlock) => {}
        }
    }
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
    if let Some(max_len) = max_frame_len(alg, tag) {
        if len_usize > max_len {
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

fn payload_len(kind: Stored, frame_len: u32) -> u64 {
    match kind {
        Stored::Record => u64::from(frame_len),
        Stored::FileList | Stored::FolderList | Stored::Chunk => u64::from(frame_len - 1),
    }
}

fn read_frame_payload<R: Read + Seek>(
    reader: &mut R,
    kind: Stored,
    frame_offset: u64,
    frame_len: u32,
    dest: &mut [u8],
) -> Result<()> {
    reader
        .seek(SeekFrom::Start(frame_offset))
        .map_err(|source| stream_error("seek a bundle frame", source))?;
    let mut head = [0_u8; 5];
    reader
        .read_exact(&mut head)
        .map_err(|source| stream_error("read a bundle frame header", source))?;
    let on_disk_len = u32::from_be_bytes(head[..4].try_into().unwrap());
    if on_disk_len != frame_len {
        return Err(invalid(
            "a bundle frame length does not match its index entry",
        ));
    }
    if head[4] != stored_frame_tag(kind) {
        return Err(invalid("a bundle frame tag does not match its index entry"));
    }
    match kind {
        Stored::Record => {
            if let Some((first, rest)) = dest.split_first_mut() {
                *first = head[4];
                reader
                    .read_exact(rest)
                    .map_err(|source| stream_error("read a bundle record", source))?;
            }
        }
        Stored::FileList | Stored::FolderList | Stored::Chunk => {
            reader
                .read_exact(dest)
                .map_err(|source| stream_error("read a bundle frame", source))?;
        }
    }
    Ok(())
}

impl<R: Read + Seek + Send> Store for BundleStore<R> {
    fn put(&self, _kind: Stored, _hash: &Hash, _bytes: &[u8]) -> Result<()> {
        Err(invalid("a bundle store is read-only"))
    }

    fn get(&self, kind: Stored, hash: &Hash) -> Result<Option<Arc<[u8]>>> {
        let mut reader = lock(&self.reader);
        let Some((offset, frame_len)) = self.lookup_locked(&mut *reader, kind, hash)? else {
            return Ok(None);
        };
        let len =
            usize::try_from(payload_len(kind, frame_len)).map_err(|_| Error::AllocationFailed {
                resource: "a bundle frame",
                requested: payload_len(kind, frame_len),
            })?;
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|_| Error::AllocationFailed {
                resource: "a bundle frame",
                requested: len as u64,
            })?;
        buf.resize(len, 0);
        read_frame_payload(&mut *reader, kind, offset, frame_len, &mut buf)?;
        Ok(Some(Arc::from(buf)))
    }

    fn lend(
        &self,
        kind: Stored,
        hash: &Hash,
        with: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<bool> {
        let mut buf = self.take_scratch();
        let found = {
            let mut reader = lock(&self.reader);
            let Some((offset, frame_len)) = self.lookup_locked(&mut *reader, kind, hash)? else {
                drop(reader);
                self.return_scratch(buf);
                return Ok(false);
            };
            let len = usize::try_from(payload_len(kind, frame_len)).map_err(|_| {
                Error::AllocationFailed {
                    resource: "a bundle frame",
                    requested: payload_len(kind, frame_len),
                }
            })?;
            buf.clear();
            let more = len.saturating_sub(buf.capacity());
            if more > 0 {
                buf.try_reserve_exact(more)
                    .map_err(|_| Error::AllocationFailed {
                        resource: "a bundle frame",
                        requested: len as u64,
                    })?;
            }
            buf.resize(len, 0);
            read_frame_payload(&mut *reader, kind, offset, frame_len, &mut buf)?;
            true
        };
        let res = if found { with(&buf) } else { Ok(()) };
        self.return_scratch(buf);
        res.map(|()| found)
    }

    fn read_into(&self, kind: Stored, hash: &Hash, into: &mut [u8]) -> Result<Option<u64>> {
        let mut reader = lock(&self.reader);
        let Some((offset, frame_len)) = self.lookup_locked(&mut *reader, kind, hash)? else {
            return Ok(None);
        };
        let len = payload_len(kind, frame_len);
        if len == into.len() as u64 {
            read_frame_payload(&mut *reader, kind, offset, frame_len, into)?;
        }
        Ok(Some(len))
    }

    fn size(&self, kind: Stored, hash: &Hash) -> Result<Option<u64>> {
        let mut reader = lock(&self.reader);
        let Some((_, frame_len)) = self.lookup_locked(&mut *reader, kind, hash)? else {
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
