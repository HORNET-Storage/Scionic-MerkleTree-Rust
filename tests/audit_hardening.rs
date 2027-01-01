//! Regression tests for v3.0.0 pre-freeze runtime hardening:
//! - BundleStore & Intake::drain list-bytes bounds before allocation
//! - diff bounded cursor stack and pair-cache eviction
//! - fetch_file not persisting rejected FileLists

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use scionic_merkletree::{
    diff_within, fetch_file_with, verify, Builder, BundleStore, ChunkRef, Chunking, Entry, Error,
    ExtraData, FileList, Hash, HashAlg, IntakeOptions, MemoryStore, Responder, Result, Store,
    Stored,
};

struct OversizedListStore {
    inner: MemoryStore,
    oversized_hash: Hash,
    fake_size: u64,
    get_called: AtomicBool,
    remove_called: AtomicBool,
}

impl Store for OversizedListStore {
    fn put(&self, kind: Stored, hash: &Hash, bytes: &[u8]) -> Result<()> {
        self.inner.put(kind, hash, bytes)
    }

    fn get(&self, kind: Stored, hash: &Hash) -> Result<Option<Arc<[u8]>>> {
        if kind == Stored::FolderList && *hash == self.oversized_hash {
            self.get_called.store(true, Ordering::SeqCst);
        }
        self.inner.get(kind, hash)
    }

    fn size(&self, kind: Stored, hash: &Hash) -> Result<Option<u64>> {
        if kind == Stored::FolderList && *hash == self.oversized_hash {
            return Ok(Some(self.fake_size));
        }
        self.inner.size(kind, hash)
    }

    fn remove(&self, kind: Stored, hash: &Hash) -> Result<()> {
        if kind == Stored::FolderList && *hash == self.oversized_hash {
            self.remove_called.store(true, Ordering::SeqCst);
        }
        self.inner.remove(kind, hash)
    }
}

#[test]
fn intake_drain_rejects_oversized_list_before_get_or_remove() {
    for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
        let inner = MemoryStore::new();
        let mut builder = Builder::with_hash(&inner, Chunking::FastCdcV1, alg);
        let empty_folder = builder.folder(vec![]).unwrap();
        let root = builder.finish(empty_folder, ExtraData::new()).unwrap();

        let store = OversizedListStore {
            inner,
            oversized_hash: empty_folder.hash,
            fake_size: 1 << 30,
            get_called: AtomicBool::new(false),
            remove_called: AtomicBool::new(false),
        };
        let err = verify(&store, &root).unwrap_err();
        assert!(
            matches!(
                err,
                Error::TotalsMismatch {
                    field: "list bytes",
                    ..
                }
            ),
            "expected TotalsMismatch, got {err:?}"
        );
        assert!(
            !store.get_called.load(Ordering::SeqCst),
            "Intake::drain must not allocate/get a list exceeding record.totals().list_bytes"
        );
        assert!(
            !store.remove_called.load(Ordering::SeqCst),
            "Intake::drain must not remove a stored list on TotalsMismatch"
        );
    }
}

#[test]
fn bundle_store_rejects_list_frame_exceeding_record_list_bytes() {
    for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
        let mem = MemoryStore::new();
        let mut builder = Builder::with_hash(&mem, Chunking::FastCdcV1, alg);
        let top = builder.folder(vec![]).unwrap();
        let root = builder.finish(top, ExtraData::new()).unwrap();
        let rec_bytes = mem.get(Stored::Record, root.as_hash()).unwrap().unwrap();

        // Craft a minimal valid SCIONIC\x02 bundle whose record declares list_bytes = 0,
        // yet whose 0x22 folder list frame claims 1024 bytes of body.
        let mut bundle = Vec::new();
        bundle.extend_from_slice(b"SCIONIC\x02");
        let rec_offset = bundle.len() as u64;
        let rec_len = rec_bytes.len() as u32;
        bundle.extend_from_slice(&rec_len.to_be_bytes());
        bundle.extend_from_slice(&rec_bytes);

        let fake_list_offset = bundle.len() as u64;
        let fake_list_frame_len = 1 + 1024_u32;
        bundle.extend_from_slice(&fake_list_frame_len.to_be_bytes());
        bundle.push(0x22);
        bundle.resize(bundle.len() + 1024, 0);

        // End-of-frames sentinel + entry count (2).
        bundle.extend_from_slice(&0_u32.to_be_bytes());
        bundle.extend_from_slice(&2_u64.to_be_bytes());
        let index_offset = bundle.len() as u64;

        // Entry 0: 0x20 record.
        bundle.push(0x20);
        bundle.extend_from_slice(root.as_hash().as_bytes());
        bundle.extend_from_slice(&rec_offset.to_be_bytes());
        bundle.extend_from_slice(&rec_len.to_be_bytes());

        // Entry 1: 0x22 folder list exceeding record.totals().list_bytes (0).
        bundle.push(0x22);
        bundle.extend_from_slice(top.hash.as_bytes());
        bundle.extend_from_slice(&fake_list_offset.to_be_bytes());
        bundle.extend_from_slice(&fake_list_frame_len.to_be_bytes());

        // 28-byte trailer.
        bundle.push(alg.code());
        bundle.extend_from_slice(&[0, 0, 0]);
        bundle.extend_from_slice(&2_u64.to_be_bytes());
        bundle.extend_from_slice(&index_offset.to_be_bytes());
        bundle.extend_from_slice(b"SCIONIDX");

        let bs = BundleStore::new(Cursor::new(bundle)).unwrap();
        let err = verify(&bs, &root).unwrap_err();
        assert!(
            matches!(err, Error::InvalidData { .. }),
            "expected InvalidData on oversized bundle list frame, got {err:?}"
        );
    }
}

#[test]
fn diff_cursor_stack_stops_at_most_without_eager_pending_explosion() {
    let store = MemoryStore::new();
    let mut builder = Builder::with_hash(&store, Chunking::FastCdcV1, HashAlg::Sha256);
    let empty = builder.file_from_bytes(b"").unwrap();
    let mut extra_a = ExtraData::new();
    extra_a.insert("v", b"a").unwrap();
    let mut extra_b = ExtraData::new();
    extra_b.insert("v", b"b").unwrap();

    // Build two trees of depth 100 where each level has 64 differing subfolders
    // pointing to the same next-level folder pair (0-byte files so total size stays 0,
    // exponential paths in a tiny store).
    let mut old_cur = builder
        .folder(vec![Entry::new("leaf", empty, extra_a).unwrap()])
        .unwrap();
    let mut new_cur = builder
        .folder(vec![Entry::new("leaf", empty, extra_b).unwrap()])
        .unwrap();
    for _ in 0..100 {
        let mut old_entries = Vec::with_capacity(64);
        let mut new_entries = Vec::with_capacity(64);
        for i in 0..64 {
            let name = format!("dir_{i:02}_{}", "x".repeat(40));
            old_entries.push(Entry::new(name.clone(), old_cur, ExtraData::new()).unwrap());
            new_entries.push(Entry::new(name, new_cur, ExtraData::new()).unwrap());
        }
        old_cur = builder.folder(old_entries).unwrap();
        new_cur = builder.folder(new_entries).unwrap();
    }
    let old_root = builder.finish(old_cur, ExtraData::new()).unwrap();
    let builder2 = Builder::with_hash(&store, Chunking::FastCdcV1, HashAlg::Sha256);
    let new_root = builder2.finish(new_cur, ExtraData::new()).unwrap();

    let err = diff_within(&store, &old_root, &new_root, 1).unwrap_err();
    assert!(matches!(err, Error::LimitExceeded { limit: 1, .. }));
}

#[test]
fn fetch_file_does_not_persist_rejected_file_list() {
    let chunking = Chunking::fixed(16).unwrap();
    let options = IntakeOptions::new().allow_fixed_chunking(true);

    // Case 1: self-contradictory FileList listing the same chunk hash with two lengths.
    let source = MemoryStore::new();
    let chunk_bytes = [0x42_u8; 16];
    let c1 = ChunkRef::of(HashAlg::Sha256, &chunk_bytes).unwrap();
    let c2 = ChunkRef {
        hash: c1.hash,
        length: 8,
    };
    let bad_list = FileList::new(HashAlg::Sha256, vec![c1, c2]).unwrap();
    source
        .put(Stored::FileList, bad_list.hash(), &bad_list.encode())
        .unwrap();
    source.put(Stored::Chunk, &c1.hash, &chunk_bytes).unwrap();

    let dest = MemoryStore::new();
    let mut peer = Responder::new(&source);
    let err = fetch_file_with(&dest, &bad_list.target(), chunking, &mut peer, options).unwrap_err();
    assert!(matches!(err, Error::SizeMismatch { .. }), "got {err:?}");
    assert!(
        !dest.has(Stored::FileList, bad_list.hash()).unwrap(),
        "rejected self-contradictory FileList must not be persisted"
    );

    // Case 2: FileList disagrees with a sound chunk already held by dest.
    let source2 = MemoryStore::new();
    let lying_list = FileList::new(
        HashAlg::Sha256,
        vec![ChunkRef {
            hash: c1.hash,
            length: 15,
        }],
    )
    .unwrap();
    source2
        .put(Stored::FileList, lying_list.hash(), &lying_list.encode())
        .unwrap();

    let dest2 = MemoryStore::new();
    dest2.put(Stored::Chunk, &c1.hash, &chunk_bytes).unwrap();
    let mut peer2 = Responder::new(&source2);
    let err2 =
        fetch_file_with(&dest2, &lying_list.target(), chunking, &mut peer2, options).unwrap_err();
    assert!(matches!(err2, Error::SizeMismatch { .. }), "got {err2:?}");
    assert!(
        !dest2.has(Stored::FileList, lying_list.hash()).unwrap(),
        "FileList conflicting with a held sound chunk must not be persisted"
    );
    assert!(
        dest2.has(Stored::Chunk, &c1.hash).unwrap(),
        "sound chunk in dest must stay untouched"
    );
}
