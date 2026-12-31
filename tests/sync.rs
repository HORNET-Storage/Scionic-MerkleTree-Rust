//! Syncing by file hash and chunk number: a whole tree into a store, parts
//! of a tree straight from a peer, and a tree as one stream.

mod support;

use scionic_merkletree::{
    build, export, fetch, fetch_file, fetch_file_with, file_of, folder_of, import, lookup,
    read_file_to_vec, read_range, record_of, verify, Builder, BundleStore, Chunking, Entry, Error,
    ExtraData, Frame, Hash, HashAlg, IntakeOptions, Kind, MemoryStore, Refusal, Remote, Request,
    Responder, Root, Store, Stored, Target, BUNDLE_INDEX_MAGIC, BUNDLE_MAGIC, BUNDLE_TRAILER_BYTES,
    FRAME_CHUNK, FRAME_FILE_BRANCH, FRAME_FILE_LIST, FRAME_FOLDER_BRANCH, FRAME_FOLDER_LIST,
    FRAME_RECORD, MAX_REQUEST_BYTES,
};
use std::fs;
use std::io::Cursor;
use support::{
    bytes, contents, fetch_fixed, import_fixed, open_remote_fixed, sample_folder, sample_tree,
    sample_tree_with_hash, small_options, verify_fixed, write, ScriptedPeer, TempDir, TestPeer,
};

fn target_at(store: &MemoryStore, root: &Root, path: &str) -> Target {
    lookup(store, root, path).unwrap().unwrap().target()
}

#[test]
fn a_tree_is_fetched_whole_into_an_empty_store() {
    let (_temp, source, root) = sample_tree("sync-whole");
    let dest = MemoryStore::new();
    let mut peer = TestPeer::new(&source);
    let summary = fetch_fixed(&dest, &root, &mut peer).unwrap();
    assert_eq!(summary, verify_fixed(&dest, &root).unwrap());
    assert_eq!(contents(&dest), contents(&source));

    // Each thing came once: the record, 5 folders, 6 files, 76 chunks.
    assert_eq!(peer.wire.frames_of(FRAME_RECORD), 1);
    assert_eq!(peer.wire.frames_of(FRAME_FOLDER_LIST), 5);
    assert_eq!(peer.wire.frames_of(FRAME_FILE_LIST), 6);
    assert_eq!(peer.wire.frames_of(FRAME_CHUNK), 76);
    assert_eq!(peer.wire.frames.len(), 88);

    // From the top down. The record is asked for first, a list only once
    // the list that names it is in, and chunks only by their file's hash and
    // their numbers in it.
    let mut known = vec![*root.as_hash()];
    let mut asked_chunks = 0;
    for request in &peer.wire.requests {
        match Request::decode(request).unwrap() {
            Request::Record(asked) => assert_eq!(asked, root),
            Request::Folder(folder) => {
                assert!(known.contains(&folder));
                let list = dest.get(Stored::FolderList, &folder).unwrap().unwrap();
                let list = scionic_merkletree::FolderList::decode(folder.alg(), &list).unwrap();
                known.extend(list.entries().iter().map(|entry| *entry.hash()));
            }
            Request::File(file) => assert!(known.contains(&file)),
            Request::Chunks { file, count, .. } => {
                assert!(known.contains(&file));
                asked_chunks += count;
            }
            other => panic!("a whole tree is not fetched by {other:?}"),
        }
        if known.len() == 1 {
            known.push(record_of(&dest, &root).unwrap().top().hash);
        }
    }
    assert_eq!(asked_chunks, 76);
}

#[test]
fn chunks_are_asked_for_by_their_file_and_their_numbers() {
    let (_temp, source, root) = sample_tree("sync-numbers");
    let dest = MemoryStore::new();
    let mut peer = TestPeer::new(&source);
    fetch_fixed(&dest, &root, &mut peer).unwrap();
    let model = target_at(&source, &root, "weights/model.bin");
    // The file has 63 chunks, and two names. All of its chunks are asked
    // for once, in one request of 46 bytes.
    let for_model: Vec<&Vec<u8>> = peer
        .wire
        .requests
        .iter()
        .filter(|request| {
            matches!(
                Request::decode(request).unwrap(),
                Request::Chunks { file, .. } if file == model.hash
            )
        })
        .collect();
    assert_eq!(for_model.len(), 1);
    assert_eq!(for_model[0].len(), 46);
    assert_eq!(
        Request::decode(for_model[0]).unwrap(),
        Request::Chunks {
            file: model.hash,
            start: 0,
            count: 63
        }
    );
}

#[test]
fn what_a_receiver_holds_is_not_asked_for_again() {
    let temp = TempDir::new("sync-held").unwrap();
    let folder = sample_folder(temp.path(), "sample").unwrap();
    let source = MemoryStore::new();
    let first = build(&source, &folder, &small_options()).unwrap();
    let dest = MemoryStore::new();
    fetch_fixed(&dest, &first, &mut TestPeer::new(&source)).unwrap();

    // A second tree: one chunk of one file changed, a file that is there
    // already under another name, and one new file of two chunks.
    let mut model = bytes("model", 1_000);
    model[320..336].copy_from_slice(&bytes("changed", 16));
    write(folder.join("weights/model.bin"), &model).unwrap();
    write(folder.join("weights/a-again.bin"), &bytes("shard-a", 100)).unwrap();
    write(folder.join("new.txt"), &bytes("new", 20)).unwrap();
    let second = build(&source, &folder, &small_options()).unwrap();

    let mut peer = TestPeer::new(&source);
    fetch_fixed(&dest, &second, &mut peer).unwrap();
    // The record, the two folders on the way to the changes, the lists of
    // the changed file and the new one, and three chunks.
    assert_eq!(peer.wire.frames_of(FRAME_RECORD), 1);
    assert_eq!(peer.wire.frames_of(FRAME_FOLDER_LIST), 2);
    assert_eq!(peer.wire.frames_of(FRAME_FILE_LIST), 2);
    assert_eq!(peer.wire.frames_of(FRAME_CHUNK), 3);
    // The one changed chunk of the file was asked for by its number.
    let changed = target_at(&source, &second, "weights/model.bin");
    assert!(peer.wire.requests.contains(
        &Request::Chunks {
            file: changed.hash,
            start: 20,
            count: 1
        }
        .encode()
    ));
    verify_fixed(&dest, &first).unwrap();
    verify_fixed(&dest, &second).unwrap();

    // A tree that is held whole is not asked about at all.
    let mut idle = TestPeer::new(&source);
    fetch_fixed(&dest, &second, &mut idle).unwrap();
    assert!(idle.wire.requests.is_empty());
}

#[test]
fn chunks_held_from_anywhere_else_are_skipped_by_their_hash() {
    let (_temp, source, root) = sample_tree("sync-elsewhere");
    let model = target_at(&source, &root, "weights/model.bin");
    let dest = MemoryStore::new();
    // The receiver has the file's bytes from somewhere else, as bare chunks.
    for item in file_of(&source, &model).unwrap().items() {
        let chunk = source.get(Stored::Chunk, &item.hash).unwrap().unwrap();
        dest.put(Stored::Chunk, &item.hash, &chunk).unwrap();
    }
    let mut peer = TestPeer::new(&source);
    fetch_fixed(&dest, &root, &mut peer).unwrap();
    assert_eq!(peer.wire.frames_of(FRAME_CHUNK), 76 - 63);
    verify_fixed(&dest, &root).unwrap();
}

#[test]
fn a_fetch_that_stops_goes_on_from_what_is_held() {
    let (_temp, source, root) = sample_tree("sync-resume");
    let dest = MemoryStore::new();
    // A peer that goes silent after 30 frames.
    let mut left = 30_usize;
    let mut flaky = TestPeer::tampering(&source, move |_request, frames| {
        let keep = frames.len().min(left);
        left -= keep;
        frames.into_iter().take(keep).collect()
    });
    assert!(matches!(
        fetch_fixed(&dest, &root, &mut flaky),
        Err(Error::Peer { .. })
    ));
    assert_eq!(flaky.wire.frames.len(), 30);
    assert!(matches!(
        verify_fixed(&dest, &root),
        Err(Error::Missing { .. })
    ));

    let mut peer = TestPeer::new(&source);
    fetch_fixed(&dest, &root, &mut peer).unwrap();
    assert_eq!(peer.wire.frames.len(), 88 - 30, "nothing came twice");
    assert_eq!(peer.wire.frames_of(FRAME_RECORD), 0);
    verify_fixed(&dest, &root).unwrap();
}

#[test]
fn one_name_is_looked_up_without_the_folder() {
    let (_temp, source, root) = sample_tree("sync-name");
    let mut peer = TestPeer::new(&source);
    {
        let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
        assert_eq!(remote.record(), &record_of(&source, &root).unwrap());
        for path in [
            "readme.txt",
            "weights",
            "weights/model.bin",
            "weights/shards/a.bin",
            "nothing-here",
        ] {
            assert_eq!(
                remote.lookup(path).unwrap(),
                lookup(&source, &root, path).unwrap(),
                "{path}"
            );
            assert!(remote.lookup(path).unwrap().is_some(), "{path}");
        }
        for path in [
            "a",
            "zzz",
            "readme.txs",
            "weights/shards/aa.bin",
            "weights/model.bin/x",
            "nothing-here/x",
            "Weights",
        ] {
            assert!(remote.lookup(path).unwrap().is_none(), "{path}");
        }
        assert!(remote.lookup("weights/../readme.txt").is_err());
    }
    // The record, and one small frame for each name on the way: no folder's
    // whole list, no file's list, and no chunk.
    assert_eq!(peer.wire.frames_of(FRAME_RECORD), 1);
    assert_eq!(
        peer.wire.frames_of(FRAME_FOLDER_BRANCH),
        peer.wire.frames.len() - 1
    );
    assert!(peer.wire.frames.iter().all(|frame| frame.len() < 600));
}

#[test]
fn a_stretch_of_a_file_is_read_without_the_rest() {
    let (_temp, source, root) = sample_tree("sync-stretch");
    let model = target_at(&source, &root, "weights/model.bin");
    let content = bytes("model", 1_000);
    let mut peer = TestPeer::new(&source);
    {
        let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
        let mut out = Vec::new();
        remote.read(&model, 100, 333, &mut out).unwrap();
        assert_eq!(out, &content[100..433]);
    }
    // Bytes 100 to 432 lie in chunks 6 to 27. The record, one branch of the
    // file's list, and those 22 chunks came, and nothing else.
    assert_eq!(peer.wire.frames_of(FRAME_FILE_BRANCH), 1);
    assert_eq!(peer.wire.frames_of(FRAME_CHUNK), 22);
    assert_eq!(peer.wire.frames.len(), 24);
    assert!(peer.wire.requests.contains(
        &Request::Chunks {
            file: model.hash,
            start: 6,
            count: 22
        }
        .encode()
    ));

    let mut peer = TestPeer::new(&source);
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    for (offset, length) in [
        (0, 1),
        (0, 16),
        (15, 2),
        (16, 16),
        (999, 1),
        (992, 8),
        (0, 1_000),
        (500, 0),
        (1_000, 0),
    ] {
        let mut out = Vec::new();
        remote.read(&model, offset, length, &mut out).unwrap();
        let (from, to) = (offset as usize, (offset + length) as usize);
        assert_eq!(out, &content[from..to], "{offset}+{length}");
    }
    let mut out = Vec::new();
    assert!(remote.read(&model, 0, 1_001, &mut out).is_err());
    assert!(remote.read(&model, 1_001, 0, &mut out).is_err());
    let weights = target_at(&source, &root, "weights");
    assert!(remote.read(&weights, 0, 1, &mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn every_stretch_of_a_small_file_reads_back_from_a_peer() {
    let (_temp, source, root) = sample_tree("sync-every-stretch");
    let shard = target_at(&source, &root, "weights/shards/a.bin");
    let content = bytes("shard-a", 100);
    let mut peer = TestPeer::new(&source);
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    for offset in 0..100_usize {
        for length in 1..=100 - offset {
            let mut out = Vec::new();
            remote
                .read(&shard, offset as u64, length as u64, &mut out)
                .unwrap();
            assert_eq!(out, &content[offset..offset + length], "{offset}+{length}");
        }
    }
}

#[test]
fn a_branch_of_a_folders_entries_is_listed() {
    let (_temp, source, root) = sample_tree("sync-entries");
    let weights = target_at(&source, &root, "weights");
    let nothing = target_at(&source, &root, "nothing-here");
    let model = target_at(&source, &root, "weights/model.bin");
    let all = folder_of(&source, &weights).unwrap();
    assert_eq!(all.count(), 3);
    let mut peer = TestPeer::new(&source);
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();

    let listed = remote.entries(&weights, 0, 10).unwrap();
    assert_eq!((listed.total, listed.start), (3, 0));
    assert_eq!(listed.entries, all.entries());
    let one = remote.entries(&weights, 1, 1).unwrap();
    assert_eq!((one.total, one.start), (3, 1));
    assert_eq!(one.entries, &all.entries()[1..2]);
    assert_eq!(one.entries[0].name(), "model.bin");
    assert!(matches!(
        remote.entries(&weights, 3, 1),
        Err(Error::Peer { .. })
    ));
    let empty = remote.entries(&nothing, 0, 5).unwrap();
    assert_eq!((empty.total, empty.entries.len()), (0, 0));
    assert!(remote.entries(&model, 0, 1).is_err());
    assert!(remote.entry(&model, "x").is_err());
    assert_eq!(remote.entry(&nothing, "x").unwrap(), None);
}

#[test]
fn a_peer_says_which_chunks_it_holds() {
    let (_temp, source, root) = sample_tree("sync-have");
    let model = target_at(&source, &root, "weights/model.bin");
    let list = file_of(&source, &model).unwrap();
    for gone in [3, 7, 62] {
        source
            .remove(Stored::Chunk, &list.items()[gone].hash)
            .unwrap();
    }
    let mut peer = TestPeer::new(&source);
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    let map = remote.have(&model).unwrap();
    assert_eq!((map.count(), map.held()), (63, 60));
    let missing: Vec<u64> = (0..63).filter(|number| !map.get(*number)).collect();
    assert_eq!(missing, [3, 7, 62]);
    // 63 bits take 8 bytes, after the count.
    assert_eq!(map.encode().len(), 16);
}

#[test]
fn a_tree_goes_through_a_bundle_and_back() {
    let (temp, source, root) = sample_tree("sync-bundle");
    let mut bundle = Vec::new();
    export(&source, &root, &mut bundle).unwrap();
    assert_eq!(bundle[..8], BUNDLE_MAGIC);
    // Each thing once: 88 frames (with 4-byte length prefixes and 1-byte tags on
    // non-record frames), followed by 0u32 sentinel (4 B), entry_count (8 B),
    // 88 sorted SHA-256 index entries (45 B each), and the 28-byte trailer.
    let bytes_kept: u64 = [
        Stored::Chunk,
        Stored::FileList,
        Stored::FolderList,
        Stored::Record,
    ]
    .iter()
    .map(|kind| source.bytes(*kind))
    .sum();
    let index_bytes = 4 + 8 + 88 * (1 + 32 + 8 + 4) + BUNDLE_TRAILER_BYTES as u64;
    assert_eq!(
        bundle.len() as u64,
        8 + bytes_kept + 88 * 4 + 87 + index_bytes
    );
    assert_eq!(&bundle[bundle.len() - 8..], &BUNDLE_INDEX_MAGIC);

    let dest = MemoryStore::new();
    let summary = import_fixed(&dest, &root, &mut bundle.as_slice()).unwrap();
    assert_eq!(summary, verify_fixed(&dest, &root).unwrap());
    assert_eq!(contents(&dest), contents(&source));
    // Into a store that holds it all already: nothing is kept twice.
    import_fixed(&dest, &root, &mut bundle.as_slice()).unwrap();
    assert_eq!(contents(&dest), contents(&source));

    // A bundle as a file on disk.
    let path = temp.path().join("tree.bundle");
    export(&source, &root, &mut fs::File::create(&path).unwrap()).unwrap();
    let from_disk = MemoryStore::new();
    import_fixed(&from_disk, &root, &mut fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(contents(&from_disk), contents(&source));

    // A bundle that stops early leaves a tree that is not whole, and says so.
    for cut in [0, 7, 8, 9, 200, bundle.len() - 1] {
        let short = MemoryStore::new();
        assert!(
            import_fixed(&short, &root, &mut &bundle[..cut]).is_err(),
            "cut at {cut}"
        );
    }
    // A stream that is no bundle.
    let mut other = bundle.clone();
    other[0] ^= 1;
    assert!(import_fixed(&MemoryStore::new(), &root, &mut other.as_slice()).is_err());
    // A bundle of one tree is not taken for another.
    let wrong = Root::of_record(HashAlg::Sha256, b"another tree");
    assert!(matches!(
        import_fixed(&MemoryStore::new(), &wrong, &mut bundle.as_slice()),
        Err(Error::HashMismatch { .. })
    ));
}

#[test]
fn a_responder_says_what_it_does_not_hold_and_what_lies_outside() {
    let (_temp, source, root) = sample_tree("sync-refusals");
    let model = target_at(&source, &root, "weights/model.bin");
    let weights = target_at(&source, &root, "weights");
    let unknown = scionic_merkletree::Hash::of(HashAlg::Sha256, b"nobody holds this");
    let responder = Responder::new(&source);
    let answer = |request: Request| {
        let mut frames = Vec::new();
        responder
            .answer(&request.encode(), &mut |frame| {
                frames.push(frame.to_vec());
                Ok(())
            })
            .unwrap();
        frames
    };
    let refused = |request: Request, why: Refusal| {
        let frames = answer(request.clone());
        assert_eq!(frames.len(), 1, "{request:?}");
        assert_eq!(
            Frame::decode(&frames[0]).unwrap(),
            Frame::Refused(why),
            "{request:?}"
        );
    };
    for request in [
        Request::Record(Root::from_hash(unknown)),
        Request::Folder(unknown),
        Request::File(unknown),
        Request::Chunk(unknown),
        Request::Have(unknown),
        Request::FolderBranch {
            folder: unknown,
            start: 0,
            count: 1,
        },
        Request::FolderName {
            folder: unknown,
            name: "a".to_owned(),
        },
        Request::FileBranch {
            file: unknown,
            start: 0,
            count: 1,
        },
        Request::FileBytes {
            file: unknown,
            offset: 0,
            length: 1,
        },
        Request::Chunks {
            file: unknown,
            start: 0,
            count: 1,
        },
        // A folder is not found as a file, nor a file as a folder.
        Request::File(weights.hash),
        Request::Folder(model.hash),
    ] {
        refused(request, Refusal::NotHeld);
    }
    for request in [
        Request::FolderBranch {
            folder: weights.hash,
            start: 3,
            count: 1,
        },
        Request::FileBranch {
            file: model.hash,
            start: 63,
            count: 1,
        },
        Request::FileBytes {
            file: model.hash,
            offset: 1_000,
            length: 1,
        },
        Request::Chunks {
            file: model.hash,
            start: 63,
            count: 1,
        },
    ] {
        refused(request, Refusal::OutOfRange);
    }

    // What reaches past the end is cut off at the end.
    let frames = answer(Request::Chunks {
        file: model.hash,
        start: 60,
        count: 10,
    });
    assert_eq!(frames.len(), 3);
    let frames = answer(Request::FileBytes {
        file: model.hash,
        offset: 990,
        length: 10_000,
    });
    let Frame::FileBranch(branch) = Frame::decode(&frames[0]).unwrap() else {
        panic!("no branch");
    };
    assert_eq!((branch.start(), branch.items().len()), (61, 2));
    assert_eq!(branch.check(&model, None).unwrap(), 976);

    // Chunks come in order, up to the first one that is not held.
    let list = file_of(&source, &model).unwrap();
    source
        .remove(Stored::Chunk, &list.items()[12].hash)
        .unwrap();
    let frames = answer(Request::Chunks {
        file: model.hash,
        start: 10,
        count: 5,
    });
    assert_eq!(frames.len(), 3);
    assert!(matches!(
        Frame::decode(&frames[0]).unwrap(),
        Frame::Chunk(_)
    ));
    assert!(matches!(
        Frame::decode(&frames[1]).unwrap(),
        Frame::Chunk(_)
    ));
    assert_eq!(
        Frame::decode(&frames[2]).unwrap(),
        Frame::Refused(Refusal::NotHeld)
    );

    // An unknown request tag within MAX_REQUEST_BYTES gets Refusal::NotSupported.
    let max_unknown = vec![0xff; MAX_REQUEST_BYTES];
    for unknown_req in [&[0x3a][..], &[0x3a; 33][..], &max_unknown[..]] {
        let mut got = Vec::new();
        responder
            .answer(unknown_req, &mut |frame| {
                got.push(frame.to_vec());
                Ok(())
            })
            .unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(
            Frame::decode(&got[0]).unwrap(),
            Frame::Refused(Refusal::NotSupported)
        );
    }
    // A client receiving Refusal::NotSupported surfaces a distinct Peer error.
    let mut peer = ScriptedPeer {
        script: |_| vec![vec![0x27, 3]],
    };
    match open_remote_fixed(&mut peer, &root).map(|_| ()) {
        Err(Error::Peer { detail }) => assert!(detail.contains("does not support"), "{detail}"),
        other => panic!("expected not-supported peer error, got {other:?}"),
    }

    // A request that is empty, too long, or a malformed known request is an error, and gets no frame.
    let overlong_unknown = vec![0x3a; MAX_REQUEST_BYTES + 1];
    let mut frames = 0;
    for request in [
        &[][..],
        &[0x30],
        &[0x30; 33],
        &[0x37; 44],
        &overlong_unknown[..],
    ] {
        assert!(responder
            .answer(request, &mut |_| {
                frames += 1;
                Ok(())
            })
            .is_err());
    }
    assert_eq!(frames, 0);
    assert_eq!(weights.kind, Kind::Folder);
}

#[test]
fn sha3_512_tree_syncs_through_peer_remote_and_bundle() {
    let (_temp, source, root) = sample_tree_with_hash("sync-sha3", HashAlg::Sha3_512);
    assert_eq!(root.alg(), HashAlg::Sha3_512);
    assert!(root.to_text().starts_with("nsci1qy2"));

    // Whole fetch.
    let dest = MemoryStore::new();
    let mut peer = TestPeer::new(&source);
    let summary = fetch_fixed(&dest, &root, &mut peer).unwrap();
    assert_eq!(summary, verify_fixed(&dest, &root).unwrap());
    assert_eq!(contents(&dest), contents(&source));

    // Remote lookup, stretch read, entries, and have.
    let content = bytes("model", 1_000);
    let mut peer = TestPeer::new(&source);
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    let model = remote.lookup("weights/model.bin").unwrap().unwrap();
    assert_eq!(model.hash().alg(), HashAlg::Sha3_512);
    assert!(remote.lookup("weights/absent").unwrap().is_none());
    let mut out = Vec::new();
    remote.read(&model.target(), 100, 333, &mut out).unwrap();
    assert_eq!(out, &content[100..433]);
    let map = remote.have(&model.target()).unwrap();
    assert_eq!((map.count(), map.held()), (63, 63));
    let weights = remote.lookup("weights").unwrap().unwrap();
    assert_eq!(remote.entries(&weights.target(), 0, 10).unwrap().total, 3);

    // Bundle export and import.
    let mut bundle = Vec::new();
    export(&source, &root, &mut bundle).unwrap();
    let imported = MemoryStore::new();
    let summary = import_fixed(&imported, &root, &mut bundle.as_slice()).unwrap();
    assert_eq!(summary, verify_fixed(&imported, &root).unwrap());
    assert_eq!(contents(&imported), contents(&source));
}

#[test]
fn indexed_bundle_store_serves_random_access_and_rejects_corruption() {
    let temp = TempDir::new("bundle-store").unwrap();
    let payload = bytes("bundle-store-payload", 3 << 20);
    for (alg, chunking) in [
        (HashAlg::Sha256, Chunking::FastCdcV1),
        (HashAlg::Sha256, Chunking::FastCdc256kV1),
        (HashAlg::Sha3_512, Chunking::FastCdc256kV1),
    ] {
        let source = MemoryStore::new();
        let mut builder = Builder::with_hash(&source, chunking, alg);
        let small = builder.file_from_bytes(b"hello scionic").unwrap();
        let big = builder.file_from_bytes(&payload).unwrap();
        let empty = builder.file_from_bytes(b"").unwrap();
        let top = builder
            .folder(vec![
                Entry::new("big.bin", big, ExtraData::new()).unwrap(),
                Entry::new("empty.bin", empty, ExtraData::new()).unwrap(),
                Entry::new("hello.txt", small, ExtraData::new()).unwrap(),
            ])
            .unwrap();
        let root = builder.finish(top, ExtraData::new()).unwrap();

        let path = temp
            .path()
            .join(format!("{}-{}.bundle", alg.name(), chunking.tag()));
        export(&source, &root, &mut fs::File::create(&path).unwrap()).unwrap();

        // Open directly from disk with zero unpacking.
        let bundle_store = BundleStore::open(&path).unwrap();
        assert_eq!(bundle_store.root(), root);
        assert_eq!(bundle_store.alg(), alg);
        let summary = verify(&bundle_store, &root).unwrap();
        assert_eq!(
            bundle_store.entry_count(),
            1 + summary.folders + summary.files + summary.record.totals().chunks
        );

        // Lookup, whole-file read, and range read straight from BundleStore.
        let found = lookup(&bundle_store, &root, "big.bin").unwrap().unwrap();
        assert_eq!(
            read_file_to_vec(&bundle_store, &found.target()).unwrap(),
            payload
        );
        let mut slice = Vec::new();
        read_range(&bundle_store, &found.target(), 700_000, 123_456, &mut slice).unwrap();
        assert_eq!(slice, &payload[700_000..823_456]);
        let found_empty = lookup(&bundle_store, &root, "empty.bin").unwrap().unwrap();
        assert!(read_file_to_vec(&bundle_store, &found_empty.target())
            .unwrap()
            .is_empty());

        // Serve a Responder directly from BundleStore to both Remote and fetch.
        let mut peer = Responder::new(&bundle_store);
        let mut remote = Remote::open(&mut peer, &root).unwrap();
        let mut remote_slice = Vec::new();
        remote
            .read(&found.target(), 1_000_000, 4096, &mut remote_slice)
            .unwrap();
        assert_eq!(remote_slice, &payload[1_000_000..1_004_096]);

        let mirror = MemoryStore::new();
        let fetched = fetch(&mirror, &root, &mut peer).unwrap();
        assert_eq!(fetched, summary);
        assert_eq!(contents(&mirror), contents(&source));

        // BundleStore is strictly read-only.
        assert!(bundle_store
            .put(Stored::Chunk, &Hash::of(alg, b"x"), b"x")
            .is_err());
        assert!(bundle_store.remove(Stored::Record, root.as_hash()).is_err());

        // Also test BundleStore::new on in-memory Cursor and corruptions.
        let raw = fs::read(&path).unwrap();
        assert_eq!(
            BundleStore::new(Cursor::new(raw.clone())).unwrap().root(),
            root
        );

        // Trailing garbage byte refused by both import and BundleStore.
        let mut with_tail = raw.clone();
        with_tail.push(0);
        assert!(import(&MemoryStore::new(), &root, &mut with_tail.as_slice()).is_err());
        assert!(BundleStore::new(Cursor::new(with_tail)).is_err());

        // Corrupt trailer magic refused.
        let mut bad_magic = raw.clone();
        *bad_magic.last_mut().unwrap() ^= 1;
        assert!(import(&MemoryStore::new(), &root, &mut bad_magic.as_slice()).is_err());
        assert!(BundleStore::new(Cursor::new(bad_magic)).is_err());

        // Corrupt reserved byte in trailer refused.
        let mut bad_reserved = raw.clone();
        let trailer_start = bad_reserved.len() - BUNDLE_TRAILER_BYTES;
        bad_reserved[trailer_start + 1] = 1;
        assert!(import(&MemoryStore::new(), &root, &mut bad_reserved.as_slice()).is_err());
        assert!(BundleStore::new(Cursor::new(bad_reserved)).is_err());

        // Unsorted index entries refused on streaming import.
        if bundle_store.entry_count() >= 3 {
            let entry_width = 1 + alg.digest_len() + 8 + 4;
            let index_offset = u64::from_be_bytes(
                raw[trailer_start + 12..trailer_start + 20]
                    .try_into()
                    .unwrap(),
            ) as usize;
            let mut unsorted = raw.clone();
            let e1 = index_offset + entry_width;
            let e2 = index_offset + 2 * entry_width;
            let copy1 = unsorted[e1..e2].to_vec();
            let copy2 = unsorted[e2..e2 + entry_width].to_vec();
            unsorted[e1..e2].copy_from_slice(&copy2);
            unsorted[e2..e2 + entry_width].copy_from_slice(&copy1);
            assert!(import(&MemoryStore::new(), &root, &mut unsorted.as_slice()).is_err());
        }
    }
}

#[test]
fn fetch_file_syncs_single_files_verifies_chunks_and_skips_held() {
    let data = bytes("fetch-file-data", 2 << 20);
    for (alg, chunking) in [
        (HashAlg::Sha256, Chunking::FastCdcV1),
        (HashAlg::Sha256, Chunking::FastCdc256kV1),
        (HashAlg::Sha3_512, Chunking::FastCdc256kV1),
    ] {
        let source = MemoryStore::new();
        let mut builder = Builder::with_hash(&source, chunking, alg);
        let file = builder.file_from_bytes(&data).unwrap();
        let empty = builder.file_from_bytes(b"").unwrap();
        let source_list = file_of(&source, &file).unwrap();

        // Full fetch of a single file into an empty store (no root needed!).
        let dest = MemoryStore::new();
        let mut peer = TestPeer::new(&source);
        let fetched = fetch_file(&dest, &file, chunking, &mut peer).unwrap();
        assert_eq!(fetched, source_list);
        assert_eq!(read_file_to_vec(&dest, &file).unwrap(), data);
        assert_eq!(dest.count(Stored::Record), 0);
        assert_eq!(dest.count(Stored::FolderList), 0);

        // Empty file fetch works cleanly.
        let empty_list = fetch_file(&dest, &empty, chunking, &mut peer).unwrap();
        assert!(empty_list.items().is_empty());
        assert!(read_file_to_vec(&dest, &empty).unwrap().is_empty());

        // Partial store skips already-held chunks and fetches only missing ones.
        let partial = MemoryStore::new();
        let first_chunk = source_list.items()[0];
        let first_bytes = source
            .get(Stored::Chunk, &first_chunk.hash)
            .unwrap()
            .unwrap();
        partial
            .put(Stored::Chunk, &first_chunk.hash, &first_bytes)
            .unwrap();
        let mut peer = TestPeer::new(&source);
        fetch_file(&partial, &file, chunking, &mut peer).unwrap();
        assert_eq!(read_file_to_vec(&partial, &file).unwrap(), data);
        assert!(!peer.wire.requests.iter().any(|raw| matches!(
            Request::decode(raw).unwrap(),
            Request::Chunks { start: 0, .. }
        )));
    }

    // Repeated chunks within a file (fixed-16 opt-in vs default refusal).
    let fixed = Chunking::fixed(16).unwrap();
    let source = MemoryStore::new();
    let mut builder = Builder::new(&source, fixed);
    let block = bytes("repeat-chunk", 16);
    let repeated_data = [block.as_slice(), block.as_slice(), b"tail"].concat();
    let repeated = builder.file_from_bytes(&repeated_data).unwrap();
    let mut peer = TestPeer::new(&source);
    // Fixed chunking refused by default.
    assert!(fetch_file(&MemoryStore::new(), &repeated, fixed, &mut peer).is_err());
    // Allowed with IntakeOptions::allow_fixed_chunking(true).
    let dest = MemoryStore::new();
    fetch_file_with(
        &dest,
        &repeated,
        fixed,
        &mut peer,
        IntakeOptions::new().allow_fixed_chunking(true),
    )
    .unwrap();
    assert_eq!(read_file_to_vec(&dest, &repeated).unwrap(), repeated_data);

    // Tampered chunk from peer is rejected and never stored.
    let mut bad_peer = ScriptedPeer {
        script: |req| match Request::decode(req).unwrap() {
            Request::File(h) => vec![scionic_merkletree::file_list_frame(
                &source.get(Stored::FileList, &h).unwrap().unwrap(),
            )],
            Request::Chunks { .. } => vec![scionic_merkletree::chunk_frame(&[0xff; 16])],
            _ => vec![],
        },
    };
    let clean = MemoryStore::new();
    assert!(fetch_file_with(
        &clean,
        &repeated,
        fixed,
        &mut bad_peer,
        IntakeOptions::new().allow_fixed_chunking(true),
    )
    .is_err());
    assert_eq!(clean.count(Stored::Chunk), 0);

    // A lying file list that claims a different length for an already-held sound
    // chunk must fail with SizeMismatch WITHOUT deleting the sound chunk.
    let sound_store = MemoryStore::new();
    let sound_bytes = b"0123456789abcdef";
    let sound_hash = Hash::sha256(sound_bytes);
    sound_store
        .put(Stored::Chunk, &sound_hash, sound_bytes)
        .unwrap();
    let lying_item = scionic_merkletree::ChunkRef {
        hash: sound_hash,
        length: 8,
    };
    let lying_list = scionic_merkletree::FileList::new(HashAlg::Sha256, vec![lying_item]).unwrap();
    let lying_target = lying_list.target();
    let lying_bytes = lying_list.encode();
    let mut lying_peer = ScriptedPeer {
        script: |_| vec![scionic_merkletree::file_list_frame(&lying_bytes)],
    };
    assert!(matches!(
        fetch_file_with(
            &sound_store,
            &lying_target,
            fixed,
            &mut lying_peer,
            IntakeOptions::new().allow_fixed_chunking(true),
        ),
        Err(Error::SizeMismatch { .. })
    ));
    assert_eq!(
        sound_store
            .get(Stored::Chunk, &sound_hash)
            .unwrap()
            .as_deref(),
        Some(sound_bytes.as_slice())
    );
}

#[test]
fn streaming_import_rejects_lying_bundle_index_and_export_flushes() {
    use std::io::{self, BufWriter, Write};

    for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
        let source = MemoryStore::new();
        let mut builder = Builder::with_hash(&source, Chunking::FastCdc256kV1, alg);
        let a = builder.file_from_bytes(b"alpha").unwrap();
        let b = builder.file_from_bytes(b"bravo").unwrap();
        let top = builder
            .folder(vec![
                Entry::new("a.txt", a, ExtraData::new()).unwrap(),
                Entry::new("b.txt", b, ExtraData::new()).unwrap(),
            ])
            .unwrap();
        let root = builder.finish(top, ExtraData::new()).unwrap();

        let mut raw = Vec::new();
        export(&source, &root, &mut raw).unwrap();

        // Valid bundle imports cleanly into both empty and pre-populated stores.
        let empty_dest = MemoryStore::new();
        import(&empty_dest, &root, &mut raw.as_slice()).unwrap();
        import(&empty_dest, &root, &mut raw.as_slice()).unwrap();

        let dlen = alg.digest_len();
        let entry_width = 1 + dlen + 8 + 4;
        let trailer_start = raw.len() - BUNDLE_TRAILER_BYTES;
        let entry_count = u64::from_be_bytes(
            raw[trailer_start + 4..trailer_start + 12]
                .try_into()
                .unwrap(),
        ) as usize;
        let index_offset = u64::from_be_bytes(
            raw[trailer_start + 12..trailer_start + 20]
                .try_into()
                .unwrap(),
        ) as usize;
        assert!(entry_count >= 5);

        // 1. Entry 0 claims one extra byte of record length (within frames_end).
        let mut bad_rec_len = raw.clone();
        let len_pos = index_offset + 1 + dlen + 8;
        let orig_len = u32::from_be_bytes(bad_rec_len[len_pos..len_pos + 4].try_into().unwrap());
        bad_rec_len[len_pos..len_pos + 4].copy_from_slice(&(orig_len + 1).to_be_bytes());
        assert!(import(&MemoryStore::new(), &root, &mut bad_rec_len.as_slice()).is_err());

        // 2. Last two chunk rows swap offsets (stays strictly sorted by key!).
        let mut swapped = raw.clone();
        let r1 = index_offset + (entry_count - 2) * entry_width + 1 + dlen;
        let r2 = index_offset + (entry_count - 1) * entry_width + 1 + dlen;
        let meta1 = swapped[r1..r1 + 12].to_vec();
        let meta2 = swapped[r2..r2 + 12].to_vec();
        swapped[r1..r1 + 12].copy_from_slice(&meta2);
        swapped[r2..r2 + 12].copy_from_slice(&meta1);
        assert!(import(&MemoryStore::new(), &root, &mut swapped.as_slice()).is_err());
        assert!(import(&empty_dest, &root, &mut swapped.as_slice()).is_err());

        // 3. Last index row lies about its digest (replacing with 0xff..ff, still sorted).
        let mut bad_digest = raw.clone();
        let d_pos = index_offset + (entry_count - 1) * entry_width + 1;
        bad_digest[d_pos..d_pos + dlen].fill(0xff);
        assert!(import(&MemoryStore::new(), &root, &mut bad_digest.as_slice()).is_err());

        // 4. Last index row shifts offset by +1 (still within frames_end).
        let mut bad_offset = raw.clone();
        let o_pos = index_offset + (entry_count - 1) * entry_width + 1 + dlen;
        let orig_off = u64::from_be_bytes(bad_offset[o_pos..o_pos + 8].try_into().unwrap());
        bad_offset[o_pos..o_pos + 8].copy_from_slice(&(orig_off - 1).to_be_bytes());
        assert!(import(&MemoryStore::new(), &root, &mut bad_offset.as_slice()).is_err());
    }

    // Rust export must flush a BufWriter and propagate flush errors instead of returning Ok.
    struct FailOnFlush {
        written: usize,
        limit: usize,
    }
    impl Write for FailOnFlush {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.written + buf.len() > self.limit {
                return Err(io::Error::other("disk full"));
            }
            self.written += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }
    let source = MemoryStore::new();
    let mut builder = Builder::new(&source, Chunking::FastCdcV1);
    let f = builder.file_from_bytes(b"flush check").unwrap();
    let root = builder.finish(f, ExtraData::new()).unwrap();
    let mut writer = BufWriter::with_capacity(
        64 * 1024,
        FailOnFlush {
            written: 0,
            limit: 64 * 1024,
        },
    );
    assert!(export(&source, &root, &mut writer).is_err());
}

#[test]
fn fetch_file_handles_one_chunk_per_reply_in_order() {
    let source = MemoryStore::new();
    let fixed = Chunking::fixed(16).unwrap();
    let mut builder = Builder::new(&source, fixed);
    let payload = bytes("slow-peer-file", 16 * 150 + 5);
    let file = builder.file_from_bytes(&payload).unwrap();
    let list = file_of(&source, &file).unwrap();
    assert_eq!(list.count(), 151);

    // Peer that answers at most 1 chunk per Chunks request to exercise retry ordering.
    struct OneChunkPeer<'a> {
        source: &'a MemoryStore,
        list: &'a scionic_merkletree::FileList,
        requests: usize,
    }
    impl scionic_merkletree::Peer for OneChunkPeer<'_> {
        fn ask(
            &mut self,
            request: &[u8],
            _limit: usize,
            on_frame: &mut dyn FnMut(&[u8]) -> scionic_merkletree::Result<()>,
        ) -> scionic_merkletree::Result<()> {
            self.requests += 1;
            match Request::decode(request)? {
                Request::File(h) => {
                    let bytes = self.source.get(Stored::FileList, &h)?.unwrap();
                    on_frame(&scionic_merkletree::file_list_frame(&bytes))
                }
                Request::Chunks { start, .. } => {
                    let item = &self.list.items()[start as usize];
                    let bytes = self.source.get(Stored::Chunk, &item.hash)?.unwrap();
                    on_frame(&scionic_merkletree::chunk_frame(&bytes))
                }
                _ => Ok(()),
            }
        }
    }

    let dest = MemoryStore::new();
    let mut peer = OneChunkPeer {
        source: &source,
        list: &list,
        requests: 0,
    };
    let got = fetch_file_with(
        &dest,
        &file,
        fixed,
        &mut peer,
        IntakeOptions::new().allow_fixed_chunking(true),
    )
    .unwrap();
    assert_eq!(got.count(), 151);
    assert_eq!(read_file_to_vec(&dest, &file).unwrap(), payload);
    assert_eq!(peer.requests, 152);
}

#[test]
fn bundle_store_handles_many_tiny_files_across_blocks_and_parallel_verify() {
    use scionic_merkletree::{verify_with, VerifyOptions};

    let temp = TempDir::new("bundle-many-tiny").unwrap();
    for (alg, file_count) in [
        (HashAlg::Sha256, 1_200_usize),
        (HashAlg::Sha3_512, 400_usize),
    ] {
        let source = MemoryStore::new();
        let mut builder = Builder::with_hash(&source, Chunking::FastCdcV1, alg);
        let mut entries = Vec::with_capacity(file_count);
        for i in 0..file_count {
            let content = format!("tiny-file-{alg:?}-{i:05}-payload");
            let target = builder.file_from_bytes(content.as_bytes()).unwrap();
            entries.push(Entry::new(format!("f{i:05}.txt"), target, ExtraData::new()).unwrap());
        }
        let top = builder.folder(entries).unwrap();
        let root = builder.finish(top, ExtraData::new()).unwrap();

        let path = temp.path().join(format!("many-{alg:?}.bundle"));
        {
            let mut out = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
            export(&source, &root, &mut out).unwrap();
        }

        // File-backed BundleStore (positioned FileExt reads + sharded block cache).
        let bs = BundleStore::open(&path).unwrap();
        assert!(bs.entry_count() as usize >= 1 + 1 + file_count * 2);
        let summary = verify_with(&bs, &root, VerifyOptions::new().workers(0)).unwrap();
        assert_eq!(summary.files, file_count as u64);

        // Spot-check random reads, read_into, size, has, and missing keys.
        for idx in [0, 1, file_count / 3, file_count / 2, file_count - 1] {
            let name = format!("f{idx:05}.txt");
            let found = lookup(&bs, &root, &name).unwrap().unwrap();
            let got = read_file_to_vec(&bs, &found.target()).unwrap();
            assert_eq!(
                got,
                format!("tiny-file-{alg:?}-{idx:05}-payload").as_bytes()
            );
        }
        let missing = Hash::of(alg, b"definitely-not-in-bundle");
        assert!(!bs.has(Stored::Chunk, &missing).unwrap());
        assert!(!bs.has(Stored::FileList, &missing).unwrap());
        assert!(!bs.has(Stored::FolderList, &missing).unwrap());
        assert!(!bs.has(Stored::Record, &missing).unwrap());
        assert!(bs.has(Stored::Record, root.as_hash()).unwrap());

        // Generic Read+Seek Cursor backend produces identical results.
        let raw = std::fs::read(&path).unwrap();
        let mem_bs = BundleStore::new(std::io::Cursor::new(raw)).unwrap();
        let mem_summary = verify_with(&mem_bs, &root, VerifyOptions::new().workers(0)).unwrap();
        assert_eq!(mem_summary, summary);
    }
}
