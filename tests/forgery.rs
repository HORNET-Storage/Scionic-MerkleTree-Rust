//! What a forger can try, and that each try is refused.
//!
//! The forger here is a peer that answers a receiver, a bundle that a
//! receiver reads, or whoever wrote into a receiver's store. Each test makes
//! the forgery out of bytes, as a forger would, and holds the receiver to
//! two things: it says no, and it has kept nothing that is not a true part
//! of the tree it asked for.

mod support;

use scionic_merkletree::{
    export, file_of, folder_of, lookup, read_file, record_of, Builder, Entry, Error, ExtraData,
    FileBranch, FileList, FolderBranch, FolderList, Frame, Hash, HashAlg, Kind, MemoryStore,
    Record, Request, Responder, Result, Root, Store, Stored, Summary, Target, Totals, FRAME_CHUNK,
    FRAME_FILE_BRANCH, FRAME_FILE_LIST, FRAME_FOLDER_BRANCH, FRAME_FOLDER_LIST, FRAME_RECORD,
};
use std::cell::Cell;
use support::oracle;
use support::{
    bytes, contents, fetch_fixed, import_fixed, intake_fixed, open_remote_fixed, sample_tree,
    sample_tree_with_hash, small_chunks, verify_fixed, ScriptedPeer, TestPeer,
};

fn target_at(store: &MemoryStore, root: &Root, path: &str) -> Target {
    lookup(store, root, path).unwrap().unwrap().target()
}

fn kept(store: &MemoryStore, kind: Stored, hash: &Hash) -> Vec<u8> {
    store.get(kind, hash).unwrap().unwrap().to_vec()
}

fn entry(name: &str, target: Target) -> Entry {
    Entry::new(name, target, ExtraData::new()).unwrap()
}

/// Everything a store holds has to be what its hash says it is.
fn assert_clean(store: &MemoryStore) {
    for (kind, hash, bytes) in contents(store) {
        let alg = hash.alg();
        match kind {
            Stored::Chunk => assert_eq!(Hash::of(alg, &bytes), hash),
            Stored::FileList => assert_eq!(*FileList::decode(alg, &bytes).unwrap().hash(), hash),
            Stored::FolderList => {
                assert_eq!(*FolderList::decode(alg, &bytes).unwrap().hash(), hash);
            }
            Stored::Record => {
                assert_eq!(*Root::of_record(alg, &bytes).as_hash(), hash);
                assert_eq!(Record::decode(&bytes).unwrap().alg(), alg);
            }
        }
    }
}

/// Everything `dest` holds has to be a part of what `source` holds.
fn assert_only_from(dest: &MemoryStore, source: &MemoryStore) {
    assert_clean(dest);
    let honest = contents(source);
    for thing in contents(dest) {
        assert!(
            honest.contains(&thing),
            "{:?} {} was kept",
            thing.0,
            thing.1
        );
    }
}

/// Fetches a tree from a peer that changes its answers on the way.
fn fetch_tampered<'s>(
    source: &'s MemoryStore,
    root: &Root,
    tamper: impl FnMut(&[u8], Vec<Vec<u8>>) -> Vec<Vec<u8>> + 's,
) -> (Result<Summary>, MemoryStore) {
    let dest = MemoryStore::new();
    let result = {
        let mut peer = TestPeer::tampering(source, tamper);
        fetch_fixed(&dest, root, &mut peer)
    };
    assert_only_from(&dest, source);
    (result, dest)
}

fn frame_with(tag: u8, body: &[u8]) -> Vec<u8> {
    oracle::frame(tag, body)
}

#[test]
fn any_changed_byte_of_any_frame_is_refused() {
    let (_temp, source, root) = sample_tree("forge-any-byte");
    for target in 0..88_usize {
        for place in 0..3 {
            let mut seen = 0_usize;
            let (result, dest) = fetch_tampered(&source, &root, move |_, mut frames| {
                for frame in &mut frames {
                    if seen == target {
                        let at = [0, frame.len() / 2, frame.len() - 1][place];
                        frame[at] ^= 1;
                    }
                    seen += 1;
                }
                frames
            });
            assert!(result.is_err(), "frame {target}, place {place}");
            assert!(verify_fixed(&dest, &root).is_err());
        }
    }
}

#[test]
fn every_byte_of_a_branch_is_covered_by_the_hash_it_is_held_against() {
    // A branch shows a part of a list, and carries nodes for the rest. If one of
    // its bytes could change and the branch still pass, two different branches would
    // show the same thing, and that byte would be nobody's to vouch for. So
    // every byte of every branch of a list of nine is changed here, one at a
    // time, in its lowest bit and in its highest.
    for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
        let store = MemoryStore::new();
        let mut builder = Builder::with_hash(&store, small_chunks(), alg);
        let file = builder.file_from_bytes(&bytes("covered", 9 * 16)).unwrap();
        let entries: Vec<Entry> = (0..9)
            .map(|index| entry(&format!("n{index:02}"), file))
            .collect();
        let folder = builder.folder(entries).unwrap();
        let file_list = file_of(&store, &file).unwrap();
        let folder_list = folder_of(&store, &folder).unwrap();
        assert_eq!((file_list.count(), folder_list.count()), (9, 9));
        fn each_change(branch: &[u8], what: &str, taken: impl Fn(&[u8]) -> bool) {
            assert!(taken(branch), "{what}: as it was made");
            for at in 0..branch.len() {
                for bit in [0x01, 0x80] {
                    let mut changed = branch.to_vec();
                    changed[at] ^= bit;
                    assert!(!taken(&changed), "{what}: byte {at} of {}", branch.len());
                }
            }
        }
        for start in 0..9_u64 {
            for end in start + 1..=9 {
                let branch = folder_list.open(start, end).unwrap().encode();
                each_change(&branch, &format!("{alg} entries {start}..{end}"), |bytes| {
                    FolderBranch::decode(bytes)
                        .and_then(|branch| branch.check(&folder))
                        .is_ok()
                });
                let branch = file_list.open(start, end).unwrap().encode();
                each_change(&branch, &format!("{alg} chunks {start}..{end}"), |bytes| {
                    FileBranch::decode(bytes)
                        .and_then(|branch| branch.check(&file, None))
                        .is_ok()
                });
            }
        }
        // The answer to a name is a branch too, whether the name is there or not.
        for name in ["n00", "n04", "n08", "a", "n04x", "z"] {
            let answer = folder_list.open_name(name).unwrap().encode();
            each_change(
                &answer,
                &format!("{alg} the answer for {name:?}"),
                |bytes| {
                    FolderBranch::decode(bytes)
                        .and_then(|branch| branch.check_name(&folder, name).map(|_| ()))
                        .is_ok()
                },
            );
        }
    }
}

#[test]
fn a_made_up_child_under_a_folder_or_a_file_is_refused() {
    let (_temp, source, root) = sample_tree("forge-child");
    let weights = target_at(&source, &root, "weights");
    let model = target_at(&source, &root, "weights/model.bin");
    let made_up = oracle::Entry::file("zz-made-up", oracle::sha(&[b"made up"]), 7);
    let made_up_item = oracle::Item::of(HashAlg::Sha256, b"a made-up chunk");

    // One more entry at the end of a folder's list, one more item at the
    // end of a file's list, and one less of each.
    type Forge = Box<dyn Fn(&[u8]) -> Option<Vec<u8>>>;
    let more_entries = made_up.bytes();
    let more_items = made_up_item.bytes();
    let forges: Vec<(&str, Forge)> = vec![
        (
            "an entry more",
            Box::new(move |frame| {
                (frame[0] == FRAME_FOLDER_LIST).then(|| [frame, &more_entries[..]].concat())
            }),
        ),
        (
            "an item more",
            Box::new(move |frame| {
                (frame[0] == FRAME_FILE_LIST && frame.len() > 1)
                    .then(|| [frame, &more_items[..]].concat())
            }),
        ),
        (
            "an entry less",
            Box::new(|frame| {
                let list = FolderList::decode(HashAlg::Sha256, &frame[1..]).ok()?;
                let (_, rest) = list.entries().split_last()?;
                let shorter = FolderList::new(HashAlg::Sha256, rest.to_vec())
                    .unwrap()
                    .encode();
                (frame[0] == FRAME_FOLDER_LIST).then(|| frame_with(FRAME_FOLDER_LIST, &shorter))
            }),
        ),
        (
            "an item less",
            Box::new(|frame| {
                (frame[0] == FRAME_FILE_LIST && frame.len() > 37)
                    .then(|| frame[..frame.len() - 36].to_vec())
            }),
        ),
    ];
    for (what, forge) in forges {
        let mut done = false;
        let (result, _dest) = fetch_tampered(&source, &root, move |_, frames| {
            frames
                .into_iter()
                .map(|frame| match forge(&frame) {
                    Some(forged) if !done => {
                        done = true;
                        forged
                    }
                    _ => frame,
                })
                .collect()
        });
        // It is refused as something nothing names, or sooner, by its
        // length: a file's list may be no longer than the file's size allows.
        assert!(
            matches!(
                result,
                Err(Error::NotWanted { .. } | Error::LimitExceeded { .. })
            ),
            "{what}: {result:?}"
        );
    }

    // A part of the folder, from a peer that has made up a folder of four
    // entries which holds the three real ones. It is whole and well formed.
    // It is another folder, and the receiver asked about this one.
    let real = folder_of(&source, &weights).unwrap();
    let mut four: Vec<oracle::Entry> = real
        .entries()
        .iter()
        .map(|entry| oracle::Entry {
            kind: if entry.kind() == Kind::File { 1 } else { 2 },
            size: entry.size(),
            hash: entry.hash().as_bytes().to_vec(),
            name: entry.name().as_bytes().to_vec(),
            extra: Vec::new(),
        })
        .collect();
    four.push(made_up.clone());
    for (start, end) in [(0, 4), (3, 4), (0, 1)] {
        let forged = oracle::folder_branch_frame(HashAlg::Sha256, &four, start, end);
        let Frame::FolderBranch(branch) = Frame::decode(&forged).unwrap() else {
            panic!("no branch");
        };
        assert!(branch.check(&weights).is_err(), "{start}..{end}");
        assert!(branch.check_name(&weights, "zz-made-up").is_err());
    }
    let mut peer = TestPeer::tampering(&source, move |request, frames| {
        if request[0] == 0x33 {
            vec![oracle::folder_branch_frame(HashAlg::Sha256, &four, 3, 4)]
        } else {
            frames
        }
    });
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    assert!(remote.entry(&weights, "zz-made-up").is_err());
    assert!(remote.lookup("weights/zz-made-up").is_err());

    // The same for a file: a made-up list of 64 chunks that holds the real
    // 63 is another file.
    let real = file_of(&source, &model).unwrap();
    let mut longer: Vec<oracle::Item> = real
        .items()
        .iter()
        .map(|item| oracle::Item {
            hash: item.hash.as_bytes().to_vec(),
            length: item.length,
        })
        .collect();
    longer.push(made_up_item);
    for (start, end) in [(0, 64), (63, 64), (5, 6)] {
        let forged = oracle::file_branch_frame(HashAlg::Sha256, &longer, start, end);
        let branch = FileBranch::decode(&forged[1..]).unwrap();
        assert!(branch.check(&model, None).is_err(), "{start}..{end}");
    }
}

#[test]
fn a_real_childs_branch_does_not_carry_another_child() {
    let (_temp, source, root) = sample_tree("forge-branch");
    let weights = target_at(&source, &root, "weights");
    let model = target_at(&source, &root, "weights/model.bin");
    let list = folder_of(&source, &weights).unwrap();
    let model_place = list.place_of("model.bin").unwrap();
    let honest = list.open_name("model.bin").unwrap();
    assert_eq!(
        honest
            .check_name(&weights, "model.bin")
            .unwrap()
            .unwrap()
            .name(),
        "model.bin"
    );
    let honest = honest.encode();

    // The entry that is shown starts 21 bytes into the branch (1 alg + 8 count
    // + 8 start + 4 shown): its kind, its size, its hash, and then its name.
    let with = |at: usize, value: u8| {
        let mut forged = honest.clone();
        forged[at] = value;
        FolderBranch::decode(&forged)
            .and_then(|branch| branch.check_name(&weights, "model.bin").map(|_| ()))
    };
    assert!(with(21, 2).is_err(), "the file shown as a folder");
    assert!(with(29, honest[29] ^ 1).is_err(), "another size");
    assert!(with(30, honest[30] ^ 1).is_err(), "another hash");
    assert!(with(61, honest[61] ^ 1).is_err(), "another hash");
    assert!(with(64, b'n').is_err(), "another name");
    assert!(with(16, honest[16] ^ 1).is_err(), "another place");
    assert!(with(8, honest[8] + 1).is_err(), "another count");

    // The neighbour's branch, with the neighbour passed off under the name
    // that was asked for, and the branch of the wrong place as proof that
    // the name is not there.
    let asked = Cell::new("");
    let entries: Vec<oracle::Entry> = list
        .entries()
        .iter()
        .map(|entry| oracle::Entry {
            kind: if entry.kind() == Kind::File { 1 } else { 2 },
            size: entry.size(),
            hash: entry.hash().as_bytes().to_vec(),
            name: entry.name().as_bytes().to_vec(),
            extra: Vec::new(),
        })
        .collect();
    let leaves = oracle::folder_leaves(HashAlg::Sha256, &entries);
    for place in 0..3_usize {
        for name in [
            "model.bin",
            "copy-of-model.bin",
            "shards",
            "absent",
            "a",
            "zz",
        ] {
            asked.set(name);
            // As the place really is: right only when it is the name's place.
            let plain = oracle::folder_branch_frame(HashAlg::Sha256, &entries, place, place + 1);
            // With the entry renamed to what was asked for.
            let mut renamed = entries[place].clone();
            renamed.name = name.as_bytes().to_vec();
            let passed_off = oracle::folder_branch_frame_as(
                HashAlg::Sha256,
                3,
                place as u64,
                &[renamed],
                &leaves.carried(place, place + 1),
            );
            let truth = list.get(name).cloned();
            for (forged, is_plain) in [(plain, true), (passed_off, false)] {
                let mut peer = ScriptedPeer {
                    script: |request: &[u8]| {
                        if request[0] == 0x30 {
                            vec![kept(&source, Stored::Record, root.as_hash())]
                        } else {
                            vec![forged.clone()]
                        }
                    },
                };
                let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
                let answer = remote.entry(&weights, name);
                let honest_answer = is_plain && list.place_of(name) == Some(place as u64);
                let unchanged = !is_plain && entries[place].name == name.as_bytes();
                if honest_answer || (unchanged && list.place_of(name) == Some(place as u64)) {
                    assert_eq!(answer.unwrap(), truth, "{name} at {place}");
                } else {
                    assert!(answer.is_err(), "{name} at {place}, plain: {is_plain}");
                }
            }
        }
    }
    assert_eq!(model_place, 1);

    // A file's branch with one item changed, and the branch of other chunks than
    // those that hold the bytes asked for.
    let file_list = file_of(&source, &model).unwrap();
    let branch = file_list.open(6, 9).unwrap().encode();
    assert_eq!(
        FileBranch::decode(&branch)
            .unwrap()
            .check(&model, None)
            .unwrap(),
        96
    );
    for at in [21, 52, 53, 56] {
        let mut forged = branch.clone();
        forged[at] ^= 1;
        let checked = FileBranch::decode(&forged).and_then(|branch| branch.check(&model, None));
        assert!(checked.is_err(), "byte {at}");
    }
    let elsewhere = frame_with(FRAME_FILE_BRANCH, &file_list.open(0, 3).unwrap().encode());
    let mut peer = TestPeer::tampering(&source, move |request, frames| {
        if request[0] == 0x36 {
            vec![elsewhere.clone()]
        } else {
            frames
        }
    });
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    let mut out = Vec::new();
    assert!(matches!(
        remote.read(&model, 100, 40, &mut out),
        Err(Error::NotWanted { .. })
    ));
    assert!(out.is_empty());
}

#[test]
fn a_file_is_never_taken_for_a_folder_nor_a_list_for_a_chunk() {
    let (_temp, source, root) = sample_tree("forge-kinds");
    let weights = target_at(&source, &root, "weights");
    let model = target_at(&source, &root, "weights/model.bin");
    let file_frame = frame_with(
        FRAME_FILE_LIST,
        &kept(&source, Stored::FileList, &model.hash),
    );
    let folder_frame = frame_with(
        FRAME_FOLDER_LIST,
        &kept(&source, Stored::FolderList, &weights.hash),
    );
    let chunk_frame = frame_with(FRAME_CHUNK, &bytes("model", 16));

    // Each kind of question, answered with a true part of the tree that is
    // of another kind.
    for (asked, answers) in [
        (0x31, [&file_frame, &chunk_frame]),
        (0x34, [&folder_frame, &chunk_frame]),
        (0x37, [&file_frame, &folder_frame]),
    ] {
        for answer in answers {
            let answer = answer.clone();
            let mut done = false;
            let (result, _dest) = fetch_tampered(&source, &root, move |request, frames| {
                if request[0] == asked && !done {
                    done = true;
                    vec![answer.clone()]
                } else {
                    frames
                }
            });
            assert!(result.is_err(), "{asked:#x}");
        }
    }

    // A file's entry, shown as a folder's: the kind is part of the entry.
    let top = scionic_merkletree::record_of(&source, &root).unwrap().top();
    let mut flipped = kept(&source, Stored::FolderList, &top.hash);
    let list = folder_of(&source, &top).unwrap();
    let before: usize = list.entries()[..1].iter().map(Entry::encoded_len).sum();
    assert_eq!(list.entries()[1].name(), "empty.bin");
    assert_eq!(flipped[before], 1);
    flipped[before] = 2;
    assert!(FolderList::decode(HashAlg::Sha256, &flipped).is_ok());
    let flipped = frame_with(FRAME_FOLDER_LIST, &flipped);
    let (result, _dest) = fetch_tampered(&source, &root, move |request, frames| {
        if request[0] == 0x31 {
            vec![flipped.clone()]
        } else {
            frames
        }
    });
    assert!(matches!(result, Err(Error::NotWanted { .. })));

    // A file whose bytes are another file's list, to the letter. It is kept
    // as a chunk, under the plain hash of its bytes, and never as a list.
    let list_bytes = kept(&source, Stored::FileList, &model.hash);
    let store = MemoryStore::new();
    let mut builder = Builder::new(&store, scionic_merkletree::Chunking::fixed(4096).unwrap());
    let odd = builder.file_from_bytes(&list_bytes).unwrap();
    let odd_root = builder.finish(odd, ExtraData::new()).unwrap();
    let dest = MemoryStore::new();
    fetch_fixed(&dest, &odd_root, &mut TestPeer::new(&store)).unwrap();
    let plain = Hash::of(HashAlg::Sha256, &list_bytes);
    assert!(dest.has(Stored::Chunk, &plain).unwrap());
    assert!(!dest.has(Stored::FileList, &plain).unwrap());
    assert!(!dest.has(Stored::FileList, &model.hash).unwrap());
    assert_ne!(plain, model.hash);
}

#[test]
fn a_file_is_not_given_another_files_chunks() {
    let (_temp, source, root) = sample_tree("forge-chunks");
    let model = target_at(&source, &root, "weights/model.bin");
    let shard = target_at(&source, &root, "weights/shards/a.bin");
    let shard_chunks: Vec<Vec<u8>> = file_of(&source, &shard)
        .unwrap()
        .items()
        .iter()
        .map(|item| frame_with(FRAME_CHUNK, &kept(&source, Stored::Chunk, &item.hash)))
        .collect();

    // A whole fetch: the chunks of one file, sent when another file's were
    // asked for. They are true chunks of the tree, and they are not what
    // was asked for.
    let chunks = shard_chunks.clone();
    let (result, _dest) =
        fetch_tampered(
            &source,
            &root,
            move |request, frames| match Request::decode(request).unwrap() {
                Request::Chunks { file, .. } if file == model.hash => chunks.clone(),
                _ => frames,
            },
        );
    assert!(matches!(result, Err(Error::NotWanted { .. })));

    // A stretch of one file, answered with another file's chunks, and with
    // the file's own chunks in another order.
    for swap in [false, true] {
        let chunks = shard_chunks.clone();
        let mut peer = TestPeer::tampering(&source, move |request, mut frames| {
            if request[0] != 0x37 {
                return frames;
            }
            if swap {
                frames.swap(0, 1);
                frames
            } else {
                chunks.clone()
            }
        });
        let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
        let mut out = Vec::new();
        assert!(
            remote.read(&model, 0, 64, &mut out).is_err(),
            "swap: {swap}"
        );
        assert!(out.is_empty(), "no byte of another chunk is handed out");
    }

    // A stretch of one file, answered with the branch of another file's list.
    let other_branch = frame_with(
        FRAME_FILE_BRANCH,
        &file_of(&source, &shard)
            .unwrap()
            .open(0, 4)
            .unwrap()
            .encode(),
    );
    let mut peer = TestPeer::tampering(&source, move |request, frames| {
        if request[0] == 0x36 {
            vec![other_branch.clone()]
        } else {
            frames
        }
    });
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    let mut out = Vec::new();
    assert!(remote.read(&model, 0, 64, &mut out).is_err());
    assert!(out.is_empty());
}

#[test]
fn a_record_for_another_root_is_refused() {
    let (_temp, source, root) = sample_tree("forge-record");
    let mut builder = Builder::new(&source, small_chunks());
    let other_file = builder.file_from_bytes(b"another tree").unwrap();
    let other = builder.finish(other_file, ExtraData::new()).unwrap();
    let other_record = kept(&source, Stored::Record, other.as_hash());

    let forged = other_record.clone();
    let (result, dest) = fetch_tampered(&source, &root, move |request, frames| {
        if request[0] == 0x30 {
            vec![forged.clone()]
        } else {
            frames
        }
    });
    assert!(matches!(result, Err(Error::HashMismatch { .. })));
    assert_eq!(contents(&dest), Vec::new(), "nothing is kept");

    let forged = other_record.clone();
    let mut peer = TestPeer::tampering(&source, move |_, _| vec![forged.clone()]);
    assert!(matches!(
        open_remote_fixed(&mut peer, &root),
        Err(Error::HashMismatch { .. })
    ));
    // The record that was asked for, with one of its totals changed.
    let mut changed = kept(&source, Stored::Record, root.as_hash());
    changed[45] ^= 1;
    let mut peer = TestPeer::tampering(&source, move |_, _| vec![changed.clone()]);
    assert!(open_remote_fixed(&mut peer, &root).is_err());
}

#[test]
fn nothing_is_kept_before_it_is_tied_to_the_root() {
    let (_temp, source, root) = sample_tree("forge-order");
    let top = scionic_merkletree::record_of(&source, &root).unwrap().top();
    let readme = target_at(&source, &root, "readme.txt");
    let shard = target_at(&source, &root, "weights/shards/a.bin");
    let record = kept(&source, Stored::Record, root.as_hash());
    let top_list = frame_with(
        FRAME_FOLDER_LIST,
        &kept(&source, Stored::FolderList, &top.hash),
    );
    let readme_list = frame_with(
        FRAME_FILE_LIST,
        &kept(&source, Stored::FileList, &readme.hash),
    );
    let readme_chunk = frame_with(FRAME_CHUNK, b"a small file");
    let deep_list = frame_with(
        FRAME_FILE_LIST,
        &kept(&source, Stored::FileList, &shard.hash),
    );
    let made_up_chunk = frame_with(FRAME_CHUNK, b"no part of this tree");

    let dest = MemoryStore::new();
    let refused = |frame: &[u8], what: &str| {
        let before = contents(&dest);
        let mut intake = intake_fixed(&dest, root).unwrap();
        let verdict = intake.accept(frame);
        assert!(
            matches!(verdict, Err(Error::NotWanted { .. })),
            "{what}: {verdict:?}"
        );
        assert_eq!(contents(&dest), before, "{what}: something was kept");
    };
    let taken = |frame: &[u8], what: &str| {
        let mut intake = intake_fixed(&dest, root).unwrap();
        assert!(intake.accept(frame).unwrap().kept, "{what}");
        // The same thing again is passed over, and not kept twice.
        let before = contents(&dest);
        assert!(!intake.accept(frame).unwrap().kept, "{what}, again");
        assert_eq!(contents(&dest), before);
    };

    // Before the record, nothing is tied to anything.
    for (frame, what) in [
        (&top_list, "the top folder"),
        (&readme_list, "a file's list"),
        (&readme_chunk, "a chunk"),
    ] {
        refused(frame, what);
    }
    assert!(intake_fixed(&dest, root).unwrap().record().is_none());
    taken(&record, "the record");
    // The record's totals are there to be looked at before anything more is
    // taken.
    let intake = intake_fixed(&dest, root).unwrap();
    assert_eq!(intake.record().unwrap().totals().chunks, 76);
    assert_eq!(intake.outstanding(), 1, "the top folder");

    // After the record, only the top folder is named.
    refused(&readme_list, "a file's list before its folder");
    refused(&readme_chunk, "a chunk before its file's list");
    refused(&deep_list, "a list from further down");
    taken(&top_list, "the top folder");
    // Now the top folder's files are named, and their chunks are not yet.
    refused(&readme_chunk, "a chunk before its file's list");
    refused(&deep_list, "a list from further down");
    refused(&made_up_chunk, "a made-up chunk");
    taken(&readme_list, "a file's list");
    refused(&made_up_chunk, "a made-up chunk");
    taken(&readme_chunk, "a chunk");

    assert_only_from(&dest, &source);
    assert!(matches!(
        intake_fixed(&dest, root).unwrap().finish(),
        Err(Error::Missing { .. })
    ));

    // A bundle with a made-up chunk in it is refused where the chunk comes,
    // be the chunk as long as a chunk of this tree or longer.
    let mut bundle = Vec::new();
    export(&source, &root, &mut bundle).unwrap();
    let index_offset = u64::from_be_bytes(
        bundle[bundle.len() - 16..bundle.len() - 8]
            .try_into()
            .unwrap(),
    ) as usize;
    let frames_end = index_offset - 12;
    let short_chunk = frame_with(FRAME_CHUNK, b"not of this tree");
    for chunk in [&short_chunk, &made_up_chunk] {
        let mut extra = bundle[..frames_end].to_vec();
        extra.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        extra.extend_from_slice(chunk);
        extra.extend_from_slice(&bundle[frames_end..]);
        let fresh = MemoryStore::new();
        assert!(matches!(
            import_fixed(&fresh, &root, &mut extra.as_slice()),
            Err(Error::NotWanted { .. })
        ));
        assert_only_from(&fresh, &source);
    }
    // And one whose first list comes before its record.
    let mut early = bundle[..8].to_vec();
    early.extend_from_slice(&(top_list.len() as u32).to_be_bytes());
    early.extend_from_slice(&top_list);
    early.extend_from_slice(&bundle[8..]);
    let fresh = MemoryStore::new();
    assert!(import_fixed(&fresh, &root, &mut early.as_slice()).is_err());
    assert_eq!(contents(&fresh), Vec::new());
}

#[test]
fn a_peer_whose_own_store_is_wrong_is_found_out() {
    let (_temp, source, root) = sample_tree("forge-store");
    let model = target_at(&source, &root, "weights/model.bin");
    let shard = target_at(&source, &root, "weights/shards/a.bin");
    let weights = target_at(&source, &root, "weights");
    let data = target_at(&source, &root, "data");
    let chunk = file_of(&source, &model).unwrap().items()[9];
    let cases = [
        (Stored::Chunk, chunk.hash, bytes("wrong", 16)),
        (
            Stored::FileList,
            model.hash,
            kept(&source, Stored::FileList, &shard.hash),
        ),
        (
            Stored::FolderList,
            weights.hash,
            kept(&source, Stored::FolderList, &data.hash),
        ),
    ];
    for (kind, hash, wrong) in cases {
        let honest = kept(&source, kind, &hash);
        source.remove(kind, &hash).unwrap();
        source.put(kind, &hash, &wrong).unwrap();
        // One set of checks: the same forgery is refused in the store that
        // holds it, and by whoever fetches from that store.
        assert!(verify_fixed(&source, &root).is_err(), "{kind:?}");
        let dest = MemoryStore::new();
        assert!(
            fetch_fixed(&dest, &root, &mut TestPeer::new(&source)).is_err(),
            "{kind:?}"
        );
        assert_clean(&dest);
        assert!(
            !dest.has(kind, &hash).unwrap(),
            "{kind:?}: the forged part was kept"
        );
        source.remove(kind, &hash).unwrap();
        source.put(kind, &hash, &honest).unwrap();
    }
    verify_fixed(&source, &root).unwrap();
}

#[test]
fn a_file_never_comes_back_short() {
    let (_temp, source, root) = sample_tree("forge-short");
    let model = target_at(&source, &root, "weights/model.bin");
    let list = file_of(&source, &model).unwrap();
    let last = *list.items().last().unwrap();

    // A peer that never sends the file's last chunk.
    let (result, dest) = fetch_tampered(&source, &root, move |_, frames| {
        frames
            .into_iter()
            .filter(|frame| {
                frame[0] != FRAME_CHUNK || Hash::of(HashAlg::Sha256, &frame[1..]) != last.hash
            })
            .collect()
    });
    assert!(matches!(result, Err(Error::Peer { .. })));
    let mut out = Vec::new();
    assert!(matches!(
        read_file(&dest, &model, &mut out),
        Err(Error::Missing { .. })
    ));
    assert!(out.is_empty(), "an error, and never a shorter file");
    assert!(verify_fixed(&dest, &root).is_err());

    // The last chunk, one byte short.
    let (result, _dest) = fetch_tampered(&source, &root, move |_, frames| {
        frames
            .into_iter()
            .map(|mut frame| {
                if frame[0] == FRAME_CHUNK && Hash::of(HashAlg::Sha256, &frame[1..]) == last.hash {
                    frame.pop();
                }
                frame
            })
            .collect()
    });
    assert!(result.is_err());

    // A made-up file that is the real one without its last chunk. It is
    // whole and well formed, it is shorter, and it is another file.
    let shorter: Vec<oracle::Item> = list.items()[..62]
        .iter()
        .map(|item| oracle::Item {
            hash: item.hash.as_bytes().to_vec(),
            length: item.length,
        })
        .collect();
    let shorter_list = frame_with(FRAME_FILE_LIST, &oracle::file_list_bytes(&shorter));
    let (result, _dest) =
        fetch_tampered(
            &source,
            &root,
            move |request, frames| match Request::decode(request).unwrap() {
                Request::File(file) if file == model.hash => vec![shorter_list.clone()],
                _ => frames,
            },
        );
    assert!(matches!(result, Err(Error::NotWanted { .. })));
    let shorter_branch = oracle::file_branch_frame(HashAlg::Sha256, &shorter, 0, 62);
    let mut peer = TestPeer::tampering(&source, move |request, frames| {
        if request[0] == 0x36 {
            vec![shorter_branch.clone()]
        } else {
            frames
        }
    });
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    let mut out = Vec::new();
    assert!(remote.read(&model, 0, 1_000, &mut out).is_err());
    assert!(out.is_empty());

    // A peer that sends fewer chunks than a stretch needs, and then none.
    let mut sent = 0;
    let mut peer = TestPeer::tampering(&source, move |request, frames| {
        if request[0] != 0x37 {
            return frames;
        }
        let keep = frames.len().min(3 - sent);
        sent += keep;
        frames.into_iter().take(keep).collect()
    });
    let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
    let mut out = Vec::new();
    assert!(matches!(
        remote.read(&model, 0, 1_000, &mut out),
        Err(Error::Peer { .. })
    ));
}

#[test]
fn one_name_has_one_place_in_a_folder() {
    // A folder made by an author who put its entries out of order on
    // purpose, with one name twice. The library makes no such folder, so it
    // is hashed here by hand, to the letter of the format.
    let hash = |seed: &str| oracle::sha(&[seed.as_bytes()]);
    for names in [
        vec!["b", "a", "b", "c"],
        vec!["a", "b", "b", "c"],
        vec!["c", "b", "a"],
        vec!["b", "b"],
        vec!["a", "c", "b", "d", "a", "e", "b"],
    ] {
        let entries: Vec<oracle::Entry> = names
            .iter()
            .enumerate()
            .map(|(place, name)| oracle::Entry::file(name, hash(&format!("{name}{place}")), 1))
            .collect();
        let (folder_hash, size) = oracle::folder_hash(HashAlg::Sha256, &entries);
        let folder = Target {
            kind: Kind::Folder,
            hash: Hash::from_slice(HashAlg::Sha256, &folder_hash).unwrap(),
            size,
        };
        let record = oracle::record_bytes(
            HashAlg::Sha256,
            2,
            size,
            &folder_hash,
            (0, 0, oracle::folder_list_bytes(&entries).len() as u64),
            &oracle::chunking_tag("fixed-16"),
        );
        let root = Root::of_record(HashAlg::Sha256, &record);

        // Whole, the list is refused as soon as it is read.
        let whole = frame_with(FRAME_FOLDER_LIST, &oracle::folder_list_bytes(&entries));
        let dest = MemoryStore::new();
        let mut intake = intake_fixed(&dest, root).unwrap();
        intake.accept(&record).unwrap();
        assert!(matches!(
            intake.accept(&whole),
            Err(Error::InvalidData { .. })
        ));
        assert_eq!(dest.count(Stored::FolderList), 0);

        // In part, the author shows whichever place suits him. For each
        // name at most one place is ever accepted, so two entries under one
        // name are never both shown.
        let place = Cell::new(0_usize);
        for name in ["a", "b", "c", "d", "e", "f"] {
            let mut accepted = Vec::new();
            for shown in 0..entries.len() {
                place.set(shown);
                let mut peer = ScriptedPeer {
                    script: |request: &[u8]| {
                        if request[0] == 0x30 {
                            vec![record.clone()]
                        } else {
                            vec![oracle::folder_branch_frame(
                                HashAlg::Sha256,
                                &entries,
                                place.get(),
                                place.get() + 1,
                            )]
                        }
                    },
                };
                let mut remote = open_remote_fixed(&mut peer, &root).unwrap();
                if let Ok(answer) = remote.entry(&folder, name) {
                    accepted.push((shown, answer.map(|entry| *entry.hash())));
                }
            }
            assert!(
                accepted.len() <= 1,
                "{names:?}: {name} answered at {accepted:?}"
            );
        }

        // A branch of several entries is accepted only where each of them is
        // at its name's one place: never a branch that shows a name twice.
        for start in 0..entries.len() {
            for end in start + 1..=entries.len() {
                let frame = oracle::folder_branch_frame(HashAlg::Sha256, &entries, start, end);
                let Ok(Frame::FolderBranch(branch)) = Frame::decode(&frame) else {
                    continue;
                };
                if branch.check(&folder).is_ok() {
                    let shown: Vec<&str> = branch.entries().iter().map(Entry::name).collect();
                    let mut unique = shown.clone();
                    unique.dedup();
                    assert_eq!(shown, unique);
                    assert!(shown.windows(2).all(|pair| pair[0] < pair[1]));
                }
            }
        }
    }
}

#[test]
fn no_place_exists_beyond_the_count_and_a_fork_is_no_leaf() {
    let chunks: Vec<Vec<u8>> = (0..5)
        .map(|index| bytes(&format!("p{index}"), 16))
        .collect();
    let items: Vec<oracle::Item> = chunks
        .iter()
        .map(|chunk| oracle::Item::of(HashAlg::Sha256, chunk))
        .collect();
    let (hash, size) = oracle::file_hash(HashAlg::Sha256, &items);
    let file = Target {
        kind: Kind::File,
        hash: Hash::from_slice(HashAlg::Sha256, &hash).unwrap(),
        size,
    };
    let check =
        |frame: &[u8]| FileBranch::decode(&frame[1..]).and_then(|branch| branch.check(&file, None));
    assert_eq!(
        check(&oracle::file_branch_frame(HashAlg::Sha256, &items, 4, 5)).unwrap(),
        64
    );

    // The last chunk, shown again at the place after the last. A tree that
    // fills up a level by repeating its last leaf would take this.
    let carried = oracle::file_leaves(HashAlg::Sha256, &items).carried(4, 5);
    for (count, start) in [(5, 5), (6, 5), (6, 4), (4, 4), (8, 7)] {
        let forged =
            oracle::file_branch_frame_as(HashAlg::Sha256, count, start, &items[4..], &carried);
        assert!(check(&forged).is_err(), "as {count} chunks, at {start}");
    }
    // A file of six chunks whose sixth is the fifth again is another file.
    let mut six = items.clone();
    six.push(items[4].clone());
    assert_ne!(oracle::file_hash(HashAlg::Sha256, &six).0, hash);
    assert_ne!(
        oracle::file_leaves(HashAlg::Sha256, &six).top().0,
        oracle::file_leaves(HashAlg::Sha256, &items).top().0
    );
    for (start, end) in [(0, 6), (5, 6), (4, 5)] {
        assert!(check(&oracle::file_branch_frame(
            HashAlg::Sha256,
            &six,
            start,
            end
        ))
        .is_err());
    }

    // A fork passed off as a chunk: a file of two "chunks" that are the
    // two forks under the top of a file of four.
    let four = &items[..4];
    let leaves = oracle::file_leaves(HashAlg::Sha256, four);
    let (four_hash, four_size) = oracle::file_hash(HashAlg::Sha256, four);
    let four_file = Target {
        kind: Kind::File,
        hash: Hash::from_slice(HashAlg::Sha256, &four_hash).unwrap(),
        size: four_size,
    };
    let forks: Vec<oracle::Item> = [leaves.node(0, 2), leaves.node(2, 2)]
        .iter()
        .map(|(hash, size)| oracle::Item {
            hash: hash.clone(),
            length: *size as u32,
        })
        .collect();
    let as_two = oracle::file_branch_frame(HashAlg::Sha256, &forks, 0, 2);
    let branch = FileBranch::decode(&as_two[1..]).unwrap();
    assert!(branch.check(&four_file, None).is_err());
    assert_ne!(oracle::file_hash(HashAlg::Sha256, &forks).0, four_hash);
    // And a leaf passed off as a fork: the top of a file of one chunk is
    // never the top of a file of two.
    let one = &items[..1];
    assert_ne!(
        oracle::file_leaves(HashAlg::Sha256, one).top().0,
        oracle::file_leaves(HashAlg::Sha256, &items[..2]).top().0
    );
}

#[test]
fn a_tree_that_holds_more_than_its_record_says_is_stopped() {
    let (_temp, source, root) = sample_tree("forge-totals");
    let record = scionic_merkletree::record_of(&source, &root).unwrap();
    let right = record.totals();
    for (field, totals) in [
        (
            "chunks",
            Totals {
                chunks: right.chunks - 1,
                ..right
            },
        ),
        (
            "chunk bytes",
            Totals {
                chunk_bytes: right.chunk_bytes - 16,
                ..right
            },
        ),
        (
            "list bytes",
            Totals {
                list_bytes: right.list_bytes - 1,
                ..right
            },
        ),
    ] {
        let forged =
            Record::new(record.top(), totals, record.chunking(), ExtraData::new()).unwrap();
        let forged_root = forged.root();
        source
            .put(Stored::Record, forged_root.as_hash(), &forged.encode())
            .unwrap();
        let dest = MemoryStore::new();
        match fetch_fixed(&dest, &forged_root, &mut TestPeer::new(&source)) {
            Err(Error::TotalsMismatch { field: named, .. }) => assert_eq!(named, field),
            other => panic!("{totals:?}: {other:?}"),
        }
        assert_clean(&dest);
    }
}

#[test]
fn a_tree_that_is_too_deep_is_refused_however_it_arrives() {
    let source = MemoryStore::new();
    let mut builder = Builder::new(&source, small_chunks());
    let file = builder.file_from_bytes(b"at the bottom").unwrap();
    let mut inner = builder.folder(vec![entry("file", file)]).unwrap();
    for _ in 1..128 {
        inner = builder.folder(vec![entry("d", inner)]).unwrap();
    }
    let deepest_allowed = builder.finish(inner, ExtraData::new()).unwrap();
    let totals = verify_fixed(&source, &deepest_allowed)
        .unwrap()
        .record
        .totals();

    // One folder more, and a record for it written without the builder.
    let over = FolderList::new(HashAlg::Sha256, vec![entry("d", inner)]).unwrap();
    source
        .put(Stored::FolderList, over.hash(), &over.encode())
        .unwrap();
    let forged = Record::new(
        over.target(),
        Totals {
            list_bytes: totals.list_bytes + over.encoded_len(),
            ..totals
        },
        small_chunks(),
        ExtraData::new(),
    )
    .unwrap();
    let forged_root = forged.root();
    source
        .put(Stored::Record, forged_root.as_hash(), &forged.encode())
        .unwrap();

    assert!(matches!(
        verify_fixed(&source, &forged_root),
        Err(Error::TooDeep { limit: 128 })
    ));
    let dest = MemoryStore::new();
    assert!(matches!(
        fetch_fixed(&dest, &forged_root, &mut TestPeer::new(&source)),
        Err(Error::TooDeep { limit: 128 })
    ));
    let mut bundle = Vec::new();
    assert!(matches!(export(&source, &forged_root, &mut bundle), Ok(())));
    let dest = MemoryStore::new();
    assert!(matches!(
        import_fixed(&dest, &forged_root, &mut bundle.as_slice()),
        Err(Error::TooDeep { limit: 128 })
    ));
    assert!(scionic_merkletree::write_to_disk(
        &source,
        &forged_root,
        std::env::temp_dir().join("scionic-never-written")
    )
    .is_err());
    assert!(lookup(&source, &forged_root, &["d"; 130].join("/")).is_err());
}

#[test]
fn malformed_input_is_an_error_and_never_a_crash() {
    let (_temp, source, root) = sample_tree("forge-malformed");
    let top = scionic_merkletree::record_of(&source, &root).unwrap().top();
    let model = target_at(&source, &root, "weights/model.bin");
    let weights = target_at(&source, &root, "weights");
    let record = kept(&source, Stored::Record, root.as_hash());
    let honest: Vec<Vec<u8>> = vec![
        record.clone(),
        frame_with(
            FRAME_FOLDER_LIST,
            &kept(&source, Stored::FolderList, &top.hash),
        ),
        frame_with(
            FRAME_FILE_LIST,
            &kept(&source, Stored::FileList, &model.hash),
        ),
        frame_with(FRAME_CHUNK, b"a small file"),
        frame_with(
            FRAME_FILE_BRANCH,
            &file_of(&source, &model)
                .unwrap()
                .open(3, 9)
                .unwrap()
                .encode(),
        ),
        frame_with(
            FRAME_FOLDER_BRANCH,
            &folder_of(&source, &weights)
                .unwrap()
                .open(1, 2)
                .unwrap()
                .encode(),
        ),
        frame_with(0x26, &[0, 0, 0, 0, 0, 0, 0, 9, 0xff, 0x80]),
        vec![0x27, 1],
    ];
    assert_eq!(honest[0][0], FRAME_RECORD);

    // Every way of chunking a frame short, and every single byte of it
    // changed in three ways.
    let mut forged: Vec<Vec<u8>> = Vec::new();
    for frame in &honest {
        let step = (frame.len() / 400).max(1);
        for cut in (0..frame.len()).step_by(step) {
            forged.push(frame[..cut].to_vec());
        }
        for at in (0..frame.len()).step_by(step) {
            for change in [1_u8, 0x80, 0xff] {
                let mut changed = frame.clone();
                changed[at] ^= change;
                forged.push(changed);
            }
        }
        forged.push([frame.clone(), vec![0]].concat());
    }
    // And bytes that are nothing at all.
    for length in [1, 2, 20, 36, 37, 45, 66, 100, 500] {
        for seed in 0..8 {
            for tag in [
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x33, 0x36, 0xff,
            ] {
                let mut noise = bytes(&format!("noise-{seed}"), length);
                noise[0] = tag;
                forged.push(noise);
            }
        }
    }

    let responder = Responder::new(&source);
    let dest = MemoryStore::new();
    intake_fixed(&dest, root).unwrap().accept(&record).unwrap();
    for frame in &forged {
        let _ = Frame::decode(frame);
        let _ = Request::decode(frame);
        let _ = Record::decode(frame);
        let _ = FileList::decode(HashAlg::Sha256, frame);
        let _ = FileList::decode(HashAlg::Sha3_512, frame);
        let _ = FolderList::decode(HashAlg::Sha256, frame);
        let _ = FolderList::decode(HashAlg::Sha3_512, frame);
        let _ = FileBranch::decode(frame).map(|branch| branch.check(&model, None));
        let _ = FolderBranch::decode(frame).map(|branch| {
            let _ = branch.check(&weights);
            branch.check_name(&weights, "model.bin").map(|_| ())
        });
        let _ = Root::parse(&String::from_utf8_lossy(frame));
        let _ = responder.answer(frame, &mut |_| Ok(()));
        let _ = intake_fixed(&dest, root).unwrap().accept(frame);
        let mut bundle = scionic_merkletree::BUNDLE_MAGIC.to_vec();
        bundle.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        bundle.extend_from_slice(frame);
        let _ = import_fixed(&MemoryStore::new(), &root, &mut bundle.as_slice());
        let _ = import_fixed(&MemoryStore::new(), &root, &mut frame.as_slice());
    }
    assert!(forged.len() > 5_000);
    // Whatever got through was a true part of the tree.
    assert_only_from(&dest, &source);
    let _ = (
        kept(&source, Stored::Record, root.as_hash()),
        verify_fixed(&source, &root).unwrap(),
    );
}

#[test]
fn cross_algorithm_forgeries_are_refused() {
    let (_temp_a, store_a, root_256) = sample_tree_with_hash("forge-xalg-256", HashAlg::Sha256);
    let (_temp_b, store_b, root_512) = sample_tree_with_hash("forge-xalg-512", HashAlg::Sha3_512);
    let rec_256 = kept(&store_a, Stored::Record, root_256.as_hash());
    let rec_512 = kept(&store_b, Stored::Record, root_512.as_hash());

    // A SHA-256 record hashed with SHA3-512 produces a syntactically valid
    // nsci1qy2... root, yet the record's own algorithm byte disagrees with the
    // root's algorithm code. Every entry point must refuse it.
    let mismatched_512 = Root::of_record(HashAlg::Sha3_512, &rec_256);
    let mismatched_256 = Root::of_record(HashAlg::Sha256, &rec_512);
    for (fake_root, fake_record) in [(mismatched_512, &rec_256), (mismatched_256, &rec_512)] {
        let dest = MemoryStore::new();
        assert!(matches!(
            intake_fixed(&dest, fake_root).unwrap().accept(fake_record),
            Err(Error::InvalidData { .. })
        ));
        assert_eq!(contents(&dest), Vec::new());

        let mut peer = ScriptedPeer {
            script: |_| vec![fake_record.clone()],
        };
        assert!(matches!(
            fetch_fixed(&dest, &fake_root, &mut peer),
            Err(Error::InvalidData { .. })
        ));
        assert!(matches!(
            open_remote_fixed(&mut peer, &fake_root),
            Err(Error::InvalidData { .. })
        ));
        assert_eq!(contents(&dest), Vec::new());

        let poisoned = MemoryStore::new();
        poisoned
            .put(Stored::Record, fake_root.as_hash(), fake_record)
            .unwrap();
        // F-07: a stored record whose hash matches but whose inner alg disagrees
        // is InvalidData (malformed tree), not Corrupt (bit-rot).
        assert!(matches!(
            record_of(&poisoned, &fake_root),
            Err(Error::InvalidData { .. })
        ));
        assert!(matches!(
            verify_fixed(&poisoned, &fake_root),
            Err(Error::InvalidData { .. })
        ));
        assert!(matches!(
            intake_fixed(&poisoned, fake_root),
            Err(Error::InvalidData { .. })
        ));
    }

    // Legacy 2.5.x bundle magic (`SCIONIC\x01`) is refused.
    let mut legacy = Vec::new();
    export(&store_a, &root_256, &mut legacy).unwrap();
    legacy[7] = 1;
    assert!(matches!(
        import_fixed(&MemoryStore::new(), &root_256, &mut legacy.as_slice()),
        Err(Error::InvalidData { .. })
    ));

    // A branch of one algorithm offered against a target of the other is refused.
    let model_256 = target_at(&store_a, &root_256, "weights/model.bin");
    let model_512 = target_at(&store_b, &root_512, "weights/model.bin");
    let branch_256 = file_of(&store_a, &model_256).unwrap().open(0, 1).unwrap();
    let branch_512 = file_of(&store_b, &model_512).unwrap().open(0, 1).unwrap();
    assert!(branch_256.check(&model_512, None).is_err());
    assert!(branch_512.check(&model_256, None).is_err());

    let weights_256 = target_at(&store_a, &root_256, "weights");
    let weights_512 = target_at(&store_b, &root_512, "weights");
    let fbranch_256 = folder_of(&store_a, &weights_256)
        .unwrap()
        .open_name("model.bin")
        .unwrap();
    let fbranch_512 = folder_of(&store_b, &weights_512)
        .unwrap()
        .open_name("model.bin")
        .unwrap();
    assert!(fbranch_256.check(&weights_512).is_err());
    assert!(fbranch_256.check_name(&weights_512, "model.bin").is_err());
    assert!(fbranch_512.check(&weights_256).is_err());
    assert!(fbranch_512.check_name(&weights_256, "model.bin").is_err());

    // Unknown algorithm codes are refused in records, branches, and requests.
    for bad_alg in [0x00_u8, 0x13, 0x1e, 0xff] {
        let mut r = rec_256.clone();
        r[1] = bad_alg;
        assert!(Record::decode(&r).is_err());

        let mut fb = branch_256.encode();
        fb[0] = bad_alg;
        assert!(FileBranch::decode(&fb).is_err());

        let mut db = fbranch_256.encode();
        db[0] = bad_alg;
        assert!(FolderBranch::decode(&db).is_err());

        let mut req = Request::Record(root_256).encode();
        req[1] = bad_alg;
        assert!(Request::decode(&req).is_err());
    }
}
