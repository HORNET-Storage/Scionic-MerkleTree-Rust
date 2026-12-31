//! A tree whose bytes were harmed where they are kept: the harm is found and
//! named, it can be removed and fetched again, and nothing that a peer sends
//! can make a store give up what is sound.

mod support;

use scionic_merkletree::{
    file_of, lookup, verify_with, ChunkRef, Error, ExtraData, FileList, Hash, HashAlg, MemoryStore,
    Record, Root, Store, Stored, Totals,
};
use support::{
    bytes, fetch_fixed, fixed_verify_options, intake_fixed, sample_tree, sample_tree_with_hash,
    small_chunks, verify_fixed, TestPeer,
};

/// Puts other bytes under a hash that the store holds already.
fn swap(store: &MemoryStore, kind: Stored, hash: &Hash, bytes: &[u8]) {
    store.remove(kind, hash).unwrap();
    store.put(kind, hash, bytes).unwrap();
}

#[test]
fn a_damaged_chunk_is_named_and_the_store_is_left_as_it_is() {
    let (_temp, store, root) = sample_tree("damage-named");
    let model = lookup(&store, &root, "weights/model.bin")
        .unwrap()
        .unwrap()
        .target();
    let chunk = file_of(&store, &model).unwrap().items()[3];
    let rot = bytes("rot", chunk.length as usize);
    swap(&store, Stored::Chunk, &chunk.hash, &rot);
    for workers in [0, 1, 4] {
        match verify_with(&store, &root, fixed_verify_options().workers(workers)) {
            Err(Error::Corrupt { what, hash }) => {
                assert_eq!(what, "a stored chunk");
                assert_eq!(hash, chunk.hash);
            }
            other => panic!("{workers} workers: {other:?}"),
        }
    }
    // Checking changes nothing unless it is told to.
    assert_eq!(
        store.get(Stored::Chunk, &chunk.hash).unwrap().as_deref(),
        Some(rot.as_slice())
    );
}

#[test]
fn damage_is_removed_when_asked_and_a_fetch_makes_the_tree_whole() {
    let (_temp, source, root) = sample_tree("damage-mended");
    let dest = MemoryStore::new();
    fetch_fixed(&dest, &root, &mut TestPeer::new(&source)).unwrap();
    verify_fixed(&dest, &root).unwrap();
    let model = lookup(&dest, &root, "weights/model.bin")
        .unwrap()
        .unwrap()
        .target();
    let weights = lookup(&dest, &root, "weights").unwrap().unwrap().target();
    let list = file_of(&dest, &model).unwrap();

    // Two chunks: one harmed at its own length, one at another length.
    let (same, other) = (list.items()[1], list.items()[4]);
    swap(
        &dest,
        Stored::Chunk,
        &same.hash,
        &bytes("rot-1", same.length as usize),
    );
    swap(&dest, Stored::Chunk, &other.hash, &bytes("rot-2", 7));
    let discard = fixed_verify_options().discard_damaged(true);
    assert!(matches!(
        verify_with(&dest, &root, discard),
        Err(Error::Missing {
            what: "the chunk",
            ..
        })
    ));
    assert!(!dest.has(Stored::Chunk, &same.hash).unwrap());
    assert!(!dest.has(Stored::Chunk, &other.hash).unwrap());
    let mut peer = TestPeer::new(&source);
    fetch_fixed(&dest, &root, &mut peer).unwrap();
    verify_fixed(&dest, &root).unwrap();

    // A list and the record: checking names them, and a fetch replaces them
    // without being told to, because it cannot go on with them.
    for (kind, hash, harmed, what) in [
        (
            Stored::FolderList,
            weights.hash,
            vec![9_u8; 50],
            "a stored folder's list",
        ),
        (
            Stored::FileList,
            model.hash,
            vec![7_u8; 72],
            "a stored file's list",
        ),
        (
            Stored::Record,
            *root.as_hash(),
            vec![0x20_u8; 80],
            "a stored record",
        ),
    ] {
        swap(&dest, kind, &hash, &harmed);
        match verify_fixed(&dest, &root) {
            Err(Error::Corrupt {
                what: named,
                hash: damaged,
            }) => {
                assert_eq!(named, what);
                assert_eq!(damaged, hash);
            }
            other => panic!("{what}: {other:?}"),
        }
        fetch_fixed(&dest, &root, &mut TestPeer::new(&source)).unwrap();
        verify_fixed(&dest, &root).unwrap();
    }
}

#[test]
fn a_list_that_lies_about_a_chunk_cannot_cost_a_store_the_chunk() {
    // A sound chunk of 16 bytes, and a file's list that gives it 15.
    let whole = bytes("sound", 16);
    let item = ChunkRef::of(HashAlg::Sha256, &whole).unwrap();
    let lying = FileList::new(HashAlg::Sha256, vec![ChunkRef { length: 15, ..item }]).unwrap();
    let totals = Totals {
        chunks: 1,
        chunk_bytes: 15,
        list_bytes: 36,
    };
    let record = Record::new(lying.target(), totals, small_chunks(), ExtraData::new()).unwrap();
    let root = Root::of_record(HashAlg::Sha256, &record.encode());
    let forger = MemoryStore::new();
    forger
        .put(Stored::Record, root.as_hash(), &record.encode())
        .unwrap();
    forger
        .put(Stored::FileList, lying.hash(), &lying.encode())
        .unwrap();

    // A holder of the chunk is sent the tree. The tree is refused, and the
    // chunk stays: bytes that hash to what they are kept under are sound,
    // whatever a list says of them.
    let holder = MemoryStore::new();
    holder.put(Stored::Chunk, &item.hash, &whole).unwrap();
    assert!(matches!(
        fetch_fixed(&holder, &root, &mut TestPeer::new(&forger)),
        Err(Error::SizeMismatch { .. })
    ));
    assert_eq!(
        holder.get(Stored::Chunk, &item.hash).unwrap().as_deref(),
        Some(whole.as_slice())
    );
    // The same when the list is in the store already.
    forger.put(Stored::Chunk, &item.hash, &whole).unwrap();
    assert!(matches!(
        intake_fixed(&forger, root).map(|_| ()),
        Err(Error::SizeMismatch { .. })
    ));
    assert!(matches!(
        verify_with(&forger, &root, fixed_verify_options().discard_damaged(true)),
        Err(Error::SizeMismatch { .. })
    ));
    assert!(forger.has(Stored::Chunk, &item.hash).unwrap());
}

#[test]
fn sha3_512_damage_is_found_and_mended() {
    let (_temp, source, root) = sample_tree_with_hash("damage-sha3", HashAlg::Sha3_512);
    let dest = MemoryStore::new();
    fetch_fixed(&dest, &root, &mut TestPeer::new(&source)).unwrap();
    verify_fixed(&dest, &root).unwrap();
    let model = lookup(&dest, &root, "weights/model.bin")
        .unwrap()
        .unwrap()
        .target();
    let chunk = file_of(&dest, &model).unwrap().items()[2];
    swap(&dest, Stored::Chunk, &chunk.hash, &bytes("rot-sha3", 16));
    match verify_fixed(&dest, &root) {
        Err(Error::Corrupt { what, hash }) => {
            assert_eq!(what, "a stored chunk");
            assert_eq!(hash, chunk.hash);
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        verify_with(&dest, &root, fixed_verify_options().discard_damaged(true)),
        Err(Error::Missing { .. })
    ));
    fetch_fixed(&dest, &root, &mut TestPeer::new(&source)).unwrap();
    verify_fixed(&dest, &root).unwrap();
}
