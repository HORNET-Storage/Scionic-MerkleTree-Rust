//! What changed between two trees.

mod support;

use scionic_merkletree::{
    build, build_with, diff, lookup, Builder, Change, Error, ExtraData, HashAlg, Kind, MemoryStore,
    Store, Stored,
};
use std::fs;
use support::{bytes, sample_folder, small_chunks, small_options, write, TempDir};

#[test]
fn each_change_is_listed_once_by_its_path() {
    let temp = TempDir::new("diff").unwrap();
    let folder = sample_folder(temp.path(), "sample").unwrap();
    let store = MemoryStore::new();
    let old = build(&store, &folder, &small_options()).unwrap();
    assert_eq!(diff(&store, &old, &old).unwrap(), Vec::new());

    // One chunk of a file changes.
    let mut model = bytes("model", 1_000);
    model[320..336].copy_from_slice(&bytes("changed", 16));
    write(folder.join("weights/model.bin"), &model).unwrap();
    // A file gets another name.
    fs::rename(folder.join("readme.txt"), folder.join("notes.txt")).unwrap();
    // A folder comes, with two files in it, and a folder goes.
    write(folder.join("more/one.bin"), &bytes("one", 40)).unwrap();
    write(folder.join("more/two.bin"), &bytes("two", 40)).unwrap();
    fs::remove_dir_all(folder.join("data")).unwrap();
    // A file becomes a folder of the same name.
    fs::remove_file(folder.join("empty.bin")).unwrap();
    write(folder.join("empty.bin/inside"), b"no longer empty").unwrap();
    let new = build(&store, &folder, &small_options()).unwrap();

    let changes = diff(&store, &old, &new).unwrap();
    let listed: Vec<(&str, &str)> = changes
        .iter()
        .map(|change| {
            let what = match change {
                Change::Added { .. } => "added",
                Change::Removed { .. } => "removed",
                Change::Changed { .. } => "changed",
            };
            (change.path(), what)
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("data", "removed"),
            ("empty.bin", "removed"),
            ("empty.bin", "added"),
            ("more", "added"),
            ("notes.txt", "added"),
            ("readme.txt", "removed"),
            ("weights/model.bin", "changed"),
        ]
    );
    for change in &changes {
        match change {
            Change::Added { path, entry } => {
                assert_eq!(lookup(&store, &new, path).unwrap().as_ref(), Some(entry));
            }
            Change::Removed { path, entry } => {
                assert_eq!(lookup(&store, &old, path).unwrap().as_ref(), Some(entry));
            }
            Change::Changed {
                path,
                old: was,
                new: is,
            } => {
                assert_eq!(lookup(&store, &old, path).unwrap().as_ref(), Some(was));
                assert_eq!(lookup(&store, &new, path).unwrap().as_ref(), Some(is));
                assert_ne!(was.hash(), is.hash());
                assert_eq!(
                    (was.kind(), was.size(), is.size()),
                    (Kind::File, 1_000, 1_000)
                );
            }
        }
    }
    // The file that got another name is the same file.
    let (Change::Added { entry: notes, .. }, Change::Removed { entry: readme, .. }) =
        (&changes[4], &changes[5])
    else {
        panic!("not the rename");
    };
    assert_eq!(notes.target(), readme.target());

    // The other way round, what was added is removed.
    let back = diff(&store, &new, &old).unwrap();
    assert_eq!(back.len(), changes.len());
    assert!(matches!(&back[3], Change::Removed { path, .. } if path == "more"));

    // What is the same in both trees is not read: the comparison works
    // without the folder that did not change, and without any file.
    let shards = lookup(&store, &new, "weights/shards").unwrap().unwrap();
    store.remove(Stored::FolderList, shards.hash()).unwrap();
    for hash in store.hashes(Stored::FileList) {
        store.remove(Stored::FileList, &hash).unwrap();
    }
    for hash in store.hashes(Stored::Chunk) {
        store.remove(Stored::Chunk, &hash).unwrap();
    }
    assert_eq!(diff(&store, &old, &new).unwrap(), changes);
    // A folder that did change is needed.
    let weights = lookup(&store, &new, "weights").unwrap().unwrap();
    store.remove(Stored::FolderList, weights.hash()).unwrap();
    assert!(matches!(
        diff(&store, &old, &new),
        Err(Error::Missing { .. })
    ));
}

#[test]
fn extra_data_that_changed_is_a_change() {
    let temp = TempDir::new("diff-extra").unwrap();
    let folder = sample_folder(temp.path(), "sample").unwrap();
    let store = MemoryStore::new();
    let tagged = |tag: &'static str| {
        build_with(&store, &folder, &small_options(), &move |_, name, _| {
            if name == "weights" || name == "readme.txt" {
                ExtraData::new().with("tag", tag)
            } else {
                Ok(ExtraData::new())
            }
        })
        .unwrap()
    };
    let (old, new) = (tagged("one"), tagged("two"));
    assert_ne!(old, new);
    let changes = diff(&store, &old, &new).unwrap();
    let paths: Vec<&str> = changes.iter().map(Change::path).collect();
    assert_eq!(paths, ["readme.txt", "weights"]);
    for change in &changes {
        let Change::Changed {
            old: was, new: is, ..
        } = change
        else {
            panic!("{change:?}");
        };
        // The thing itself is the same. What is said about it differs.
        assert_eq!(was.target(), is.target());
        assert_eq!(was.extra().text("tag"), Some("one"));
        assert_eq!(is.extra().text("tag"), Some("two"));
    }
}

#[test]
fn trees_with_a_file_on_top_have_no_entries_to_compare() {
    let store = MemoryStore::new();
    let mut builder = Builder::new(&store, small_chunks());
    let one = builder.file_from_bytes(b"one").unwrap();
    let two = builder.file_from_bytes(b"two").unwrap();
    let folder = builder.folder(Vec::new()).unwrap();
    let finish = |top, extra| {
        Builder::new(&store, small_chunks())
            .finish(top, extra)
            .unwrap()
    };
    let first = finish(one, ExtraData::new());
    let second = finish(two, ExtraData::new());
    let empty = finish(folder, ExtraData::new());
    // The same file under two records is the same tree to compare.
    let named = ExtraData::new().with("name", "again").unwrap();
    let first_again = finish(one, named);
    assert_ne!(first, first_again);
    assert_eq!(diff(&store, &first, &first_again).unwrap(), Vec::new());
    assert!(diff(&store, &first, &second).is_err());
    assert!(diff(&store, &first, &empty).is_err());
    assert!(diff(&store, &empty, &second).is_err());
    assert_eq!(diff(&store, &empty, &empty).unwrap(), Vec::new());
}

#[test]
fn sha3_512_trees_diff_and_mixed_algorithms_are_refused() {
    let temp = TempDir::new("diff-sha3").unwrap();
    let folder = sample_folder(temp.path(), "sample").unwrap();
    let store = MemoryStore::new();
    let old_sha256 = build(&store, &folder, &small_options().hash(HashAlg::Sha256)).unwrap();
    let old_sha3 = build(&store, &folder, &small_options().hash(HashAlg::Sha3_512)).unwrap();
    assert_eq!(diff(&store, &old_sha3, &old_sha3).unwrap(), Vec::new());
    // Comparing a SHA-256 tree against a SHA3-512 tree is refused.
    assert!(matches!(
        diff(&store, &old_sha256, &old_sha3),
        Err(Error::InvalidData { .. })
    ));
    write(folder.join("added.txt"), b"hello sha3").unwrap();
    let new_sha3 = build(&store, &folder, &small_options().hash(HashAlg::Sha3_512)).unwrap();
    let changes = diff(&store, &old_sha3, &new_sha3).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path(), "added.txt");
}

#[test]
fn diff_rejects_mismatched_folder_size_without_exponential_blowup() {
    use scionic_merkletree::{diff_within, Entry, FolderList, Record, Target, Totals};

    let store = MemoryStore::new();
    let mut builder = Builder::new(&store, small_chunks());
    let file = builder.file_from_bytes(b"hello").unwrap();
    let leaf = builder
        .folder(vec![Entry::new("f", file, ExtraData::new()).unwrap()])
        .unwrap();
    let mut old_cur = leaf;
    for _ in 0..24 {
        old_cur = builder
            .folder(vec![
                Entry::new("a", old_cur, ExtraData::new()).unwrap(),
                Entry::new("b", old_cur, ExtraData::new()).unwrap(),
            ])
            .unwrap();
    }
    let old_root = builder.finish(old_cur, ExtraData::new()).unwrap();

    // Forge an unverified second tree whose inner folder claims size + 1 for the same hash.
    let lying_leaf = Target {
        kind: Kind::Folder,
        hash: leaf.hash,
        size: leaf.size + 1,
    };
    let mut new_cur = lying_leaf;
    for _ in 0..24 {
        let list = FolderList::new(
            HashAlg::Sha256,
            vec![
                Entry::new("a", new_cur, ExtraData::new()).unwrap(),
                Entry::new("b", new_cur, ExtraData::new()).unwrap(),
            ],
        )
        .unwrap();
        store
            .put(Stored::FolderList, list.hash(), &list.encode())
            .unwrap();
        new_cur = list.target();
    }
    let forged_record = Record::new(new_cur, Totals::default(), small_chunks(), ExtraData::new())
        .unwrap()
        .encode();
    let new_root = scionic_merkletree::Root::of_record(HashAlg::Sha256, &forged_record);
    store
        .put(Stored::Record, new_root.as_hash(), &forged_record)
        .unwrap();

    // Must reject on the mismatched size immediately instead of recursing 2^24 times.
    assert!(matches!(
        diff_within(&store, &old_root, &new_root, 10),
        Err(Error::SizeMismatch { .. })
    ));
}

#[test]
fn diff_bounds_change_bytes_and_memoizes_repeated_folder_pairs() {
    use scionic_merkletree::{diff_within, Entry};

    let store = MemoryStore::new();
    let mut builder = Builder::new(&store, small_chunks());
    let f1 = builder.file_from_bytes(b"v1").unwrap();
    let f2 = builder.file_from_bytes(b"v2").unwrap();
    let mut big_extra = ExtraData::new();
    for i in 0..30 {
        big_extra
            .insert(format!("k{i:02}"), vec![b'x'; 1000])
            .unwrap();
    }
    // 1 changed entry with ~30 KB extra data (60 KB per Changed).
    let old_leaf = builder
        .folder(vec![Entry::new("item", f1, big_extra.clone()).unwrap()])
        .unwrap();
    let new_leaf = builder
        .folder(vec![Entry::new("item", f2, big_extra).unwrap()])
        .unwrap();
    let mut old_cur = old_leaf;
    let mut new_cur = new_leaf;
    // 2^12 = 4,096 places -> 4,096 * 60 KB = ~240 MB > 64 MiB byte cap.
    for _ in 0..12 {
        old_cur = builder
            .folder(vec![
                Entry::new("a", old_cur, ExtraData::new()).unwrap(),
                Entry::new("b", old_cur, ExtraData::new()).unwrap(),
            ])
            .unwrap();
        new_cur = builder
            .folder(vec![
                Entry::new("a", new_cur, ExtraData::new()).unwrap(),
                Entry::new("b", new_cur, ExtraData::new()).unwrap(),
            ])
            .unwrap();
    }
    let old_root = Builder::new(&store, small_chunks())
        .finish(old_cur, ExtraData::new())
        .unwrap();
    let new_root = Builder::new(&store, small_chunks())
        .finish(new_cur, ExtraData::new())
        .unwrap();

    // Small count limit succeeds cleanly with memoization.
    let mut small_old = old_leaf;
    let mut small_new = new_leaf;
    for _ in 0..4 {
        small_old = builder
            .folder(vec![
                Entry::new("a", small_old, ExtraData::new()).unwrap(),
                Entry::new("b", small_old, ExtraData::new()).unwrap(),
            ])
            .unwrap();
        small_new = builder
            .folder(vec![
                Entry::new("a", small_new, ExtraData::new()).unwrap(),
                Entry::new("b", small_new, ExtraData::new()).unwrap(),
            ])
            .unwrap();
    }
    let s_old = Builder::new(&store, small_chunks())
        .finish(small_old, ExtraData::new())
        .unwrap();
    let s_new = Builder::new(&store, small_chunks())
        .finish(small_new, ExtraData::new())
        .unwrap();
    assert_eq!(diff_within(&store, &s_old, &s_new, 100).unwrap().len(), 16);

    // Byte cap triggers before RAM can explode, even when count limit is 1_000_000.
    assert!(matches!(
        diff(&store, &old_root, &new_root),
        Err(Error::LimitExceeded { .. })
    ));
}
