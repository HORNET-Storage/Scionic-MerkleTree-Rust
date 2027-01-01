//! A builder writes no reserved `scionic.*` value, also when it comes with an
//! entry that was read from a tree. Reading such an entry loses nothing.

use scionic_merkletree::{Builder, Chunking, Entry, ExtraData, FolderList, HashAlg, MemoryStore};

#[test]
fn a_builder_writes_no_entry_that_holds_a_reserved_name() {
    for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
        let store = MemoryStore::new();
        let mut builder = Builder::with_hash(&store, Chunking::FastCdcV1, alg);
        let empty = builder.file_from_bytes(b"").unwrap();
        // A folder's list as a later version of the format may write it.
        let mut raw = vec![1, 0, 0, 0, 0, 0, 0, 0, 0];
        raw.extend_from_slice(empty.hash.as_bytes());
        raw.extend_from_slice(b"\0\x01a\0\x01\0\x0escionic.future\0\x011");
        let list = FolderList::decode(alg, &raw).unwrap();
        assert_eq!(list.encode(), raw, "reading loses nothing");
        let carried = list.entries()[0].clone();
        let sibling = Entry::new("b", empty, ExtraData::new()).unwrap();
        assert!(builder.folder(vec![sibling.clone(), carried]).is_err());
        assert!(builder.folder(vec![sibling]).is_ok());
    }
}
