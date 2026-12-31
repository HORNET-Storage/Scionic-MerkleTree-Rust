//! The vectors that the Rust, Go and Swift libraries share.
//!
//! `spec/vectors/manifest.json` holds trees with every one of their bytes,
//! parts of them as they are shown, requests and their answers, and forged
//! bytes that must be refused. This test makes all of it again from the
//! library and holds the committed file to it, byte for byte. A forged
//! vector goes into the file only once the library has refused it.
//!
//! When the format changes on purpose, run the tests once with
//! `SCIONIC_WRITE_VECTORS=1`, and read what changed in the files.

mod support;

use scionic_merkletree::{
    export, file_branch_frame, file_of, folder_branch_frame, folder_of, import_with, lookup,
    record_of, serve, Builder, ChunkRef, Chunking, Entry, ExtraData, FileBranch, FileList,
    FolderBranch, FolderList, Frame, Hash, HashAlg, IntakeOptions, MemoryStore, Record, Request,
    Responder, Root, Target, BUNDLE_TRAILER_BYTES,
};
use std::path::{Path, PathBuf};
use support::bytes;
use support::json::Json;

fn text(value: impl Into<String>) -> Json {
    Json::Text(value.into())
}

fn number(value: u64) -> Json {
    Json::Number(value.to_string())
}

fn object(members: Vec<(&str, Json)>) -> Json {
    Json::Object(
        members
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex(bytes: &[u8]) -> Json {
    text(to_hex(bytes))
}

fn as_number(value: &Json) -> usize {
    match value {
        Json::Number(digits) => digits.parse().unwrap(),
        other => panic!("not a number: {other:?}"),
    }
}

/// Writes a value with one member or item on each line.
fn pretty(value: &Json, depth: usize, out: &mut String) {
    let pad = |depth: usize, out: &mut String| out.push_str(&"  ".repeat(depth));
    match value {
        Json::Array(items) if !items.is_empty() => {
            out.push_str("[\n");
            for (place, item) in items.iter().enumerate() {
                pad(depth + 1, out);
                pretty(item, depth + 1, out);
                out.push_str(if place + 1 < items.len() { ",\n" } else { "\n" });
            }
            pad(depth, out);
            out.push(']');
        }
        Json::Object(members) if !members.is_empty() => {
            out.push_str("{\n");
            for (place, (name, member)) in members.iter().enumerate() {
                pad(depth + 1, out);
                out.push_str(&String::from_utf8(text(name.clone()).to_bytes()).unwrap());
                out.push_str(": ");
                pretty(member, depth + 1, out);
                out.push_str(if place + 1 < members.len() {
                    ",\n"
                } else {
                    "\n"
                });
            }
            pad(depth, out);
            out.push('}');
        }
        other => out.push_str(&String::from_utf8(other.to_bytes()).unwrap()),
    }
}

fn spec(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("spec")
        .join(file)
}

/// Holds a committed file to what the library makes now, or writes it.
fn check_or_write(path: &Path, value: &Json) {
    let mut made = String::new();
    pretty(value, 0, &mut made);
    made.push('\n');
    if std::env::var_os("SCIONIC_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, &made).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(path)
        .unwrap_or_else(|_| panic!("{} is missing", path.display()))
        .replace("\r\n", "\n");
    assert!(
        committed == made,
        "{} is not what the library makes now. If the format changed on purpose, run the \
         tests once with SCIONIC_WRITE_VECTORS=1 and read what changed.",
        path.display()
    );
}

/// Builds what a vector's description says: a file as parts made from seeds,
/// or a folder of named files and folders.
fn build_node(builder: &mut Builder<'_>, node: &Json) -> Target {
    if node.has("file") {
        let mut content = Vec::new();
        for part in node.get("file").items() {
            content.extend(bytes(
                part.get("seed").text(),
                as_number(part.get("length")),
            ));
        }
        return builder.file_from_bytes(&content).unwrap();
    }
    let mut entries = Vec::new();
    for child in node.get("folder").items() {
        let target = build_node(builder, child);
        let mut extra = ExtraData::new();
        if child.has("extra") {
            for (name, value) in child.get("extra").members() {
                extra.insert(name.clone(), value.text()).unwrap();
            }
        }
        entries.push(Entry::new(child.get("name").text(), target, extra).unwrap());
    }
    builder.folder(entries).unwrap()
}

fn part(seed: &str, length: u64) -> Json {
    object(vec![("seed", text(seed)), ("length", number(length))])
}

fn file(name: &str, parts: Vec<Json>) -> Json {
    object(vec![("name", text(name)), ("file", Json::Array(parts))])
}

fn folder(name: &str, children: Vec<Json>) -> Json {
    object(vec![
        ("name", text(name)),
        ("folder", Json::Array(children)),
    ])
}

fn with_extra(mut entry: Json, name: &str, value: &str) -> Json {
    entry.set("extra", object(vec![(name, text(value))]));
    entry
}

struct Tree {
    store: MemoryStore,
    root: Root,
}

/// Builds one tree, and writes down every byte of it.
fn tree(
    name: &str,
    alg: HashAlg,
    chunking: &str,
    record_extra: &[(&str, &str)],
    top: Json,
) -> (Json, Tree) {
    let store = MemoryStore::new();
    let mut builder = Builder::with_hash(
        &store,
        Chunking::from_tag(chunking.as_bytes()).unwrap(),
        alg,
    );
    let target = build_node(&mut builder, &top);
    let mut extra = ExtraData::new();
    for (name, value) in record_extra {
        extra.insert(*name, *value).unwrap();
    }
    let root = builder.finish(target, extra).unwrap();
    let record = record_of(&store, &root).unwrap();
    let totals = record.totals();

    // The tree as one stream gives every list and chunk once, parents first.
    let mut bundle = Vec::new();
    export(&store, &root, &mut bundle).unwrap();
    let (mut lists, mut chunks) = (Vec::new(), Vec::new());
    let mut at = 8;
    while at < bundle.len() {
        let length = u32::from_be_bytes(bundle[at..at + 4].try_into().unwrap()) as usize;
        if length == 0 {
            break;
        }
        let frame = &bundle[at + 4..at + 4 + length];
        at += 4 + length;
        let (kind, hash, size) = match frame[0] {
            0x21 => {
                let list = FileList::decode(alg, &frame[1..]).unwrap();
                ("file", *list.hash(), list.size())
            }
            0x22 => {
                let list = FolderList::decode(alg, &frame[1..]).unwrap();
                ("folder", *list.hash(), list.size())
            }
            0x25 => {
                chunks.push(object(vec![
                    ("hash", text(Hash::of(alg, &frame[1..]).to_hex())),
                    ("length", number(frame.len() as u64 - 1)),
                ]));
                continue;
            }
            _ => continue,
        };
        lists.push(object(vec![
            ("kind", text(kind)),
            ("hash", text(hash.to_hex())),
            ("size", number(size)),
            ("bytes", hex(&frame[1..])),
        ]));
    }
    let described = object(vec![
        ("name", text(name)),
        ("hash", text(alg.name())),
        ("chunking", text(chunking)),
        (
            "extra",
            object(
                record_extra
                    .iter()
                    .map(|(name, value)| (*name, text(*value)))
                    .collect(),
            ),
        ),
        ("top", top),
        ("root", text(root.to_text())),
        ("root_hash", text(root.as_hash().to_hex())),
        ("record", hex(&record.encode())),
        ("size", number(record.top().size)),
        ("chunks", number(totals.chunks)),
        ("chunk_bytes", number(totals.chunk_bytes)),
        ("list_bytes", number(totals.list_bytes)),
        ("lists", Json::Array(lists)),
        ("chunk_list", Json::Array(chunks)),
        ("bundle_length", number(bundle.len() as u64)),
        (
            "bundle_sha256",
            text(Hash::of(HashAlg::Sha256, &bundle).to_hex()),
        ),
    ]);
    (described, Tree { store, root })
}

fn target_json(target: &Target) -> Json {
    object(vec![
        (
            "kind",
            text(if target.kind == scionic_merkletree::Kind::File {
                "file"
            } else {
                "folder"
            }),
        ),
        ("alg", text(target.hash.alg().name())),
        ("hash", text(target.hash.to_hex())),
        ("size", number(target.size)),
    ])
}

/// The file or folder at a path of a tree. The empty path is the top.
fn at(tree: &Tree, path: &str) -> Target {
    if path.is_empty() {
        return record_of(&tree.store, &tree.root).unwrap().top();
    }
    lookup(&tree.store, &tree.root, path)
        .unwrap()
        .unwrap()
        .target()
}

fn answer_raw(tree: &Tree, request: &[u8]) -> Vec<Vec<u8>> {
    let mut frames = Vec::new();
    Responder::new(&tree.store)
        .answer(request, &mut |frame| {
            frames.push(frame.to_vec());
            Ok(())
        })
        .unwrap();
    frames
}

fn answer(tree: &Tree, request: &Request) -> Vec<Vec<u8>> {
    answer_raw(tree, &request.encode())
}

fn bech32_polymod_step(chk: u32, value: u8) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let top = chk >> 25;
    let mut chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
    for (i, &g) in GEN.iter().enumerate() {
        if (top >> i) & 1 != 0 {
            chk ^= g;
        }
    }
    chk
}

fn bech32_encode_groups_const(hrp: &str, groups: &[u8], constant: u32) -> String {
    const ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut chk = 1_u32;
    for b in hrp.bytes() {
        chk = bech32_polymod_step(chk, b >> 5);
    }
    chk = bech32_polymod_step(chk, 0);
    for b in hrp.bytes() {
        chk = bech32_polymod_step(chk, b & 0x1f);
    }
    let mut out = String::with_capacity(hrp.len() + 1 + groups.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &g in groups {
        chk = bech32_polymod_step(chk, g);
        out.push(ALPHABET[usize::from(g)] as char);
    }
    for _ in 0..6 {
        chk = bech32_polymod_step(chk, 0);
    }
    let polymod = chk ^ constant;
    for i in 0..6 {
        out.push(ALPHABET[((polymod >> (5 * (5 - i))) & 0x1f) as usize] as char);
    }
    out
}

fn bech32_encode_groups(hrp: &str, groups: &[u8]) -> String {
    bech32_encode_groups_const(hrp, groups, 1)
}

fn to_five_bit_groups(bytes: &[u8]) -> Vec<u8> {
    let mut groups = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0_u32, 0_u32);
    for &byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            groups.push(((acc >> bits) & 0x1f) as u8);
        }
    }
    if bits > 0 {
        groups.push(((acc << (5 - bits)) & 0x1f) as u8);
    }
    groups
}

fn bech32_encode(hrp: &str, bytes: &[u8]) -> String {
    bech32_encode_groups(hrp, &to_five_bit_groups(bytes))
}

fn extra_raw(values: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = (values.len() as u16).to_be_bytes().to_vec();
    for (name, value) in values {
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&(value.len() as u16).to_be_bytes());
        out.extend_from_slice(value);
    }
    out
}

fn entry_raw(kind: u8, size: u64, hash: &Hash, name: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(hash.as_bytes());
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name);
    out.extend_from_slice(&[0, 0]);
    out
}

fn record_raw(alg_code: u8, kind: u8, top: &Target, totals: [u64; 3], extra: &[u8]) -> Vec<u8> {
    let mut out = vec![0x20, alg_code, kind];
    out.extend_from_slice(&top.size.to_be_bytes());
    out.extend_from_slice(top.hash.as_bytes());
    for total in totals {
        out.extend_from_slice(&total.to_be_bytes());
    }
    out.extend_from_slice(extra);
    out
}

/// Forged bytes, each written down only once the library has refused it.
#[derive(Default)]
struct Refused(Vec<Json>);

impl Refused {
    fn add(
        &mut self,
        kind: &str,
        what: &str,
        bytes: &[u8],
        more: Vec<(&str, Json)>,
        refused: bool,
    ) {
        assert!(refused, "the library takes {kind}: {what}");
        let mut members = vec![
            ("as", text(kind)),
            ("what", text(what)),
            ("bytes", hex(bytes)),
        ];
        members.extend(more);
        self.0.push(object(members));
    }

    fn record(&mut self, what: &str, bytes: &[u8]) {
        self.add(
            "record",
            what,
            bytes,
            Vec::new(),
            Record::decode(bytes).is_err(),
        );
    }

    fn file_list(&mut self, what: &str, alg: HashAlg, bytes: &[u8]) {
        let refused = FileList::decode(alg, bytes).is_err();
        let more = vec![("alg", text(alg.name()))];
        self.add("file-list", what, bytes, more, refused);
    }

    /// A file's list that is well formed, and does not fit a way of chunking.
    fn file_list_chunking(&mut self, what: &str, alg: HashAlg, chunking: &str, bytes: &[u8]) {
        let list = FileList::decode(alg, bytes).unwrap();
        let refused = list
            .check_chunking(Chunking::from_tag(chunking.as_bytes()).unwrap())
            .is_err();
        let more = vec![("alg", text(alg.name())), ("chunking", text(chunking))];
        self.add("file-list-chunking", what, bytes, more, refused);
    }

    fn folder_list(&mut self, what: &str, alg: HashAlg, bytes: &[u8]) {
        let refused = FolderList::decode(alg, bytes).is_err();
        let more = vec![("alg", text(alg.name()))];
        self.add("folder-list", what, bytes, more, refused);
    }

    fn file_branch(&mut self, what: &str, against: &Target, bytes: &[u8]) {
        let refused = FileBranch::decode(bytes)
            .and_then(|branch| branch.check(against, None))
            .is_err();
        let more = vec![("against", target_json(against))];
        self.add("file-branch", what, bytes, more, refused);
    }

    fn folder_branch(&mut self, what: &str, against: &Target, bytes: &[u8]) {
        let refused = FolderBranch::decode(bytes)
            .and_then(|branch| branch.check(against))
            .is_err();
        let more = vec![("against", target_json(against))];
        self.add("folder-branch", what, bytes, more, refused);
    }

    fn folder_name(&mut self, what: &str, against: &Target, name: &str, bytes: &[u8]) {
        let refused = FolderBranch::decode(bytes)
            .and_then(|branch| branch.check_name(against, name).map(|_| ()))
            .is_err();
        let more = vec![("against", target_json(against)), ("name", text(name))];
        self.add("folder-name", what, bytes, more, refused);
    }

    fn request(&mut self, what: &str, bytes: &[u8]) {
        let refused = Request::decode(bytes).is_err();
        self.add("request", what, bytes, Vec::new(), refused);
    }

    fn frame(&mut self, what: &str, bytes: &[u8]) {
        self.add(
            "frame",
            what,
            bytes,
            Vec::new(),
            Frame::decode(bytes).is_err(),
        );
    }

    fn root(&mut self, what: &str, spelled: &str) {
        assert!(
            Root::parse(spelled).is_err(),
            "the library reads a root: {what}"
        );
        self.0.push(object(vec![
            ("as", text("root")),
            ("what", text(what)),
            ("text", text(spelled)),
        ]));
    }

    fn bundle(&mut self, what: &str, root: Root, chunking: &str, bytes: &[u8]) {
        let options = if chunking.starts_with("fixed-") {
            IntakeOptions::new().allow_fixed_chunking(true)
        } else {
            IntakeOptions::new()
        };
        let refused = import_with(&MemoryStore::new(), &root, &mut &bytes[..], options).is_err();
        let more = vec![("root", text(root.to_text())), ("chunking", text(chunking))];
        self.add("bundle", what, bytes, more, refused);
    }
}

fn sample_top() -> Json {
    object(vec![(
        "folder",
        Json::Array(vec![
            folder(
                "data",
                vec![file("exactly-two-chunks.bin", vec![part("two", 32)])],
            ),
            file("empty.bin", Vec::new()),
            folder("nothing-here", Vec::new()),
            with_extra(
                file("readme.txt", vec![part("readme", 12)]),
                "type",
                "text/plain",
            ),
            with_extra(
                folder(
                    "weights",
                    vec![
                        file("copy-of-model.bin", vec![part("model", 1_000)]),
                        file("model.bin", vec![part("model", 1_000)]),
                        folder(
                            "shards",
                            vec![
                                file("a.bin", vec![part("shard-a", 100)]),
                                file("b.bin", vec![part("shard-b", 33)]),
                            ],
                        ),
                    ],
                ),
                "note",
                "the weights",
            ),
        ]),
    )])
}

fn manifest() -> Json {
    let top_file = |parts: Vec<Json>| object(vec![("file", Json::Array(parts))]);
    let (mut trees, mut built) = (Vec::new(), Vec::new());
    for (name, alg, chunking, extra, top) in [
        (
            "empty-file",
            HashAlg::Sha256,
            "fixed-16",
            vec![],
            top_file(Vec::new()),
        ),
        (
            "one-chunk",
            HashAlg::Sha256,
            "fixed-16",
            vec![],
            top_file(vec![part("one", 5)]),
        ),
        (
            "three-chunks",
            HashAlg::Sha256,
            "fixed-16",
            vec![],
            top_file(vec![part("three", 40)]),
        ),
        (
            "a-chunk-twice",
            HashAlg::Sha256,
            "fixed-16",
            vec![],
            top_file(vec![part("x", 16), part("y", 16), part("x", 16)]),
        ),
        (
            "empty-folder",
            HashAlg::Sha256,
            "fixed-16",
            vec![],
            object(vec![("folder", Json::Array(Vec::new()))]),
        ),
        (
            "folder",
            HashAlg::Sha256,
            "fixed-16",
            vec![("name", "a sample")],
            sample_top(),
        ),
        (
            "chunked-by-content",
            HashAlg::Sha256,
            "fastcdc-v1",
            vec![],
            top_file(vec![part("scionic-fastcdc-v1:corpus:random_3mib", 3 << 20)]),
        ),
        (
            "empty-file-sha3-512",
            HashAlg::Sha3_512,
            "fixed-16",
            vec![],
            top_file(Vec::new()),
        ),
        (
            "three-chunks-sha3-512",
            HashAlg::Sha3_512,
            "fixed-16",
            vec![],
            top_file(vec![part("three", 40)]),
        ),
        (
            "folder-sha3-512",
            HashAlg::Sha3_512,
            "fixed-16",
            vec![("name", "a sample")],
            sample_top(),
        ),
        (
            "chunked-by-content-sha3-512",
            HashAlg::Sha3_512,
            "fastcdc-v1",
            vec![],
            top_file(vec![part("scionic-fastcdc-v1:corpus:random_3mib", 3 << 20)]),
        ),
        (
            "chunked-by-content-256k",
            HashAlg::Sha256,
            "fastcdc-256k-v1",
            vec![],
            top_file(vec![part(
                "scionic-fastcdc-256k-v1:corpus:random_2mib",
                2 << 20,
            )]),
        ),
        (
            "chunked-by-content-256k-sha3-512",
            HashAlg::Sha3_512,
            "fastcdc-256k-v1",
            vec![],
            top_file(vec![part(
                "scionic-fastcdc-256k-v1:corpus:random_2mib",
                2 << 20,
            )]),
        ),
    ] {
        let (described, tree) = tree(name, alg, chunking, &extra, top);
        trees.push(described);
        built.push(tree);
    }
    let sample = &built[5];
    let sample_sha3 = &built[9];
    let top = at(sample, "");
    let weights = at(sample, "weights");
    let model = at(sample, "weights/model.bin");
    let shard_b = at(sample, "weights/shards/b.bin");
    let model_list = file_of(&sample.store, &model).unwrap();
    let top_list = folder_of(&sample.store, &top).unwrap();

    let top_sha3 = at(sample_sha3, "");
    let weights_sha3 = at(sample_sha3, "weights");
    let model_sha3 = at(sample_sha3, "weights/model.bin");
    let shard_b_sha3 = at(sample_sha3, "weights/shards/b.bin");
    let model_list_sha3 = file_of(&sample_sha3.store, &model_sha3).unwrap();
    let top_list_sha3 = folder_of(&sample_sha3.store, &top_sha3).unwrap();
    let readme_chunk_sha3 = file_of(&sample_sha3.store, &at(sample_sha3, "readme.txt"))
        .unwrap()
        .items()[0]
        .hash;

    // Parts of the sample folders, as they are shown.
    let mut branches = Vec::new();
    for (start, end) in [(0, 1), (0, 63), (62, 63), (6, 28), (31, 33)] {
        let branch = model_list.open(start, end).unwrap();
        branches.push(object(vec![
            ("tree", text("folder")),
            ("path", text("weights/model.bin")),
            ("of", target_json(&model)),
            ("start", number(start)),
            ("end", number(end)),
            (
                "starts_at_byte",
                number(branch.check(&model, None).unwrap()),
            ),
            ("frame", hex(&file_branch_frame(&branch))),
        ]));
    }
    for (path, start, end) in [("", 0, 5), ("", 2, 3), ("", 4, 5), ("weights", 0, 2)] {
        let of = at(sample, path);
        let branch = folder_of(&sample.store, &of)
            .unwrap()
            .open(start, end)
            .unwrap();
        branch.check(&of).unwrap();
        branches.push(object(vec![
            ("tree", text("folder")),
            ("path", text(path)),
            ("of", target_json(&of)),
            ("start", number(start)),
            ("end", number(end)),
            ("frame", hex(&folder_branch_frame(&branch))),
        ]));
    }
    {
        let branch = model_list_sha3.open(6, 28).unwrap();
        branches.push(object(vec![
            ("tree", text("folder-sha3-512")),
            ("path", text("weights/model.bin")),
            ("of", target_json(&model_sha3)),
            ("start", number(6)),
            ("end", number(28)),
            (
                "starts_at_byte",
                number(branch.check(&model_sha3, None).unwrap()),
            ),
            ("frame", hex(&file_branch_frame(&branch))),
        ]));
        for (path, start, end) in [("", 2, 3), ("weights", 0, 2)] {
            let of = at(sample_sha3, path);
            let branch = folder_of(&sample_sha3.store, &of)
                .unwrap()
                .open(start, end)
                .unwrap();
            branch.check(&of).unwrap();
            branches.push(object(vec![
                ("tree", text("folder-sha3-512")),
                ("path", text(path)),
                ("of", target_json(&of)),
                ("start", number(start)),
                ("end", number(end)),
                ("frame", hex(&folder_branch_frame(&branch))),
            ]));
        }
    }

    // One name of a folder: there, and not there.
    let mut names = Vec::new();
    for (tree_name, src, path, name) in [
        ("folder", sample, "", "readme.txt"),
        ("folder", sample, "", "weights"),
        ("folder", sample, "", "a"),
        ("folder", sample, "", "readme.txs"),
        ("folder", sample, "", "zzz"),
        ("folder", sample, "weights", "model.bin"),
        ("folder", sample, "weights", "absent"),
        ("folder", sample, "nothing-here", "anything"),
        ("folder-sha3-512", sample_sha3, "", "readme.txt"),
        ("folder-sha3-512", sample_sha3, "", "readme.txs"),
        ("folder-sha3-512", sample_sha3, "nothing-here", "anything"),
    ] {
        let of = at(src, path);
        let branch = folder_of(&src.store, &of).unwrap().open_name(name).unwrap();
        let found = branch.check_name(&of, name).unwrap().is_some();
        names.push(object(vec![
            ("tree", text(tree_name)),
            ("path", text(path)),
            ("of", target_json(&of)),
            ("name", text(name)),
            ("found", Json::Bool(found)),
            ("frame", hex(&folder_branch_frame(&branch))),
        ]));
    }

    // Every kind of request, and what the sample's holder answers.
    let unknown = Hash::of(HashAlg::Sha256, b"nobody holds this");
    let readme_chunk = file_of(&sample.store, &at(sample, "readme.txt"))
        .unwrap()
        .items()[0]
        .hash;
    let asked: Vec<(&str, &Tree, &str, Request)> = vec![
        ("folder", sample, "the record", Request::Record(sample.root)),
        (
            "folder",
            sample,
            "the top folder's list",
            Request::Folder(top.hash),
        ),
        (
            "folder",
            sample,
            "two entries of weights, from the second",
            Request::FolderBranch {
                folder: weights.hash,
                start: 1,
                count: 2,
            },
        ),
        (
            "folder",
            sample,
            "one name of the top folder",
            Request::FolderName {
                folder: top.hash,
                name: "readme.txt".to_owned(),
            },
        ),
        (
            "folder",
            sample,
            "a file's list",
            Request::File(shard_b.hash),
        ),
        (
            "folder",
            sample,
            "four items of a file's list, from the fourth",
            Request::FileBranch {
                file: model.hash,
                start: 3,
                count: 4,
            },
        ),
        (
            "folder",
            sample,
            "the branch that holds 40 bytes of a file, from byte 100",
            Request::FileBytes {
                file: model.hash,
                offset: 100,
                length: 40,
            },
        ),
        (
            "folder",
            sample,
            "ten chunks of a file that has three",
            Request::Chunks {
                file: shard_b.hash,
                start: 0,
                count: 10,
            },
        ),
        ("folder", sample, "one chunk", Request::Chunk(readme_chunk)),
        (
            "folder",
            sample,
            "which chunks of a file are held",
            Request::Have(model.hash),
        ),
        (
            "folder",
            sample,
            "a file that is not held",
            Request::File(unknown),
        ),
        (
            "folder",
            sample,
            "chunks beyond a file's last",
            Request::Chunks {
                file: shard_b.hash,
                start: 3,
                count: 1,
            },
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "the sha3-512 record",
            Request::Record(sample_sha3.root),
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "the sha3-512 top folder's list",
            Request::Folder(top_sha3.hash),
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "two entries of sha3-512 weights, from the second",
            Request::FolderBranch {
                folder: weights_sha3.hash,
                start: 1,
                count: 2,
            },
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "one name of the sha3-512 top folder",
            Request::FolderName {
                folder: top_sha3.hash,
                name: "readme.txt".to_owned(),
            },
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "a sha3-512 file's list",
            Request::File(shard_b_sha3.hash),
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "four items of a sha3-512 file's list, from the fourth",
            Request::FileBranch {
                file: model_sha3.hash,
                start: 3,
                count: 4,
            },
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "the branch that holds 40 bytes of a sha3-512 file, from byte 100",
            Request::FileBytes {
                file: model_sha3.hash,
                offset: 100,
                length: 40,
            },
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "chunks of a sha3-512 file",
            Request::Chunks {
                file: shard_b_sha3.hash,
                start: 0,
                count: 10,
            },
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "one sha3-512 chunk",
            Request::Chunk(readme_chunk_sha3),
        ),
        (
            "folder-sha3-512",
            sample_sha3,
            "which chunks of a sha3-512 file are held",
            Request::Have(model_sha3.hash),
        ),
    ];
    let mut answers = Vec::new();
    for (tree_name, src, what, request) in &asked {
        let frames = answer(src, request);
        answers.push(object(vec![
            ("tree", text(*tree_name)),
            ("what", text(*what)),
            ("request", hex(&request.encode())),
            (
                "frames",
                Json::Array(frames.iter().map(|frame| hex(frame)).collect()),
            ),
        ]));
    }
    let unknown_tag_request = [0x3a_u8, 0x01, 0x02];
    let unknown_tag_frames = answer_raw(sample, &unknown_tag_request);
    assert_eq!(unknown_tag_frames, vec![vec![0x27, 3]]);
    answers.push(object(vec![
        ("tree", text("folder")),
        ("what", text("an unknown request tag is not supported")),
        ("request", hex(&unknown_tag_request)),
        (
            "frames",
            Json::Array(unknown_tag_frames.iter().map(|frame| hex(frame)).collect()),
        ),
    ]));
    // The same on a connection: the first, the eighth and the eleventh.
    let mut sent = Vec::new();
    for place in [0, 7, 10] {
        let request = asked[place].3.encode();
        sent.extend_from_slice(&(request.len() as u32).to_be_bytes());
        sent.extend_from_slice(&request);
    }
    let mut received = Vec::new();
    serve(&sample.store, &mut sent.as_slice(), &mut received).unwrap();
    let connection = object(vec![
        ("tree", text("folder")),
        ("sent", hex(&sent)),
        ("received", hex(&received)),
    ]);

    // What must be refused.
    let mut refused = Refused::default();
    let record = record_of(&sample.store, &sample.root).unwrap();
    let honest = record.encode();
    let totals = record.totals();
    let right = [totals.chunks, totals.chunk_bytes, totals.list_bytes];
    let chunking = extra_raw(&[(b"chunking", b"fixed-16")]);
    let sha256_code = HashAlg::Sha256.code();
    let mut changed = honest.clone();
    changed[0] = 0x21;
    refused.record("another first byte", &changed);
    let mut bad_alg = honest.clone();
    bad_alg[1] = 0x13;
    refused.record("an unknown hash algorithm in a record (sha2-512)", &bad_alg);
    bad_alg[1] = 0x1e;
    refused.record("an unknown hash algorithm in a record (blake3)", &bad_alg);
    bad_alg[1] = HashAlg::Sha3_512.code();
    refused.record("a record naming sha3-512 with a 32-byte digest", &bad_alg);
    refused.record("a byte after its end", &[honest.clone(), vec![0]].concat());
    refused.record("cut short by a byte", &honest[..honest.len() - 1]);
    refused.record(
        "it does not say how the tree was chunked",
        &record_raw(sha256_code, 2, &top, right, &extra_raw(&[])),
    );
    for tag in [
        "no-such-chunker",
        "fixed-016",
        "fixed-0",
        "fixed-8388609",
        "fixed-",
        "",
    ] {
        refused.record(
            &format!("a way of chunking that is not known: {tag:?}"),
            &record_raw(
                sha256_code,
                2,
                &top,
                right,
                &extra_raw(&[(b"chunking", tag.as_bytes())]),
            ),
        );
    }
    refused.record(
        "a kind that is neither a file nor a folder",
        &record_raw(sha256_code, 3, &top, right, &chunking),
    );
    refused.record(
        "more chunks than chunk bytes",
        &record_raw(
            sha256_code,
            2,
            &top,
            [right[1] + 1, right[1], right[2] * 40],
            &chunking,
        ),
    );
    refused.record(
        "more chunk bytes than the tree's size",
        &record_raw(
            sha256_code,
            2,
            &top,
            [right[0], top.size + 1, right[2]],
            &chunking,
        ),
    );
    refused.record(
        "fewer list bytes than 36 a chunk",
        &record_raw(
            sha256_code,
            2,
            &top,
            [right[0], right[1], right[0] * 36 - 1],
            &chunking,
        ),
    );
    let record_sha3 = record_of(&sample_sha3.store, &sample_sha3.root).unwrap();
    let totals_sha3 = record_sha3.totals();
    refused.record(
        "fewer list bytes than 68 a chunk for sha3-512",
        &record_raw(
            HashAlg::Sha3_512.code(),
            2,
            &top_sha3,
            [
                totals_sha3.chunks,
                totals_sha3.chunk_bytes,
                totals_sha3.chunks * 68 - 1,
            ],
            &chunking,
        ),
    );
    refused.record(
        "extra values out of order",
        &record_raw(
            sha256_code,
            2,
            &top,
            right,
            &extra_raw(&[(b"name", b"x"), (b"chunking", b"fixed-16")]),
        ),
    );
    refused.record(
        "an extra value's name twice",
        &record_raw(
            sha256_code,
            2,
            &top,
            right,
            &extra_raw(&[(b"chunking", b"fixed-16"), (b"chunking", b"fixed-16")]),
        ),
    );
    refused.record(
        "an extra value with no name",
        &record_raw(
            sha256_code,
            2,
            &top,
            right,
            &extra_raw(&[(b"", b"x"), (b"chunking", b"fixed-16")]),
        ),
    );

    let item = |alg: HashAlg, seed: &str, length: u32| {
        let mut bytes = Hash::of(alg, seed.as_bytes()).as_bytes().to_vec();
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes
    };
    refused.file_list(
        "35 bytes",
        HashAlg::Sha256,
        &item(HashAlg::Sha256, "a", 16)[..35],
    );
    refused.file_list(
        "67 bytes for sha3-512",
        HashAlg::Sha3_512,
        &item(HashAlg::Sha3_512, "a", 16)[..67],
    );
    refused.file_list(
        "a chunk of no bytes",
        HashAlg::Sha256,
        &item(HashAlg::Sha256, "a", 0),
    );
    refused.file_list(
        "a chunk of more than 8 MiB",
        HashAlg::Sha256,
        &item(HashAlg::Sha256, "a", (8 << 20) + 1),
    );
    refused.file_list_chunking(
        "a chunk in the middle that is shorter than the tree's chunks",
        HashAlg::Sha256,
        "fixed-16",
        &[
            item(HashAlg::Sha256, "a", 16),
            item(HashAlg::Sha256, "b", 9),
            item(HashAlg::Sha256, "c", 16),
        ]
        .concat(),
    );
    refused.file_list_chunking(
        "a last chunk that is longer than the tree's chunks",
        HashAlg::Sha256,
        "fixed-16",
        &[
            item(HashAlg::Sha256, "a", 16),
            item(HashAlg::Sha256, "b", 17),
        ]
        .concat(),
    );
    refused.file_list_chunking(
        "a chunk that is not the last and holds exactly 512 KiB",
        HashAlg::Sha256,
        "fastcdc-v1",
        &[
            item(HashAlg::Sha256, "a", 512 << 10),
            item(HashAlg::Sha256, "b", 1),
        ]
        .concat(),
    );
    refused.file_list_chunking(
        "small chunks in a tree that is chunked by content",
        HashAlg::Sha256,
        "fastcdc-v1",
        &[
            item(HashAlg::Sha256, "a", 16),
            item(HashAlg::Sha256, "b", 16),
        ]
        .concat(),
    );
    refused.file_list_chunking(
        "a chunk that is not the last and holds exactly 64 KiB in fastcdc-256k-v1",
        HashAlg::Sha256,
        "fastcdc-256k-v1",
        &[
            item(HashAlg::Sha256, "a", 64 << 10),
            item(HashAlg::Sha256, "b", 1),
        ]
        .concat(),
    );
    refused.file_list_chunking(
        "a chunk longer than 2 MiB in fastcdc-256k-v1",
        HashAlg::Sha256,
        "fastcdc-256k-v1",
        &item(HashAlg::Sha256, "a", (2 << 20) + 1),
    );

    let some = Hash::of(HashAlg::Sha256, b"some file");
    let entries = |names: &[&[u8]]| -> Vec<u8> {
        names
            .iter()
            .flat_map(|name| entry_raw(1, 1, &some, name))
            .collect()
    };
    FolderList::decode(HashAlg::Sha256, &entries(&[b"a", b"b"])).unwrap();
    refused.folder_list(
        "two names out of order",
        HashAlg::Sha256,
        &entries(&[b"b", b"a"]),
    );
    refused.folder_list("one name twice", HashAlg::Sha256, &entries(&[b"a", b"a"]));
    refused.folder_list("a name with a slash", HashAlg::Sha256, &entries(&[b"a/b"]));
    refused.folder_list("the name of one dot", HashAlg::Sha256, &entries(&[b"."]));
    refused.folder_list("the name of two dots", HashAlg::Sha256, &entries(&[b".."]));
    refused.folder_list("an empty name", HashAlg::Sha256, &entries(&[b""]));
    refused.folder_list(
        "a name with a zero byte",
        HashAlg::Sha256,
        &entries(&[b"a\0b"]),
    );
    refused.folder_list(
        "a name that is not UTF-8",
        HashAlg::Sha256,
        &entries(&[b"a\xffb"]),
    );
    refused.folder_list(
        "a name of 256 bytes",
        HashAlg::Sha256,
        &entries(&[&[b'a'; 256]]),
    );
    refused.folder_list(
        "a kind that is neither a file nor a folder",
        HashAlg::Sha256,
        &entry_raw(0, 1, &some, b"a"),
    );
    let whole = entries(&[b"a", b"b"]);
    refused.folder_list(
        "cut short by a byte",
        HashAlg::Sha256,
        &whole[..whole.len() - 1],
    );

    let branch = model_list.open(6, 9).unwrap().encode();
    assert_eq!(
        FileBranch::decode(&branch)
            .unwrap()
            .check(&model, None)
            .unwrap(),
        96
    );
    let with = |at: usize, by: u8| {
        let mut forged = branch.clone();
        forged[at] = forged[at].wrapping_add(by);
        forged
    };
    refused.file_branch("under an unknown hash algorithm", &model, &with(0, 1));
    refused.file_branch("under a count that is one more", &model, &with(8, 1));
    refused.file_branch("at a place that is one further", &model, &with(16, 1));
    refused.file_branch("an item with another length", &model, &with(21 + 35, 1));
    refused.file_branch("an item with another hash", &model, &with(21, 1));
    refused.file_branch(
        "a carried node with another size",
        &model,
        &with(branch.len() - 1, 1),
    );
    let carried_at = 21 + 3 * 36;
    let carried = u16::from_be_bytes([branch[carried_at], branch[carried_at + 1]]);
    let recount = |count: u16, bytes: &[u8]| {
        let mut forged = bytes.to_vec();
        forged[carried_at..carried_at + 2].copy_from_slice(&count.to_be_bytes());
        forged
    };
    refused.file_branch(
        "a carried node left out",
        &model,
        &recount(carried - 1, &branch[..branch.len() - 40]),
    );
    refused.file_branch(
        "a carried node too many",
        &model,
        &recount(
            carried + 1,
            &[&branch[..], &branch[branch.len() - 40..]].concat(),
        ),
    );
    let mut nothing = branch[..17].to_vec();
    nothing.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    refused.file_branch("a branch that shows nothing", &model, &nothing);
    refused.file_branch("a branch of another file", &shard_b, &branch);
    refused.file_branch("a file's branch held against a folder", &weights, &branch);
    refused.file_branch(
        "a sha2-256 file branch held against a sha3-512 file",
        &model_sha3,
        &branch,
    );
    let branch_sha3 = model_list_sha3.open(6, 9).unwrap().encode();
    refused.file_branch(
        "a sha3-512 file branch held against a sha2-256 file",
        &model,
        &branch_sha3,
    );

    let shown = top_list.open(2, 3).unwrap().encode();
    FolderBranch::decode(&shown).unwrap().check(&top).unwrap();
    let mut bad_fb_alg = shown.clone();
    bad_fb_alg[0] = 0x1e;
    refused.folder_branch(
        "a folder branch with unknown hash algorithm",
        &top,
        &bad_fb_alg,
    );
    let mut other_kind = shown.clone();
    other_kind[21] = 1;
    refused.folder_branch("a folder shown as a file", &top, &other_kind);
    let mut other_name = shown.clone();
    other_name[21 + 43] ^= 1;
    refused.folder_branch("an entry with another name", &top, &other_name);
    refused.folder_branch("a branch of another folder", &weights, &shown);
    refused.folder_branch(
        "a sha2-256 folder branch held against a sha3-512 folder",
        &weights_sha3,
        &shown,
    );
    let shown_sha3 = top_list_sha3.open(2, 3).unwrap().encode();
    refused.folder_branch(
        "a sha3-512 folder branch held against a sha2-256 folder",
        &weights,
        &shown_sha3,
    );
    // A folder branch showing two entries with the same name.
    let mut dup_branch = vec![HashAlg::Sha256.code()];
    dup_branch.extend_from_slice(&2_u64.to_be_bytes());
    dup_branch.extend_from_slice(&0_u64.to_be_bytes());
    dup_branch.extend_from_slice(&2_u32.to_be_bytes());
    dup_branch.extend_from_slice(&entry_raw(1, 1, &some, b"a"));
    dup_branch.extend_from_slice(&entry_raw(1, 1, &some, b"a"));
    dup_branch.extend_from_slice(&0_u16.to_be_bytes());
    refused.folder_branch("a folder branch showing one name twice", &top, &dup_branch);
    let mut empty_branch = vec![0; 23];
    empty_branch[0] = HashAlg::Sha256.code();
    refused.folder_branch(
        "an empty folder's branch for a folder that has entries",
        &top,
        &empty_branch,
    );
    // A fork hashes the first name of its right half. The carried node that
    // begins the list is in no right half: it comes with no name, and every
    // other carried node comes with one.
    let first_name_at = 21 + top_list.entries()[2].encoded_len() + 2 + 40;
    assert_eq!(shown[first_name_at..first_name_at + 2], [0, 0]);
    let mut named = shown.clone();
    named.splice(first_name_at..first_name_at + 2, [0, 1, b'a']);
    refused.folder_branch(
        "a name for the carried node that begins the list",
        &top,
        &named,
    );
    let from_the_start = top_list.open(0, 1).unwrap().encode();
    FolderBranch::decode(&from_the_start)
        .unwrap()
        .check(&top)
        .unwrap();
    let name_at = 21 + top_list.entries()[0].encoded_len() + 2 + 40;
    let name_len = usize::from(u16::from_be_bytes([
        from_the_start[name_at],
        from_the_start[name_at + 1],
    ]));
    assert!(name_len > 0);
    let mut nameless = from_the_start.clone();
    nameless.splice(name_at..name_at + 2 + name_len, [0, 0]);
    refused.folder_branch(
        "no name for a carried node that is not the one that begins the list",
        &top,
        &nameless,
    );
    let for_readme = top_list.open_name("readme.txt").unwrap().encode();
    refused.folder_name(
        "the entry of one name as the answer for another",
        &top,
        "weights",
        &for_readme,
    );
    refused.folder_name(
        "an entry that is not where a search for the name ends",
        &top,
        "zzz",
        &for_readme,
    );
    refused.folder_name(
        "two entries as the answer for one name",
        &top,
        "readme.txt",
        &{ top_list.open(3, 5).unwrap().encode() },
    );

    let ask = Request::Record(sample.root).encode();
    refused.request("no bytes", &[]);
    refused.request(
        "a first byte that asks for nothing",
        &[&[0x3a][..], &ask[1..]].concat(),
    );
    let mut bad_req_alg = ask.clone();
    bad_req_alg[1] = 0x1e;
    refused.request("a request with an unknown hash algorithm", &bad_req_alg);
    bad_req_alg[1] = HashAlg::Sha3_512.code();
    refused.request("a sha3-512 request with a 32-byte digest", &bad_req_alg);
    refused.request("cut short by a byte", &ask[..ask.len() - 1]);
    refused.request("a byte after its end", &[ask.clone(), vec![0]].concat());
    let mut named = vec![0x33, top.hash.alg().code()];
    named.extend_from_slice(top.hash.as_bytes());
    refused.request(
        "a name with a slash",
        &[&named[..], &[0, 3], b"a/b"].concat(),
    );
    refused.request(
        "a name shorter than its length says",
        &[&named[..], &[0, 4], b"abc"].concat(),
    );
    refused.request("an empty name", &[&named[..], &[0, 0]].concat());
    let mut zero_count = vec![0x35, model.hash.alg().code()];
    zero_count.extend_from_slice(model.hash.as_bytes());
    zero_count.extend_from_slice(&0_u64.to_be_bytes());
    zero_count.extend_from_slice(&0_u32.to_be_bytes());
    refused.request("a file-branch request with count 0", &zero_count);
    let mut start_too_large = vec![0x37, model.hash.alg().code()];
    start_too_large.extend_from_slice(model.hash.as_bytes());
    start_too_large.extend_from_slice(&(1_u64 << 40).to_be_bytes());
    start_too_large.extend_from_slice(&1_u32.to_be_bytes());
    refused.request("a chunks request with start at 2^40", &start_too_large);
    let mut zero_len = vec![0x36, model.hash.alg().code()];
    zero_len.extend_from_slice(model.hash.as_bytes());
    zero_len.extend_from_slice(&0_u64.to_be_bytes());
    zero_len.extend_from_slice(&0_u64.to_be_bytes());
    refused.request("a file-bytes request with length 0", &zero_len);
    let mut overflow_range = vec![0x36, model.hash.alg().code()];
    overflow_range.extend_from_slice(model.hash.as_bytes());
    overflow_range.extend_from_slice(&u64::MAX.to_be_bytes());
    overflow_range.extend_from_slice(&1_u64.to_be_bytes());
    refused.request(
        "a file-bytes request whose offset plus length overflows u64",
        &overflow_range,
    );
    let mut over_max_req = vec![0x33, HashAlg::Sha3_512.code()];
    over_max_req.extend_from_slice(&[0_u8; 64]);
    over_max_req.extend_from_slice(&256_u16.to_be_bytes());
    over_max_req.extend_from_slice(&[b'a'; 256]);
    refused.request("a request longer than 323 bytes", &over_max_req);

    let have = answer(sample, &Request::Have(model.hash)).remove(0);
    let mut spare = have.clone();
    *spare.last_mut().unwrap() |= 1;
    refused.frame("no bytes", &[]);
    refused.frame("a first byte that is no frame's", &[0x28, 0]);
    refused.frame("a spare bit set in what a peer holds", &spare);
    refused.frame(
        "fewer bytes than what a peer holds needs",
        &have[..have.len() - 1],
    );
    refused.frame("a refusal that says nothing", &[0x27]);
    refused.frame("a refusal for no reason that there is", &[0x27, 0]);
    refused.frame("a refusal for a reason that there is not", &[0x27, 4]);
    refused.frame("a chunk of no bytes", &[0x25]);

    let spelled = sample.root.to_text();
    let spelled_sha3 = sample_sha3.root.to_text();
    let flip_checksum = |text: &str| {
        let mut raw = text.as_bytes().to_vec();
        let last = raw.last_mut().unwrap();
        *last = if *last == b'q' { b'p' } else { b'q' };
        String::from_utf8(raw).unwrap()
    };
    let with_nonzero_pad_bits = |root: Root| {
        let mut groups = to_five_bit_groups(&root.to_bytes());
        *groups.last_mut().unwrap() |= 1;
        bech32_encode_groups("nsci", &groups)
    };
    refused.root("in capital letters", &spelled.to_uppercase());
    refused.root("a letter short", &spelled[..spelled.len() - 1]);
    refused.root("a letter more", &format!("{spelled}q"));
    refused.root("wrong checksum", &flip_checksum(&spelled));
    refused.root(
        "wrong human-readable prefix (npub)",
        &bech32_encode("npub", &sample.root.to_bytes()),
    );
    refused.root("the hash as hex", &sample.root.as_hash().to_hex());
    refused.root(
        "sha2-256 root with non-zero trailing bech32 padding bits",
        &with_nonzero_pad_bits(sample.root),
    );
    refused.root(
        "sha3-512 root in capital letters",
        &spelled_sha3.to_uppercase(),
    );
    refused.root(
        "sha3-512 root a letter short",
        &spelled_sha3[..spelled_sha3.len() - 1],
    );
    refused.root("sha3-512 root a letter more", &format!("{spelled_sha3}q"));
    refused.root(
        "sha3-512 root wrong checksum",
        &flip_checksum(&spelled_sha3),
    );
    refused.root(
        "sha3-512 root with non-zero trailing bech32 padding bits",
        &with_nonzero_pad_bits(sample_sha3.root),
    );
    refused.root(
        "root version 0",
        &bech32_encode(
            "nsci",
            &[&[0x00, 0x12][..], sample.root.as_hash().as_bytes()].concat(),
        ),
    );
    refused.root(
        "root version 2",
        &bech32_encode(
            "nsci",
            &[&[0x02, 0x12][..], sample.root.as_hash().as_bytes()].concat(),
        ),
    );
    refused.root(
        "unsupported hash algorithm (sha2-512)",
        &bech32_encode(
            "nsci",
            &[&[0x01, 0x13][..], sample_sha3.root.as_hash().as_bytes()].concat(),
        ),
    );
    refused.root(
        "unsupported hash algorithm (blake3)",
        &bech32_encode(
            "nsci",
            &[&[0x01, 0x1e][..], sample.root.as_hash().as_bytes()].concat(),
        ),
    );
    refused.root(
        "sha2-256 algorithm code with 64-byte digest",
        &bech32_encode(
            "nsci",
            &[&[0x01, 0x12][..], sample_sha3.root.as_hash().as_bytes()].concat(),
        ),
    );
    refused.root(
        "sha3-512 algorithm code with 32-byte digest",
        &bech32_encode(
            "nsci",
            &[&[0x01, 0x14][..], sample.root.as_hash().as_bytes()].concat(),
        ),
    );
    refused.root(
        "a legacy CIDv1 root",
        "bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu",
    );
    refused.root(
        "a legacy CIDv0 root",
        "QmYwAPJzv5CZsnAzt8auVZRn5W2mN4q8G5n6kM5q9c7x1a",
    );
    refused.root("a root with padding", &format!("{spelled}="));
    refused.root("a root with leading whitespace", &format!(" {spelled}"));
    refused.root("a root with trailing newline", &format!("{spelled}\n"));
    refused.root("a root with a null byte", &format!("{spelled}\0"));
    refused.root("nothing", "");
    let mixed = format!("Nsci{}", &spelled[4..]);
    refused.root("mixed-case root", &mixed);
    refused.root(
        "sha2-256 root with bech32m checksum",
        &bech32_encode_groups_const(
            "nsci",
            &to_five_bit_groups(&sample.root.to_bytes()),
            0x2bc8_30a3,
        ),
    );
    refused.root(
        "sha3-512 root with bech32m checksum",
        &bech32_encode_groups_const(
            "nsci",
            &to_five_bit_groups(&sample_sha3.root.to_bytes()),
            0x2bc8_30a3,
        ),
    );
    let mut extra_group = to_five_bit_groups(&sample.root.to_bytes());
    extra_group.push(0);
    refused.root(
        "sha2-256 root with an extra zero 5-bit group and valid checksum",
        &bech32_encode_groups("nsci", &extra_group),
    );
    refused.root(
        "non-ASCII character in root",
        &format!("{}é", &spelled[..spelled.len() - 1]),
    );

    // Refused indexed bundles (small empty-file + three-chunks trees keep manifest compact).
    let tiny = &built[1]; // "one-chunk" (fixed-16, sha2-256)
    let mut tiny_bundle = Vec::new();
    export(&tiny.store, &tiny.root, &mut tiny_bundle).unwrap();
    let tiny_trailer = tiny_bundle.len() - BUNDLE_TRAILER_BYTES;
    let tiny_index = u64::from_be_bytes(
        tiny_bundle[tiny_trailer + 12..tiny_trailer + 20]
            .try_into()
            .unwrap(),
    ) as usize;
    let tiny_width = 1 + 32 + 8 + 4;
    let mut bad_bundle_magic = tiny_bundle.clone();
    bad_bundle_magic[7] = 0x01;
    refused.bundle(
        "wrong bundle version magic",
        tiny.root,
        "fixed-16",
        &bad_bundle_magic,
    );
    let mut trailing_byte = tiny_bundle.clone();
    trailing_byte.push(0);
    refused.bundle(
        "trailing byte after trailer",
        tiny.root,
        "fixed-16",
        &trailing_byte,
    );
    let mut bad_trailer_magic = tiny_bundle.clone();
    *bad_trailer_magic.last_mut().unwrap() ^= 1;
    refused.bundle(
        "wrong bundle trailer magic",
        tiny.root,
        "fixed-16",
        &bad_trailer_magic,
    );
    let mut bad_trailer_reserved = tiny_bundle.clone();
    bad_trailer_reserved[tiny_trailer + 1] = 1;
    refused.bundle(
        "non-zero reserved byte in bundle trailer",
        tiny.root,
        "fixed-16",
        &bad_trailer_reserved,
    );
    let mut bad_record_len = tiny_bundle.clone();
    let rec_len_pos = tiny_index + 1 + 32 + 8;
    let rec_len = u32::from_be_bytes(
        bad_record_len[rec_len_pos..rec_len_pos + 4]
            .try_into()
            .unwrap(),
    );
    bad_record_len[rec_len_pos..rec_len_pos + 4].copy_from_slice(&(rec_len + 1).to_be_bytes());
    refused.bundle(
        "index entry 0 claims wrong record length",
        tiny.root,
        "fixed-16",
        &bad_record_len,
    );
    let mut unsorted_index = tiny_bundle.clone();
    let e1 = tiny_index + tiny_width;
    let e2 = tiny_index + 2 * tiny_width;
    let copy1 = unsorted_index[e1..e2].to_vec();
    let copy2 = unsorted_index[e2..e2 + tiny_width].to_vec();
    unsorted_index[e1..e2].copy_from_slice(&copy2);
    unsorted_index[e2..e2 + tiny_width].copy_from_slice(&copy1);
    refused.bundle(
        "unsorted bundle index entries",
        tiny.root,
        "fixed-16",
        &unsorted_index,
    );
    let mut swapped_offsets = tiny_bundle.clone();
    let m1 = tiny_index + tiny_width + 1 + 32;
    let m2 = tiny_index + 2 * tiny_width + 1 + 32;
    let meta1 = swapped_offsets[m1..m1 + 12].to_vec();
    let meta2 = swapped_offsets[m2..m2 + 12].to_vec();
    swapped_offsets[m1..m1 + 12].copy_from_slice(&meta2);
    swapped_offsets[m2..m2 + 12].copy_from_slice(&meta1);
    refused.bundle(
        "bundle index rows with swapped frame offsets",
        tiny.root,
        "fixed-16",
        &swapped_offsets,
    );
    let mut forged_digest = tiny_bundle.clone();
    let d_pos = tiny_index + 2 * tiny_width + 1;
    forged_digest[d_pos..d_pos + 32].fill(0xff);
    refused.bundle(
        "bundle index row naming a forged digest",
        tiny.root,
        "fixed-16",
        &forged_digest,
    );

    object(vec![
        ("format", text("scionic-vectors-2")),
        (
            "bytes",
            text(
                "A part of a file is made from its seed: block k is SHA-256(seed + k), with k \
                 as 8 bytes, big-endian, from 0. The blocks are joined and cut to the length. \
                 A file is its parts joined.",
            ),
        ),
        ("trees", Json::Array(trees)),
        ("branches", Json::Array(branches)),
        ("names", Json::Array(names)),
        ("answers", Json::Array(answers)),
        ("connection", connection),
        ("refused", Json::Array(refused.0)),
    ])
}

#[test]
fn the_shared_vectors_are_what_the_library_makes() {
    check_or_write(&spec("vectors/manifest.json"), &manifest());
}

/// The chunking vectors also say what each file hashes to. That follows from
/// its chunks' hashes and lengths alone, so it is worked out from them here.
/// `tests/fastcdc_vectors.rs` chunks the real bytes and holds them to it.
#[test]
fn the_chunking_vectors_say_what_each_file_hashes_to() {
    let path = spec("fastcdc-vectors/manifest.json");
    let mut manifest = Json::parse(&std::fs::read(&path).unwrap());
    let mut cases = Vec::new();
    for case in manifest.get("cases").items() {
        let mut start = 0;
        let mut items = Vec::new();
        for (end, hash) in case
            .get("boundaries")
            .items()
            .iter()
            .zip(case.get("chunk_sha256").items())
        {
            let end = as_number(end);
            items.push(ChunkRef {
                hash: Hash::from_hex(HashAlg::Sha256, hash.text()).unwrap(),
                length: (end - start) as u32,
            });
            start = end;
        }
        let list = FileList::new(HashAlg::Sha256, items).unwrap();
        list.check_chunking(Chunking::FastCdcV1).unwrap();
        let mut kept = Vec::new();
        for (name, value) in case.members() {
            // What the layout before this one said of a case is left out.
            if !["root_hash", "leaf_count", "chunk_leaves", "file_hash"].contains(&name.as_str()) {
                kept.push((name.as_str(), value.clone()));
            }
        }
        kept.push(("file_hash", text(list.hash().to_hex())));
        cases.push(object(kept));
    }
    manifest.set("cases", Json::Array(cases));
    check_or_write(&path, &manifest);
}

#[test]
fn the_256k_chunking_vectors_are_what_the_library_makes() {
    let make_case = |fields: Vec<(&str, Json)>,
                     data: &[u8],
                     base_hashes: Option<&std::collections::BTreeSet<Hash>>| {
        let chunks = Chunking::FastCdc256kV1.cut(data);
        let mut end = 0_u64;
        let mut boundaries = Vec::new();
        let mut hashes = Vec::new();
        let mut items = Vec::new();
        let mut reused = Vec::new();
        for chunk in chunks {
            end += chunk.len() as u64;
            boundaries.push(number(end));
            let h = Hash::of(HashAlg::Sha256, chunk);
            hashes.push(text(h.to_hex()));
            items.push(ChunkRef {
                hash: h,
                length: chunk.len() as u32,
            });
            if let Some(base) = base_hashes {
                reused.push(Json::Bool(base.contains(&h)));
            }
        }
        let list = FileList::new(HashAlg::Sha256, items).unwrap();
        list.check_chunking(Chunking::FastCdc256kV1).unwrap();
        let mut out = fields;
        out.push(("boundaries", Json::Array(boundaries)));
        out.push(("chunk_sha256", Json::Array(hashes)));
        if base_hashes.is_some() {
            out.push(("reused", Json::Array(reused)));
        }
        out.push(("file_hash", text(list.hash().to_hex())));
        object(out)
    };

    let base_2mib = bytes("scionic-fastcdc-256k-v1:corpus:random_2mib", 2 << 20);
    let base_hashes: std::collections::BTreeSet<Hash> = Chunking::FastCdc256kV1
        .cut(&base_2mib)
        .iter()
        .map(|c| Hash::of(HashAlg::Sha256, c))
        .collect();

    let mut cases = Vec::new();
    for (name, seed, length) in [
        (
            "below_min_32kib",
            "scionic-fastcdc-256k-v1:corpus:below_min_32kib",
            32 << 10,
        ),
        (
            "exactly_min_64kib",
            "scionic-fastcdc-256k-v1:corpus:exactly_min_64kib",
            64 << 10,
        ),
        (
            "min_plus_one",
            "scionic-fastcdc-256k-v1:corpus:min_plus_one",
            (64 << 10) + 1,
        ),
        (
            "random_512kib",
            "scionic-fastcdc-256k-v1:corpus:random_512kib",
            512 << 10,
        ),
        (
            "random_2mib",
            "scionic-fastcdc-256k-v1:corpus:random_2mib",
            2 << 20,
        ),
        (
            "random_5mib",
            "scionic-fastcdc-256k-v1:corpus:random_5mib",
            5 << 20,
        ),
    ] {
        let data = bytes(seed, length);
        cases.push(make_case(
            vec![
                ("name", text(name)),
                ("kind", text("corpus")),
                ("seed", text(seed)),
                ("length", number(length as u64)),
            ],
            &data,
            None,
        ));
    }
    let zeros = vec![0_u8; 5 << 20];
    cases.push(make_case(
        vec![
            ("name", text("zeros_5mib")),
            ("kind", text("zeros")),
            ("length", number(zeros.len() as u64)),
        ],
        &zeros,
        None,
    ));

    // Edit cases derived from random_2mib.
    let mid_ins_payload = bytes("scionic-fastcdc-256k-v1:corpus:edit_insert_4kib_mid", 4096);
    let mid_ins = [
        &base_2mib[..1 << 20],
        &mid_ins_payload,
        &base_2mib[1 << 20..],
    ]
    .concat();
    cases.push(make_case(
        vec![
            ("name", text("edit_insert_4kib_mid")),
            ("kind", text("edit")),
            ("length", number(mid_ins.len() as u64)),
            ("base", text("random_2mib")),
            ("op", text("insert")),
            ("offset", number(1 << 20)),
            ("edit_length", number(4096)),
            (
                "payload_seed",
                text("scionic-fastcdc-256k-v1:corpus:edit_insert_4kib_mid"),
            ),
        ],
        &mid_ins,
        Some(&base_hashes),
    ));

    let mid_del = [
        &base_2mib[..768 << 10],
        &base_2mib[(768 << 10) + (16 << 10)..],
    ]
    .concat();
    cases.push(make_case(
        vec![
            ("name", text("edit_delete_16kib_mid")),
            ("kind", text("edit")),
            ("length", number(mid_del.len() as u64)),
            ("base", text("random_2mib")),
            ("op", text("delete")),
            ("offset", number(768 << 10)),
            ("edit_length", number(16 << 10)),
        ],
        &mid_del,
        Some(&base_hashes),
    ));

    let prep_payload = bytes("scionic-fastcdc-256k-v1:corpus:edit_prepend_4kib", 4096);
    let prep = [&prep_payload[..], &base_2mib[..]].concat();
    cases.push(make_case(
        vec![
            ("name", text("edit_prepend_4kib")),
            ("kind", text("edit")),
            ("length", number(prep.len() as u64)),
            ("base", text("random_2mib")),
            ("op", text("insert")),
            ("edit_length", number(4096)),
            (
                "payload_seed",
                text("scionic-fastcdc-256k-v1:corpus:edit_prepend_4kib"),
            ),
        ],
        &prep,
        Some(&base_hashes),
    ));

    let app_payload = bytes("scionic-fastcdc-256k-v1:corpus:edit_append_4kib", 4096);
    let app = [&base_2mib[..], &app_payload[..]].concat();
    cases.push(make_case(
        vec![
            ("name", text("edit_append_4kib")),
            ("kind", text("edit")),
            ("length", number(app.len() as u64)),
            ("base", text("random_2mib")),
            ("op", text("insert")),
            ("offset", number(2 << 20)),
            ("edit_length", number(4096)),
            (
                "payload_seed",
                text("scionic-fastcdc-256k-v1:corpus:edit_append_4kib"),
            ),
        ],
        &app,
        Some(&base_hashes),
    ));

    let manifest = object(vec![
        ("spec", text("fastcdc-256k-v1")),
        ("cases", Json::Array(cases)),
    ]);
    let path = spec("fastcdc-256k-vectors/manifest.json");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    check_or_write(&path, &manifest);
}
