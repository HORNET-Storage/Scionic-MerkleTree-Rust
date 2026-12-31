//! Hash algorithms, content hashes, and the Nostr-native Bech32 root
//! (`nsci1...`) that a tree is known by.

use crate::encoding::{
    bech32_decode_lower, bech32_encode, hex_lower, hex_lower_decode, sha256, sha3_512,
};
use crate::format::{MAX_EXTRA_BYTES, MAX_NAME_BYTES};
use crate::{Error, Result};
use std::fmt;
use std::str::FromStr;

/// The largest digest length of any supported hash algorithm (SHA3-512: 64 bytes).
pub const MAX_DIGEST_BYTES: usize = 64;

/// Human-readable Bech32 prefix for a Scionic root (`nsci1...`).
pub const ROOT_HRP: &str = "nsci";

/// Binary version byte of a Scionic root payload (`[0x01, alg, digest...]`).
pub const ROOT_VERSION: u8 = 0x01;

/// The hash algorithm used throughout a Scionic Merkle tree.
///
/// Every root carries its algorithm byte (`0x12` for SHA-256, `0x14` for
/// SHA3-512), so every tree self-describes the hash algorithm used across all
/// chunks, classic list Merkle trees, file/folder owner hashes, and the record
/// root.
///
/// [`HashAlg::Sha256`] is the standard default. [`HashAlg::Sha3_512`] is the
/// NIST Category 5 post-quantum backup.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum HashAlg {
    /// SHA-256 (code `0x12`, 32-byte digest). Standard default.
    #[default]
    Sha256 = 0x12,
    /// SHA3-512 (code `0x14`, 64-byte digest, NIST Category 5 post-quantum backup).
    Sha3_512 = 0x14,
}

impl HashAlg {
    /// Permanent algorithm code (`0x12` for SHA-256, `0x14` for SHA3-512).
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Reads a supported algorithm code.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0x12 => Some(Self::Sha256),
            0x14 => Some(Self::Sha3_512),
            _ => None,
        }
    }

    /// Digest width in bytes: 32 for SHA-256, 64 for SHA3-512.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha3_512 => 64,
        }
    }

    /// How many bytes one item of a file's list takes: `digest_len + 4`.
    pub const fn list_item_bytes(self) -> usize {
        self.digest_len() + 4
    }

    /// The fewest bytes one entry of a folder's list takes: a 1-byte name and
    /// empty extra data (`1 + 8 + digest_len + 2 + 1 + 2`).
    pub const fn min_entry_bytes(self) -> usize {
        14 + self.digest_len()
    }

    /// The most bytes one entry of a folder's list may take.
    pub const fn max_entry_bytes(self) -> usize {
        11 + self.digest_len() + MAX_NAME_BYTES + MAX_EXTRA_BYTES
    }

    /// The fixed prefix bytes of a record before extra data (`0x20 + alg + kind
    /// + size + hash + 3 * totals`).
    pub const fn record_fixed_bytes(self) -> usize {
        35 + self.digest_len()
    }

    /// The most bytes a record using this hash algorithm may take.
    pub const fn max_record_bytes(self) -> usize {
        self.record_fixed_bytes() + MAX_EXTRA_BYTES
    }

    /// Canonical algorithm name (`"sha2-256"` or `"sha3-512"`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha2-256",
            Self::Sha3_512 => "sha3-512",
        }
    }

    /// Reads a canonical algorithm name.
    pub fn from_name(name: &str) -> Result<Self> {
        match name {
            "sha2-256" => Ok(Self::Sha256),
            "sha3-512" => Ok(Self::Sha3_512),
            _ => Err(Error::InvalidData {
                detail: format!("unknown hash algorithm: {name:?}"),
            }),
        }
    }
}

impl fmt::Display for HashAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for HashAlg {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::from_name(text)
    }
}

/// A content hash tagged with its [`HashAlg`]: of a chunk's bytes, or of the
/// bytes that describe a file, a folder, a list Merkle node, or a tree record.
///
/// Unused trailing bytes past `alg.digest_len()` are always zero, so equality,
/// hashing, and ordering are canonical and allocation-free.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Hash {
    alg: HashAlg,
    bytes: [u8; MAX_DIGEST_BYTES],
}

/// Every byte of the digest goes into a map's own hash, and never a part of
/// it: whoever makes a tree chooses the hashes in it, and could choose many
/// that begin alike. The zeros after a short digest say nothing.
impl std::hash::Hash for Hash {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u8(self.alg.code());
        state.write(self.as_bytes());
    }
}

impl Hash {
    /// What an empty list has in place of a hash for the given algorithm:
    /// `alg.digest_len()` zero bytes.
    pub const fn zero(alg: HashAlg) -> Self {
        Self {
            alg,
            bytes: [0; MAX_DIGEST_BYTES],
        }
    }

    /// The algorithm that produced this hash.
    pub const fn alg(&self) -> HashAlg {
        self.alg
    }

    /// Digest width in bytes (`32` for SHA-256, `64` for SHA3-512).
    pub const fn digest_len(&self) -> usize {
        self.alg.digest_len()
    }

    /// Constructs a SHA-256 hash from 32 digest bytes.
    pub const fn from_sha256(digest: [u8; 32]) -> Self {
        let mut bytes = [0_u8; MAX_DIGEST_BYTES];
        let mut i = 0;
        while i < 32 {
            bytes[i] = digest[i];
            i += 1;
        }
        Self {
            alg: HashAlg::Sha256,
            bytes,
        }
    }

    /// Constructs a SHA3-512 hash from 64 digest bytes.
    pub const fn from_sha3_512(digest: [u8; 64]) -> Self {
        Self {
            alg: HashAlg::Sha3_512,
            bytes: digest,
        }
    }

    /// The raw digest bytes (`32` bytes for SHA-256, `64` bytes for SHA3-512).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.alg.digest_len()]
    }

    /// The hash of `bytes` under `alg`.
    pub fn of(alg: HashAlg, bytes: &[u8]) -> Self {
        match alg {
            HashAlg::Sha256 => Self::from_sha256(sha256(bytes)),
            HashAlg::Sha3_512 => Self::from_sha3_512(sha3_512(bytes)),
        }
    }

    /// The SHA-256 hash of `bytes`.
    pub fn sha256(bytes: &[u8]) -> Self {
        Self::of(HashAlg::Sha256, bytes)
    }

    /// The SHA3-512 hash of `bytes`.
    pub fn sha3_512(bytes: &[u8]) -> Self {
        Self::of(HashAlg::Sha3_512, bytes)
    }

    /// Reads a hash of `alg` from an exact-length digest slice.
    pub fn from_slice(alg: HashAlg, digest: &[u8]) -> Result<Self> {
        let expected = alg.digest_len();
        if digest.len() != expected {
            return Err(Error::InvalidData {
                detail: format!("a {alg} hash is not {expected} bytes"),
            });
        }
        let mut bytes = [0_u8; MAX_DIGEST_BYTES];
        bytes[..expected].copy_from_slice(digest);
        Ok(Self { alg, bytes })
    }

    /// The digest as lowercase hex (`64` chars for SHA-256, `128` for SHA3-512).
    pub fn to_hex(&self) -> String {
        hex_lower(self.as_bytes())
    }

    /// Reads lowercase hex of the exact width required by `alg`.
    pub fn from_hex(alg: HashAlg, text: &str) -> Result<Self> {
        let mut bytes = [0_u8; MAX_DIGEST_BYTES];
        hex_lower_decode(text, &mut bytes[..alg.digest_len()])?;
        Ok(Self { alg, bytes })
    }

    /// Appends the algorithm code followed by the raw digest bytes.
    pub(crate) fn encode_tagged(&self, out: &mut Vec<u8>) {
        out.push(self.alg.code());
        out.extend_from_slice(self.as_bytes());
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash({}:{})", self.alg.name(), self.to_hex())
    }
}

impl From<[u8; 32]> for Hash {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_sha256(bytes)
    }
}

impl From<[u8; 64]> for Hash {
    fn from(bytes: [u8; 64]) -> Self {
        Self::from_sha3_512(bytes)
    }
}

/// The root of a tree: the hash of its record. It is what a tree is known by.
///
/// Written out, a root is a canonical lowercase Nostr-native Bech32 identifier
/// with HRP `"nsci"` encoding `[0x01, alg, digest...]`: `nsci1qyf...` (66
/// characters) for a SHA-256 tree, or `nsci1qy2...` (117 characters) for a
/// SHA3-512 tree.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Root(Hash);

impl Root {
    pub const fn from_hash(hash: Hash) -> Self {
        Self(hash)
    }

    pub const fn as_hash(&self) -> &Hash {
        &self.0
    }

    /// The hash algorithm used by this tree.
    pub const fn alg(&self) -> HashAlg {
        self.0.alg()
    }

    /// The root of the tree whose record is `record`, hashed with `alg`.
    pub fn of_record(alg: HashAlg, record: &[u8]) -> Self {
        Self(Hash::of(alg, record))
    }

    /// The root as canonical binary bytes (`[0x01, alg, digest...]`: 34 bytes
    /// for SHA-256, 66 bytes for SHA3-512).
    pub fn to_bytes(&self) -> Vec<u8> {
        let len = self.0.digest_len();
        let mut out = Vec::with_capacity(2 + len);
        out.push(ROOT_VERSION);
        out.push(self.0.alg().code());
        out.extend_from_slice(self.0.as_bytes());
        out
    }

    /// Reads a root from canonical binary bytes (`[0x01, alg, digest...]`: 34
    /// bytes for SHA-256, 66 bytes for SHA3-512).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let invalid = || Error::InvalidData {
            detail: "not a supported binary Scionic root identifier".to_owned(),
        };
        if bytes.len() < 2 || bytes[0] != ROOT_VERSION {
            return Err(invalid());
        }
        let alg = HashAlg::from_code(bytes[1]).ok_or_else(invalid)?;
        if bytes.len() != 2 + alg.digest_len() {
            return Err(invalid());
        }
        Hash::from_slice(alg, &bytes[2..]).map(Self)
    }

    /// The root as canonical Nostr-native Bech32 text (`nsci1qyf...` for
    /// SHA-256, `nsci1qy2...` for SHA3-512).
    pub fn to_text(&self) -> String {
        bech32_encode(ROOT_HRP, &self.to_bytes())
    }

    /// Reads a root from its Bech32 text. Only canonical lowercase `nsci1...`
    /// strings for a supported hash algorithm (`sha2-256` or `sha3-512`) are
    /// accepted.
    pub fn parse(text: &str) -> Result<Self> {
        let invalid = || {
            let value = if text.to_ascii_lowercase().contains("nsec1") {
                "<redacted nsec>".to_owned()
            } else {
                text.chars().take(128).collect()
            };
            Error::InvalidRoot { value }
        };
        if text.len() != 66 && text.len() != 117 {
            return Err(invalid());
        }
        let bytes = bech32_decode_lower(ROOT_HRP, text).map_err(|_| invalid())?;
        let root = Self::from_bytes(&bytes).map_err(|_| invalid())?;
        if root.to_text() != text {
            return Err(invalid());
        }
        Ok(root)
    }
}

impl fmt::Display for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl fmt::Debug for Root {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Root({})", self.to_text())
    }
}

impl FromStr for Root {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        Self::parse(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_standard_test_vectors() {
        assert_eq!(
            Hash::sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            Hash::sha256(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            Hash::sha3_512(b"abc").to_hex(),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
             10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        assert_eq!(
            Hash::sha3_512(b"").to_hex(),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
             15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
    }

    #[test]
    fn hashes_read_back_from_hex_and_isolate_algorithms() {
        for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
            let hash = Hash::of(alg, b"abc");
            assert_eq!(hash.alg(), alg);
            assert_eq!(hash.as_bytes().len(), alg.digest_len());
            assert_eq!(Hash::from_hex(alg, &hash.to_hex()).unwrap(), hash);
            assert_eq!(format!("{hash}"), hash.to_hex());
            assert!(Hash::from_hex(alg, &hash.to_hex().to_uppercase()).is_err());
            assert!(Hash::from_hex(alg, &hash.to_hex()[..hash.to_hex().len() - 1]).is_err());
            assert!(Hash::from_slice(alg, &vec![0; alg.digest_len() - 1]).is_err());
        }
        assert_ne!(Hash::zero(HashAlg::Sha256), Hash::zero(HashAlg::Sha3_512));
        assert!(Hash::from_hex(HashAlg::Sha3_512, &Hash::sha256(b"abc").to_hex()).is_err());
        assert!(Hash::from_hex(HashAlg::Sha256, &Hash::sha3_512(b"abc").to_hex()).is_err());
    }

    #[test]
    fn roots_are_written_as_nsci_bech32_for_both_algorithms() {
        let sha2_root = Root::of_record(HashAlg::Sha256, b"abc");
        let sha2_text = sha2_root.to_text();
        assert_eq!(sha2_text.len(), 66);
        assert!(sha2_text.starts_with("nsci1qyf"), "{sha2_text}");
        let sha2_bytes = sha2_root.to_bytes();
        assert_eq!(sha2_bytes.len(), 34);
        assert_eq!(&sha2_bytes[..2], [ROOT_VERSION, 0x12]);
        assert_eq!(&sha2_bytes[2..], sha2_root.as_hash().as_bytes());
        assert_eq!(Root::from_bytes(&sha2_bytes).unwrap(), sha2_root);
        assert_eq!(Root::parse(&sha2_text).unwrap(), sha2_root);
        assert_eq!(sha2_text.parse::<Root>().unwrap(), sha2_root);
        assert_eq!(sha2_root.alg(), HashAlg::Sha256);

        let sha3_root = Root::of_record(HashAlg::Sha3_512, b"abc");
        let sha3_text = sha3_root.to_text();
        assert_eq!(sha3_text.len(), 117);
        assert!(sha3_text.starts_with("nsci1qy2"), "{sha3_text}");
        let sha3_bytes = sha3_root.to_bytes();
        assert_eq!(sha3_bytes.len(), 66);
        assert_eq!(&sha3_bytes[..2], [ROOT_VERSION, 0x14]);
        assert_eq!(&sha3_bytes[2..], sha3_root.as_hash().as_bytes());
        assert_eq!(Root::from_bytes(&sha3_bytes).unwrap(), sha3_root);
        assert_eq!(Root::parse(&sha3_text).unwrap(), sha3_root);
        assert_eq!(sha3_text.parse::<Root>().unwrap(), sha3_root);
        assert_eq!(sha3_root.alg(), HashAlg::Sha3_512);

        // Malformed binary roots are refused strictly.
        assert!(Root::from_bytes(&[]).is_err());
        assert!(Root::from_bytes(&sha2_bytes[..33]).is_err());
        assert!(Root::from_bytes(&[&sha2_bytes[..], &[0]].concat()).is_err());
        let mut wrong_ver = sha2_bytes.clone();
        wrong_ver[0] = 0x02;
        assert!(Root::from_bytes(&wrong_ver).is_err());
        let mut wrong_alg = sha2_bytes.clone();
        wrong_alg[1] = 0x13; // sha2-512
        assert!(Root::from_bytes(&wrong_alg).is_err());

        // Legacy CIDv1/CIDv0, NIP-19 npub, and whitespace/NUL text forms are refused.
        assert!(
            Root::parse("bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu").is_err()
        );
        assert!(Root::parse("QmYwAPJzv5CZsnAzt8auVZRn5W2mN4q8G5n6kM5q9c7x1a").is_err());
        assert!(
            Root::parse("npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg").is_err()
        );
        assert!(Root::parse(&format!(" {sha2_text}")).is_err());
        assert!(Root::parse(&format!("{sha2_text}\n")).is_err());
        assert!(Root::parse(&format!("{sha2_text}\0")).is_err());

        // Accidentally pasting a Nostr private key must never echo it into the error text.
        let fake_nsec = "nsec1k4fjezmzu47jcg2rqdmzgexl6xvflmtgg3h394lntekatqe5puqssanuuq";
        let err = Root::parse(fake_nsec).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("k4fjezmzu"), "secret leaked in error: {msg}");
        assert!(msg.contains("<redacted nsec>"), "unexpected error: {msg}");
    }

    #[test]
    fn only_the_one_spelling_of_a_supported_root_is_read() {
        for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
            let text = Root::of_record(alg, b"abc").to_text();
            let mut longer = text.clone();
            longer.push('q');
            for other in [
                text.to_uppercase(),
                text[1..].to_owned(),
                text[..text.len() - 1].to_owned(),
                longer,
                format!("{text}="),
                String::new(),
            ] {
                assert!(Root::parse(&other).is_err(), "{alg}: {other:?}");
            }
            // Flipping one character breaks the Bech32 checksum.
            let mut bytes = text.into_bytes();
            let last = bytes.len() - 1;
            bytes[last] = if bytes[last] == b'q' { b'p' } else { b'q' };
            let changed = String::from_utf8(bytes).unwrap();
            assert!(Root::parse(&changed).is_err(), "{alg}: {changed:?}");
        }

        // Wrong HRP, unsupported version, unsupported algorithm codes, and
        // mismatched digest lengths with valid Bech32 checksums are all refused.
        assert!(Root::parse(&bech32_encode(
            "npub",
            &Root::of_record(HashAlg::Sha256, b"abc").to_bytes()
        ))
        .is_err());
        for bad_raw in [
            [&[0x00, 0x12][..], &[0_u8; 32]].concat(), // version 0
            [&[0x02, 0x12][..], &[0_u8; 32]].concat(), // version 2
            [&[0x01, 0x13][..], &[0_u8; 64]].concat(), // sha2-512
            [&[0x01, 0x1e][..], &[0_u8; 32]].concat(), // blake3
            [&[0x01, 0x12][..], &[0_u8; 64]].concat(), // sha2-256 with 64 bytes
            [&[0x01, 0x14][..], &[0_u8; 32]].concat(), // sha3-512 with 32 bytes
        ] {
            let encoded = bech32_encode(ROOT_HRP, &bad_raw);
            assert!(Root::parse(&encoded).is_err(), "{encoded}");
        }
    }
}
