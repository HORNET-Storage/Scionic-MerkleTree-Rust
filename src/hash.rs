//! Hash algorithms, content hashes, and the CID root that a tree is known by.

use crate::encoding::{
    base32_lower, base32_lower_decode, hex_lower, hex_lower_decode, sha256, sha3_512,
};
use crate::format::{MAX_EXTRA_BYTES, MAX_NAME_BYTES};
use crate::{Error, Result};
use std::fmt;
use std::str::FromStr;

/// The largest digest length of any supported hash algorithm (SHA3-512: 64 bytes).
pub const MAX_DIGEST_BYTES: usize = 64;

/// CIDv1 version byte and raw binary multicodec byte (`0x01`, `0x55`).
const CIDV1_RAW: [u8; 2] = [0x01, 0x55];

/// The hash algorithm used throughout a Scionic Merkle tree.
///
/// Discriminants are the permanent IPFS multihash codes, so every root CID
/// self-describes the hash algorithm used for the entire tree — chunks,
/// classic list Merkle trees, file/folder owner hashes, and the record root.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum HashAlg {
    /// SHA-256 (multihash `0x12`, 32-byte digest). Default.
    #[default]
    Sha256 = 0x12,
    /// SHA3-512 (multihash `0x14`, 64-byte digest, NIST Category 5).
    Sha3_512 = 0x14,
}

impl HashAlg {
    /// Permanent multihash code (`0x12` for SHA-256, `0x14` for SHA3-512).
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Reads a supported multihash code.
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

    /// Four-byte CIDv1 raw + multihash header (`[0x01, 0x55, code, digest_len]`).
    pub const fn cid_prefix(self) -> [u8; 4] {
        [
            CIDV1_RAW[0],
            CIDV1_RAW[1],
            self.code(),
            self.digest_len() as u8,
        ]
    }

    /// Canonical multihash name (`"sha2-256"` or `"sha3-512"`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha2-256",
            Self::Sha3_512 => "sha3-512",
        }
    }

    /// Reads a canonical multihash name.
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
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash {
    alg: HashAlg,
    bytes: [u8; MAX_DIGEST_BYTES],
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

    /// Encodes this hash as a canonical CIDv1 raw string (`bafkrei...` for
    /// SHA-256, `bafkriq...` for SHA3-512).
    pub fn to_cid(&self) -> String {
        let len = self.alg.digest_len();
        let total = 4 + len;
        let mut bytes = [0_u8; 4 + MAX_DIGEST_BYTES];
        bytes[..4].copy_from_slice(&self.alg.cid_prefix());
        bytes[4..total].copy_from_slice(self.as_bytes());
        let mut text = String::with_capacity(1 + (total * 8).div_ceil(5));
        text.push('b');
        text.push_str(&base32_lower(&bytes[..total]));
        text
    }

    /// Parses a canonical CIDv1 raw string into its self-describing [`Hash`].
    /// Only canonical lowercase unpadded base32 with a supported multihash code
    /// (`0x12` SHA-256 or `0x14` SHA3-512) and exact digest length is accepted.
    pub fn parse_cid(text: &str) -> Result<Self> {
        let invalid = || Error::InvalidRoot {
            value: text.chars().take(120).collect(),
        };
        let body = text.strip_prefix('b').ok_or_else(invalid)?;
        let bytes = base32_lower_decode(body).map_err(|_| invalid())?;
        if bytes.len() < 4 || bytes[..2] != CIDV1_RAW {
            return Err(invalid());
        }
        let alg = HashAlg::from_code(bytes[2]).ok_or_else(invalid)?;
        let expected_len = alg.digest_len();
        if usize::from(bytes[3]) != expected_len || bytes.len() != 4 + expected_len {
            return Err(invalid());
        }
        let hash = Self::from_slice(alg, &bytes[4..])?;
        if hash.to_cid() != text {
            return Err(invalid());
        }
        Ok(hash)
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
/// Written out, a root is a CIDv1 raw identifier: `bafkrei...` (59 characters)
/// for a SHA-256 tree, or `bafkriq...` (110 characters) for a SHA3-512 tree.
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

    /// The root as text (canonical CIDv1 raw).
    pub fn to_text(&self) -> String {
        self.0.to_cid()
    }

    /// Reads a root from its CID text. Only the one canonical spelling for a
    /// supported hash algorithm (`sha2-256` or `sha3-512`) is accepted.
    pub fn parse(text: &str) -> Result<Self> {
        Hash::parse_cid(text).map(Self)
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
    fn roots_are_written_as_cids_for_both_algorithms() {
        let sha2_root = Root::of_record(HashAlg::Sha256, b"abc");
        let sha2_text = sha2_root.to_text();
        assert_eq!(sha2_text.len(), 59);
        assert!(sha2_text.starts_with("bafkrei"), "{sha2_text}");
        // The CID of the raw bytes "abc", as other tools write it.
        assert_eq!(
            sha2_text,
            "bafkreif2pall7dybz7vecqka3zo24irdwabwdi4wc55jznaq75q7eaavvu"
        );
        assert_eq!(Root::parse(&sha2_text).unwrap(), sha2_root);
        assert_eq!(sha2_text.parse::<Root>().unwrap(), sha2_root);
        assert_eq!(sha2_root.alg(), HashAlg::Sha256);

        let sha3_root = Root::of_record(HashAlg::Sha3_512, b"abc");
        let sha3_text = sha3_root.to_text();
        assert_eq!(sha3_text.len(), 110);
        assert!(sha3_text.starts_with("bafkriq"), "{sha3_text}");
        assert_eq!(Root::parse(&sha3_text).unwrap(), sha3_root);
        assert_eq!(sha3_text.parse::<Root>().unwrap(), sha3_root);
        assert_eq!(sha3_root.alg(), HashAlg::Sha3_512);
    }

    #[test]
    fn only_the_one_spelling_of_a_supported_root_is_read() {
        for alg in [HashAlg::Sha256, HashAlg::Sha3_512] {
            let text = Root::of_record(alg, b"abc").to_text();
            let mut longer = text.clone();
            longer.push('a');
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
            // Non-zero trailing padding bits in the final base32 letter are refused.
            let mut bytes = text.into_bytes();
            let last = bytes.len() - 1;
            bytes[last] = if bytes[last] == b'b' { b'c' } else { b'b' };
            let changed = String::from_utf8(bytes).unwrap();
            assert!(Root::parse(&changed).is_err(), "{alg}: {changed:?}");
        }

        // Unsupported multihash codes (e.g. sha2-512 0x13, blake3 0x1e) and
        // mismatched digest lengths are refused.
        for bad_raw in [
            [&[0x01, 0x55, 0x13, 0x40][..], &[0_u8; 64]].concat(), // sha2-512
            [&[0x01, 0x55, 0x1e, 0x20][..], &[0_u8; 32]].concat(), // blake3
            [&[0x01, 0x55, 0x12, 0x40][..], &[0_u8; 64]].concat(), // sha2-256 claiming 64 bytes
            [&[0x01, 0x55, 0x14, 0x20][..], &[0_u8; 32]].concat(), // sha3-512 claiming 32 bytes
            [&[0x01, 0x70, 0x12, 0x20][..], &[0_u8; 32]].concat(), // dag-pb codec
            [&[0x02, 0x55, 0x12, 0x20][..], &[0_u8; 32]].concat(), // CIDv2
        ] {
            let cid = format!("b{}", base32_lower(&bad_raw));
            assert!(Root::parse(&cid).is_err(), "{cid}");
        }
    }
}
