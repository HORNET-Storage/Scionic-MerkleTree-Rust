//! Supported hash functions (SHA-256 and SHA3-512), and the two ways a hash is
//! written as text: Nostr-native Bech32 (`nsci1...`) for a root, and hex.

use crate::hash::{Hash, HashAlg};
use crate::{Error, Result};

const BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const BECH32_CONST: u32 = 1;
const HEX_ALPHABET: &[u8; 16] = b"0123456789abcdef";

#[rustfmt::skip]
const BECH32_REV: [i8; 128] = [
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    15, -1, 10, 17, 21, 20, 26, 30,  7,  5, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, 29, -1, 24, 13, 25,  9,  8, 23, -1, 18, 22, 31, 27, 19, -1,
     1,  0,  3, 16, 11, 28, 12, 14,  6,  4,  2, -1, -1, -1, -1, -1,
];

pub(crate) fn sha256(input: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(input).into()
}

pub(crate) fn sha3_512(input: &[u8]) -> [u8; 64] {
    use sha3::Digest as _;
    sha3::Sha3_512::digest(input).into()
}

/// Incremental hasher parameterized by [`HashAlg`].
pub(crate) enum Hasher {
    Sha256(sha2::Sha256),
    Sha3_512(sha3::Sha3_512),
}

impl Hasher {
    pub(crate) fn new(alg: HashAlg) -> Self {
        match alg {
            HashAlg::Sha256 => {
                use sha2::Digest as _;
                Self::Sha256(sha2::Sha256::new())
            }
            HashAlg::Sha3_512 => {
                use sha3::Digest as _;
                Self::Sha3_512(sha3::Sha3_512::new())
            }
        }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        match self {
            Self::Sha256(hasher) => {
                use sha2::Digest as _;
                hasher.update(bytes);
            }
            Self::Sha3_512(hasher) => {
                use sha3::Digest as _;
                hasher.update(bytes);
            }
        }
    }

    pub(crate) fn finalize(self) -> Hash {
        match self {
            Self::Sha256(hasher) => {
                use sha2::Digest as _;
                Hash::from_sha256(hasher.finalize().into())
            }
            Self::Sha3_512(hasher) => {
                use sha3::Digest as _;
                Hash::from_sha3_512(hasher.finalize().into())
            }
        }
    }
}

fn bech32_polymod_step(chk: u32, value: u8) -> u32 {
    let top = chk >> 25;
    let mut chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(value);
    for (i, &gen) in BECH32_GEN.iter().enumerate() {
        if (top >> i) & 1 != 0 {
            chk ^= gen;
        }
    }
    chk
}

fn bech32_hrp_expand_polymod(hrp: &str) -> u32 {
    let mut chk = 1_u32;
    for byte in hrp.bytes() {
        chk = bech32_polymod_step(chk, byte >> 5);
    }
    chk = bech32_polymod_step(chk, 0);
    for byte in hrp.bytes() {
        chk = bech32_polymod_step(chk, byte & 0x1f);
    }
    chk
}

/// Canonical lowercase Bech32 (BIP-173 / Nostr NIP-19, `const = 1`, no 90-char
/// cap) over 8-bit `data` converted MSB-first to 5-bit groups with zero right
/// padding.
pub(crate) fn bech32_encode(hrp: &str, data: &[u8]) -> String {
    let data_chars = (data.len() * 8).div_ceil(5);
    let mut output = String::with_capacity(hrp.len() + 1 + data_chars + 6);
    output.push_str(hrp);
    output.push('1');
    let mut chk = bech32_hrp_expand_polymod(hrp);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    for &byte in data {
        accumulator = (accumulator << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let value = ((accumulator >> bits) & 0x1f) as u8;
            chk = bech32_polymod_step(chk, value);
            output.push(BECH32_ALPHABET[usize::from(value)] as char);
        }
    }
    if bits != 0 {
        let value = ((accumulator << (5 - bits)) & 0x1f) as u8;
        chk = bech32_polymod_step(chk, value);
        output.push(BECH32_ALPHABET[usize::from(value)] as char);
    }
    for _ in 0..6 {
        chk = bech32_polymod_step(chk, 0);
    }
    let polymod = chk ^ BECH32_CONST;
    for i in 0..6 {
        let value = ((polymod >> (5 * (5 - i))) & 0x1f) as usize;
        output.push(BECH32_ALPHABET[value] as char);
    }
    output
}

/// Reads canonical lowercase Bech32 (BIP-173 / Nostr NIP-19, `const = 1`) for
/// `expected_hrp`. Uppercase or mixed-case input, wrong HRP, invalid checksum,
/// non-alphabet characters, or non-zero leftover 5-to-8 padding bits are
/// refused.
pub(crate) fn bech32_decode_lower(expected_hrp: &str, input: &str) -> Result<Vec<u8>> {
    let rest = input
        .strip_prefix(expected_hrp)
        .and_then(|s| s.strip_prefix('1'))
        .ok_or(Error::InvalidBech32)?;
    if rest.len() < 6 {
        return Err(Error::InvalidBech32);
    }
    let data_len = rest.len() - 6;
    let mut chk = bech32_hrp_expand_polymod(expected_hrp);
    let mut output = Vec::with_capacity(data_len * 5 / 8);
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    for (idx, byte) in rest.bytes().enumerate() {
        if byte >= 128 {
            return Err(Error::InvalidBech32);
        }
        let value = BECH32_REV[usize::from(byte)];
        if value < 0 {
            return Err(Error::InvalidBech32);
        }
        let value = value as u8;
        chk = bech32_polymod_step(chk, value);
        if idx < data_len {
            accumulator = (accumulator << 5) | u32::from(value);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                output.push(((accumulator >> bits) & 0xff) as u8);
                accumulator &= if bits == 0 { 0 } else { (1_u32 << bits) - 1 };
            }
        }
    }
    if chk != BECH32_CONST || bits >= 5 || (bits != 0 && accumulator != 0) {
        return Err(Error::InvalidBech32);
    }
    Ok(output)
}

pub(crate) fn hex_lower(input: &[u8]) -> String {
    let mut output = String::with_capacity(input.len() * 2);
    for &byte in input {
        output.push(HEX_ALPHABET[usize::from(byte >> 4)] as char);
        output.push(HEX_ALPHABET[usize::from(byte & 0x0f)] as char);
    }
    output
}

/// Reads lowercase hex into `output`, which it must fill exactly.
pub(crate) fn hex_lower_decode(input: &str, output: &mut [u8]) -> Result<()> {
    let input = input.as_bytes();
    if input.len() != output.len() * 2 {
        return Err(Error::InvalidHex);
    }
    for (slot, pair) in output.iter_mut().zip(input.as_chunks::<2>().0) {
        *slot = (hex_value(pair[0])? << 4) | hex_value(pair[1])?;
    }
    Ok(())
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(Error::InvalidHex),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32_matches_bip173_and_nip19_and_roundtrips_at_every_length() {
        // BIP-173 empty-data vector and NIP-19 official npub vector.
        assert_eq!(bech32_encode("a", &[]), "a12uel5l");
        assert_eq!(bech32_decode_lower("a", "a12uel5l").unwrap(), &[]);
        let mut nip19_pk = [0_u8; 32];
        hex_lower_decode(
            "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e",
            &mut nip19_pk,
        )
        .unwrap();
        let npub = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
        assert_eq!(bech32_encode("npub", &nip19_pk), npub);
        assert_eq!(bech32_decode_lower("npub", npub).unwrap(), nip19_pk);

        let bytes: Vec<u8> = (0_u16..72).map(|value| (value * 37 % 251) as u8).collect();
        for length in 0..bytes.len() {
            let text = bech32_encode("nsci", &bytes[..length]);
            assert_eq!(
                bech32_decode_lower("nsci", &text).unwrap(),
                &bytes[..length]
            );
        }
    }

    #[test]
    fn bech32_refuses_bad_checksum_case_hrp_and_leftover_bits() {
        let valid = bech32_encode("nsci", &[0x66]);
        assert_eq!(bech32_decode_lower("nsci", &valid).unwrap(), [0x66]);
        assert!(bech32_decode_lower("nsci", &valid.to_uppercase()).is_err());
        assert!(bech32_decode_lower("npub", &valid).is_err());
        assert!(bech32_decode_lower("nsci", "nsci1").is_err());
        assert!(bech32_decode_lower("nsci", "nsci1qqqqq").is_err());
        // Single-character flip breaks checksum.
        let mut flipped = valid.into_bytes();
        let last = flipped.len() - 1;
        flipped[last] = if flipped[last] == b'q' { b'p' } else { b'q' };
        let flipped = String::from_utf8(flipped).unwrap();
        assert!(bech32_decode_lower("nsci", &flipped).is_err());

        // Construct a Bech32 string with a valid checksum whose trailing 5-to-8
        // padding bit is non-zero (1 byte -> 2 5-bit groups with 2 padding bits).
        let hrp = "nsci";
        let groups = [0x66_u8 >> 3, ((0x66 & 0x07) << 2) | 0x01];
        let mut chk = bech32_hrp_expand_polymod(hrp);
        let mut bad_pad = format!("{hrp}1");
        for &g in &groups {
            chk = bech32_polymod_step(chk, g);
            bad_pad.push(BECH32_ALPHABET[usize::from(g)] as char);
        }
        for _ in 0..6 {
            chk = bech32_polymod_step(chk, 0);
        }
        let polymod = chk ^ BECH32_CONST;
        for i in 0..6 {
            bad_pad.push(BECH32_ALPHABET[((polymod >> (5 * (5 - i))) & 0x1f) as usize] as char);
        }
        assert!(bech32_decode_lower("nsci", &bad_pad).is_err(), "{bad_pad}");
    }

    #[test]
    fn hex_reads_back_what_it_writes_and_refuses_the_rest() {
        let bytes = [0x00, 0x01, 0x7f, 0x80, 0xab, 0xff];
        let text = hex_lower(&bytes);
        assert_eq!(text, "00017f80abff");
        let mut back = [0_u8; 6];
        hex_lower_decode(&text, &mut back).unwrap();
        assert_eq!(back, bytes);
        for text in [
            "00017F80ABFF",
            "00017f80abf",
            "00017f80abfff",
            "00017f80abfg",
        ] {
            assert!(hex_lower_decode(text, &mut back).is_err(), "{text:?}");
        }
    }
}
