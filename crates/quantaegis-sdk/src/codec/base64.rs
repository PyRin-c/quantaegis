//! Constant-time, strict RFC 4648 §4 base64 (standard alphabet, `=` padding) for PEM bodies.
//!
//! Private-key PEM puts secret bytes through base64, so a table lookup indexed by secret data or a
//! branch on the character class leaks key bits through the cache and the branch predictor
//! (Sieck et al., "`Util::Lookup`: Exploiting Key Decoding in Cryptographic Libraries",
//! ACM CCS 2021). This module follows the approach of the `RustCrypto` `base64ct` crate:
//!
//! - Each 6-bit value <-> character mapping is computed with arithmetic on `i16` and sign masks
//!   (`(x >> 8)` is `-1` for negative `x` and `0` for `0 <= x < 256`). There are no lookup
//!   tables and no branches on secret values.
//! - Decoding never returns early on a bad character. Invalid characters decode to `-1`, all
//!   values are combined with bitwise OR into one error flag, and the flag is checked once at
//!   the end.
//! - Only canonical encodings are accepted: the input length must be a multiple of 4, `=` may only
//!   appear as the final one or two characters, and the unused low bits of the last data character
//!   must be zero. Each byte string therefore has exactly one accepted encoding.
//!
//! Lengths, the number of padding characters (which equals the decoded length modulo 3) and the
//! final accept/reject decision are treated as public.

use quantaegis_core::{Error, Result};

use super::SecretVec;

/// Returns the length of the padded base64 encoding of `len` bytes.
#[inline]
pub(crate) const fn encoded_len(len: usize) -> usize {
    len.div_ceil(3) * 4
}

/// Maps a 6-bit value (`0..=63`) to its base64 character without lookups or branches.
#[inline]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn encode_6bits(src: u8) -> u8 {
    let src = i16::from(src);
    // Start from 'A' and add the correction of each range boundary that `src` lies above.
    let mut diff: i16 = 0x41;
    diff += ((25 - src) >> 8) & 0x06; // src > 25: +6  = 'a' - ('A' + 26)
    diff -= ((51 - src) >> 8) & 0x4B; // src > 51: -75 = '0' - ('a' + 26)
    diff -= ((61 - src) >> 8) & 0x0F; // src > 61: -15 = '+' - ('0' + 10)
    diff += ((62 - src) >> 8) & 0x03; // src > 62: +3  = '/' - ('+' + 1)
    (src + diff) as u8
}

/// Maps a base64 character to its 6-bit value, or `-1` if it is not in the alphabet, without
/// lookups or branches.
#[inline]
fn decode_6bits(src: u8) -> i16 {
    let src = i16::from(src);
    let mut ret: i16 = -1;
    // Each term is `(lo < src && src < hi) ? value + 1 : 0`, computed from sign masks.
    ret += (((0x40 - src) & (src - 0x5b)) >> 8) & (src - 64); // 'A'..='Z' -> 0..=25
    ret += (((0x60 - src) & (src - 0x7b)) >> 8) & (src - 70); // 'a'..='z' -> 26..=51
    ret += (((0x2f - src) & (src - 0x3a)) >> 8) & (src + 5); // '0'..='9' -> 52..=61
    ret += (((0x2a - src) & (src - 0x2c)) >> 8) & 0x3F; // '+' -> 62
    ret += (((0x2e - src) & (src - 0x30)) >> 8) & 0x40; // '/' -> 63
    ret
}

/// Returns `1` if `a == b`, else `0`, without branches.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn ct_eq_byte(a: u8, b: u8) -> u8 {
    // (a ^ b) - 1 wraps to 0xFFFF only when a == b; otherwise it is below 0x100.
    ((u16::from(a ^ b).wrapping_sub(1) >> 8) & 1) as u8
}

/// Returns `-1` if `x != 0`, else `0` (for `0 <= x < 0x4000`), without branches.
#[inline]
const fn nonzero_mask(x: i16) -> i16 {
    (x | x.wrapping_neg()) >> 15
}

/// Base64-encodes `src`, passing each output character to `emit` in order.
///
/// Only the position inside the input (a function of the public length) selects between data
/// characters and `=` padding.
pub(crate) fn encode(src: &[u8], mut emit: impl FnMut(u8)) {
    let (chunks, rem) = src.as_chunks::<3>();
    for chunk in chunks {
        let (b0, b1, b2) = (chunk[0], chunk[1], chunk[2]);
        emit(encode_6bits(b0 >> 2));
        emit(encode_6bits(((b0 << 4) | (b1 >> 4)) & 0x3F));
        emit(encode_6bits(((b1 << 2) | (b2 >> 6)) & 0x3F));
        emit(encode_6bits(b2 & 0x3F));
    }
    match *rem {
        [b0] => {
            emit(encode_6bits(b0 >> 2));
            emit(encode_6bits((b0 << 4) & 0x3F));
            emit(b'=');
            emit(b'=');
        }
        [b0, b1] => {
            emit(encode_6bits(b0 >> 2));
            emit(encode_6bits(((b0 << 4) | (b1 >> 4)) & 0x3F));
            emit(encode_6bits((b1 << 2) & 0x3F));
            emit(b'=');
        }
        _ => {}
    }
}

/// Strictly decodes canonical padded base64 `src` (no whitespace) into a zeroize-on-drop buffer.
///
/// Rejects lengths that are not a multiple of 4, characters outside the alphabet, `=` anywhere but
/// the final one or two positions, and non-zero unused bits in the last data character. The empty
/// string decodes to an empty buffer. A decoded length above `max_len` is rejected before allocation.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn decode(src: &[u8], max_len: usize) -> Result<SecretVec> {
    let blocks = src.len() / 4;
    if blocks * 4 != src.len() {
        return Err(Error::InvalidEncapsulationKey);
    }
    if blocks == 0 {
        return Ok(SecretVec::with_capacity(0));
    }

    // Padding is only recognised in the last two characters. For well-formed input it is fixed
    // by the public data length; the count is derived without branching on the characters.
    let last = ct_eq_byte(src[src.len() - 1], b'=');
    let second_last = ct_eq_byte(src[src.len() - 2], b'=') & last;
    let pad = usize::from(last) + usize::from(second_last);

    let decoded_len = blocks * 3 - pad;
    if decoded_len > max_len {
        return Err(Error::InvalidEncapsulationKey);
    }
    let full_blocks = blocks - usize::from(pad != 0);
    let mut out = SecretVec::with_capacity(decoded_len);
    // Negative as soon as any decoded value is -1 (invalid) or a canonicality check fails.
    let mut err: i16 = 0;

    for chunk in src[..full_blocks * 4].as_chunks::<4>().0 {
        let c0 = decode_6bits(chunk[0]);
        let c1 = decode_6bits(chunk[1]);
        let c2 = decode_6bits(chunk[2]);
        let c3 = decode_6bits(chunk[3]);
        err |= c0 | c1 | c2 | c3;
        out.push(((c0 << 2) | (c1 >> 4)) as u8);
        out.push(((c1 << 4) | (c2 >> 2)) as u8);
        out.push(((c2 << 6) | c3) as u8);
    }

    if pad != 0 {
        let tail = &src[full_blocks * 4..];
        let c0 = decode_6bits(tail[0]);
        let c1 = decode_6bits(tail[1]);
        err |= c0 | c1;
        out.push(((c0 << 2) | (c1 >> 4)) as u8);
        if pad == 1 {
            let c2 = decode_6bits(tail[2]);
            err |= c2;
            out.push(((c1 << 4) | (c2 >> 2)) as u8);
            // "xyz=" carries 16 bits in 18: the low 2 bits of `c2` must be zero.
            err |= nonzero_mask(c2 & 0x03);
        } else {
            // "xy==" carries 8 bits in 12: the low 4 bits of `c1` must be zero.
            err |= nonzero_mask(c1 & 0x0F);
        }
    }

    if err < 0 {
        // `out` is wiped on drop.
        return Err(Error::InvalidEncapsulationKey);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn enc(src: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(encoded_len(src.len()));
        encode(src, |c| out.push(c));
        out
    }

    fn dec(src: &[u8]) -> Option<Vec<u8>> {
        decode(src, usize::MAX).ok().map(|v| v.to_vec())
    }

    #[test]
    fn six_bit_mappings_match_alphabet_for_every_input() {
        for (v, &c) in (0u8..64).zip(ALPHABET.iter()) {
            assert_eq!(encode_6bits(v), c);
        }
        for c in 0u8..=255 {
            let expected = ALPHABET
                .iter()
                .position(|&a| a == c)
                .map_or(-1, |p| i16::try_from(p).unwrap_or(-1));
            assert_eq!(decode_6bits(c), expected, "char {c:#04x}");
        }
        for a in 0u8..=255 {
            for b in [0u8, 1, 0x3D, 0x7F, 0x80, 0xFF] {
                assert_eq!(ct_eq_byte(a, b), u8::from(a == b));
            }
        }
    }

    #[test]
    fn rfc4648_section10_test_vectors() {
        let vectors: [(&[u8], &[u8]); 7] = [
            (b"", b""),
            (b"f", b"Zg=="),
            (b"fo", b"Zm8="),
            (b"foo", b"Zm9v"),
            (b"foob", b"Zm9vYg=="),
            (b"fooba", b"Zm9vYmE="),
            (b"foobar", b"Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(enc(plain), encoded);
            assert_eq!(encoded_len(plain.len()), encoded.len());
            assert_eq!(dec(encoded).as_deref(), Some(plain));
        }
    }

    #[test]
    fn checks_decoded_length_including_padding() {
        assert_eq!(decode(b"Zm8=", 2).ok().as_deref(), Some(&b"fo"[..]));
        assert_eq!(
            decode(b"Zm8=", 1).err(),
            Some(Error::InvalidEncapsulationKey)
        );
        assert_eq!(
            decode(b"Zm9v", 2).err(),
            Some(Error::InvalidEncapsulationKey)
        );
    }

    #[test]
    fn all_byte_values_roundtrip_at_every_length_mod_3() {
        let all: Vec<u8> = (0u8..=255).collect();
        for take in [256usize, 255, 254] {
            let data = &all[..take];
            let encoded = enc(data);
            assert_eq!(encoded.len(), encoded_len(take));
            assert_eq!(dec(&encoded).as_deref(), Some(data));
        }
        // Every byte value in each of the three positions of a group.
        for b in 0u8..=255 {
            for data in [[b, 0, 0], [0, b, 0], [0, 0, b]] {
                assert_eq!(dec(&enc(&data)).as_deref(), Some(&data[..]));
            }
            assert_eq!(dec(&enc(&[b])).as_deref(), Some(&[b][..]));
            assert_eq!(dec(&enc(&[b, b])).as_deref(), Some(&[b, b][..]));
        }
    }

    #[test]
    fn rejects_non_canonical_trailing_bits() {
        // "f" is "Zg=="; 'h' sets an unused low bit of the last data character.
        assert_eq!(dec(b"Zg=="), Some(b"f".to_vec()));
        for bad in [
            &b"Zh=="[..],
            b"Zv==",
            b"Zm9=",
            b"Zm/=",
            b"Zm9vYh==",
            b"Zm9vYmF=",
        ] {
            assert!(dec(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
        // The canonical form of every one-byte and two-byte value is the only accepted one.
        for b in 0u8..=255 {
            let canonical = enc(&[b]);
            for low in 1u8..16 {
                let mut tweaked = canonical.clone();
                let v = decode_6bits(tweaked[1]);
                let v = u8::try_from(v).unwrap_or(0) | low;
                tweaked[1] = encode_6bits(v & 0x3F);
                assert!(dec(&tweaked).is_none());
            }
        }
    }

    #[test]
    fn rejects_malformed_padding_and_lengths() {
        for bad in [
            &b"Z"[..],
            b"Zg",
            b"Zg=",
            b"Zm8",
            b"Zm9vY",
            b"Z===",
            b"====",
            b"=Zg=",
            b"Z=g=",
            b"Zg=a",
            b"Zm=v",
            b"Zg==Zg==",
            b"Zm8=Zm9v",
            b"Zm9v====",
            b"Zm9vYg===",
        ] {
            assert!(dec(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn rejects_invalid_characters() {
        for bad in [
            &b"Zm9-"[..],
            b"Zm9_",
            b"Zm9v Zm9",
            b"Zm9\n",
            b"Zm9\0",
            b"Zm9.",
            b"Zm9:",
            b"Zm9@",
            b"Zm9[",
            b"Zm9`",
            b"Zm9{",
            b"Zm\xC3\xA9",
            b"Zm9\xFF",
        ] {
            assert!(dec(bad).is_none(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
