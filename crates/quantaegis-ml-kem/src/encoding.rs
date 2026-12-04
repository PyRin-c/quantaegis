//! Constant-time compression, decompression, and byte serialization
//! as specified in NIST FIPS 203, Section 4.2 (Algorithms 3–6).

use quantaegis_core::ct::Choice;

use crate::field::cond_sub_q;
use crate::params::{N, Q, Q_U32};
use crate::poly::Poly;

/// Reciprocal multiplier `ceil(2^36 / 3329) = 20_642_679` for division-free `Compress_d`.
///
/// For all `x in 0..3329` and `d in 1..=11`, `num = (x << d) + 1664 < 2^23`, so
/// `(num * COMPRESS_MUL) >> 36` equals exact integer division `num / 3329` with zero error
/// and zero CPU division instructions (immune to `KyberSlash`).
const COMPRESS_MUL: u64 = 20_642_679;

/// Constant-time, division-free `Compress_d(x)` (FIPS 203, Section 4.2.1).
///
/// Maps `x in [0, 3329)` to `round((2^d / q) * x) mod 2^d` for `d in {1, 4, 5, 10, 11}`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(crate) const fn compress_d(x: u16, d: u32) -> u16 {
    let num = ((x as u64) << d) + 1664;
    let quotient = (num * COMPRESS_MUL) >> 36;
    (quotient as u16) & ((1u16 << d) - 1)
}

/// Constant-time `Decompress_d(y)` (FIPS 203, Section 4.2.1).
///
/// Maps `y in [0, 2^d)` to `round((q / 2^d) * y)` in `[0, q)` for `d in {1, 4, 5, 10, 11}`.
#[inline]
#[allow(clippy::cast_possible_truncation)]
pub(crate) const fn decompress_d(y: u16, d: u32) -> u16 {
    (((y as u32) * Q_U32 + (1u32 << (d - 1))) >> d) as u16
}

/// `ByteEncode_12(F)` (FIPS 203, Algorithm 5, `d = 12`): encodes 256 coefficients into 384 bytes.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn byte_encode_12(poly: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 384);
    let out = &mut out[..384];
    for i in 0..128 {
        let c0 = poly.coeffs[2 * i];
        let c1 = poly.coeffs[2 * i + 1];
        out[3 * i] = (c0 & 0xFF) as u8;
        out[3 * i + 1] = ((c0 >> 8) as u8) | (((c1 & 0x0F) as u8) << 4);
        out[3 * i + 2] = (c1 >> 4) as u8;
    }
}

/// Constant-time modulus check for a 384-byte `ByteEncode_12` polynomial (`c < q = 3329`).
///
/// Required by **FIPS 203, Section 7.2 (Encapsulation Key Check)** and Section 7.3.
/// Accumulates all 256 coefficient range checks without branching per coefficient or constructing
/// a temporary [`Poly`] on the stack.
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn check_encoded_12_ct(bytes: &[u8]) -> Choice {
    debug_assert_eq!(bytes.len(), 384);
    let bytes = &bytes[..384];
    let mut invalid: u16 = 0;
    for i in 0..128 {
        let b0 = u16::from(bytes[3 * i]);
        let b1 = u16::from(bytes[3 * i + 1]);
        let b2 = u16::from(bytes[3 * i + 2]);

        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);

        // For 12-bit `c` in `0..=4095`, `(Q - 1).wrapping_sub(c)` has bit 15 set iff `c >= Q`.
        invalid |= (Q - 1).wrapping_sub(c0) | (Q - 1).wrapping_sub(c1);
    }

    !Choice::from_u8_nonzero((invalid >> 15) as u8)
}

/// `ByteDecode_12(B)` reducing each 12-bit integer modulo `q = 3329` (FIPS 203, Algorithm 6, `d = 12`).
pub(crate) fn byte_decode_12_mod(bytes: &[u8]) -> Poly {
    debug_assert_eq!(bytes.len(), 384);
    let bytes = &bytes[..384];
    let mut poly = Poly::zero();
    for i in 0..128 {
        let b0 = u16::from(bytes[3 * i]);
        let b1 = u16::from(bytes[3 * i + 1]);
        let b2 = u16::from(bytes[3 * i + 2]);

        let c0 = b0 | ((b1 & 0x0F) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);

        // Any 12-bit integer is in [0, 4096) < 2 * 3329, so one conditional subtraction suffices.
        poly.coeffs[2 * i] = cond_sub_q(c0);
        poly.coeffs[2 * i + 1] = cond_sub_q(c1);
    }
    poly
}

/// `ByteEncode_1(Compress_1(F))`: compresses a polynomial to 1-bit coefficients (32 bytes).
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn encode_compressed_1(poly: &Poly) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (byte_idx, slot) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for bit in 0..8 {
            let c = compress_d(poly.coeffs[8 * byte_idx + bit], 1) as u8;
            acc |= c << bit;
        }
        *slot = acc;
    }
    out
}

/// `Decompress_1(ByteDecode_1(B))`: decodes 32-byte message `m` into polynomial coefficients `{0, 1665}`.
pub(crate) fn decode_decompressed_1(bytes: &[u8; 32]) -> Poly {
    let mut poly = Poly::zero();
    for (byte_idx, &b) in bytes.iter().enumerate() {
        for bit in 0..8 {
            let bit_val = u16::from((b >> bit) & 1);
            poly.coeffs[8 * byte_idx + bit] = decompress_d(bit_val, 1);
        }
    }
    poly
}

/// `ByteEncode_d(Compress_d(F))` for `d in {4, 5, 10, 11}` (output length = `32 * d` bytes).
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn encode_compressed<const D: usize>(poly: &Poly, out: &mut [u8]) {
    debug_assert_eq!(out.len(), 32 * D);
    match D {
        4 => {
            for (i, slot) in out.iter_mut().enumerate().take(128) {
                let c0 = compress_d(poly.coeffs[2 * i], 4) as u8;
                let c1 = compress_d(poly.coeffs[2 * i + 1], 4) as u8;
                *slot = c0 | (c1 << 4);
            }
        }
        5 => {
            for i in 0..32 {
                let mut t = [0u8; 8];
                for (j, slot) in t.iter_mut().enumerate() {
                    *slot = compress_d(poly.coeffs[8 * i + j], 5) as u8;
                }
                let o = 5 * i;
                out[o] = t[0] | (t[1] << 5);
                out[o + 1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
                out[o + 2] = (t[3] >> 1) | (t[4] << 4);
                out[o + 3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
                out[o + 4] = (t[6] >> 2) | (t[7] << 3);
            }
        }
        10 => {
            for i in 0..64 {
                let mut t = [0u16; 4];
                for (j, slot) in t.iter_mut().enumerate() {
                    *slot = compress_d(poly.coeffs[4 * i + j], 10);
                }
                let o = 5 * i;
                out[o] = (t[0] & 0xFF) as u8;
                out[o + 1] = ((t[0] >> 8) | ((t[1] & 0x3F) << 2)) as u8;
                out[o + 2] = ((t[1] >> 6) | ((t[2] & 0x0F) << 4)) as u8;
                out[o + 3] = ((t[2] >> 4) | ((t[3] & 0x03) << 6)) as u8;
                out[o + 4] = (t[3] >> 2) as u8;
            }
        }
        11 => {
            for i in 0..32 {
                let mut t = [0u16; 8];
                for (j, slot) in t.iter_mut().enumerate() {
                    *slot = compress_d(poly.coeffs[8 * i + j], 11);
                }
                let o = 11 * i;
                out[o] = (t[0] & 0xFF) as u8;
                out[o + 1] = ((t[0] >> 8) | ((t[1] & 0x1F) << 3)) as u8;
                out[o + 2] = ((t[1] >> 5) | ((t[2] & 0x03) << 6)) as u8;
                out[o + 3] = ((t[2] >> 2) & 0xFF) as u8;
                out[o + 4] = ((t[2] >> 10) | ((t[3] & 0x7F) << 1)) as u8;
                out[o + 5] = ((t[3] >> 7) | ((t[4] & 0x0F) << 4)) as u8;
                out[o + 6] = ((t[4] >> 4) | ((t[5] & 0x01) << 7)) as u8;
                out[o + 7] = ((t[5] >> 1) & 0xFF) as u8;
                out[o + 8] = ((t[5] >> 9) | ((t[6] & 0x3F) << 2)) as u8;
                out[o + 9] = ((t[6] >> 6) | ((t[7] & 0x07) << 5)) as u8;
                out[o + 10] = (t[7] >> 3) as u8;
            }
        }
        _ => debug_assert!(false, "unsupported compression bit width D"),
    }
}

/// `Decompress_d(ByteDecode_d(B))` for `d in {4, 5, 10, 11}` (input length = `32 * d` bytes).
pub(crate) fn decode_decompressed<const D: usize>(bytes: &[u8]) -> Poly {
    debug_assert_eq!(bytes.len(), 32 * D);
    let mut poly = Poly::zero();

    match D {
        4 => {
            for (i, &b) in bytes.iter().enumerate().take(128) {
                poly.coeffs[2 * i] = decompress_d(u16::from(b & 0x0F), 4);
                poly.coeffs[2 * i + 1] = decompress_d(u16::from(b >> 4), 4);
            }
        }
        5 => {
            for i in 0..32 {
                let b = &bytes[5 * i..5 * i + 5];
                let t = [
                    u16::from(b[0] & 0x1F),
                    u16::from((b[0] >> 5) | ((b[1] & 0x03) << 3)),
                    u16::from((b[1] >> 2) & 0x1F),
                    u16::from((b[1] >> 7) | ((b[2] & 0x0F) << 1)),
                    u16::from((b[2] >> 4) | ((b[3] & 0x01) << 4)),
                    u16::from((b[3] >> 1) & 0x1F),
                    u16::from((b[3] >> 6) | ((b[4] & 0x07) << 2)),
                    u16::from(b[4] >> 3),
                ];
                for (j, &tj) in t.iter().enumerate() {
                    poly.coeffs[8 * i + j] = decompress_d(tj, 5);
                }
            }
        }
        10 => {
            for i in 0..64 {
                let b = &bytes[5 * i..5 * i + 5];
                let t = [
                    u16::from(b[0]) | ((u16::from(b[1]) & 0x03) << 8),
                    (u16::from(b[1]) >> 2) | ((u16::from(b[2]) & 0x0F) << 6),
                    (u16::from(b[2]) >> 4) | ((u16::from(b[3]) & 0x3F) << 4),
                    (u16::from(b[3]) >> 6) | (u16::from(b[4]) << 2),
                ];
                for (j, &tj) in t.iter().enumerate() {
                    poly.coeffs[4 * i + j] = decompress_d(tj, 10);
                }
            }
        }
        11 => {
            for i in 0..32 {
                let b = &bytes[11 * i..11 * i + 11];
                let t = [
                    u16::from(b[0]) | ((u16::from(b[1]) & 0x07) << 8),
                    (u16::from(b[1]) >> 3) | ((u16::from(b[2]) & 0x3F) << 5),
                    (u16::from(b[2]) >> 6)
                        | (u16::from(b[3]) << 2)
                        | ((u16::from(b[4]) & 0x01) << 10),
                    (u16::from(b[4]) >> 1) | ((u16::from(b[5]) & 0x0F) << 7),
                    (u16::from(b[5]) >> 4) | ((u16::from(b[6]) & 0x7F) << 4),
                    (u16::from(b[6]) >> 7)
                        | (u16::from(b[7]) << 1)
                        | ((u16::from(b[8]) & 0x03) << 9),
                    (u16::from(b[8]) >> 2) | ((u16::from(b[9]) & 0x1F) << 6),
                    (u16::from(b[9]) >> 5) | (u16::from(b[10]) << 3),
                ];
                for (j, &tj) in t.iter().enumerate() {
                    poly.coeffs[8 * i + j] = decompress_d(tj, 11);
                }
            }
        }
        _ => debug_assert!(false, "unsupported decompression bit width D"),
    }

    let _ = N;
    poly
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    /// Literal bit-by-bit FIPS 203 Algorithm 5 (`ByteEncode_d`) reference for testing.
    fn ref_byte_encode(coeffs: &[u16; N], d: usize, out: &mut [u8]) {
        out.fill(0);
        for (i, &c) in coeffs.iter().enumerate() {
            for j in 0..d {
                let bit = ((c >> j) & 1) as u8;
                let bit_pos = i * d + j;
                out[bit_pos / 8] |= bit << (bit_pos % 8);
            }
        }
    }

    #[test]
    fn compress_d_matches_exact_division_exhaustively() {
        for d in [1u32, 4, 5, 10, 11] {
            let mask = (1u32 << d) - 1;
            for x in 0..Q {
                let expected = (((u32::from(x) << d) + 1664) / Q_U32) & mask;
                assert_eq!(
                    u32::from(compress_d(x, d)),
                    expected,
                    "compress mismatch at d={d}, x={x}"
                );
            }
        }
    }

    #[test]
    fn decompress_1_exact_values() {
        assert_eq!(decompress_d(0, 1), 0);
        assert_eq!(decompress_d(1, 1), 1665);
    }

    #[test]
    fn byte_encode_decode_12_and_modulus_check() {
        let mut poly = Poly::zero();
        for (i, coeff) in poly.coeffs.iter_mut().enumerate() {
            *coeff = ((i * 13 + 7) % (Q as usize)) as u16;
        }
        let mut buf = [0u8; 384];
        byte_encode_12(&poly, &mut buf);

        let mut ref_buf = [0u8; 384];
        ref_byte_encode(&poly.coeffs, 12, &mut ref_buf);
        assert_eq!(buf, ref_buf);

        assert!(check_encoded_12_ct(&buf).into_bool());
        assert_eq!(byte_decode_12_mod(&buf), poly);

        // Exhaustively verify every 12-bit value 0..4096 in both even (c0) and odd (c1) lanes.
        for c in 0u16..4096 {
            let expected = c < Q;
            let mut even = [0u8; 384];
            even[0] = (c & 0xFF) as u8;
            even[1] = (c >> 8) as u8;
            assert_eq!(
                check_encoded_12_ct(&even).into_bool(),
                expected,
                "even lane mismatch at c={c}"
            );

            let mut odd = [0u8; 384];
            odd[1] = ((c & 0x0F) as u8) << 4;
            odd[2] = (c >> 4) as u8;
            assert_eq!(
                check_encoded_12_ct(&odd).into_bool(),
                expected,
                "odd lane mismatch at c={c}"
            );
        }
    }

    #[test]
    fn specialized_compressed_codecs_match_bit_reference() {
        let mut poly = Poly::zero();
        for (i, coeff) in poly.coeffs.iter_mut().enumerate() {
            *coeff = ((i * 59 + 123) % (Q as usize)) as u16;
        }

        macro_rules! verify_d {
            ($d:expr, $bytes:expr) => {{
                let mut expected_coeffs = [0u16; N];
                for i in 0..N {
                    expected_coeffs[i] = compress_d(poly.coeffs[i], $d);
                }
                let mut ref_out = [0u8; $bytes];
                ref_byte_encode(&expected_coeffs, $d, &mut ref_out);

                let mut fast_out = [0u8; $bytes];
                encode_compressed::<$d>(&poly, &mut fast_out);
                assert_eq!(fast_out, ref_out);

                let decomp = decode_decompressed::<$d>(&fast_out);
                for i in 0..N {
                    assert_eq!(decomp.coeffs[i], decompress_d(expected_coeffs[i], $d));
                }
            }};
        }

        verify_d!(4, 128);
        verify_d!(5, 160);
        verify_d!(10, 320);
        verify_d!(11, 352);
    }
}
