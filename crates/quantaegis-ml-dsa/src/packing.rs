//! FIPS 204 bit-packing and hint-encoding routines (Algorithms 16–21).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use quantaegis_core::{Error, Result};

use crate::field::{centered, sub_mod};
use crate::params::{GAMMA1_44, GAMMA2_44, N, T0_POLY_LEN};
use crate::poly::Poly;

/// Packs `t1` polynomial (256 coefficients in `[0, 1023]`, 10 bits each) into 320 bytes.
///
/// Implements FIPS 204 Algorithm 16 `SimpleBitPack(t1, 2^{10} - 1)`.
pub(crate) fn pack_t1(poly: &Poly, out: &mut [u8]) {
    assert_eq!(out.len(), 320);
    for (k, chunk) in poly.coeffs.as_chunks::<4>().0.iter().enumerate() {
        let out_chunk = &mut out[5 * k..5 * k + 5];
        let (w0, w1, w2, w3) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        out_chunk[0] = w0 as u8;
        out_chunk[1] = ((w0 >> 8) | (w1 << 2)) as u8;
        out_chunk[2] = ((w1 >> 6) | (w2 << 4)) as u8;
        out_chunk[3] = ((w2 >> 4) | (w3 << 6)) as u8;
        out_chunk[4] = (w3 >> 2) as u8;
    }
}

/// Unpacks 320 bytes into `t1` polynomial (256 coefficients in `[0, 1023]`).
///
/// Implements FIPS 204 Algorithm 18 `SimpleBitUnpack(v, 2^{10} - 1)`.
pub(crate) fn unpack_t1(bytes: &[u8], poly: &mut Poly) {
    assert_eq!(bytes.len(), 320);
    for (k, dst) in poly.coeffs.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let chunk = &bytes[5 * k..5 * k + 5];
        let (b0, b1, b2, b3, b4) = (
            u32::from(chunk[0]),
            u32::from(chunk[1]),
            u32::from(chunk[2]),
            u32::from(chunk[3]),
            u32::from(chunk[4]),
        );
        dst[0] = (b0 | (b1 << 8)) & 0x3FF;
        dst[1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF;
        dst[2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF;
        dst[3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF;
    }
}

/// Packs eight signed `t0` coefficients in `(-4096, 4096]` into 13 bytes.
///
/// Implements FIPS 204 Algorithm 17 `BitPack(t0, 2^{12} - 1, 2^{12})` encoding `4096 - t0[i]`.
#[inline]
pub(crate) fn pack_t0(chunk: &[i32; 8], dst: &mut [u8]) {
    assert_eq!(dst.len(), 13);
    let u = chunk.map(|low| (4096 - low) as u32);
    dst[0] = u[0] as u8;
    dst[1] = ((u[0] >> 8) | (u[1] << 5)) as u8;
    dst[2] = (u[1] >> 3) as u8;
    dst[3] = ((u[1] >> 11) | (u[2] << 2)) as u8;
    dst[4] = ((u[2] >> 6) | (u[3] << 7)) as u8;
    dst[5] = (u[3] >> 1) as u8;
    dst[6] = ((u[3] >> 9) | (u[4] << 4)) as u8;
    dst[7] = (u[4] >> 4) as u8;
    dst[8] = ((u[4] >> 12) | (u[5] << 1)) as u8;
    dst[9] = ((u[5] >> 7) | (u[6] << 6)) as u8;
    dst[10] = (u[6] >> 2) as u8;
    dst[11] = ((u[6] >> 10) | (u[7] << 3)) as u8;
    dst[12] = (u[7] >> 5) as u8;
}

/// Unpacks 416 bytes into `t0` polynomial in canonical `Z_q` representation (`4096 - u`).
///
/// Implements FIPS 204 Algorithm 19 `BitUnpack(v, 2^{12} - 1, 2^{12})`.
pub(crate) fn unpack_t0(bytes: &[u8; T0_POLY_LEN]) -> Poly {
    let mut poly = Poly::zero();
    // Take a fixed-size array and iterate a fixed number of 13-byte groups: splitting a slice of
    // unknown length into 13-byte chunks divides the (public) length by 13, which the wasm32
    // backend emits as `i32.div_u` and would break the "no hardware division" assembly gate.
    for (k, dst) in poly.coeffs.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let c = &bytes[13 * k..13 * k + 13];
        let b: [u32; 13] = core::array::from_fn(|i| u32::from(c[i]));
        let u = [
            (b[0] | (b[1] << 8)) & 0x1FFF,
            ((b[1] >> 5) | (b[2] << 3) | (b[3] << 11)) & 0x1FFF,
            ((b[3] >> 2) | (b[4] << 6)) & 0x1FFF,
            ((b[4] >> 7) | (b[5] << 1) | (b[6] << 9)) & 0x1FFF,
            ((b[6] >> 4) | (b[7] << 4) | (b[8] << 12)) & 0x1FFF,
            ((b[8] >> 1) | (b[9] << 7)) & 0x1FFF,
            ((b[9] >> 6) | (b[10] << 2) | (b[11] << 10)) & 0x1FFF,
            ((b[11] >> 3) | (b[12] << 5)) & 0x1FFF,
        ];
        for i in 0..8 {
            dst[i] = sub_mod(4096, u[i]);
        }
    }
    poly
}

/// Byte length of one secret polynomial `s1[i]` or `s2[i]` for `ETA`.
#[inline]
pub(crate) const fn eta_poly_len<const ETA: u32>() -> usize {
    if ETA == 2 { 96 } else { 128 }
}

/// Packs secret polynomial `s` (`coeffs` canonical in `Z_q`, representing `[-ETA, ETA]`).
///
/// Implements FIPS 204 Algorithm 17 `BitPack(s, eta, eta)` encoding `eta - s[i]`.
pub(crate) fn pack_eta<const ETA: u32>(poly: &Poly, out: &mut [u8]) {
    if ETA == 2 {
        assert_eq!(out.len(), 96);
        for (k, chunk) in poly.coeffs.as_chunks::<8>().0.iter().enumerate() {
            let dst = &mut out[3 * k..3 * k + 3];
            let u: [u8; 8] = core::array::from_fn(|i| sub_mod(2, chunk[i]) as u8);
            dst[0] = u[0] | (u[1] << 3) | (u[2] << 6);
            dst[1] = (u[2] >> 2) | (u[3] << 1) | (u[4] << 4) | (u[5] << 7);
            dst[2] = (u[5] >> 1) | (u[6] << 2) | (u[7] << 5);
        }
    } else {
        assert_eq!(out.len(), 128);
        for (chunk, dst) in poly.coeffs.as_chunks::<2>().0.iter().zip(out.iter_mut()) {
            let u0 = sub_mod(4, chunk[0]) as u8;
            let u1 = sub_mod(4, chunk[1]) as u8;
            *dst = u0 | (u1 << 4);
        }
    }
}

/// Unpacks secret polynomial `s` with strict coefficient range validation (`0 <= u <= 2*ETA`).
///
/// Returns [`Error::InvalidSigningKey`] if any unpacked value exceeds `2 * ETA`.
/// A no-op sink checks the encoding without materializing a secret polynomial.
/// A decoding sink must write to storage that is cleared even on error.
#[inline]
pub(crate) fn unpack_eta<const ETA: u32>(
    bytes: &[u8],
    mut write: impl FnMut(usize, u32),
) -> Result<()> {
    let mut invalid = 0u32;
    if ETA == 2 {
        assert_eq!(bytes.len(), 96);
        for (k, c) in bytes.as_chunks::<3>().0.iter().enumerate() {
            let (b0, b1, b2) = (u32::from(c[0]), u32::from(c[1]), u32::from(c[2]));
            let u = [
                b0 & 7,
                (b0 >> 3) & 7,
                ((b0 >> 6) | (b1 << 2)) & 7,
                (b1 >> 1) & 7,
                (b1 >> 4) & 7,
                ((b1 >> 7) | (b2 << 1)) & 7,
                (b2 >> 2) & 7,
                (b2 >> 5) & 7,
            ];
            for (i, &value) in u.iter().enumerate() {
                let (_, out_of_range) = 4u32.overflowing_sub(value);
                invalid |= u32::from(out_of_range);
                write(8 * k + i, sub_mod(2, value));
            }
        }
    } else {
        assert_eq!(bytes.len(), 128);
        for (k, &b) in bytes.iter().enumerate() {
            let u0 = u32::from(b & 0x0F);
            let u1 = u32::from(b >> 4);
            let (_, bad0) = 8u32.overflowing_sub(u0);
            let (_, bad1) = 8u32.overflowing_sub(u1);
            invalid |= u32::from(bad0) | u32::from(bad1);
            write(2 * k, sub_mod(4, u0));
            write(2 * k + 1, sub_mod(4, u1));
        }
    }
    if invalid != 0 {
        return Err(Error::InvalidSigningKey);
    }
    Ok(())
}

/// Byte length of one `z` / `y` polynomial for `GAMMA1`.
#[inline]
pub(crate) const fn z_poly_len<const GAMMA1: u32>() -> usize {
    if GAMMA1 == GAMMA1_44 { 576 } else { 640 }
}

/// Packs `z` polynomial (`coeffs` canonical in `Z_q`, centered in `[-(GAMMA1-1), GAMMA1]`).
///
/// Implements FIPS 204 Algorithm 17 `BitPack(z, gamma1 - 1, gamma1)` encoding `gamma1 - z[i]`.
pub(crate) fn pack_z<const GAMMA1: u32>(poly: &Poly, out: &mut [u8]) {
    if GAMMA1 == GAMMA1_44 {
        assert_eq!(out.len(), 576);
        for (k, chunk) in poly.coeffs.as_chunks::<4>().0.iter().enumerate() {
            let dst = &mut out[9 * k..9 * k + 9];
            let u: [u32; 4] =
                core::array::from_fn(|i| ((GAMMA1 as i32) - centered(chunk[i])) as u32);
            dst[0] = u[0] as u8;
            dst[1] = (u[0] >> 8) as u8;
            dst[2] = ((u[0] >> 16) | (u[1] << 2)) as u8;
            dst[3] = (u[1] >> 6) as u8;
            dst[4] = ((u[1] >> 14) | (u[2] << 4)) as u8;
            dst[5] = (u[2] >> 4) as u8;
            dst[6] = ((u[2] >> 12) | (u[3] << 6)) as u8;
            dst[7] = (u[3] >> 2) as u8;
            dst[8] = (u[3] >> 10) as u8;
        }
    } else {
        assert_eq!(out.len(), 640);
        for (k, chunk) in poly.coeffs.as_chunks::<2>().0.iter().enumerate() {
            let dst = &mut out[5 * k..5 * k + 5];
            let u0 = ((GAMMA1 as i32) - centered(chunk[0])) as u32;
            let u1 = ((GAMMA1 as i32) - centered(chunk[1])) as u32;
            dst[0] = u0 as u8;
            dst[1] = (u0 >> 8) as u8;
            dst[2] = ((u0 >> 16) | (u1 << 4)) as u8;
            dst[3] = (u1 >> 4) as u8;
            dst[4] = (u1 >> 12) as u8;
        }
    }
}

/// Unpacks `z` (or `y` in `ExpandMask`) polynomial into canonical `Z_q` representation
/// (`gamma1 - u mod q`).
///
/// Implements FIPS 204 Algorithm 19 `BitUnpack(v, gamma1 - 1, gamma1)`.
pub(crate) fn unpack_z<const GAMMA1: u32>(bytes: &[u8]) -> Poly {
    let mut poly = Poly::zero();
    unpack_z_into::<GAMMA1>(bytes, &mut poly.coeffs);
    poly
}

/// FIPS 204 Algorithm 19. Decode a whole number of four-coefficient groups.
#[inline]
pub(crate) fn unpack_z_into<const GAMMA1: u32>(bytes: &[u8], dst: &mut [u32]) {
    assert_eq!(dst.len() % 4, 0);
    if GAMMA1 == GAMMA1_44 {
        assert_eq!(bytes.len(), dst.len() / 4 * 9);
        for (k, dst) in dst.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let c = &bytes[9 * k..9 * k + 9];
            let b: [u32; 9] = core::array::from_fn(|i| u32::from(c[i]));
            let u0 = (b[0] | (b[1] << 8) | (b[2] << 16)) & 0x3_FFFF;
            let u1 = ((b[2] >> 2) | (b[3] << 6) | (b[4] << 14)) & 0x3_FFFF;
            let u2 = ((b[4] >> 4) | (b[5] << 4) | (b[6] << 12)) & 0x3_FFFF;
            let u3 = ((b[6] >> 6) | (b[7] << 2) | (b[8] << 10)) & 0x3_FFFF;
            dst[0] = sub_mod(GAMMA1, u0);
            dst[1] = sub_mod(GAMMA1, u1);
            dst[2] = sub_mod(GAMMA1, u2);
            dst[3] = sub_mod(GAMMA1, u3);
        }
    } else {
        assert_eq!(bytes.len(), dst.len() / 2 * 5);
        for (k, dst) in dst.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let c = &bytes[5 * k..5 * k + 5];
            let b: [u32; 5] = core::array::from_fn(|i| u32::from(c[i]));
            let u0 = (b[0] | (b[1] << 8) | (b[2] << 16)) & 0xF_FFFF;
            let u1 = ((b[2] >> 4) | (b[3] << 4) | (b[4] << 12)) & 0xF_FFFF;
            dst[0] = sub_mod(GAMMA1, u0);
            dst[1] = sub_mod(GAMMA1, u1);
        }
    }
}

/// Byte length of one `w1` polynomial for `GAMMA2`.
#[inline]
pub(crate) const fn w1_poly_len<const GAMMA2: u32>() -> usize {
    if GAMMA2 == GAMMA2_44 { 192 } else { 128 }
}

/// Packs one `w1` polynomial (FIPS 204 Algorithm 28 `w1Encode` per-poly step).
/// The signer maps coefficients to high bits here. Verification already applied the hints.
///
/// - ML-DSA-44 (`GAMMA2 = 95232`): 6 bits/coeff -> 192 bytes.
/// - ML-DSA-65 / 87 (`GAMMA2 = 261888`): 4 bits/coeff -> 128 bytes.
pub(crate) fn pack_w1<const GAMMA2: u32>(w1: &[u32; N], out: &mut [u8], map: impl Fn(u32) -> u32) {
    if GAMMA2 == GAMMA2_44 {
        assert_eq!(out.len(), 192);
        for (k, c) in w1.as_chunks::<4>().0.iter().enumerate() {
            let dst = &mut out[3 * k..3 * k + 3];
            let c = c.map(&map);
            dst[0] = (c[0] | (c[1] << 6)) as u8;
            dst[1] = ((c[1] >> 2) | (c[2] << 4)) as u8;
            dst[2] = ((c[2] >> 4) | (c[3] << 2)) as u8;
        }
    } else {
        assert_eq!(out.len(), 128);
        for (c, dst) in w1.as_chunks::<2>().0.iter().zip(out.iter_mut()) {
            *dst = (map(c[0]) | (map(c[1]) << 4)) as u8;
        }
    }
}

/// FIPS 204 Algorithm 20: `HintBitPack(h)`.
///
/// Encodes binary hints stored in the consumed `w` rows (with total Hamming weight `<= OMEGA`)
/// into `out` of length `OMEGA + K`.
pub(crate) fn hint_bit_pack<const K: usize, const OMEGA: usize>(h: &[Poly; K], out: &mut [u8]) {
    debug_assert_eq!(out.len(), OMEGA + K);
    out.fill(0);
    let mut index = 0usize;
    for (i, h_row) in h.iter().enumerate() {
        for (j, &bit) in h_row.coeffs.iter().enumerate() {
            if bit != 0 {
                out[index] = j as u8;
                index += 1;
            }
        }
        out[OMEGA + i] = index as u8;
    }
}

/// FIPS 204 Algorithm 21: `HintBitUnpack(y)` with strict canonical encoding checks.
/// Returns borrowed, sorted index lists so the verifier can expand one row at a time.
///
/// Rejects (returns `None`) if:
/// - cumulative counters are non-monotonic or exceed `OMEGA`,
/// - coefficient indices within a polynomial are not strictly increasing,
/// - any unused trailing byte in `y[index..OMEGA]` is non-zero.
pub(crate) fn hint_bit_unpack<const K: usize, const OMEGA: usize>(y: &[u8]) -> Option<[&[u8]; K]> {
    if y.len() != OMEGA + K {
        return None;
    }
    let mut rows = [&[][..]; K];
    let mut index = 0usize;
    for (i, row) in rows.iter_mut().enumerate() {
        let limit = usize::from(y[OMEGA + i]);
        if limit < index || limit > OMEGA {
            return None;
        }
        *row = &y[index..limit];
        if row.windows(2).any(|pair| pair[0] >= pair[1]) {
            return None;
        }
        index = limit;
    }
    for &trailing in &y[index..OMEGA] {
        if trailing != 0 {
            return None;
        }
    }
    Some(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::from_signed_small;
    use crate::params::{GAMMA1_65_87, GAMMA2_65_87};

    /// Generic bit-by-bit FIPS 204 `SimpleBitPack` reference for testing specialized codecs.
    fn simple_bit_pack_ref(vals: &[u32; N], bits: usize, out: &mut [u8]) {
        out.fill(0);
        let mut bit_pos = 0usize;
        for &v in vals {
            for b in 0..bits {
                if ((v >> b) & 1) != 0 {
                    out[bit_pos / 8] |= 1u8 << (bit_pos % 8);
                }
                bit_pos += 1;
            }
        }
    }

    #[test]
    #[allow(clippy::similar_names, clippy::needless_range_loop)]
    fn t1_t0_z_w1_match_bit_reference_and_roundtrip() {
        // t1 (10-bit)
        let mut t1 = Poly::zero();
        for i in 0..N {
            t1.coeffs[i] = ((i as u32) * 37 + 5) & 0x3FF;
        }
        let mut buf_t1 = [0u8; 320];
        let mut ref_t1 = [0u8; 320];
        pack_t1(&t1, &mut buf_t1);
        simple_bit_pack_ref(&t1.coeffs, 10, &mut ref_t1);
        assert_eq!(buf_t1, ref_t1);
        let mut decoded = Poly::zero();
        unpack_t1(&buf_t1, &mut decoded);
        assert_eq!(decoded, t1);

        // t0 (13-bit signed in (-4096, 4096])
        let mut t0_signed = [0i32; N];
        let mut t0_raw_u = [0u32; N];
        let mut t0_poly = Poly::zero();
        for i in 0..N {
            let v = (((i as i32) * 313) % 8192) - 4095;
            t0_signed[i] = v;
            t0_raw_u[i] = (4096 - v) as u32;
            t0_poly.coeffs[i] = from_signed_small(v);
        }
        let mut buf_t0 = [0u8; 416];
        let mut ref_t0 = [0u8; 416];
        for (group, dst) in t0_signed
            .as_chunks::<8>()
            .0
            .iter()
            .zip(buf_t0.as_chunks_mut::<13>().0)
        {
            pack_t0(group, dst);
        }
        simple_bit_pack_ref(&t0_raw_u, 13, &mut ref_t0);
        assert_eq!(buf_t0, ref_t0);
        assert_eq!(unpack_t0(&buf_t0), t0_poly);

        // z (18-bit & 20-bit)
        let mut z18 = Poly::zero();
        let mut z18_u = [0u32; N];
        for i in 0..N {
            let v = (((i as i32) * 1021) % (2 * (GAMMA1_44 as i32) - 1)) - ((GAMMA1_44 as i32) - 1);
            z18.coeffs[i] = from_signed_small(v);
            z18_u[i] = ((GAMMA1_44 as i32) - v) as u32;
        }
        let mut buf_z18 = [0u8; 576];
        let mut ref_z18 = [0u8; 576];
        pack_z::<GAMMA1_44>(&z18, &mut buf_z18);
        simple_bit_pack_ref(&z18_u, 18, &mut ref_z18);
        assert_eq!(buf_z18, ref_z18);
        assert_eq!(unpack_z::<GAMMA1_44>(&buf_z18), z18);

        let mut z20 = Poly::zero();
        let mut z20_u = [0u32; N];
        for i in 0..N {
            let v = (((i as i32) * 4093) % (2 * (GAMMA1_65_87 as i32) - 1))
                - ((GAMMA1_65_87 as i32) - 1);
            z20.coeffs[i] = from_signed_small(v);
            z20_u[i] = ((GAMMA1_65_87 as i32) - v) as u32;
        }
        let mut buf_z20 = [0u8; 640];
        let mut ref_z20 = [0u8; 640];
        pack_z::<GAMMA1_65_87>(&z20, &mut buf_z20);
        simple_bit_pack_ref(&z20_u, 20, &mut ref_z20);
        assert_eq!(buf_z20, ref_z20);
        assert_eq!(unpack_z::<GAMMA1_65_87>(&buf_z20), z20);

        // w1 (6-bit & 4-bit)
        let mut w1_44 = [0u32; N];
        let mut w1_65 = [0u32; N];
        for i in 0..N {
            w1_44[i] = (i as u32) % 44;
            w1_65[i] = (i as u32) % 16;
        }
        let mut buf_w44 = [0u8; 192];
        let mut ref_w44 = [0u8; 192];
        pack_w1::<GAMMA2_44>(&w1_44, &mut buf_w44, core::convert::identity);
        simple_bit_pack_ref(&w1_44, 6, &mut ref_w44);
        assert_eq!(buf_w44, ref_w44);

        let mut buf_w65 = [0u8; 128];
        let mut ref_w65 = [0u8; 128];
        pack_w1::<GAMMA2_65_87>(&w1_65, &mut buf_w65, core::convert::identity);
        simple_bit_pack_ref(&w1_65, 4, &mut ref_w65);
        assert_eq!(buf_w65, ref_w65);
    }

    #[test]
    #[allow(clippy::similar_names, clippy::needless_range_loop)]
    fn eta_matches_bit_reference_and_roundtrip() {
        // eta = 2 (3-bit)
        let mut s_eta2 = Poly::zero();
        let mut s_eta2_u = [0u32; N];
        for i in 0..N {
            let v = ((i as i32) % 5) - 2;
            s_eta2.coeffs[i] = from_signed_small(v);
            s_eta2_u[i] = (2 - v) as u32;
        }
        let mut buf_e2 = [0u8; 96];
        let mut ref_e2 = [0u8; 96];
        pack_eta::<2>(&s_eta2, &mut buf_e2);
        simple_bit_pack_ref(&s_eta2_u, 3, &mut ref_e2);
        assert_eq!(buf_e2, ref_e2);
        let mut decoded = Poly::zero();
        assert_eq!(
            unpack_eta::<2>(&buf_e2, |i, v| decoded.coeffs[i] = v),
            Ok(())
        );
        assert_eq!(decoded, s_eta2);
        // Reject out-of-range u = 5 in eta = 2
        buf_e2[0] = 5;
        assert_eq!(
            unpack_eta::<2>(&buf_e2, |_, _| {}),
            Err(Error::InvalidSigningKey)
        );

        // eta = 4 (4-bit)
        let mut s_eta4 = Poly::zero();
        let mut s_eta4_u = [0u32; N];
        for i in 0..N {
            let v = ((i as i32) % 9) - 4;
            s_eta4.coeffs[i] = from_signed_small(v);
            s_eta4_u[i] = (4 - v) as u32;
        }
        let mut buf_e4 = [0u8; 128];
        let mut ref_e4 = [0u8; 128];
        pack_eta::<4>(&s_eta4, &mut buf_e4);
        simple_bit_pack_ref(&s_eta4_u, 4, &mut ref_e4);
        assert_eq!(buf_e4, ref_e4);
        let mut decoded = Poly::zero();
        assert_eq!(
            unpack_eta::<4>(&buf_e4, |i, v| decoded.coeffs[i] = v),
            Ok(())
        );
        assert_eq!(decoded, s_eta4);
        buf_e4[0] = 9;
        assert_eq!(
            unpack_eta::<4>(&buf_e4, |_, _| {}),
            Err(Error::InvalidSigningKey)
        );
    }

    #[test]
    fn hint_bit_pack_and_canonical_rejection() {
        let mut h = [[0u8; N]; 4];
        h[0][3] = 1;
        h[0][100] = 1;
        h[2][0] = 1;
        h[2][255] = 1;

        let mut packed = [0u8; 84];
        let rows = h.map(|row| Poly {
            coeffs: row.map(u32::from),
        });
        hint_bit_pack::<4, 80>(&rows, &mut packed);
        assert_eq!(
            hint_bit_unpack::<4, 80>(&packed),
            Some([&[3, 100][..], &[], &[0, 255], &[]])
        );
        assert_eq!(hint_bit_unpack::<4, 80>(&packed[..83]), None);
        let mut backwards = packed;
        backwards[81] = 1;
        assert_eq!(hint_bit_unpack::<4, 80>(&backwards), None);

        // Non-zero trailing unused byte must be rejected.
        let mut bad_trailing = packed;
        bad_trailing[10] = 1;
        assert_eq!(hint_bit_unpack::<4, 80>(&bad_trailing), None);

        // Unsorted indices inside a polynomial must be rejected.
        let mut bad_order = packed;
        bad_order.swap(0, 1);
        assert_eq!(hint_bit_unpack::<4, 80>(&bad_order), None);

        // Duplicate index must be rejected.
        let mut bad_dup = packed;
        bad_dup[1] = bad_dup[0];
        assert_eq!(hint_bit_unpack::<4, 80>(&bad_dup), None);

        // Counter > OMEGA must be rejected.
        let mut bad_limit = packed;
        bad_limit[83] = 81;
        assert_eq!(hint_bit_unpack::<4, 80>(&bad_limit), None);
    }
}
