//! Internal IND-CPA public-key encryption scheme `K-PKE`
//! as specified in NIST FIPS 203, Section 5 (Algorithms 13–15).
//!
//! `K-PKE` MUST NOT be used directly as a standalone encryption scheme; it is strictly the
//! underlying component wrapped by ML-KEM's Fujisaki-Okamoto transform (`mlkem.rs`).

use quantaegis_core::{SecretBytes, Zeroize};
use quantaegis_sha3::Sha3_512;

use crate::encoding::{
    byte_decode_12_mod, byte_encode_12, decode_decompressed, decode_decompressed_1,
    encode_compressed, encode_compressed_1_into,
};
use crate::ntt::{intt, multiply_ntts_acc, ntt, polyvec_ntt};
use crate::params::{POLY_BYTES, SEED_LEN};
use crate::poly::{Poly, PolyVec};
use crate::sampling::{sample_ntt, sample_poly_cbd};

/// `K-PKE.KeyGen(d)` (FIPS 203, Algorithm 13).
///
/// Writes `ek_pke` (`384 * K + 32` bytes) and `dk_pke` (`384 * K` bytes).
#[allow(clippy::cast_possible_truncation)]
pub(crate) fn kpke_keygen<const K: usize, const ETA1: usize>(
    d: &[u8; SEED_LEN],
    ek_out: &mut [u8],
    dk_out: &mut [u8],
) {
    debug_assert_eq!(ek_out.len(), POLY_BYTES * K + SEED_LEN);
    debug_assert_eq!(dk_out.len(), POLY_BYTES * K);

    // Algorithm 13, line 1: (rho, sigma) <- G(d || k) (FIPS 203 Final domain separation!)
    let k_byte = [K as u8];
    let mut g_out = SecretBytes::new([0u8; 64]);
    Sha3_512::digest_chunks_into(&[d, &k_byte], g_out.expose_secret_mut());

    let (seeds, _) = g_out.expose_secret().as_chunks::<SEED_LEN>();
    let (rho, sigma) = (&seeds[0], &seeds[1]);

    // Each row of the matrix needs all of s_hat, but only its own error polynomial.
    let mut s = PolyVec::<K>::zero();
    for (j, poly) in s.polys.iter_mut().enumerate() {
        *poly = sample_poly_cbd::<ETA1>(sigma, j as u8);
    }
    polyvec_ntt(&mut s);

    // Algorithm 13, lines 8-18: retain the specified counters 0..K and K..2*K.
    for i in 0..K {
        let mut acc = Poly::zero();
        for (j, s_j) in s.polys.iter().enumerate() {
            let a_ij = sample_ntt(rho, j as u8, i as u8);
            multiply_ntts_acc(&mut acc, &a_ij, s_j);
        }
        let mut error = sample_poly_cbd::<ETA1>(sigma, (K + i) as u8);
        ntt(&mut error);
        acc.add_assign(&error);
        error.zeroize();
        let off = i * POLY_BYTES;
        byte_encode_12(&acc, &mut ek_out[off..off + POLY_BYTES]);
    }

    // Algorithm 13, lines 19-20: finish the public key and encode the secret vector.
    for (i, s_i) in s.polys.iter().enumerate() {
        let off = i * POLY_BYTES;
        byte_encode_12(s_i, &mut dk_out[off..off + POLY_BYTES]);
    }
    ek_out[POLY_BYTES * K..].copy_from_slice(rho);

    // Zeroize secret intermediates
    s.zeroize();
    g_out.zeroize();
}

/// `K-PKE.Encrypt(ek_PKE, m, r)` (FIPS 203, Algorithm 14).
///
/// Writes ciphertext `c = c_1 || c_2` (`32 * (DU * K + DV)` bytes).
#[allow(clippy::cast_possible_truncation, clippy::many_single_char_names)]
pub(crate) fn kpke_encrypt<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    ek_pke: &[u8],
    m: &[u8; SEED_LEN],
    r: &[u8; SEED_LEN],
    ct_out: &mut [u8],
) {
    let c1_poly_bytes = 32 * DU;
    let c1_total_bytes = c1_poly_bytes * K;
    let c2_bytes = 32 * DV;
    debug_assert_eq!(ek_pke.len(), POLY_BYTES * K + SEED_LEN);
    debug_assert_eq!(ct_out.len(), c1_total_bytes + c2_bytes);

    // Only y_hat spans all rows. Defer decoding the public t_hat until its dot product.
    let rho = &ek_pke[POLY_BYTES * K..].as_chunks::<SEED_LEN>().0[0];
    let mut y = PolyVec::<K>::zero();
    for (j, poly) in y.polys.iter_mut().enumerate() {
        *poly = sample_poly_cbd::<ETA1>(r, j as u8);
    }
    polyvec_ntt(&mut y);

    // Algorithm 14, lines 9-19 and 22: compute, encode and clear one row at a time.
    // The transpose uses (i, j); e1 follows y in the counter sequence.
    for i in 0..K {
        let mut u = Poly::zero();
        for (j, y_j) in y.polys.iter().enumerate() {
            let a_t_ij = sample_ntt(rho, i as u8, j as u8);
            multiply_ntts_acc(&mut u, &a_t_ij, y_j);
        }
        intt(&mut u);
        let mut e1 = sample_poly_cbd::<ETA2>(r, (K + i) as u8);
        u.add_assign(&e1);
        e1.zeroize();
        let off = i * c1_poly_bytes;
        encode_compressed::<DU>(&u, &mut ct_out[off..off + c1_poly_bytes]);
        u.zeroize();
    }

    // Algorithm 14, lines 20-23: stream the public key rows into v.
    let mut v = Poly::zero();
    for (j, y_j) in y.polys.iter().enumerate() {
        let off = j * POLY_BYTES;
        let t_j = byte_decode_12_mod(&ek_pke[off..off + POLY_BYTES]);
        multiply_ntts_acc(&mut v, &t_j, y_j);
    }
    y.zeroize();
    intt(&mut v);
    let mut e2 = sample_poly_cbd::<ETA2>(r, (2 * K) as u8);
    v.add_assign(&e2);
    e2.zeroize();
    let mut mu = decode_decompressed_1(m);
    v.add_assign(&mu);
    mu.zeroize();
    encode_compressed::<DV>(&v, &mut ct_out[c1_total_bytes..]);
    v.zeroize();
}

/// `K-PKE.Decrypt(dk_PKE, c)` (FIPS 203, Algorithm 15).
///
/// Recovers the 32-byte message `m` directly into `m_out` without leaving an unwiped stack copy.
pub(crate) fn kpke_decrypt_into<const K: usize, const DU: usize, const DV: usize>(
    dk_pke: &[u8],
    ct: &[u8],
    m_out: &mut [u8; SEED_LEN],
) {
    let c1_poly_bytes = 32 * DU;
    let c1_total_bytes = c1_poly_bytes * K;
    let c2_bytes = 32 * DV;
    debug_assert_eq!(dk_pke.len(), POLY_BYTES * K);
    debug_assert_eq!(ct.len(), c1_total_bytes + c2_bytes);

    // Algorithm 15, lines 1-6: consume each pair of rows before decoding the next.
    // The order of the products and the single inverse transform are unchanged.
    let mut inner = Poly::zero();
    for i in 0..K {
        let off = i * c1_poly_bytes;
        let mut u = decode_decompressed::<DU>(&ct[off..off + c1_poly_bytes]);
        ntt(&mut u);
        let off = i * POLY_BYTES;
        let mut s_hat = byte_decode_12_mod(&dk_pke[off..off + POLY_BYTES]);
        multiply_ntts_acc(&mut inner, &s_hat, &u);
        s_hat.zeroize();
        u.zeroize();
    }
    intt(&mut inner);
    let mut w = decode_decompressed::<DV>(&ct[c1_total_bytes..]);
    w.sub_assign(&inner);
    inner.zeroize();
    encode_compressed_1_into(&w, m_out);
    w.zeroize();
}
