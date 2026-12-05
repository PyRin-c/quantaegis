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
use crate::ntt::{intt, multiply_ntts_acc, polyvec_dot_ntt, polyvec_intt, polyvec_ntt};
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

    let mut rho = [0u8; SEED_LEN];
    let mut sigma = SecretBytes::new([0u8; SEED_LEN]);
    rho.copy_from_slice(&g_out.expose_secret()[..SEED_LEN]);
    sigma
        .expose_secret_mut()
        .copy_from_slice(&g_out.expose_secret()[SEED_LEN..]);
    g_out.zeroize();

    // Algorithm 13, lines 8-15: Sample secret vector s and error vector e with FIPS 203 counter N
    let mut s = PolyVec::<K>::zero();
    let mut e = PolyVec::<K>::zero();
    let mut domain_counter: u8 = 0;

    for poly in &mut s.polys {
        *poly = sample_poly_cbd::<ETA1>(sigma.expose_secret(), domain_counter);
        domain_counter += 1;
    }
    for poly in &mut e.polys {
        *poly = sample_poly_cbd::<ETA1>(sigma.expose_secret(), domain_counter);
        domain_counter += 1;
    }
    sigma.zeroize();

    // Algorithm 13, lines 16-17: Transform s and e to NTT domain
    polyvec_ntt(&mut s);
    polyvec_ntt(&mut e);

    // Algorithm 13, lines 2-7 & 18: Generate A_hat[i][j] = SampleNTT(rho || j || i) on the fly
    // and compute t_hat = A_hat * s_hat + e_hat (minimizes stack RAM for no_std targets)
    let mut t_hat = PolyVec::<K>::zero();
    for i in 0..K {
        let mut acc = Poly::zero();
        for (j, s_j) in s.polys.iter().enumerate() {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            multiply_ntts_acc(&mut acc, &a_ij, s_j);
        }
        acc.add_assign(&e.polys[i]);
        t_hat.polys[i] = acc;
    }

    // Algorithm 13, lines 19-20: Encode ek_PKE = ByteEncode_12(t_hat) || rho, dk_PKE = ByteEncode_12(s_hat)
    for i in 0..K {
        let off = i * POLY_BYTES;
        byte_encode_12(&t_hat.polys[i], &mut ek_out[off..off + POLY_BYTES]);
        byte_encode_12(&s.polys[i], &mut dk_out[off..off + POLY_BYTES]);
    }
    ek_out[POLY_BYTES * K..].copy_from_slice(&rho);

    // Zeroize secret intermediates
    s.zeroize();
    e.zeroize();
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

    // Algorithm 14, lines 2-3: Decode t_hat and extract rho
    let mut t_hat = PolyVec::<K>::zero();
    for (i, poly) in t_hat.polys.iter_mut().enumerate() {
        let off = i * POLY_BYTES;
        *poly = byte_decode_12_mod(&ek_pke[off..off + POLY_BYTES]);
    }
    let mut rho = [0u8; SEED_LEN];
    rho.copy_from_slice(&ek_pke[POLY_BYTES * K..]);

    // Algorithm 14, lines 9-17: Sample y, e1, e2 using randomness r and FIPS 203 counter N
    let mut y = PolyVec::<K>::zero();
    let mut e1 = PolyVec::<K>::zero();
    let mut domain_counter: u8 = 0;

    for poly in &mut y.polys {
        *poly = sample_poly_cbd::<ETA1>(r, domain_counter);
        domain_counter += 1;
    }
    for poly in &mut e1.polys {
        *poly = sample_poly_cbd::<ETA2>(r, domain_counter);
        domain_counter += 1;
    }
    let mut e2 = sample_poly_cbd::<ETA2>(r, domain_counter);

    // Algorithm 14, line 18: y_hat = NTT(y)
    polyvec_ntt(&mut y);

    // Algorithm 14, lines 4-8 & 19: u = NTT^-1(A_hat^T * y_hat) + e1
    // Note: (A_hat^T)[i][j] = A_hat[j][i] = SampleNTT(rho || i || j).
    let mut u = PolyVec::<K>::zero();
    for (i, u_i) in u.polys.iter_mut().enumerate() {
        let mut acc = Poly::zero();
        for (j, y_j) in y.polys.iter().enumerate() {
            let a_t_ij = sample_ntt(&rho, i as u8, j as u8);
            multiply_ntts_acc(&mut acc, &a_t_ij, y_j);
        }
        *u_i = acc;
    }
    polyvec_intt(&mut u);
    u.add_assign(&e1);

    // Algorithm 14, lines 20-21: mu = Decompress_1(ByteDecode_1(m)), v = NTT^-1(t_hat^T * y_hat) + e2 + mu
    let mut mu = decode_decompressed_1(m);
    let mut v = polyvec_dot_ntt(&t_hat, &y);
    intt(&mut v);
    v.add_assign(&e2);
    v.add_assign(&mu);

    // Algorithm 14, lines 22-23: c1 = ByteEncode_{du}(Compress_{du}(u)), c2 = ByteEncode_{dv}(Compress_{dv}(v))
    for (i, u_i) in u.polys.iter().enumerate() {
        let off = i * c1_poly_bytes;
        encode_compressed::<DU>(u_i, &mut ct_out[off..off + c1_poly_bytes]);
    }
    encode_compressed::<DV>(&v, &mut ct_out[c1_total_bytes..]);

    // Zeroize secret encryption intermediates
    y.zeroize();
    e1.zeroize();
    e2.zeroize();
    mu.zeroize();
    u.zeroize();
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

    // Algorithm 15, lines 1-4: Decompress u' and v' from ciphertext
    let mut u = PolyVec::<K>::zero();
    for (i, u_i) in u.polys.iter_mut().enumerate() {
        let off = i * c1_poly_bytes;
        *u_i = decode_decompressed::<DU>(&ct[off..off + c1_poly_bytes]);
    }
    let mut v = decode_decompressed::<DV>(&ct[c1_total_bytes..]);

    // Algorithm 15, line 5: Decode s_hat from dk_PKE
    let mut s_hat = PolyVec::<K>::zero();
    for (i, s_i) in s_hat.polys.iter_mut().enumerate() {
        let off = i * POLY_BYTES;
        *s_i = byte_decode_12_mod(&dk_pke[off..off + POLY_BYTES]);
    }

    // Algorithm 15, line 6: w = v' - NTT^-1(s_hat^T * NTT(u'))
    polyvec_ntt(&mut u);
    let mut inner = polyvec_dot_ntt(&s_hat, &u);
    intt(&mut inner);
    let mut w = v.sub(&inner);

    // Algorithm 15, line 7: m = ByteEncode_1(Compress_1(w))
    encode_compressed_1_into(&w, m_out);

    // Zeroize secret intermediates
    u.zeroize();
    v.zeroize();
    s_hat.zeroize();
    inner.zeroize();
    w.zeroize();
}
