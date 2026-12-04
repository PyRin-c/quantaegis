//! Core ML-KEM algorithms (FIPS 203, Sections 6–7, Algorithms 16–21).
//!
//! Wraps `K-PKE` with the Fujisaki-Okamoto transform, mandatory FIPS 203 Section 7.2/7.3 key
//! validation checks, and constant-time implicit rejection.

use quantaegis_core::ct::{Choice, ct_eq_slice, ct_select_array};
use quantaegis_core::{Error, Result, SharedSecret, Zeroize};
use quantaegis_sha3::{Sha3_256, Sha3_512, Shake256};

use crate::encoding::check_encoded_12_ct;
use crate::kpke::{kpke_decrypt, kpke_encrypt, kpke_keygen};
use crate::params::{POLY_BYTES, SEED_LEN, SHARED_SECRET_LEN};

/// Validates an encapsulation key according to **FIPS 203, Section 7.2 (Encapsulation Key Check)**.
///
/// Checks exact byte length (`384 * K + 32`) and verifies every 12-bit polynomial coefficient
/// in `ek[0..384 * K]` is strictly less than `q = 3329`.
pub(crate) fn validate_encapsulation_key<const K: usize, const EK_LEN: usize>(
    bytes: &[u8],
) -> Result<[u8; EK_LEN]> {
    if bytes.len() != EK_LEN {
        return Err(Error::InvalidLength {
            expected: EK_LEN,
            actual: bytes.len(),
        });
    }

    let mut valid = Choice::TRUE;
    for i in 0..K {
        let off = i * POLY_BYTES;
        valid = valid & check_encoded_12_ct(&bytes[off..off + POLY_BYTES]);
    }
    if !valid.into_bool() {
        return Err(Error::InvalidEncapsulationKey);
    }

    let mut out = [0u8; EK_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Validates a decapsulation key according to **FIPS 203, Section 7.3 (Decapsulation Key Check)**.
///
/// Checks exact byte length (`768 * K + 96`), checks polynomial coefficient range `< 3329` for
/// both `dk_PKE` and embedded `ek`, and verifies `H(ek) == dk[768*K + 32 .. 768*K + 64]` in
/// constant time.
pub(crate) fn validate_decapsulation_key<
    const K: usize,
    const EK_LEN: usize,
    const DK_LEN: usize,
>(
    bytes: &[u8],
) -> Result<[u8; DK_LEN]> {
    if bytes.len() != DK_LEN {
        return Err(Error::InvalidLength {
            expected: DK_LEN,
            actual: bytes.len(),
        });
    }

    let dk_pke_len = POLY_BYTES * K;
    let ek_start = dk_pke_len;
    let ek_end = ek_start + EK_LEN;
    let h_end = ek_end + 32;

    // Constant-time modulus check on dk_PKE and embedded ek, combined with the
    // FIPS 203 Section 7.3 Hash check: H(ek) == stored h.
    let mut valid = Choice::TRUE;
    for i in 0..K {
        let off = i * POLY_BYTES;
        valid = valid
            & check_encoded_12_ct(&bytes[off..off + POLY_BYTES])
            & check_encoded_12_ct(&bytes[ek_start + off..ek_start + off + POLY_BYTES]);
    }

    let computed_h = Sha3_256::digest(&bytes[ek_start..ek_end]);
    let stored_h = &bytes[ek_end..h_end];
    valid = valid & ct_eq_slice(&computed_h, stored_h);
    if !valid.into_bool() {
        return Err(Error::InvalidDecapsulationKey);
    }

    let mut out = [0u8; DK_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// `ML-KEM.KeyGen_internal(d, z)` (FIPS 203, Algorithm 16).
pub(crate) fn mlkem_keygen_internal<
    const K: usize,
    const ETA1: usize,
    const EK_LEN: usize,
    const DK_LEN: usize,
>(
    d: &[u8; SEED_LEN],
    z: &[u8; SEED_LEN],
) -> ([u8; EK_LEN], [u8; DK_LEN]) {
    let dk_pke_len = POLY_BYTES * K;
    let mut ek = [0u8; EK_LEN];
    let mut dk = [0u8; DK_LEN];

    // Algorithm 16, line 1: (ek_PKE, dk_PKE) <- K-PKE.KeyGen(d)
    kpke_keygen::<K, ETA1>(d, &mut ek, &mut dk[..dk_pke_len]);

    // Algorithm 16, line 2: dk <- dk_PKE || ek || H(ek) || z
    let h_ek = Sha3_256::digest(&ek);
    let ek_end = dk_pke_len + EK_LEN;
    dk[dk_pke_len..ek_end].copy_from_slice(&ek);
    dk[ek_end..ek_end + 32].copy_from_slice(&h_ek);
    dk[ek_end + 32..].copy_from_slice(z);

    (ek, dk)
}

/// `ML-KEM.Encaps_internal(ek, m)` (FIPS 203, Algorithm 17).
pub(crate) fn mlkem_encaps_internal<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
    const EK_LEN: usize,
    const CT_LEN: usize,
>(
    ek: &[u8; EK_LEN],
    m: &[u8; SEED_LEN],
) -> ([u8; CT_LEN], SharedSecret) {
    // Algorithm 17, line 1: (K, r) <- G(m || H(ek))
    let h_ek = Sha3_256::digest(ek);
    let mut g_in = [0u8; SEED_LEN + 32];
    g_in[..SEED_LEN].copy_from_slice(m);
    g_in[SEED_LEN..].copy_from_slice(&h_ek);

    let mut g_out = Sha3_512::digest(&g_in);
    g_in.zeroize();

    let mut k_shared = [0u8; SHARED_SECRET_LEN];
    let mut r = [0u8; SEED_LEN];
    k_shared.copy_from_slice(&g_out[..SHARED_SECRET_LEN]);
    r.copy_from_slice(&g_out[SHARED_SECRET_LEN..]);
    g_out.zeroize();

    // Algorithm 17, line 2: c <- K-PKE.Encrypt(ek, m, r)
    let mut ct = [0u8; CT_LEN];
    kpke_encrypt::<K, ETA1, ETA2, DU, DV>(ek, m, &r, &mut ct);
    r.zeroize();

    (ct, SharedSecret::new(k_shared))
}

/// `ML-KEM.Decaps_internal(dk, c)` (FIPS 203, Algorithm 18).
///
/// Implements constant-time Fujisaki-Okamoto re-encryption comparison and implicit rejection:
/// if `c' != c`, returns `J(z || c) = SHAKE256(z || c, 32)` without secret-dependent branching.
pub(crate) fn mlkem_decaps_internal<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
    const EK_LEN: usize,
    const DK_LEN: usize,
    const CT_LEN: usize,
>(
    dk: &[u8; DK_LEN],
    ct: &[u8; CT_LEN],
) -> SharedSecret {
    let dk_pke_len = POLY_BYTES * K;
    let ek_start = dk_pke_len;
    let ek_end = ek_start + EK_LEN;
    let h_end = ek_end + 32;

    // Algorithm 18, lines 1-4: Parse dk = dk_PKE || ek_PKE || h || z
    let dk_pke = &dk[..dk_pke_len];
    let ek_pke = &dk[ek_start..ek_end];
    let h = &dk[ek_end..h_end];
    let z = &dk[h_end..];

    // Algorithm 18, line 5: m' <- K-PKE.Decrypt(dk_PKE, c)
    let mut m_prime = kpke_decrypt::<K, DU, DV>(dk_pke, ct);

    // Algorithm 18, line 6: (K', r') <- G(m' || h)
    let mut g_in = [0u8; SEED_LEN + 32];
    g_in[..SEED_LEN].copy_from_slice(&m_prime);
    g_in[SEED_LEN..].copy_from_slice(h);
    let mut g_out = Sha3_512::digest(&g_in);
    g_in.zeroize();

    let mut k_prime = [0u8; SHARED_SECRET_LEN];
    let mut r_prime = [0u8; SEED_LEN];
    k_prime.copy_from_slice(&g_out[..SHARED_SECRET_LEN]);
    r_prime.copy_from_slice(&g_out[SHARED_SECRET_LEN..]);
    g_out.zeroize();

    // Algorithm 18, line 7: K_bar <- J(z || c) = SHAKE256(z || c, 32)
    let mut j_xof = Shake256::new();
    j_xof.update(z);
    j_xof.update(ct);
    let mut j_reader = j_xof.finalize_xof();
    let mut k_bar = [0u8; SHARED_SECRET_LEN];
    j_reader.squeeze(&mut k_bar);

    // Algorithm 18, line 8: c' <- K-PKE.Encrypt(ek_PKE, m', r')
    let mut c_prime = [0u8; CT_LEN];
    kpke_encrypt::<K, ETA1, ETA2, DU, DV>(ek_pke, &m_prime, &r_prime, &mut c_prime);

    // Algorithm 18, lines 9-11: Constant-time ciphertext check & implicit rejection selection
    let is_valid = ct_eq_slice(&c_prime, ct);
    let shared = ct_select_array(&k_bar, &k_prime, is_valid);

    // Zeroize all secret intermediates before returning
    m_prime.zeroize();
    k_prime.zeroize();
    r_prime.zeroize();
    k_bar.zeroize();
    c_prime.zeroize();

    SharedSecret::new(shared)
}
