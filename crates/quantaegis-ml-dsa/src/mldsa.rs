//! Generic FIPS 204 ML-DSA core implementation (Algorithms 1–3 & 6–8).
//!
//! Parameterized over compile-time FIPS 204 parameter constants so all buffers live on the stack
//! with zero heap allocation (`#![no_std]`, no `alloc`) and zero external dependencies.

use quantaegis_core::{Error, Result, Zeroize, ct::ct_eq_slice};
use quantaegis_sha3::Shake256;

use crate::field::abs_i32_ct;
use crate::ntt::{inv_ntt, ntt};
use crate::packing::{
    eta_poly_len, hint_bit_pack, hint_bit_unpack, pack_eta, pack_t0, pack_t1, pack_w1, pack_z,
    unpack_eta, unpack_t0, unpack_t1, unpack_z, w1_poly_len, z_poly_len,
};
use crate::params::{MAX_CTX_LEN, MU_LEN, N, RND_LEN, SEED_LEN, T0_POLY_LEN, T1_POLY_LEN, TR_LEN};
use crate::poly::Poly;
use crate::rounding::{high_bits, low_bits, make_hint, power2round, use_hint};
use crate::sampling::{expand_mask_poly, rej_bounded_poly, rej_ntt_poly, sample_in_ball};

/// Encodes `pk = rho || pack_t1(t1)` (FIPS 204 Algorithm 22 `pkEncode`).
fn pk_encode<const K: usize, const PK_LEN: usize>(rho: &[u8; 32], t1: &[Poly; K]) -> [u8; PK_LEN] {
    let mut pk = [0u8; PK_LEN];
    pk[..32].copy_from_slice(rho);
    for (i, poly) in t1.iter().enumerate() {
        let start = 32 + i * T1_POLY_LEN;
        pack_t1(poly, &mut pk[start..start + T1_POLY_LEN]);
    }
    pk
}

/// Decodes `pk -> (rho, t1)` (FIPS 204 Algorithm 23 `pkDecode`).
fn pk_decode<const K: usize, const PK_LEN: usize>(pk: &[u8; PK_LEN]) -> ([u8; 32], [Poly; K]) {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);
    let t1 = core::array::from_fn(|i| {
        let start = 32 + i * T1_POLY_LEN;
        unpack_t1(&pk[start..start + T1_POLY_LEN])
    });
    (rho, t1)
}

/// Encodes `sk = rho || K || tr || pack_eta(s1) || pack_eta(s2) || pack_t0(t0)`
/// (FIPS 204 Algorithm 24 `skEncode`).
fn sk_encode<const K: usize, const L: usize, const ETA: u32, const SK_LEN: usize>(
    rho: &[u8; 32],
    key_k: &[u8; 32],
    tr: &[u8; TR_LEN],
    s1: &[Poly; L],
    s2: &[Poly; K],
    t0: &[[i32; N]; K],
) -> [u8; SK_LEN] {
    let mut sk = [0u8; SK_LEN];
    let mut off = 0usize;
    sk[off..off + 32].copy_from_slice(rho);
    off += 32;
    sk[off..off + 32].copy_from_slice(key_k);
    off += 32;
    sk[off..off + TR_LEN].copy_from_slice(tr);
    off += TR_LEN;

    let eta_len = eta_poly_len::<ETA>();
    for poly in s1 {
        pack_eta::<ETA>(poly, &mut sk[off..off + eta_len]);
        off += eta_len;
    }
    for poly in s2 {
        pack_eta::<ETA>(poly, &mut sk[off..off + eta_len]);
        off += eta_len;
    }
    for t0_poly in t0 {
        pack_t0(t0_poly, &mut sk[off..off + T0_POLY_LEN]);
        off += T0_POLY_LEN;
    }
    debug_assert_eq!(off, SK_LEN);
    sk
}

/// Decoded secret key components (zeroized on drop).
struct DecodedSk<const K: usize, const L: usize> {
    rho: [u8; 32],
    key_k: [u8; 32],
    tr: [u8; TR_LEN],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
}

impl<const K: usize, const L: usize> Drop for DecodedSk<K, L> {
    fn drop(&mut self) {
        self.rho.zeroize();
        self.key_k.zeroize();
        self.tr.zeroize();
        for p in &mut self.s1 {
            p.zeroize();
        }
        for p in &mut self.s2 {
            p.zeroize();
        }
        for p in &mut self.t0 {
            p.zeroize();
        }
    }
}

/// Decodes and validates `sk` (FIPS 204 Algorithm 25 `skDecode`).
fn sk_decode<const K: usize, const L: usize, const ETA: u32, const SK_LEN: usize>(
    sk: &[u8; SK_LEN],
) -> Result<DecodedSk<K, L>> {
    let mut off = 0usize;
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    let mut key_k = [0u8; 32];
    key_k.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    let mut tr = [0u8; TR_LEN];
    tr.copy_from_slice(&sk[off..off + TR_LEN]);
    off += TR_LEN;

    let eta_len = eta_poly_len::<ETA>();
    let mut s1 = [Poly::zero(); L];
    for poly in &mut s1 {
        *poly = unpack_eta::<ETA>(&sk[off..off + eta_len])?;
        off += eta_len;
    }
    let mut s2 = [Poly::zero(); K];
    for poly in &mut s2 {
        *poly = unpack_eta::<ETA>(&sk[off..off + eta_len])?;
        off += eta_len;
    }
    let mut t0 = [Poly::zero(); K];
    for poly in &mut t0 {
        let t0_bytes: &[u8; T0_POLY_LEN] = sk[off..off + T0_POLY_LEN]
            .try_into()
            .map_err(|_| Error::InvalidSigningKey)?;
        *poly = unpack_t0(t0_bytes);
        off += T0_POLY_LEN;
    }
    debug_assert_eq!(off, SK_LEN);

    Ok(DecodedSk {
        rho,
        key_k,
        tr,
        s1,
        s2,
        t0,
    })
}

/// Validates an encoded signing key without performing signing (checks `s1` and `s2` bounds).
pub(crate) fn validate_sk<const K: usize, const L: usize, const ETA: u32, const SK_LEN: usize>(
    sk: &[u8; SK_LEN],
) -> Result<()> {
    let _decoded = sk_decode::<K, L, ETA, SK_LEN>(sk)?;
    Ok(())
}

/// Computes `mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)`
/// for Pure ML-DSA (FIPS 204 Algorithm 2 & 3).
pub(crate) fn compute_pure_mu(tr: &[u8; TR_LEN], msg: &[u8], ctx: &[u8]) -> Result<[u8; MU_LEN]> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(Error::ContextTooLong {
            max: MAX_CTX_LEN,
            actual: ctx.len(),
        });
    }
    let mut h = Shake256::new();
    h.update(tr);
    #[allow(clippy::cast_possible_truncation)]
    let prefix = [0u8, ctx.len() as u8];
    h.update(&prefix);
    h.update(ctx);
    h.update(msg);
    let mut mu = [0u8; MU_LEN];
    h.finalize_xof().squeeze(&mut mu);
    Ok(mu)
}

/// Computes `mu = SHAKE256(tr || M', 64)` for internal FIPS 204 interfaces.
pub(crate) fn compute_internal_mu(tr: &[u8; TR_LEN], msg_prime: &[u8]) -> [u8; MU_LEN] {
    let mut h = Shake256::new();
    h.update(tr);
    h.update(msg_prime);
    let mut mu = [0u8; MU_LEN];
    h.finalize_xof().squeeze(&mut mu);
    mu
}

/// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`.
#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
pub(crate) fn keygen_internal<
    const K: usize,
    const L: usize,
    const ETA: u32,
    const PK_LEN: usize,
    const SK_LEN: usize,
>(
    xi: &[u8; SEED_LEN],
) -> ([u8; PK_LEN], [u8; SK_LEN]) {
    // 1. (rho, rho', K) <- H(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)
    let mut expanded = [0u8; 128];
    let mut h = Shake256::new();
    h.update(xi);
    #[allow(clippy::cast_possible_truncation)]
    let domain = [K as u8, L as u8];
    h.update(&domain);
    h.finalize_xof().squeeze(&mut expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key_k = [0u8; 32];
    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    key_k.copy_from_slice(&expanded[96..128]);
    expanded.zeroize();

    // 2. (s1, s2) <- ExpandS(rho')
    let mut s1: [Poly; L] = core::array::from_fn(|r| {
        #[allow(clippy::cast_possible_truncation)]
        rej_bounded_poly::<ETA>(&rho_prime, r as u16)
    });
    let mut s2: [Poly; K] = core::array::from_fn(|r| {
        #[allow(clippy::cast_possible_truncation)]
        rej_bounded_poly::<ETA>(&rho_prime, (r + L) as u16)
    });
    rho_prime.zeroize();

    // 3. s1_hat <- NTT(s1)
    let mut s1_hat = s1;
    for p in &mut s1_hat {
        ntt(p);
    }

    // 4. Compute t = INTT(A_hat * s1_hat) + s2 row-by-row (saves ~56 KiB of stack!)
    let mut t1 = [Poly::zero(); K];
    let mut t0 = [[0i32; N]; K];
    for r in 0..K {
        let mut acc = Poly::zero();
        for (s, s1_s) in s1_hat.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let a_rs = rej_ntt_poly(&rho, s as u8, r as u8);
            acc.pointwise_mul_acc(&a_rs, s1_s);
        }
        inv_ntt(&mut acc);
        acc.add_assign(&s2[r]);

        // 5. (t1[r], t0[r]) <- Power2Round(t[r])
        for j in 0..N {
            let (hi, lo) = power2round(acc.coeffs[j]);
            t1[r].coeffs[j] = hi;
            t0[r][j] = lo;
        }
        acc.zeroize();
    }

    // 6. pk <- pkEncode(rho, t1)
    let pk = pk_encode::<K, PK_LEN>(&rho, &t1);

    // 7. tr <- H(pk, 64)
    let mut tr = [0u8; TR_LEN];
    let mut h_tr = Shake256::new();
    h_tr.update(&pk);
    h_tr.finalize_xof().squeeze(&mut tr);

    // 8. sk <- skEncode(rho, K, tr, s1, s2, t0)
    let sk = sk_encode::<K, L, ETA, SK_LEN>(&rho, &key_k, &tr, &s1, &s2, &t0);

    // Zeroize all sensitive locals before returning.
    key_k.zeroize();
    for p in &mut s1 {
        p.zeroize();
    }
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut s2 {
        p.zeroize();
    }
    for row in &mut t0 {
        row.zeroize();
    }

    (pk, sk)
}

/// FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal`) operating on a precomputed 64-byte `mu`.
///
/// Used by Pure ML-DSA (`Sign`), internal `Sign_internal`, and RFC 9881 `ExternalMu` signing.
#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
pub(crate) fn sign_mu_internal<
    const K: usize,
    const L: usize,
    const ETA: u32,
    const TAU: usize,
    const BETA: u32,
    const GAMMA1: u32,
    const GAMMA2: u32,
    const OMEGA: usize,
    const C_TILDE_LEN: usize,
    const W1_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
>(
    sk: &[u8; SK_LEN],
    mu: &[u8; MU_LEN],
    rnd: &[u8; RND_LEN],
) -> Result<[u8; SIG_LEN]> {
    let decoded = sk_decode::<K, L, ETA, SK_LEN>(sk)?;

    let mut s1_hat = decoded.s1;
    for p in &mut s1_hat {
        ntt(p);
    }
    let mut s2_hat = decoded.s2;
    for p in &mut s2_hat {
        ntt(p);
    }
    let mut t0_hat = decoded.t0;
    for p in &mut t0_hat {
        ntt(p);
    }

    // Expand public matrix A_hat once (reused across rejection-sampling iterations).
    let a_hat: [[Poly; L]; K] = core::array::from_fn(|r| {
        core::array::from_fn(|s| {
            #[allow(clippy::cast_possible_truncation)]
            rej_ntt_poly(&decoded.rho, s as u8, r as u8)
        })
    });

    // rho'' <- H(K || rnd || mu, 64)
    let mut rho_pp = [0u8; 64];
    let mut h_rpp = Shake256::new();
    h_rpp.update(&decoded.key_k);
    h_rpp.update(rnd);
    h_rpp.update(mu);
    h_rpp.finalize_xof().squeeze(&mut rho_pp);

    let mut kappa = 0u16;
    let w1_step = w1_poly_len::<GAMMA2>();
    let z_step = z_poly_len::<GAMMA1>();

    let mut sig_out = [0u8; SIG_LEN];
    let mut y = [Poly::zero(); L];
    let mut y_hat = [Poly::zero(); L];
    let mut w = [Poly::zero(); K];
    let mut z = [Poly::zero(); L];
    let mut cs1 = [Poly::zero(); L];
    let mut cs2 = [Poly::zero(); K];
    let mut ct0 = [Poly::zero(); K];
    let mut w1_encoded = [0u8; W1_LEN];
    let mut c_tilde = [0u8; C_TILDE_LEN];
    let mut hints = [[0u8; N]; K];

    let result = loop {
        // 1. y <- ExpandMask(rho'', kappa)
        for (r, y_r) in y.iter_mut().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let nonce = kappa.wrapping_add(r as u16);
            *y_r = expand_mask_poly::<GAMMA1>(&rho_pp, nonce);
        }
        // FIPS 204 ExpandMask encodes `kappa + r` as a 2-byte integer, so `kappa` must stay below
        // 2^16. Each iteration is accepted with probability well above 1/10 for every parameter
        // set, so reaching ~2^16 / L rejections has negligible probability for a functioning
        // implementation. Hitting the bound therefore indicates corrupted inputs, a fault or a
        // broken randomness source rather than an ordinary outcome; it is reported as
        // `Error::RngFailure` (the closest existing "signing could not complete" condition)
        // instead of silently wrapping the nonce, which would reuse masking vectors.
        #[allow(clippy::cast_possible_truncation)]
        let Some(next_kappa) = kappa.checked_add(L as u16) else {
            break Err(Error::RngFailure);
        };
        kappa = next_kappa;

        // 2. w <- INTT(A_hat * NTT(y))
        y_hat = y;
        for p in &mut y_hat {
            ntt(p);
        }
        for r in 0..K {
            let mut acc = Poly::zero();
            for s in 0..L {
                acc.pointwise_mul_acc(&a_hat[r][s], &y_hat[s]);
            }
            inv_ntt(&mut acc);
            w[r] = acc;

            // Compute w1[r] = HighBits(w[r]) and pack immediately.
            let mut w1_row = [0u32; N];
            for j in 0..N {
                w1_row[j] = high_bits::<GAMMA2>(w[r].coeffs[j]);
            }
            pack_w1::<GAMMA2>(&w1_row, &mut w1_encoded[r * w1_step..(r + 1) * w1_step]);
        }

        // 3. c_tilde <- H(mu || w1Encode(w1), lambda / 4)
        let mut h_c = Shake256::new();
        h_c.update(mu);
        h_c.update(&w1_encoded);
        h_c.finalize_xof().squeeze(&mut c_tilde);

        // 4. c_hat <- NTT(SampleInBall(c_tilde))
        let mut c_hat = sample_in_ball::<TAU>(&c_tilde);
        ntt(&mut c_hat);

        // 5. cs1 <- INTT(c_hat * s1_hat), z <- y + cs1
        // 6. cs2 <- INTT(c_hat * s2_hat), r0 <- LowBits(w - cs2)
        // Evaluate BOTH norm checks completely (no short-circuiting) to minimize rejection timing skew.
        let mut reject_first = 0u32;
        for i in 0..L {
            cs1[i] = c_hat.pointwise_mul(&s1_hat[i]);
            inv_ntt(&mut cs1[i]);
            z[i] = y[i].add(&cs1[i]);
            reject_first |= z[i].exceeds_norm(GAMMA1 - BETA);
        }
        let mut w_minus_cs2 = [Poly::zero(); K];
        for i in 0..K {
            cs2[i] = c_hat.pointwise_mul(&s2_hat[i]);
            inv_ntt(&mut cs2[i]);
            w_minus_cs2[i] = w[i].sub(&cs2[i]);
            for j in 0..N {
                let r0 = low_bits::<GAMMA2>(w_minus_cs2[i].coeffs[j]);
                let abs_r0 = abs_i32_ct(r0);
                let (_, lt) = abs_r0.overflowing_sub(GAMMA2 - BETA);
                reject_first |= u32::from(!lt);
            }
        }
        if reject_first != 0 {
            continue;
        }

        // 7. ct0 <- INTT(c_hat * t0_hat)
        // 8. h <- MakeHint(-ct0, w - cs2 + ct0)
        // Evaluate BOTH ||ct0||_inf >= gamma2 and weight(h) > omega without short-circuiting.
        let mut reject_second = 0u32;
        let mut hint_weight = 0usize;
        for i in 0..K {
            ct0[i] = c_hat.pointwise_mul(&t0_hat[i]);
            inv_ntt(&mut ct0[i]);
            reject_second |= ct0[i].exceeds_norm(GAMMA2);

            let neg_ct0 = ct0[i].neg();
            let r_arg = w_minus_cs2[i].add(&ct0[i]);
            for j in 0..N {
                let bit = make_hint::<GAMMA2>(neg_ct0.coeffs[j], r_arg.coeffs[j]);
                hints[i][j] = bit;
                hint_weight += usize::from(bit);
            }
        }
        // `OMEGA - hint_weight` borrows exactly when `hint_weight > OMEGA`, so the overflow flag is
        // the rejection condition itself (computed without a data-dependent branch).
        let (_, weight_exceeded) = OMEGA.overflowing_sub(hint_weight);
        reject_second |= u32::from(weight_exceeded);
        if reject_second != 0 {
            continue;
        }

        // 9. sigma <- sigEncode(c_tilde, z, h)
        let mut off = 0usize;
        sig_out[off..off + C_TILDE_LEN].copy_from_slice(&c_tilde);
        off += C_TILDE_LEN;
        for z_i in &z {
            pack_z::<GAMMA1>(z_i, &mut sig_out[off..off + z_step]);
            off += z_step;
        }
        hint_bit_pack::<K, OMEGA>(&hints, &mut sig_out[off..off + OMEGA + K]);
        off += OMEGA + K;
        debug_assert_eq!(off, SIG_LEN);
        break Ok(sig_out);
    };

    // Zeroize all sensitive signing state before returning.
    rho_pp.zeroize();
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut s2_hat {
        p.zeroize();
    }
    for p in &mut t0_hat {
        p.zeroize();
    }
    for p in &mut y {
        p.zeroize();
    }
    for p in &mut y_hat {
        p.zeroize();
    }
    for p in &mut w {
        p.zeroize();
    }
    for p in &mut z {
        p.zeroize();
    }
    for p in &mut cs1 {
        p.zeroize();
    }
    for p in &mut cs2 {
        p.zeroize();
    }
    for p in &mut ct0 {
        p.zeroize();
    }

    result
}

/// Computes `tr = SHAKE256(pk, 64)` from an encoded public key.
pub(crate) fn compute_tr(pk: &[u8]) -> [u8; TR_LEN] {
    let mut tr = [0u8; TR_LEN];
    let mut h = Shake256::new();
    h.update(pk);
    h.finalize_xof().squeeze(&mut tr);
    tr
}

/// Reads the stored `tr` (bytes `64..128`) directly from an encoded `sk`.
pub(crate) fn sk_tr<const SK_LEN: usize>(sk: &[u8; SK_LEN]) -> [u8; TR_LEN] {
    let mut tr = [0u8; TR_LEN];
    tr.copy_from_slice(&sk[64..128]);
    tr
}

/// FIPS 204 Algorithm 8 (`ML-DSA.Verify_internal`) operating on a precomputed 64-byte `mu`.
#[allow(clippy::needless_range_loop)]
pub(crate) fn verify_mu_internal<
    const K: usize,
    const L: usize,
    const TAU: usize,
    const BETA: u32,
    const GAMMA1: u32,
    const GAMMA2: u32,
    const OMEGA: usize,
    const C_TILDE_LEN: usize,
    const W1_LEN: usize,
    const PK_LEN: usize,
    const SIG_LEN: usize,
>(
    pk: &[u8; PK_LEN],
    mu: &[u8; MU_LEN],
    sig: &[u8; SIG_LEN],
) -> Result<()> {
    // 1. (rho, t1) <- pkDecode(pk)
    let (rho, t1) = pk_decode::<K, PK_LEN>(pk);

    // 2. (c_tilde, z, h) <- sigDecode(sig)
    let mut off = 0usize;
    let c_tilde = &sig[off..off + C_TILDE_LEN];
    off += C_TILDE_LEN;

    let z_step = z_poly_len::<GAMMA1>();
    let mut z_hat = [Poly::zero(); L];
    for z_i in &mut z_hat {
        let poly = unpack_z::<GAMMA1>(&sig[off..off + z_step]);
        off += z_step;
        // Check ||z||_inf < gamma1 - beta.
        if poly.exceeds_norm(GAMMA1 - BETA) != 0 {
            return Err(Error::InvalidSignature);
        }
        *z_i = poly;
        ntt(z_i);
    }

    let hints =
        hint_bit_unpack::<K, OMEGA>(&sig[off..off + OMEGA + K]).ok_or(Error::InvalidSignature)?;
    off += OMEGA + K;
    debug_assert_eq!(off, SIG_LEN);

    // 3. c_hat <- NTT(SampleInBall(c_tilde))
    let mut c_hat = sample_in_ball::<TAU>(c_tilde);
    ntt(&mut c_hat);

    // 4. Compute w'_approx = INTT(A_hat * z_hat - c_hat * NTT(t1 * 2^d)) row-by-row
    //    and w'1 = UseHint(h, w'_approx)
    let w1_step = w1_poly_len::<GAMMA2>();
    let mut w1_encoded = [0u8; W1_LEN];
    for r in 0..K {
        let mut acc = Poly::zero();
        for (s, z_s) in z_hat.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let a_rs = rej_ntt_poly(&rho, s as u8, r as u8);
            acc.pointwise_mul_acc(&a_rs, z_s);
        }

        let mut t1_shifted = t1[r].shift_left_d();
        ntt(&mut t1_shifted);
        let ct1 = c_hat.pointwise_mul(&t1_shifted);
        acc = acc.sub(&ct1);
        inv_ntt(&mut acc);

        let mut w1_row = [0u32; N];
        for j in 0..N {
            w1_row[j] = use_hint::<GAMMA2>(hints[r][j], acc.coeffs[j]);
        }
        pack_w1::<GAMMA2>(&w1_row, &mut w1_encoded[r * w1_step..(r + 1) * w1_step]);
    }

    // 5. c_tilde' <- H(mu || w1Encode(w'1), lambda / 4)
    let mut c_tilde_prime = [0u8; C_TILDE_LEN];
    let mut h_c = Shake256::new();
    h_c.update(mu);
    h_c.update(&w1_encoded);
    h_c.finalize_xof().squeeze(&mut c_tilde_prime);

    if ct_eq_slice(c_tilde, &c_tilde_prime).into_bool() {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}
