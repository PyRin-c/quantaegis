//! Generic FIPS 204 ML-DSA core implementation (Algorithms 1–3 & 6–8).
//!
//! Parameterized over compile-time FIPS 204 parameter constants so all buffers live on the stack
//! with zero heap allocation (`#![no_std]`, no `alloc`) and zero external dependencies.
//!
//! By default, matrix `A_hat` is generated on the fly row-by-row across keygen, signing, and
//! verification so stack usage remains well below the 128 KiB default worker-thread stack limit on musl/Alpine
//! Linux and embedded targets, even for ML-DSA-87.

use quantaegis_core::{Error, Result, SecretBytes, Zeroize, ct::ct_eq_slice};
use quantaegis_sha3::Shake256;

use crate::field::{abs_i32_ct, add_mod, neg_mod};
use crate::ntt::{inv_ntt, ntt};
use crate::packing::{
    eta_poly_len, hint_bit_pack, hint_bit_unpack, pack_eta, pack_t0, pack_t1, pack_w1, pack_z,
    unpack_eta, unpack_t0, unpack_t1, unpack_z, w1_poly_len, z_poly_len,
};
use crate::params::{MAX_CTX_LEN, MU_LEN, N, RND_LEN, SEED_LEN, T0_POLY_LEN, T1_POLY_LEN, TR_LEN};
use crate::poly::Poly;
use crate::rounding::{high_bits, low_bits, make_hint, power2round, use_hint};
use crate::sampling::{expand_mask_poly, rej_bounded_poly, rej_ntt_poly, sample_in_ball};

/// Decoded secret key components (zeroized on drop).
struct DecodedSk<const K: usize, const L: usize> {
    rho: [u8; 32],
    key_k: [u8; 32],
    s1: [Poly; L],
    s2: [Poly; K],
    t0: [Poly; K],
}

impl<const K: usize, const L: usize> DecodedSk<K, L> {
    const fn zero() -> Self {
        Self {
            rho: [0u8; 32],
            key_k: [0u8; 32],
            s1: [const { Poly::zero() }; L],
            s2: [const { Poly::zero() }; K],
            t0: [const { Poly::zero() }; K],
        }
    }
}

impl<const K: usize, const L: usize> Drop for DecodedSk<K, L> {
    fn drop(&mut self) {
        self.rho.zeroize();
        self.key_k.zeroize();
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

/// Decodes and validates `sk` directly into `out` (FIPS 204 Algorithm 25 `skDecode`).
///
/// Using an out-parameter avoids constructing a second `DecodedSk` copy on the stack.
fn sk_decode_into<const K: usize, const L: usize, const ETA: u32, const SK_LEN: usize>(
    sk: &[u8; SK_LEN],
    out: &mut DecodedSk<K, L>,
) -> Result<()> {
    let mut off = 0usize;
    out.rho.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    out.key_k.copy_from_slice(&sk[off..off + 32]);
    off += 32;
    // Skip `tr` (already read directly via `sk_tr` when computing `mu`).
    off += TR_LEN;

    let eta_len = eta_poly_len::<ETA>();
    for poly in &mut out.s1 {
        *poly = unpack_eta::<ETA>(&sk[off..off + eta_len])?;
        off += eta_len;
    }
    for poly in &mut out.s2 {
        *poly = unpack_eta::<ETA>(&sk[off..off + eta_len])?;
        off += eta_len;
    }
    for poly in &mut out.t0 {
        let t0_bytes: &[u8; T0_POLY_LEN] = sk[off..off + T0_POLY_LEN]
            .try_into()
            .map_err(|_| Error::InvalidSigningKey)?;
        *poly = unpack_t0(t0_bytes);
        off += T0_POLY_LEN;
    }
    debug_assert_eq!(off, SK_LEN);
    Ok(())
}

/// Validates an encoded signing key without allocating a full `DecodedSk` on the stack
/// (checks every `s1` and `s2` polynomial coefficient bound).
pub(crate) fn validate_sk<const K: usize, const L: usize, const ETA: u32, const SK_LEN: usize>(
    sk: &[u8; SK_LEN],
) -> Result<()> {
    let eta_len = eta_poly_len::<ETA>();
    let mut off = 32 + 32 + TR_LEN;
    for _ in 0..(L + K) {
        let mut poly = unpack_eta::<ETA>(&sk[off..off + eta_len])?;
        poly.zeroize();
        off += eta_len;
    }
    debug_assert_eq!(off + K * T0_POLY_LEN, SK_LEN);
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
    h.finalize_xof_into(&mut mu);
    Ok(mu)
}

/// Computes `mu = SHAKE256(tr || M', 64)` for internal FIPS 204 interfaces.
#[cfg(feature = "hazmat")]
pub(crate) fn compute_internal_mu(tr: &[u8; TR_LEN], msg_prime: &[u8]) -> [u8; MU_LEN] {
    let mut h = Shake256::new();
    h.update(tr);
    h.update(msg_prime);
    let mut mu = [0u8; MU_LEN];
    h.finalize_xof_into(&mut mu);
    mu
}

/// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`, writing `pk` and `sk` directly into
/// caller-owned storage without allocating serialized secret-key copies on the stack.
#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
pub(crate) fn keygen_internal_into<
    const K: usize,
    const L: usize,
    const ETA: u32,
    const PK_LEN: usize,
    const SK_LEN: usize,
>(
    xi: &[u8; SEED_LEN],
    pk: &mut [u8; PK_LEN],
    sk: &mut [u8; SK_LEN],
) {
    // 1. (rho, rho', K) <- H(xi || IntegerToBytes(k, 1) || IntegerToBytes(l, 1), 128)
    let mut expanded = SecretBytes::new([0u8; 128]);
    #[allow(clippy::cast_possible_truncation)]
    let domain = [K as u8, L as u8];
    Shake256::xof_chunks(&[xi, &domain], expanded.expose_secret_mut());

    let mut rho = [0u8; 32];
    let mut rho_prime = SecretBytes::new([0u8; 64]);
    rho.copy_from_slice(&expanded.expose_secret()[0..32]);
    rho_prime
        .expose_secret_mut()
        .copy_from_slice(&expanded.expose_secret()[32..96]);

    // Write `rho` into pk[0..32] and `rho || K` into sk[0..64].
    pk[..32].copy_from_slice(&rho);
    sk[0..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&expanded.expose_secret()[96..128]);
    expanded.zeroize();

    // 2. Sample s1, pack directly into sk, and transform s1 -> s1_hat in-place.
    let eta_len = eta_poly_len::<ETA>();
    let mut sk_off = 32 + 32 + TR_LEN;
    let mut s1_hat: [Poly; L] = [const { Poly::zero() }; L];
    for (r, poly) in s1_hat.iter_mut().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let nonce = r as u16;
        *poly = rej_bounded_poly::<ETA>(rho_prime.expose_secret(), nonce);
        pack_eta::<ETA>(poly, &mut sk[sk_off..sk_off + eta_len]);
        sk_off += eta_len;
        ntt(poly);
    }

    // 3. Stream s2, A_hat, t1, and t0 row-by-row directly into pk and sk (minimal stack RAM).
    let t0_base = sk_off + K * eta_len;
    let mut acc_u64 = [0u64; N];
    let mut acc = Poly::zero();
    let mut t1_row = Poly::zero();
    let mut t0_row = [0i32; N];
    for r in 0..K {
        #[allow(clippy::cast_possible_truncation)]
        let mut s2_r = rej_bounded_poly::<ETA>(rho_prime.expose_secret(), (r + L) as u16);
        pack_eta::<ETA>(&s2_r, &mut sk[sk_off..sk_off + eta_len]);
        sk_off += eta_len;

        acc_u64.fill(0);
        for (s, s1_s) in s1_hat.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let a_rs = rej_ntt_poly(&rho, s as u8, r as u8);
            Poly::pointwise_mul_acc_u64(&mut acc_u64, &a_rs.coeffs, s1_s);
        }
        acc.reduce_from_u64_acc(&acc_u64);
        inv_ntt(&mut acc);
        acc.add_assign(&s2_r);
        s2_r.zeroize();

        // (t1[r], t0[r]) <- Power2Round(t[r]) and pack immediately.
        for j in 0..N {
            let (hi, lo) = power2round(acc.coeffs[j]);
            t1_row.coeffs[j] = hi;
            t0_row[j] = lo;
        }
        pack_t1(
            &t1_row,
            &mut pk[32 + r * T1_POLY_LEN..32 + (r + 1) * T1_POLY_LEN],
        );
        pack_t0(
            &t0_row,
            &mut sk[t0_base + r * T0_POLY_LEN..t0_base + (r + 1) * T0_POLY_LEN],
        );
    }
    debug_assert_eq!(t0_base + K * T0_POLY_LEN, SK_LEN);

    // 4. tr <- H(pk, 64) stored in sk[64..128]
    Shake256::xof(pk, &mut sk[64..64 + TR_LEN]);

    // Zeroize all sensitive locals before returning.
    rho_prime.zeroize();
    acc_u64.zeroize();
    acc.zeroize();
    t0_row.zeroize();
    for p in &mut s1_hat {
        p.zeroize();
    }
}

/// FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal`) operating on a precomputed 64-byte `mu`,
/// writing the encoded signature directly into `sig_out`.
///
/// Used by Pure ML-DSA (`Sign` / `sign_into`), internal `Sign_internal`, and RFC 9881
/// `ExternalMu` signing.
///
/// Uses caller-owned storage for the public matrix when supplied and streams it otherwise.
/// Computes `s1_hat`/`s2_hat`/`t0_hat`, `z`, `w - cs2`, and `ct0` in-place.
#[allow(clippy::too_many_lines, clippy::needless_range_loop)]
pub(crate) fn sign_mu_internal_into<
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
    sig_out: &mut [u8; SIG_LEN],
    mut matrix: Option<&mut [[u32; N]]>,
) -> Result<()> {
    debug_assert!(matrix.as_ref().is_none_or(|entries| entries.len() == K * L));
    let mut decoded = DecodedSk::<K, L>::zero();
    sk_decode_into::<K, L, ETA, SK_LEN>(sk, &mut decoded)?;

    // FIPS 204 Algorithm 7, line 2: ExpandA(rho) from the public seed, before sampling y.
    // The caller has already checked the workspace length and no secret data is written to it.
    if let Some(entries) = matrix.as_deref_mut() {
        // Bound the row count by K to avoid dividing the slice length in downstream wasm builds.
        for r in 0..K {
            let row = &mut entries[r * L..(r + 1) * L];
            for (s, a_rs) in row.iter_mut().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                let polynomial = rej_ntt_poly(&decoded.rho, s as u8, r as u8);
                *a_rs = polynomial.coeffs;
            }
        }
    }

    // Transform s1, s2, t0 to NTT domain in-place (zeroized automatically on drop).
    for p in &mut decoded.s1 {
        ntt(p);
    }
    for p in &mut decoded.s2 {
        ntt(p);
    }
    for p in &mut decoded.t0 {
        ntt(p);
    }

    // rho'' <- H(K || rnd || mu, 64)
    let mut rho_pp = [0u8; 64];
    Shake256::xof_chunks(&[&decoded.key_k, rnd, mu], &mut rho_pp);

    let mut kappa = 0u16;
    let w1_step = w1_poly_len::<GAMMA2>();
    let z_step = z_poly_len::<GAMMA1>();
    let mut y: [Poly; L] = [const { Poly::zero() }; L];
    let mut y_hat: [Poly; L] = [const { Poly::zero() }; L];
    let mut w: [Poly; K] = [const { Poly::zero() }; K];
    let mut w1_encoded = [0u8; W1_LEN];
    let mut c_tilde = [0u8; C_TILDE_LEN];
    let mut hints = [[0u8; N]; K];
    let mut tmp = Poly::zero();
    let mut acc_u64 = [0u64; N];

    let result = loop {
        // 1. y <- ExpandMask(rho'', kappa), and compute y_hat <- NTT(y).
        for r in 0..L {
            #[allow(clippy::cast_possible_truncation)]
            let nonce = kappa.wrapping_add(r as u16);
            y[r] = expand_mask_poly::<GAMMA1>(&rho_pp, nonce);
            y_hat[r].copy_from(&y[r]);
            ntt(&mut y_hat[r]);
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

        // 2. w <- INTT(A_hat * NTT(y)) row-by-row.
        for r in 0..K {
            acc_u64.fill(0);
            if let Some(entries) = &matrix {
                for (a_rs, y_s) in entries[r * L..(r + 1) * L].iter().zip(&y_hat) {
                    Poly::pointwise_mul_acc_u64(&mut acc_u64, a_rs, y_s);
                }
            } else {
                for (s, y_s) in y_hat.iter().enumerate() {
                    #[allow(clippy::cast_possible_truncation)]
                    let a_rs = rej_ntt_poly(&decoded.rho, s as u8, r as u8);
                    Poly::pointwise_mul_acc_u64(&mut acc_u64, &a_rs.coeffs, y_s);
                }
            }
            w[r].reduce_from_u64_acc(&acc_u64);
            inv_ntt(&mut w[r]);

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

        // 5. cs1 <- INTT(c_hat * s1_hat), z <- y + cs1 (computed in-place in `y`)
        // 6. cs2 <- INTT(c_hat * s2_hat), w_minus_cs2 <- w - cs2 (computed in-place in `w`),
        //    r0 <- LowBits(w - cs2)
        // Evaluate BOTH norm checks completely (no short-circuiting) to minimize rejection timing skew.
        let mut reject_first = 0u32;
        for i in 0..L {
            tmp.pointwise_mul_into(&c_hat, &decoded.s1[i]);
            inv_ntt(&mut tmp);
            y[i].add_assign(&tmp);
            reject_first |= y[i].exceeds_norm(GAMMA1 - BETA);
        }
        for i in 0..K {
            tmp.pointwise_mul_into(&c_hat, &decoded.s2[i]);
            inv_ntt(&mut tmp);
            w[i].sub_assign(&tmp);
            for j in 0..N {
                let r0 = low_bits::<GAMMA2>(w[i].coeffs[j]);
                let abs_r0 = abs_i32_ct(r0);
                let (_, lt) = abs_r0.overflowing_sub(GAMMA2 - BETA);
                reject_first |= u32::from(!lt);
            }
        }
        if reject_first != 0 {
            continue;
        }

        // 7. ct0 <- INTT(c_hat * t0_hat) (per-row in `tmp`)
        // 8. h <- MakeHint(-ct0, (w - cs2) + ct0)
        // Evaluate BOTH ||ct0||_inf >= gamma2 and weight(h) > omega without short-circuiting.
        let mut reject_second = 0u32;
        let mut hint_weight = 0usize;
        for i in 0..K {
            tmp.pointwise_mul_into(&c_hat, &decoded.t0[i]);
            inv_ntt(&mut tmp);
            reject_second |= tmp.exceeds_norm(GAMMA2);

            for j in 0..N {
                let c_j = tmp.coeffs[j];
                let bit = make_hint::<GAMMA2>(neg_mod(c_j), add_mod(w[i].coeffs[j], c_j));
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

        // 9. sigma <- sigEncode(c_tilde, z, h) (where `y` holds `z`)
        let mut off = 0usize;
        sig_out[off..off + C_TILDE_LEN].copy_from_slice(&c_tilde);
        off += C_TILDE_LEN;
        for z_i in &y {
            pack_z::<GAMMA1>(z_i, &mut sig_out[off..off + z_step]);
            off += z_step;
        }
        hint_bit_pack::<K, OMEGA>(&hints, &mut sig_out[off..off + OMEGA + K]);
        off += OMEGA + K;
        debug_assert_eq!(off, SIG_LEN);
        break Ok(());
    };

    // Zeroize all sensitive signing state before returning (`decoded` is zeroized on drop).
    rho_pp.zeroize();
    tmp.zeroize();
    acc_u64.zeroize();
    for p in &mut y {
        p.zeroize();
    }
    for p in &mut y_hat {
        p.zeroize();
    }
    for p in &mut w {
        p.zeroize();
    }

    result
}

/// FIPS 204 Algorithm 7 (`ML-DSA.Sign_internal`) returning an owned signature array.
#[allow(clippy::too_many_lines)]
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
    let mut sig = [0u8; SIG_LEN];
    sign_mu_internal_into::<
        K,
        L,
        ETA,
        TAU,
        BETA,
        GAMMA1,
        GAMMA2,
        OMEGA,
        C_TILDE_LEN,
        W1_LEN,
        SK_LEN,
        SIG_LEN,
    >(sk, mu, rnd, &mut sig, None)?;
    Ok(sig)
}

/// Computes `tr = SHAKE256(pk, 64)` from an encoded public key.
pub(crate) fn compute_tr(pk: &[u8]) -> [u8; TR_LEN] {
    let mut tr = [0u8; TR_LEN];
    Shake256::xof(pk, &mut tr);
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
    // 1. Extract rho from pk[0..32]; t1 rows are unpacked on the fly below.
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[..32]);

    // 2. (c_tilde, z, h) <- sigDecode(sig)
    let mut off = 0usize;
    let c_tilde = &sig[off..off + C_TILDE_LEN];
    off += C_TILDE_LEN;

    let z_step = z_poly_len::<GAMMA1>();
    let mut z_hat: [Poly; L] = [const { Poly::zero() }; L];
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
    let mut acc_u64 = [0u64; N];
    let mut acc = Poly::zero();
    let mut ct1 = Poly::zero();
    for r in 0..K {
        acc_u64.fill(0);
        for (s, z_s) in z_hat.iter().enumerate() {
            #[allow(clippy::cast_possible_truncation)]
            let a_rs = rej_ntt_poly(&rho, s as u8, r as u8);
            Poly::pointwise_mul_acc_u64(&mut acc_u64, &a_rs.coeffs, z_s);
        }
        acc.reduce_from_u64_acc(&acc_u64);

        let start = 32 + r * T1_POLY_LEN;
        let mut t1_shifted = unpack_t1(&pk[start..start + T1_POLY_LEN]);
        t1_shifted.shift_left_d_assign();
        ntt(&mut t1_shifted);
        ct1.pointwise_mul_into(&c_hat, &t1_shifted);
        acc.sub_assign(&ct1);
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
