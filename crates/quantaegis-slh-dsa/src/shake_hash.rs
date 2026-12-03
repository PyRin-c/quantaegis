//! FIPS 205 Section 11.1: SHAKE256 tweakable hash instantiations
//! (`H_msg`, `PRF`, `PRF_msg`, `F`, `H`, `T_l`).

use quantaegis_sha3::Shake256;

use crate::address::Adrs;

/// `PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n)`.
#[inline]
pub(crate) fn prf<const N: usize>(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut h = Shake256::new();
    h.update(pk_seed);
    h.update(adrs.as_bytes());
    h.update(sk_seed);
    let mut out = [0u8; N];
    h.finalize_xof().squeeze(&mut out);
    out
}

/// `F(PK.seed, ADRS, M1) = SHAKE256(PK.seed || ADRS || M1, 8n)`.
#[inline]
pub(crate) fn hash_f<const N: usize>(pk_seed: &[u8; N], adrs: &Adrs, m1: &[u8; N]) -> [u8; N] {
    let mut h = Shake256::new();
    h.update(pk_seed);
    h.update(adrs.as_bytes());
    h.update(m1);
    let mut out = [0u8; N];
    h.finalize_xof().squeeze(&mut out);
    out
}

/// `H(PK.seed, ADRS, left || right) = SHAKE256(PK.seed || ADRS || left || right, 8n)`.
#[inline]
pub(crate) fn hash_h<const N: usize>(
    pk_seed: &[u8; N],
    adrs: &Adrs,
    left: &[u8; N],
    right: &[u8; N],
) -> [u8; N] {
    let mut h = Shake256::new();
    h.update(pk_seed);
    h.update(adrs.as_bytes());
    h.update(left);
    h.update(right);
    let mut out = [0u8; N];
    h.finalize_xof().squeeze(&mut out);
    out
}

/// Starts a streaming `T_l(PK.seed, ADRS, ...)` hash sponge absorbing `PK.seed || ADRS`.
#[inline]
pub(crate) fn start_t_l<const N: usize>(pk_seed: &[u8; N], adrs: &Adrs) -> Shake256 {
    let mut h = Shake256::new();
    h.update(pk_seed);
    h.update(adrs.as_bytes());
    h
}

/// Finishes a streaming `T_l` sponge, squeezing `N` bytes.
#[inline]
pub(crate) fn finish_t_l<const N: usize>(h: Shake256) -> [u8; N] {
    let mut out = [0u8; N];
    h.finalize_xof().squeeze(&mut out);
    out
}

/// `PRF_msg(SK.prf, opt_rand, M') = SHAKE256(SK.prf || opt_rand || M', 8n)`.
///
/// Accepts optional Pure SLH-DSA prefix (`Some((ctx, msg))` for `0x00 || len(ctx) || ctx || msg`,
/// or `None` when `msg` is already `M'` in `slh_sign_internal`).
pub(crate) fn prf_msg<const N: usize>(
    sk_prf: &[u8; N],
    opt_rand: &[u8; N],
    pure_ctx: Option<&[u8]>,
    msg: &[u8],
) -> [u8; N] {
    let mut h = Shake256::new();
    h.update(sk_prf);
    h.update(opt_rand);
    if let Some(ctx) = pure_ctx {
        #[allow(clippy::cast_possible_truncation)]
        let prefix = [0u8, ctx.len() as u8];
        h.update(&prefix);
        h.update(ctx);
    }
    h.update(msg);
    let mut out = [0u8; N];
    h.finalize_xof().squeeze(&mut out);
    out
}

/// `H_msg(R, PK.seed, PK.root, M') = SHAKE256(R || PK.seed || PK.root || M', 8m)`.
pub(crate) fn h_msg<const N: usize, const M: usize>(
    r: &[u8; N],
    pk_seed: &[u8; N],
    pk_root: &[u8; N],
    pure_ctx: Option<&[u8]>,
    msg: &[u8],
) -> [u8; M] {
    let mut h = Shake256::new();
    h.update(r);
    h.update(pk_seed);
    h.update(pk_root);
    if let Some(ctx) = pure_ctx {
        #[allow(clippy::cast_possible_truncation)]
        let prefix = [0u8, ctx.len() as u8];
        h.update(&prefix);
        h.update(ctx);
    }
    h.update(msg);
    let mut out = [0u8; M];
    h.finalize_xof().squeeze(&mut out);
    out
}
