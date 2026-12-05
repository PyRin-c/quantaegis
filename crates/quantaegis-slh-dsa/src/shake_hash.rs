//! FIPS 205 Section 11.1: SHAKE256 tweakable hash instantiations
//! (`H_msg`, `PRF`, `PRF_msg`, `F`, `H`, `T_l`).

use quantaegis_sha3::Shake256;

use crate::address::Adrs;

/// `PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed || ADRS || SK.seed, 8n)`.
#[inline]
pub(crate) fn prf<const N: usize>(pk_seed: &[u8; N], sk_seed: &[u8; N], adrs: &Adrs) -> [u8; N] {
    let mut out = [0u8; N];
    Shake256::xof_chunks(&[pk_seed, adrs.as_bytes(), sk_seed], &mut out);
    out
}

/// `F(PK.seed, ADRS, M1) = SHAKE256(PK.seed || ADRS || M1, 8n)`.
#[inline]
pub(crate) fn hash_f<const N: usize>(pk_seed: &[u8; N], adrs: &Adrs, m1: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    Shake256::xof_chunks(&[pk_seed, adrs.as_bytes(), m1], &mut out);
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
    let mut out = [0u8; N];
    Shake256::xof_chunks(&[pk_seed, adrs.as_bytes(), left, right], &mut out);
    out
}

/// Initializes a caller-owned `T_l(PK.seed, ADRS, ...)` hash sponge in place without moving the
/// sponge by value across stack frames.
#[inline]
pub(crate) fn init_t_l<const N: usize>(h: &mut Shake256, pk_seed: &[u8; N], adrs: &Adrs) {
    h.update(pk_seed);
    h.update(adrs.as_bytes());
}

/// Finishes a caller-owned `T_l` sponge in place via `&mut`, squeezing `N` bytes without moving
/// the sponge by value onto a callee's stack frame.
#[inline]
pub(crate) fn finish_t_l<const N: usize>(h: &mut Shake256) -> [u8; N] {
    let mut out = [0u8; N];
    h.finalize_xof_into(&mut out);
    out
}

/// `PRF_msg(SK.prf, opt_rand, M') = SHAKE256(SK.prf || opt_rand || M', 8n)`.
///
/// Accepts optional Pure SLH-DSA prefix (`Some((ctx, msg))` for `0x00 || len(ctx) || ctx || msg`,
/// or `None` when `msg` is already `M'` in `slh_sign_internal`).
///
/// Uses in-place [`Shake256::xof_chunks`] so the sponge absorbing `SK.prf` is never copied by
/// value onto a callee's stack frame before zeroization.
pub(crate) fn prf_msg<const N: usize>(
    sk_prf: &[u8; N],
    opt_rand: &[u8; N],
    pure_ctx: Option<&[u8]>,
    msg: &[u8],
) -> [u8; N] {
    let mut out = [0u8; N];
    if let Some(ctx) = pure_ctx {
        #[allow(clippy::cast_possible_truncation)]
        let prefix = [0u8, ctx.len() as u8];
        Shake256::xof_chunks(&[sk_prf, opt_rand, &prefix, ctx, msg], &mut out);
    } else {
        Shake256::xof_chunks(&[sk_prf, opt_rand, msg], &mut out);
    }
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
    let mut out = [0u8; M];
    if let Some(ctx) = pure_ctx {
        #[allow(clippy::cast_possible_truncation)]
        let prefix = [0u8, ctx.len() as u8];
        Shake256::xof_chunks(&[r, pk_seed, pk_root, &prefix, ctx, msg], &mut out);
    } else {
        Shake256::xof_chunks(&[r, pk_seed, pk_root, msg], &mut out);
    }
    out
}
