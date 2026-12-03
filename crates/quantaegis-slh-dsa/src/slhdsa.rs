//! Generic FIPS 205 SLH-DSA core (Algorithms 18–25) parameterized over compile-time constants.

use quantaegis_core::{Error, Result, Zeroize, ct::ct_eq_slice};

use crate::address::{Adrs, FORS_TREE};
use crate::fors::{fors_pk_from_sig, fors_sign_and_pk};
use crate::hypertree::{ht_sign, ht_verify, xmss_treehash};
use crate::params::MAX_CTX_LEN;
use crate::shake_hash::{h_msg, prf_msg};

/// Big-endian byte slice to `u64` (`toInt`, FIPS 205 Algorithm 2, for `bytes.len() <= 8`).
#[inline]
fn to_int_u64(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}

/// Splits `H_msg` digest into `(md_len, idx_tree, idx_leaf)` per FIPS 205 Algorithms 19 & 20.
fn split_digest<const H: usize, const HP: usize, const A: usize, const K: usize>(
    digest: &[u8],
) -> (&[u8], u64, u32) {
    let ka_len = (K * A).div_ceil(8);
    let tree_bits = H - HP;
    let tree_len = tree_bits.div_ceil(8);
    let leaf_len = HP.div_ceil(8);

    let md = &digest[..ka_len];
    let tmp_tree = &digest[ka_len..ka_len + tree_len];
    let tmp_leaf = &digest[ka_len + tree_len..ka_len + tree_len + leaf_len];

    let tree_mask = if tree_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << tree_bits) - 1
    };
    let leaf_mask = (1u64 << HP) - 1;

    let idx_tree = to_int_u64(tmp_tree) & tree_mask;
    #[allow(clippy::cast_possible_truncation)]
    let idx_leaf = (to_int_u64(tmp_leaf) & leaf_mask) as u32;
    (md, idx_tree, idx_leaf)
}

/// FIPS 205 Algorithm 18: `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`.
///
/// Returns `(pk = PK.seed || PK.root, sk = SK.seed || SK.prf || PK.seed || PK.root)`.
pub(crate) fn keygen_internal<
    const N: usize,
    const D: usize,
    const HP: usize,
    const WOTS_LEN: usize,
    const PK_LEN: usize,
    const SK_LEN: usize,
>(
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
) -> ([u8; PK_LEN], [u8; SK_LEN]) {
    debug_assert_eq!(PK_LEN, 2 * N);
    debug_assert_eq!(SK_LEN, 4 * N);

    let mut adrs = Adrs::zero();
    #[allow(clippy::cast_possible_truncation)]
    adrs.set_layer_address((D - 1) as u32);
    let pk_root = xmss_treehash::<N, HP, WOTS_LEN>(sk_seed, pk_seed, &adrs, None);

    let mut pk = [0u8; PK_LEN];
    pk[..N].copy_from_slice(pk_seed);
    pk[N..2 * N].copy_from_slice(&pk_root);

    let mut sk = [0u8; SK_LEN];
    sk[..N].copy_from_slice(sk_seed);
    sk[N..2 * N].copy_from_slice(sk_prf);
    sk[2 * N..3 * N].copy_from_slice(pk_seed);
    sk[3 * N..4 * N].copy_from_slice(&pk_root);

    (pk, sk)
}

/// Validates Pure SLH-DSA context length (`<= 255`).
#[inline]
pub(crate) fn check_ctx(ctx: &[u8]) -> Result<()> {
    if ctx.len() > MAX_CTX_LEN {
        return Err(Error::InvalidLength {
            expected: MAX_CTX_LEN,
            actual: ctx.len(),
        });
    }
    Ok(())
}

/// FIPS 205 Algorithm 19: `slh_sign_internal(M', SK, opt_rand)` (writing directly into `sig_out`).
///
/// - Pass `pure_ctx = Some(ctx)` for Pure SLH-DSA (Algorithm 22, streaming `0x00 || len(ctx) || ctx || msg`).
/// - Pass `pure_ctx = None` for internal `slh_sign_internal(M', SK, opt_rand)`.
/// - Pass `opt_rand = Some(rand_n)` for hedged signing, or `None` for deterministic (`opt_rand = PK.seed`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_into<
    const N: usize,
    const H: usize,
    const D: usize,
    const HP: usize,
    const A: usize,
    const K: usize,
    const M: usize,
    const WOTS_LEN: usize,
    const SK_LEN: usize,
    const SIG_LEN: usize,
>(
    sk: &[u8; SK_LEN],
    pure_ctx: Option<&[u8]>,
    msg: &[u8],
    opt_rand: Option<&[u8; N]>,
    sig_out: &mut [u8; SIG_LEN],
) {
    debug_assert_eq!(SK_LEN, 4 * N);
    let fors_bytes = K * (1 + A) * N;
    let ht_bytes = D * (WOTS_LEN + HP) * N;
    debug_assert_eq!(SIG_LEN, N + fors_bytes + ht_bytes);

    let mut sk_seed = [0u8; N];
    let mut sk_prf = [0u8; N];
    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    sk_seed.copy_from_slice(&sk[..N]);
    sk_prf.copy_from_slice(&sk[N..2 * N]);
    pk_seed.copy_from_slice(&sk[2 * N..3 * N]);
    pk_root.copy_from_slice(&sk[3 * N..4 * N]);

    let rand_slice = opt_rand.unwrap_or(&pk_seed);
    let r = prf_msg(&sk_prf, rand_slice, pure_ctx, msg);
    sig_out[..N].copy_from_slice(&r);

    let digest = h_msg::<N, M>(&r, &pk_seed, &pk_root, pure_ctx, msg);
    let (md, idx_tree, idx_leaf) = split_digest::<H, HP, A, K>(&digest);

    let mut adrs = Adrs::zero();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let pk_fors = fors_sign_and_pk::<N, A, K>(
        md,
        &sk_seed,
        &pk_seed,
        &adrs,
        &mut sig_out[N..N + fors_bytes],
    );

    ht_sign::<N, D, HP, WOTS_LEN>(
        &pk_fors,
        &sk_seed,
        &pk_seed,
        idx_tree,
        idx_leaf,
        &mut sig_out[N + fors_bytes..],
    );

    sk_seed.zeroize();
    sk_prf.zeroize();
}

/// FIPS 205 Algorithm 20: `slh_verify_internal(M', SIG, PK)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_raw<
    const N: usize,
    const H: usize,
    const D: usize,
    const HP: usize,
    const A: usize,
    const K: usize,
    const M: usize,
    const WOTS_LEN: usize,
    const PK_LEN: usize,
    const SIG_LEN: usize,
>(
    pk: &[u8; PK_LEN],
    pure_ctx: Option<&[u8]>,
    msg: &[u8],
    sig: &[u8; SIG_LEN],
) -> Result<()> {
    debug_assert_eq!(PK_LEN, 2 * N);
    let fors_bytes = K * (1 + A) * N;
    let ht_bytes = D * (WOTS_LEN + HP) * N;
    debug_assert_eq!(SIG_LEN, N + fors_bytes + ht_bytes);

    let mut pk_seed = [0u8; N];
    let mut pk_root = [0u8; N];
    pk_seed.copy_from_slice(&pk[..N]);
    pk_root.copy_from_slice(&pk[N..2 * N]);

    let mut r = [0u8; N];
    r.copy_from_slice(&sig[..N]);

    let digest = h_msg::<N, M>(&r, &pk_seed, &pk_root, pure_ctx, msg);
    let (md, idx_tree, idx_leaf) = split_digest::<H, HP, A, K>(&digest);

    let mut adrs = Adrs::zero();
    adrs.set_tree_address(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_key_pair_address(idx_leaf);

    let pk_fors = fors_pk_from_sig::<N, A, K>(&sig[N..N + fors_bytes], md, &pk_seed, &adrs);
    let root = ht_verify::<N, D, HP, WOTS_LEN>(
        &pk_fors,
        &sig[N + fors_bytes..],
        &pk_seed,
        idx_tree,
        idx_leaf,
    );

    if ct_eq_slice(&root, &pk_root).into_bool() {
        Ok(())
    } else {
        Err(Error::InvalidSignature)
    }
}
