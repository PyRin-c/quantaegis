//! FIPS 205 Section 8: FORS (Forest of Random Subsets, Algorithms 14–17).

use quantaegis_core::Zeroize;
use quantaegis_sha3::Shake256;

use crate::address::{Adrs, FORS_PRF, FORS_ROOTS};
use crate::shake_hash::{finish_t_l, hash_f, hash_h, init_t_l, prf};
use crate::wots::base_2b;

/// Maximum FORS tree height `a` across all FIPS 205 parameter sets (`14` for 192s / 256s).
const MAX_FORS_A: usize = 14;

/// FIPS 205 Algorithm 14: `fors_skGen(SK.seed, PK.seed, ADRS, idx)`.
#[inline]
fn fors_sk_gen<const N: usize>(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
    idx: u32,
) -> [u8; N] {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    sk_adrs.set_tree_index(idx);
    prf(pk_seed, sk_seed, &sk_adrs)
}

/// FIPS 205 Algorithms 15–17 combined single-pass FORS signature + FORS public key derivation.
///
/// Writes `K * (1 + A) * N` bytes into `sig_out` and returns the `N`-byte FORS public key
/// (`T_k(PK.seed, FORS_ROOTS, root[0] || ... || root[K-1])`).
///
/// Expects `adrs` to have `layer = 0`, `tree = idx_tree`, `type = FORS_TREE`, and
/// `keypair = idx_leaf` already set.
pub(crate) fn fors_sign_and_pk<const N: usize, const A: usize, const K: usize>(
    md: &[u8],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
    sig_out: &mut [u8],
) -> [u8; N] {
    debug_assert!(A <= MAX_FORS_A);
    debug_assert_eq!(sig_out.len(), K * (1 + A) * N);

    let mut indices = [0u32; K];
    base_2b(md, A, &mut indices);

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    let mut pk_hasher = Shake256::new();
    init_t_l(&mut pk_hasher, pk_seed, &pk_adrs);

    let mut tree_adrs = *adrs;
    let leaves_per_tree = 1u32 << A;
    let tree_sig_stride = (1 + A) * N;

    let mut stack = [[0u8; N]; MAX_FORS_A + 1];
    let mut heights = [0usize; MAX_FORS_A + 1];

    for (tree_idx, &target_offset) in indices.iter().enumerate() {
        let tree_sig = &mut sig_out[tree_idx * tree_sig_stride..(tree_idx + 1) * tree_sig_stride];
        #[allow(clippy::cast_possible_truncation)]
        let base_leaf = (tree_idx as u32) << A;
        let mut sp = 0usize;

        for leaf_local in 0..leaves_per_tree {
            let global_leaf = base_leaf + leaf_local;
            let mut sk_val = fors_sk_gen(sk_seed, pk_seed, adrs, global_leaf);
            if leaf_local == target_offset {
                tree_sig[..N].copy_from_slice(&sk_val);
            }
            tree_adrs.set_tree_height(0);
            tree_adrs.set_tree_index(global_leaf);
            let mut node = hash_f(pk_seed, &tree_adrs, &sk_val);
            sk_val.zeroize();

            let mut cur_h = 0usize;
            let mut cur_local = leaf_local;

            loop {
                if cur_h < A && cur_local == ((target_offset >> cur_h) ^ 1) {
                    let auth_off = (1 + cur_h) * N;
                    tree_sig[auth_off..auth_off + N].copy_from_slice(&node);
                }

                if sp > 0 && heights[sp - 1] == cur_h {
                    sp -= 1;
                    let left = stack[sp];
                    cur_h += 1;
                    cur_local >>= 1;
                    #[allow(clippy::cast_possible_truncation)]
                    let global_node = ((tree_idx as u32) << (A - cur_h)) + cur_local;
                    #[allow(clippy::cast_possible_truncation)]
                    tree_adrs.set_tree_height(cur_h as u32);
                    tree_adrs.set_tree_index(global_node);
                    node = hash_h(pk_seed, &tree_adrs, &left, &node);
                } else {
                    stack[sp] = node;
                    heights[sp] = cur_h;
                    sp += 1;
                    break;
                }
            }
        }

        debug_assert_eq!(sp, 1);
        pk_hasher.update(&stack[0]);
    }

    finish_t_l(&mut pk_hasher)
}

/// FIPS 205 Algorithm 17: `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)`.
pub(crate) fn fors_pk_from_sig<const N: usize, const A: usize, const K: usize>(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    debug_assert_eq!(sig_fors.len(), K * (1 + A) * N);

    let mut indices = [0u32; K];
    base_2b(md, A, &mut indices);

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.set_key_pair_address(adrs.get_key_pair_address());
    let mut pk_hasher = Shake256::new();
    init_t_l(&mut pk_hasher, pk_seed, &pk_adrs);

    let mut tree_adrs = *adrs;
    let tree_sig_stride = (1 + A) * N;

    for (tree_idx, &target_offset) in indices.iter().enumerate() {
        let tree_sig = &sig_fors[tree_idx * tree_sig_stride..(tree_idx + 1) * tree_sig_stride];
        #[allow(clippy::cast_possible_truncation)]
        let mut node_idx = ((tree_idx as u32) << A) + target_offset;

        let mut sk_val = [0u8; N];
        sk_val.copy_from_slice(&tree_sig[..N]);
        tree_adrs.set_tree_height(0);
        tree_adrs.set_tree_index(node_idx);
        let mut node = hash_f(pk_seed, &tree_adrs, &sk_val);

        for j in 0..A {
            let auth_off = (1 + j) * N;
            let mut auth_node = [0u8; N];
            auth_node.copy_from_slice(&tree_sig[auth_off..auth_off + N]);

            let is_right = (node_idx & 1) != 0;
            node_idx >>= 1;
            #[allow(clippy::cast_possible_truncation)]
            tree_adrs.set_tree_height((j + 1) as u32);
            tree_adrs.set_tree_index(node_idx);
            node = if is_right {
                hash_h(pk_seed, &tree_adrs, &auth_node, &node)
            } else {
                hash_h(pk_seed, &tree_adrs, &node, &auth_node)
            };
        }

        pk_hasher.update(&node);
    }

    finish_t_l(&mut pk_hasher)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::FORS_TREE;

    #[test]
    fn fors_sign_and_pk_from_sig_roundtrip() {
        let sk_seed = [0x33u8; 16];
        let pk_seed = [0x44u8; 16];
        let md = [0x5Au8; 25];
        let mut adrs = Adrs::zero();
        adrs.set_tree_address(0x0102_0304);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair_address(3);

        let mut sig = [0u8; 33 * 7 * 16]; // SLH-DSA-SHAKE-128f: K=33, A=6, N=16
        let pk = fors_sign_and_pk::<16, 6, 33>(&md, &sk_seed, &pk_seed, &adrs, &mut sig);
        let pk_rec = fors_pk_from_sig::<16, 6, 33>(&sig, &md, &pk_seed, &adrs);
        assert_eq!(pk, pk_rec);
    }
}
