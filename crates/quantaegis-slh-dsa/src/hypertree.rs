//! FIPS 205 Section 6 (XMSS, Algorithms 9–11) & Section 7 (Hypertree, Algorithms 12–13).

use crate::address::{Adrs, TREE, WOTS_HASH};
use crate::shake_hash::hash_h;
use crate::wots::{wots_pk_from_sig, wots_pk_gen, wots_sign};

/// Maximum XMSS subtree height `h' = h / d` across all FIPS 205 parameter sets (`9`).
const MAX_XMSS_HP: usize = 9;

/// Single-pass iterative XMSS treehash over all `2^HP` leaves (FIPS 205 Algorithm 9 & 10).
///
/// - When `sign_req` is `None`: computes only the `N`-byte XMSS root (used in `KeyGen`).
/// - When `sign_req` is `Some((idx_leaf, msg, sig_xmss_out))`: simultaneously computes the
///   WOTS+ signature for `idx_leaf`, collects the `HP`-node authentication path `AUTH`, and
///   returns the `N`-byte XMSS root in a single pass over the `2^HP` leaves!
pub(crate) fn xmss_treehash<const N: usize, const HP: usize, const WOTS_LEN: usize>(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    base_adrs: &Adrs,
    mut sign_req: Option<(u32, &[u8; N], &mut [u8])>,
) -> [u8; N] {
    debug_assert!(HP <= MAX_XMSS_HP);
    let wots_bytes = WOTS_LEN * N;
    if let Some((_, _, ref sig_xmss)) = sign_req {
        debug_assert_eq!(sig_xmss.len(), (WOTS_LEN + HP) * N);
    }

    let mut stack = [[0u8; N]; MAX_XMSS_HP + 1];
    let mut heights = [0usize; MAX_XMSS_HP + 1];
    let mut sp = 0usize;

    let mut wots_adrs = *base_adrs;
    wots_adrs.set_type_and_clear(WOTS_HASH);

    let mut tree_adrs = *base_adrs;
    tree_adrs.set_type_and_clear(TREE);

    let num_leaves = 1u32 << HP;
    for leaf in 0..num_leaves {
        wots_adrs.set_key_pair_address(leaf);
        let mut node = if let Some((target_leaf, msg, ref mut sig_xmss)) = sign_req
            && leaf == target_leaf
        {
            wots_sign::<N, WOTS_LEN>(
                msg,
                sk_seed,
                pk_seed,
                &wots_adrs,
                &mut sig_xmss[..wots_bytes],
            );
            wots_pk_from_sig::<N, WOTS_LEN>(&sig_xmss[..wots_bytes], msg, pk_seed, &wots_adrs)
        } else {
            wots_pk_gen::<N, WOTS_LEN>(sk_seed, pk_seed, &wots_adrs)
        };

        let mut cur_h = 0usize;
        let mut cur_idx = leaf;

        loop {
            if let Some((target_leaf, _, ref mut sig_xmss)) = sign_req
                && cur_h < HP
                && cur_idx == ((target_leaf >> cur_h) ^ 1)
            {
                let auth_off = wots_bytes + cur_h * N;
                sig_xmss[auth_off..auth_off + N].copy_from_slice(&node);
            }

            if sp > 0 && heights[sp - 1] == cur_h {
                sp -= 1;
                let left = stack[sp];
                cur_h += 1;
                cur_idx >>= 1;
                #[allow(clippy::cast_possible_truncation)]
                tree_adrs.set_tree_height(cur_h as u32);
                tree_adrs.set_tree_index(cur_idx);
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
    stack[0]
}

/// FIPS 205 Algorithm 11: `xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)`.
pub(crate) fn xmss_pk_from_sig<const N: usize, const HP: usize, const WOTS_LEN: usize>(
    idx: u32,
    sig_xmss: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    base_adrs: &Adrs,
) -> [u8; N] {
    let wots_bytes = WOTS_LEN * N;
    debug_assert_eq!(sig_xmss.len(), (WOTS_LEN + HP) * N);

    let mut wots_adrs = *base_adrs;
    wots_adrs.set_type_and_clear(WOTS_HASH);
    wots_adrs.set_key_pair_address(idx);
    let mut node =
        wots_pk_from_sig::<N, WOTS_LEN>(&sig_xmss[..wots_bytes], msg, pk_seed, &wots_adrs);

    let mut tree_adrs = *base_adrs;
    tree_adrs.set_type_and_clear(TREE);
    let mut node_idx = idx;

    for k in 0..HP {
        let auth_off = wots_bytes + k * N;
        let mut auth_node = [0u8; N];
        auth_node.copy_from_slice(&sig_xmss[auth_off..auth_off + N]);

        let is_right = (node_idx & 1) != 0;
        node_idx >>= 1;
        #[allow(clippy::cast_possible_truncation)]
        tree_adrs.set_tree_height((k + 1) as u32);
        tree_adrs.set_tree_index(node_idx);
        node = if is_right {
            hash_h(pk_seed, &tree_adrs, &auth_node, &node)
        } else {
            hash_h(pk_seed, &tree_adrs, &node, &auth_node)
        };
    }

    node
}

/// FIPS 205 Algorithm 12: `ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf)`.
///
/// Writes `D * (WOTS_LEN + HP) * N` bytes into `sig_ht_out`.
pub(crate) fn ht_sign<const N: usize, const D: usize, const HP: usize, const WOTS_LEN: usize>(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
    sig_ht_out: &mut [u8],
) {
    let layer_stride = (WOTS_LEN + HP) * N;
    debug_assert_eq!(sig_ht_out.len(), D * layer_stride);

    let leaf_mask = (1u64 << HP) - 1;
    let mut current_msg = *msg;

    for layer in 0..D {
        let mut adrs = Adrs::zero();
        #[allow(clippy::cast_possible_truncation)]
        adrs.set_layer_address(layer as u32);
        adrs.set_tree_address(idx_tree);

        let layer_sig = &mut sig_ht_out[layer * layer_stride..(layer + 1) * layer_stride];
        current_msg = xmss_treehash::<N, HP, WOTS_LEN>(
            sk_seed,
            pk_seed,
            &adrs,
            Some((idx_leaf, &current_msg, layer_sig)),
        );

        #[allow(clippy::cast_possible_truncation)]
        {
            idx_leaf = (idx_tree & leaf_mask) as u32;
        }
        idx_tree >>= HP;
    }
}

/// FIPS 205 Algorithm 13: `ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf)` -> computed root.
pub(crate) fn ht_verify<const N: usize, const D: usize, const HP: usize, const WOTS_LEN: usize>(
    msg: &[u8; N],
    sig_ht: &[u8],
    pk_seed: &[u8; N],
    mut idx_tree: u64,
    mut idx_leaf: u32,
) -> [u8; N] {
    let layer_stride = (WOTS_LEN + HP) * N;
    debug_assert_eq!(sig_ht.len(), D * layer_stride);

    let leaf_mask = (1u64 << HP) - 1;
    let mut node = *msg;

    for layer in 0..D {
        let mut adrs = Adrs::zero();
        #[allow(clippy::cast_possible_truncation)]
        adrs.set_layer_address(layer as u32);
        adrs.set_tree_address(idx_tree);

        let layer_sig = &sig_ht[layer * layer_stride..(layer + 1) * layer_stride];
        node = xmss_pk_from_sig::<N, HP, WOTS_LEN>(idx_leaf, layer_sig, &node, pk_seed, &adrs);

        #[allow(clippy::cast_possible_truncation)]
        {
            idx_leaf = (idx_tree & leaf_mask) as u32;
        }
        idx_tree >>= HP;
    }

    node
}
