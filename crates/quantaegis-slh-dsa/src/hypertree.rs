//! FIPS 205 Section 6 (XMSS, Algorithms 9–11) & Section 7 (Hypertree, Algorithms 12–13).

use crate::address::{Adrs, TREE, WOTS_HASH};
use crate::shake_hash::hash_h;
use crate::wots::{wots_pk_from_sig, wots_pk_gen, wots_sign};

/// Consume leaves in order, retaining one left sibling per height. A right
/// sibling always completes its pair. The final leaf merges all the way to
/// the root, so there is no extra stack slot for the root or height array.
/// Both the leaf index and authentication target include the FORS tree offset.
pub(crate) fn treehash<const N: usize, const HEIGHT: usize>(
    pk_seed: &[u8; N],
    adrs: &mut Adrs,
    base_leaf: u32,
    mut auth: Option<(u32, &mut [u8])>,
    mut generate: impl FnMut(u32, &mut Adrs) -> [u8; N],
) -> [u8; N] {
    let mut left = [[0u8; N]; HEIGHT];
    let mut node = [0u8; N];
    for offset in 0..(1u32 << HEIGHT) {
        let mut index = base_leaf + offset;
        node = generate(index, adrs);
        for (height, sibling) in left.iter_mut().enumerate() {
            if let Some((target, path)) = &mut auth
                && index == ((*target >> height) ^ 1)
            {
                path[height * N..(height + 1) * N].copy_from_slice(&node);
            }
            if index & 1 == 0 {
                *sibling = node;
                break;
            }
            index >>= 1;
            #[allow(clippy::cast_possible_truncation)]
            adrs.set_tree_height((height + 1) as u32);
            adrs.set_tree_index(index);
            node = hash_h(pk_seed, adrs, sibling, &node);
        }
    }
    node
}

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
    sign_req: Option<(u32, &[u8; N], &mut [u8])>,
) -> [u8; N] {
    let (mut wots, auth) = if let Some((leaf, msg, sig)) = sign_req {
        debug_assert_eq!(sig.len(), (WOTS_LEN + HP) * N);
        let (sig_wots, path) = sig.split_at_mut(WOTS_LEN * N);
        (Some((leaf, msg, sig_wots)), Some((leaf, path)))
    } else {
        (None, None)
    };
    let mut wots_adrs = *base_adrs;
    wots_adrs.set_type_and_clear(WOTS_HASH);
    let mut tree_adrs = *base_adrs;
    tree_adrs.set_type_and_clear(TREE);
    treehash::<N, HP>(pk_seed, &mut tree_adrs, 0, auth, |leaf, _| {
        wots_adrs.set_key_pair_address(leaf);
        if let Some((target, msg, sig)) = &mut wots
            && leaf == *target
        {
            wots_sign::<N, WOTS_LEN>(msg, sk_seed, pk_seed, &wots_adrs, sig);
            wots_pk_from_sig::<N, WOTS_LEN>(sig, msg, pk_seed, &wots_adrs)
        } else {
            wots_pk_gen::<N, WOTS_LEN>(sk_seed, pk_seed, &wots_adrs)
        }
    })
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

    let (path, _) = sig_xmss[wots_bytes..wots_bytes + HP * N].as_chunks::<N>();
    for (k, auth_node) in path.iter().enumerate() {
        let is_right = (node_idx & 1) != 0;
        node_idx >>= 1;
        #[allow(clippy::cast_possible_truncation)]
        tree_adrs.set_tree_height((k + 1) as u32);
        tree_adrs.set_tree_index(node_idx);
        node = if is_right {
            hash_h(pk_seed, &tree_adrs, auth_node, &node)
        } else {
            hash_h(pk_seed, &tree_adrs, &node, auth_node)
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
