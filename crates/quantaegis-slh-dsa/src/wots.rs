//! FIPS 205 Section 4.4 (`base_2b`) & Section 5 (`WOTS+`, Algorithms 5–8).

use quantaegis_core::Zeroize;
use quantaegis_sha3::Shake256;

use crate::address::{Adrs, WOTS_PK, WOTS_PRF};
use crate::params::{LEN2, W};
use crate::shake_hash::{finish_t_l, hash_f, init_t_l, prf};

/// FIPS 205 Algorithm 4: `base_2b(X, b, out_len)` for `1 <= b <= 16`.
///
/// Extracts `out_len` big-endian `b`-bit integers from `x`.
pub(crate) fn base_2b(x: &[u8], b: usize, out_len: usize) -> impl Iterator<Item = u32> {
    let mut in_idx = 0usize;
    let mut bits = 0usize;
    let mut total = 0u32;
    let mask = (1u32 << b) - 1;
    (0..out_len).map(move |_| {
        while bits < b {
            total = (total << 8) | u32::from(x[in_idx]);
            in_idx += 1;
            bits += 8;
        }
        bits -= b;
        (total >> bits) & mask
    })
}

/// Computes all `WOTS_LEN = 2*N + 3` base-16 message + checksum digits for an `N`-byte message.
fn wots_message_digits<const N: usize, const WOTS_LEN: usize>(msg: &[u8; N]) -> [u8; WOTS_LEN] {
    let len1 = 2 * N;
    debug_assert_eq!(WOTS_LEN, len1 + LEN2);

    // Each base-16 digit fits in one byte. Sum the checksum as we unpack.
    let mut digits = [0u8; WOTS_LEN];
    let (message, checksum) = digits.split_at_mut(len1);
    let mut csum = 0u16;
    for (dst, d) in message.iter_mut().zip(base_2b(msg, 4, len1)) {
        #[allow(clippy::cast_possible_truncation)]
        {
            *dst = d as u8;
            csum += (W - 1) as u16 - u16::from(*dst);
        }
    }
    // Align the three checksum digits to the most significant 12 bits.
    let csum_bytes = (csum << 4).to_be_bytes();
    for (dst, d) in checksum.iter_mut().zip(base_2b(&csum_bytes, 4, LEN2)) {
        #[allow(clippy::cast_possible_truncation)]
        {
            *dst = d as u8;
        }
    }
    digits
}

/// FIPS 205 Algorithm 5: `chain(X, i, s, PK.seed, ADRS)`.
#[inline]
fn chain<const N: usize>(
    x: &[u8; N],
    start: u32,
    steps: u32,
    pk_seed: &[u8; N],
    adrs: &mut Adrs,
) -> [u8; N] {
    let mut tmp = *x;
    for j in start..(start + steps) {
        adrs.set_hash_address(j);
        tmp = hash_f(pk_seed, adrs, &tmp);
    }
    tmp
}

/// FIPS 205 Algorithm 6: `wots_pkGen(SK.seed, PK.seed, ADRS)`.
///
/// Expects `adrs` to already have `layer`, `tree`, `type = WOTS_HASH`, and `keypair` set.
pub(crate) fn wots_pk_gen<const N: usize, const WOTS_LEN: usize>(
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    let kp = adrs.get_key_pair_address();

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(kp);

    let mut hash_adrs = *adrs;
    let mut t_l = Shake256::new();
    init_t_l(&mut t_l, pk_seed, &pk_adrs);

    for i in 0..WOTS_LEN {
        #[allow(clippy::cast_possible_truncation)]
        let chain_idx = i as u32;
        sk_adrs.set_chain_address(chain_idx);
        let mut sk_i = prf(pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain_address(chain_idx);
        #[allow(clippy::cast_possible_truncation)]
        let end_node = chain(&sk_i, 0, (W - 1) as u32, pk_seed, &mut hash_adrs);
        sk_i.zeroize();
        t_l.update(&end_node);
    }

    finish_t_l(&mut t_l)
}

/// FIPS 205 Algorithm 7: `wots_sign(M, SK.seed, PK.seed, ADRS)`.
///
/// Writes `WOTS_LEN * N` bytes into `sig_out`.
pub(crate) fn wots_sign<const N: usize, const WOTS_LEN: usize>(
    msg: &[u8; N],
    sk_seed: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
    sig_out: &mut [u8],
) {
    debug_assert_eq!(sig_out.len(), WOTS_LEN * N);
    let digits = wots_message_digits::<N, WOTS_LEN>(msg);
    let kp = adrs.get_key_pair_address();

    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.set_key_pair_address(kp);

    let mut hash_adrs = *adrs;
    for (i, &steps) in digits.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let chain_idx = i as u32;
        sk_adrs.set_chain_address(chain_idx);
        let mut sk_i = prf(pk_seed, sk_seed, &sk_adrs);
        hash_adrs.set_chain_address(chain_idx);
        let sig_i = chain(&sk_i, 0, u32::from(steps), pk_seed, &mut hash_adrs);
        sk_i.zeroize();
        sig_out[i * N..(i + 1) * N].copy_from_slice(&sig_i);
    }
}

/// FIPS 205 Algorithm 8: `wots_pkFromSig(sig, M, PK.seed, ADRS)`.
pub(crate) fn wots_pk_from_sig<const N: usize, const WOTS_LEN: usize>(
    sig: &[u8],
    msg: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &Adrs,
) -> [u8; N] {
    debug_assert_eq!(sig.len(), WOTS_LEN * N);
    let digits = wots_message_digits::<N, WOTS_LEN>(msg);
    let kp = adrs.get_key_pair_address();

    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.set_key_pair_address(kp);

    let mut hash_adrs = *adrs;
    let mut t_l = Shake256::new();
    init_t_l(&mut t_l, pk_seed, &pk_adrs);

    // Use the fixed span so wasm32 never divides a dynamic length by 24.
    let (nodes, _) = sig[..WOTS_LEN * N].as_chunks::<N>();
    for (i, &digit) in digits.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let chain_idx = i as u32;
        hash_adrs.set_chain_address(chain_idx);
        let d = u32::from(digit);
        #[allow(clippy::cast_possible_truncation)]
        let end_node = chain(&nodes[i], d, (W as u32 - 1) - d, pk_seed, &mut hash_adrs);
        t_l.update(&end_node);
    }

    finish_t_l(&mut t_l)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::WOTS_HASH;

    #[test]
    fn base_2b_matches_fips_205_examples() {
        assert!(base_2b(&[0x12, 0x34], 4, 4).eq([1, 2, 3, 4]));

        assert!(base_2b(&[0xFC, 0x0F, 0xC0], 6, 4).eq([63, 0, 63, 0]));
    }

    #[test]
    fn wots_sign_and_pk_from_sig_roundtrip() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let msg = [0xABu8; 16];
        let mut adrs = Adrs::zero();
        adrs.set_layer_address(2);
        adrs.set_tree_address(0x1234_5678);
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair_address(5);

        let pk = wots_pk_gen::<16, 35>(&sk_seed, &pk_seed, &adrs);
        let mut sig = [0u8; 35 * 16];
        wots_sign::<16, 35>(&msg, &sk_seed, &pk_seed, &adrs, &mut sig);
        let pk_rec = wots_pk_from_sig::<16, 35>(&sig, &msg, &pk_seed, &adrs);
        assert_eq!(pk, pk_rec);
    }
}
