//! Shared RFC 2104 HMAC-SHA256 and RFC 5869 HKDF-SHA256 helpers used by `hpke` and `cms`.

use quantaegis_core::{Error, Result, SecretBytes, Zeroize};
use sha2::{Digest, Sha256};

pub(crate) const SHA256_BLOCK_LEN: usize = 64;
pub(crate) const SHA256_OUT_LEN: usize = 32;

/// RFC 2104 HMAC-SHA256 with immediate zeroization of key blocks, SHA-256 states, and digests.
pub(crate) fn hmac_sha256(key: &[u8], chunks: &[&[u8]]) -> SecretBytes<SHA256_OUT_LEN> {
    let mut key_block = SecretBytes::new([0u8; SHA256_BLOCK_LEN]);
    if key.len() > SHA256_BLOCK_LEN {
        let mut kh = Sha256::new();
        kh.update(key);
        let mut hashed = kh.finalize();
        key_block.expose_secret_mut()[..SHA256_OUT_LEN].copy_from_slice(hashed.as_slice());
        hashed.as_mut_slice().zeroize();
    } else {
        key_block.expose_secret_mut()[..key.len()].copy_from_slice(key);
    }

    let mut ipad = SecretBytes::new([0x36u8; SHA256_BLOCK_LEN]);
    let mut opad = SecretBytes::new([0x5cu8; SHA256_BLOCK_LEN]);
    for i in 0..SHA256_BLOCK_LEN {
        let kb = key_block.expose_secret()[i];
        ipad.expose_secret_mut()[i] ^= kb;
        opad.expose_secret_mut()[i] ^= kb;
    }
    drop(key_block);

    let mut inner = Sha256::new();
    inner.update(ipad.expose_secret());
    for chunk in chunks {
        inner.update(chunk);
    }
    let mut inner_digest = inner.finalize();
    drop(ipad);

    let mut outer = Sha256::new();
    outer.update(opad.expose_secret());
    outer.update(inner_digest.as_slice());
    let mut digest_out = outer.finalize();
    inner_digest.as_mut_slice().zeroize();
    drop(opad);

    let out = SecretBytes::new(core::array::from_fn(|i| digest_out[i]));
    digest_out.as_mut_slice().zeroize();
    out
}

/// RFC 5869 Section 2.2 `HKDF-Extract` for SHA-256.
///
/// Passing `None` or an empty slice uses the RFC 5869 default all-zero key of length `HashLen`,
/// which produces the identical HMAC-SHA256 key block as an empty key slice per RFC 2104.
pub(crate) fn extract_prk(
    prk_key: Option<&[u8]>,
    ikm_chunks: &[&[u8]],
) -> SecretBytes<SHA256_OUT_LEN> {
    hmac_sha256(prk_key.unwrap_or(&[]), ikm_chunks)
}

/// RFC 5869 Section 2.3 `HKDF-Expand(PRK, info, L)` for SHA-256 (`L <= 255 * 32`).
pub(crate) fn hkdf_sha256_expand<const L: usize>(
    prk: &[u8; SHA256_OUT_LEN],
    info_chunks: &[&[u8]],
) -> Result<SecretBytes<L>> {
    if L > 255 * SHA256_OUT_LEN {
        return Err(Error::InvalidLength {
            expected: 255 * SHA256_OUT_LEN,
            actual: L,
        });
    }
    let mut out = SecretBytes::new(core::array::from_fn(|i| prk[i % SHA256_OUT_LEN]));
    let mut prev = SecretBytes::new(*prk);
    let mut written = 0usize;
    let mut counter = 1u8;

    while written < L {
        let ctr_slice = [counter];
        let mut block = if counter == 1 {
            let mut chunks = Vec::with_capacity(info_chunks.len() + 1);
            chunks.extend_from_slice(info_chunks);
            chunks.push(&ctr_slice);
            hmac_sha256(prk, &chunks)
        } else {
            let mut chunks = Vec::with_capacity(info_chunks.len() + 2);
            chunks.push(prev.expose_secret().as_slice());
            chunks.extend_from_slice(info_chunks);
            chunks.push(&ctr_slice);
            hmac_sha256(prk, &chunks)
        };

        let take = (L - written).min(SHA256_OUT_LEN);
        out.expose_secret_mut()[written..written + take]
            .copy_from_slice(&block.expose_secret()[..take]);
        prev.expose_secret_mut()
            .copy_from_slice(block.expose_secret());
        block.zeroize();
        written += take;
        counter = counter.wrapping_add(1);
    }
    drop(prev);
    Ok(out)
}
