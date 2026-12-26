//! RFC 5869 HKDF (SHA-256 / SHA-384) and RFC 8446 §7.1 TLS 1.3 handshake key schedule.
//!
//! Pure Rust, zero `unsafe`, zeroizing all derived traffic secrets and keys on drop.

use crate::error::{MigrateError, Result};
use sha2::{Digest, Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

/// TLS 1.3 cipher suites supported for decrypting the server `Certificate` handshake flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls13CipherSuite {
    /// `TLS_AES_128_GCM_SHA256` (`0x1301`).
    Aes128GcmSha256,
    /// `TLS_AES_256_GCM_SHA384` (`0x1302`).
    Aes256GcmSha384,
    /// `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`).
    ChaCha20Poly1305Sha256,
}

impl Tls13CipherSuite {
    /// Parses a 16-bit TLS cipher suite identifier.
    pub const fn from_u16(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Canonical IANA cipher suite name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            Self::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            Self::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    }

    /// Underlying transcript hash algorithm.
    pub const fn hash(self) -> HashAlg {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashAlg::Sha256,
            Self::Aes256GcmSha384 => HashAlg::Sha384,
        }
    }

    /// AEAD key length in bytes.
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

/// Hash function used by the TLS 1.3 key schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlg {
    /// SHA-256 (32-byte digest, 64-byte block).
    Sha256,
    /// SHA-384 (48-byte digest, 128-byte block).
    Sha384,
}

impl HashAlg {
    /// Digest output length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// Computes a one-shot digest of `data`.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }

    /// Computes a digest over multiple slices in order.
    pub fn digest_slices(self, slices: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut h = Sha256::new();
                for s in slices {
                    h.update(s);
                }
                h.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                for s in slices {
                    h.update(s);
                }
                h.finalize().to_vec()
            }
        }
    }

    /// RFC 2104 HMAC with `Zeroizing` key block cleanup.
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Sha256 => hmac_impl::<Sha256, 64>(key, data),
            Self::Sha384 => hmac_impl::<Sha384, 128>(key, data),
        }
    }
}

fn hmac_impl<D: Digest, const BLOCK: usize>(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut k_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let hashed = D::digest(key);
        k_block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5Cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    k_block.zeroize();

    let mut inner = D::new();
    inner.update(ipad);
    inner.update(data);
    let mut inner_hash = inner.finalize();
    ipad.zeroize();

    let mut outer = D::new();
    outer.update(opad);
    outer.update(inner_hash.as_slice());
    let result = outer.finalize().to_vec();
    inner_hash.as_mut_slice().zeroize();
    opad.zeroize();
    Zeroizing::new(result)
}

/// RFC 5869 §2.2 `HKDF-Extract(salt, IKM)`. When `salt` is `None` or empty, defaults to
/// `HashLen` zero octets per RFC 5869 §2.2 (used by RFC 8446 §7.1 TLS 1.3 `early_secret`).
pub fn hkdf_extract(alg: HashAlg, salt: Option<&[u8]>, ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    match salt {
        Some(s) if !s.is_empty() => alg.hmac(s, ikm),
        _ => {
            let zero_key = vec![0u8; alg.digest_len()];
            alg.hmac(&zero_key, ikm)
        }
    }
}

/// RFC 8446 §7.1 `HKDF-Expand-Label(Secret, Label, Context, Length)`.
pub fn hkdf_expand_label(
    alg: HashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let full_label_len = 6usize
        .checked_add(label.len())
        .ok_or_else(|| MigrateError::Crypto("HKDF label length overflow".to_owned()))?;
    if full_label_len > 255 || context.len() > 255 || length > 255 {
        return Err(MigrateError::Crypto(
            "HKDF-Expand-Label parameter out of bounds".to_owned(),
        ));
    }
    let len_u16 = u16::try_from(length)
        .map_err(|_| MigrateError::Crypto("HKDF length out of bounds".to_owned()))?;
    let label_len_u8 = u8::try_from(full_label_len)
        .map_err(|_| MigrateError::Crypto("HKDF label too long".to_owned()))?;
    let ctx_len_u8 = u8::try_from(context.len())
        .map_err(|_| MigrateError::Crypto("HKDF context too long".to_owned()))?;
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&len_u16.to_be_bytes());
    hkdf_label.push(label_len_u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(ctx_len_u8);
    hkdf_label.extend_from_slice(context);

    // For TLS 1.3 handshake key/iv/secret derivation, length <= 48 <= 2 * digest_len.
    let hash_len = alg.digest_len();
    let n = length.div_ceil(hash_len);
    let mut okm = Zeroizing::new(Vec::with_capacity(n * hash_len));
    let mut prev: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    for counter in 1..=n {
        let ctr_u8 = u8::try_from(counter)
            .map_err(|_| MigrateError::Crypto("HKDF counter overflow".to_owned()))?;
        let mut msg = Vec::with_capacity(prev.len() + hkdf_label.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(&hkdf_label);
        msg.push(ctr_u8);
        prev = alg.hmac(secret, &msg);
        okm.extend_from_slice(&prev);
    }
    okm.truncate(length);
    Ok(okm)
}

/// Derived TLS 1.3 server handshake decryption key and IV (automatically zeroized).
pub struct ServerHandshakeKeys {
    /// AEAD traffic key (16 or 32 bytes).
    pub key: Zeroizing<Vec<u8>>,
    /// AEAD static IV (12 bytes).
    pub iv: Zeroizing<[u8; 12]>,
}

/// Derives `server_handshake_traffic_secret` key and IV per RFC 8446 §7.1.
pub fn derive_server_handshake_keys(
    suite: Tls13CipherSuite,
    shared_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<ServerHandshakeKeys> {
    let alg = suite.hash();
    let zero_psk = vec![0u8; alg.digest_len()];
    let early_secret = hkdf_extract(alg, None, &zero_psk);
    let empty_hash = alg.digest(&[]);
    let derived = hkdf_expand_label(
        alg,
        &early_secret,
        b"derived",
        &empty_hash,
        alg.digest_len(),
    )?;
    let handshake_secret = hkdf_extract(alg, Some(&derived), shared_secret);
    let server_hs_traffic = hkdf_expand_label(
        alg,
        &handshake_secret,
        b"s hs traffic",
        transcript_hash,
        alg.digest_len(),
    )?;
    let key = hkdf_expand_label(alg, &server_hs_traffic, b"key", &[], suite.key_len())?;
    let iv_vec = hkdf_expand_label(alg, &server_hs_traffic, b"iv", &[], 12)?;
    let mut iv = Zeroizing::new([0u8; 12]);
    iv.copy_from_slice(&iv_vec);
    Ok(ServerHandshakeKeys { key, iv })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::asn1::hex_encode;

    #[test]
    fn rfc8448_early_and_derived_secret_sha256() -> Result<()> {
        // RFC 8448 §3 test vector for SHA-256 early secret & derived secret
        let zero_psk = vec![0u8; 32];
        let early = hkdf_extract(HashAlg::Sha256, None, &zero_psk);
        assert_eq!(
            hex_encode(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let empty_hash = HashAlg::Sha256.digest(&[]);
        let derived = hkdf_expand_label(HashAlg::Sha256, &early, b"derived", &empty_hash, 32)?;
        assert_eq!(
            hex_encode(&derived),
            "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
        );
        Ok(())
    }
}
