//! QAEN v2 streaming authenticated encryption (`FLAG_STREAM = 0x02`).
//!
//! # Wire Format (`v2`, streaming)
//! ```text
//! Prefix   = H | C[32]
//!   H      = "QAEN"[4] | 0x02 | flags:u8 | kem:u16(BE) | aead:u8 | encLen:u16(BE) | kid?[16] | enc[encLen]
//!            (flags MUST have FLAG_STREAM = 0x02 set; FLAG_HAS_KID = 0x01 optional; all other bits 0)
//!   C[32]  = SHAKE256("QAEN2/commit" || ss[32] || T, 32)
//!
//! Stream   = Record_0 | Record_1 | ... | Record_k   (k >= 0; exactly one final record at k)
//! Record_i = R_i[9] | ct[n] | tag[16]
//!   R_i    = i:u32(BE) | final:u8 (0x00 | 0x01) | n:u32(BE)
//! ```
//!
//! # Cryptographic Construction
//! - `P = SHA3-256("QAEN2/pk" || kem_be || raw_ek)`
//! - `T = SHA3-256("QAEN2/ctx" || H || P || u64_be(len(aad)) || aad)`
//!   (domain-separated from QAEN v2 one-shot because `H` carries `FLAG_STREAM = 0x02`)
//! - `key = SHAKE256("QAEN2/key" || ss[32] || T, 32)`
//! - `base_nonce = SHAKE256("QAEN2/nonce" || ss[32] || T, 12)`
//! - `C = SHAKE256("QAEN2/commit" || ss[32] || T, 32)`
//! - For record `i` (`0, 1, 2, ...`):
//!   - `nonce_i = base_nonce XOR (0x00[8] || i:u32(BE))`
//!   - `AAD_i = H || C || T || R_i`
//! - Non-final records (`final == 0x00`) MUST have `n == STREAM_CHUNK_LEN` (`1 MiB`).
//! - The single final record (`final == 0x01`) MUST have `0 <= n < STREAM_CHUNK_LEN`.
//!   - An empty stream (`0` plaintext bytes) consists of one record `(i = 0, final = 1, n = 0)`.
//!   - A stream whose plaintext length is an exact multiple of `1 MiB` emits `k` non-final `1 MiB`
//!     records followed by one empty final record `(i = k, final = 1, n = 0)`.
//!
//! # Security Guarantees & Operational Guidance
//! - Prevents chunk reordering, duplication, omission, mid-stream truncation, trailing garbage
//!   after EOF, and sealer/opener reuse or rewind.
//! - **Provisional output**: every chunk yielded by [`EnvelopeStreamOpener::push`] has passed
//!   per-record AEAD tag verification, **but** stream completeness (presence of `final = 1` and
//!   absence of trailing bytes) is only established once [`EnvelopeStreamOpener::finish`] returns
//!   `Ok(...)`. Callers writing decrypted chunks to durable storage MUST stage them provisionally
//!   (e.g., temporary file) and publish/rename atomically only after `finish()` succeeds.
//! - All secret keys, nonces, and buffered plaintext are zeroized on completion, on any error
//!   (poisoning the state), and on [`Drop`].

use core::fmt;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, inout::InOutBuf};
use chacha20poly1305::ChaCha20Poly1305;
use quantaegis_core::ct::ct_eq_slice;
use quantaegis_core::{CryptoRng, Error, Result, SecretBytes, Zeroize};

#[cfg(feature = "os-rng")]
use crate::OsRng;
use crate::agility::{AgilePublicKey, AgileSecretKey};
use crate::algorithm::{AeadAlgorithm, KemAlgorithm};
use crate::codec::SecretVec;
use crate::envelope::v2::{
    COMMITMENT_LEN, DEFAULT_MAX_AAD_LEN, ENVELOPE_VERSION_V2, FLAG_HAS_KID, FLAG_STREAM,
    KEY_ID_LEN, KeyId, KidMode, V2_FIXED_HEADER_LEN, build_v2_aead_aad, derive_kid_from_pk_hash,
    derive_v2_material, pk_hash_from_public, pk_hash_from_secret, transcript_hash,
};
use crate::envelope::{ENVELOPE_MAGIC, EnvelopeHeader};
use crate::keyring::KemKeyring;
use crate::policy::SecurityPolicy;

/// Fixed plaintext length (`1 MiB`) of every non-final QAEN v2 streaming record.
pub const STREAM_CHUNK_LEN: usize = 1024 * 1024;

/// Fixed byte length of a QAEN v2 streaming record header (`i:u32 | final:u8 | n:u32`).
pub const STREAM_RECORD_HEADER_LEN: usize = 9;

/// Fixed AEAD authentication tag byte length per QAEN v2 streaming record.
pub const STREAM_TAG_LEN: usize = 16;

/// Maximum wire size of a single QAEN v2 streaming record (`9 + 1 MiB + 16`).
pub const STREAM_MAX_RECORD_WIRE_LEN: usize =
    STREAM_RECORD_HEADER_LEN + STREAM_CHUNK_LEN + STREAM_TAG_LEN;

/// Default maximum total plaintext bytes per QAEN v2 stream (`4 GiB`).
pub const DEFAULT_MAX_STREAM_PLAINTEXT_LEN: u64 = 4 * 1024 * 1024 * 1024;

/// Hard cryptographic upper bound on total plaintext bytes per QAEN v2 stream (`64 GiB`).
///
/// Keeps single-key AEAD volume and invocation counts strictly within NIST SP 800-38D bounds
/// (`<= 65_536` 1 MiB records, well below `2^32` invocations and `2^36 - 32` bytes).
pub const HARD_MAX_STREAM_PLAINTEXT_LEN: u64 = 64 * 1024 * 1024 * 1024;

const RECORD_FLAG_CONTINUATION: u8 = 0x00;
const RECORD_FLAG_FINAL: u8 = 0x01;

/// Policy, algorithm, `kid`, and size limits for QAEN v2 streaming sealing and opening.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct StreamOptions {
    allowed_aead: Option<AeadAlgorithm>,
    require_kid: bool,
    max_total_plaintext_len: u64,
    max_aad_len: usize,
}

impl Default for StreamOptions {
    /// Default options: both 256-bit AEADs allowed, `kid` optional,
    /// `max_total_plaintext_len = 4 GiB`, `max_aad_len = 1 MiB`.
    fn default() -> Self {
        Self::new()
    }
}

impl StreamOptions {
    /// Creates default streaming options (`4 GiB` max total plaintext, `1 MiB` max AAD).
    #[inline]
    pub const fn new() -> Self {
        Self {
            allowed_aead: None,
            require_kid: false,
            max_total_plaintext_len: DEFAULT_MAX_STREAM_PLAINTEXT_LEN,
            max_aad_len: DEFAULT_MAX_AAD_LEN,
        }
    }

    /// Restricts sealing/opening to a single [`AeadAlgorithm`] (or `None` to allow both).
    #[inline]
    #[must_use]
    pub const fn with_allowed_aead(mut self, aead: Option<AeadAlgorithm>) -> Self {
        self.allowed_aead = aead;
        self
    }

    /// When `true`, requires a 16-byte `kid` in the stream header.
    #[inline]
    #[must_use]
    pub const fn with_require_kid(mut self, require: bool) -> Self {
        self.require_kid = require;
        self
    }

    /// Sets the maximum permitted total plaintext length across the stream in bytes.
    ///
    /// Values above [`HARD_MAX_STREAM_PLAINTEXT_LEN`] (`64 GiB`) are rejected when constructing
    /// a sealer or opener.
    #[inline]
    #[must_use]
    pub const fn with_max_total_plaintext_len(mut self, max_len: u64) -> Self {
        self.max_total_plaintext_len = max_len;
        self
    }

    /// Sets the maximum permitted external AAD length in bytes.
    #[inline]
    #[must_use]
    pub const fn with_max_aad_len(mut self, max_len: usize) -> Self {
        self.max_aad_len = max_len;
        self
    }

    /// Returns the required AEAD algorithm restriction, if any.
    #[inline]
    pub const fn allowed_aead(&self) -> Option<AeadAlgorithm> {
        self.allowed_aead
    }

    /// Returns whether a `kid` is required in the stream header.
    #[inline]
    pub const fn require_kid(&self) -> bool {
        self.require_kid
    }

    /// Returns the maximum permitted total plaintext length in bytes.
    #[inline]
    pub const fn max_total_plaintext_len(&self) -> u64 {
        self.max_total_plaintext_len
    }

    /// Returns the maximum permitted external AAD length in bytes.
    #[inline]
    pub const fn max_aad_len(&self) -> usize {
        self.max_aad_len
    }

    fn validate_bounds(&self, aad_len: usize) -> Result<()> {
        if self.max_total_plaintext_len > HARD_MAX_STREAM_PLAINTEXT_LEN {
            return Err(Error::PolicyViolation);
        }
        if aad_len > self.max_aad_len {
            return Err(Error::ContextTooLong {
                max: self.max_aad_len,
                actual: aad_len,
            });
        }
        Ok(())
    }

    fn validate_seal(&self, aead: AeadAlgorithm, kid_mode: KidMode, aad_len: usize) -> Result<()> {
        self.validate_bounds(aad_len)?;
        if let Some(req) = self.allowed_aead
            && aead != req
        {
            return Err(Error::PolicyViolation);
        }
        if self.require_kid && matches!(kid_mode, KidMode::Omit) {
            return Err(Error::PolicyViolation);
        }
        Ok(())
    }

    fn validate_open(&self, hdr: &EnvelopeHeader, aad_len: usize) -> Result<()> {
        self.validate_bounds(aad_len)?;
        if let Some(req) = self.allowed_aead
            && hdr.aead() != req
        {
            return Err(Error::PolicyViolation);
        }
        if self.require_kid && !hdr.has_kid() {
            return Err(Error::PolicyViolation);
        }
        Ok(())
    }
}

/// Authenticated summary returned when [`EnvelopeStreamOpener::finish`] completes cleanly.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct OpenStreamOutcome {
    header: EnvelopeHeader,
    key_index: usize,
    attempts: usize,
    total_plaintext_len: u64,
    record_count: u64,
}

impl OpenStreamOutcome {
    /// Authenticated QAEN v2 streaming header metadata (`version() == 2`, `is_stream() == true`).
    #[inline]
    pub const fn header(&self) -> EnvelopeHeader {
        self.header
    }

    /// 0-based index of the matched recipient key (`0` for single-key openers; bucket slot for keyrings).
    #[inline]
    pub const fn key_index(&self) -> usize {
        self.key_index
    }

    /// Number of recipient keys tried (`1` for single-key or `kid`-indexed keyring opens).
    #[inline]
    pub const fn attempts(&self) -> usize {
        self.attempts
    }

    /// Total authenticated plaintext bytes emitted across all records.
    #[inline]
    pub const fn total_plaintext_len(&self) -> u64 {
        self.total_plaintext_len
    }

    /// Total authenticated records processed (always `>= 1`, including the final record).
    #[inline]
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }
}

/// Parsed layout of a QAEN v2 streaming prefix (`H | C[32]`).
#[derive(Copy, Clone, Debug)]
struct ParsedStreamPrefix {
    header: EnvelopeHeader,
    enc_start: usize,
    header_end: usize,
    prefix_len: usize,
}

/// Inspects the leading bytes of a QAEN v2 stream and returns the exact byte length of the
/// `H || C[32]` prefix once at least 11 bytes are available.
///
/// Returns `Ok(None)` if fewer than 11 bytes are present (and the available leading bytes are
/// consistent with `"QAEN" | 0x02`), or `Err(...)` immediately if the fixed header is invalid.
pub fn stream_prefix_len(buf: &[u8]) -> Result<Option<usize>> {
    let magic_check_len = buf.len().min(ENVELOPE_MAGIC.len());
    if buf[..magic_check_len] != ENVELOPE_MAGIC[..magic_check_len] {
        return Err(Error::InvalidCiphertext);
    }
    if buf.len() >= 5 && buf[4] != ENVELOPE_VERSION_V2 {
        return Err(Error::UnsupportedVersion);
    }
    if buf.len() < V2_FIXED_HEADER_LEN {
        return Ok(None);
    }
    let flags = buf[5];
    if (flags & FLAG_STREAM) == 0 {
        return Err(Error::UnsupportedVersion);
    }
    if (flags & !(FLAG_HAS_KID | FLAG_STREAM)) != 0 {
        return Err(Error::InvalidCiphertext);
    }
    let has_kid = (flags & FLAG_HAS_KID) != 0;
    let kem = KemAlgorithm::from_wire_id(u16::from_be_bytes([buf[6], buf[7]]))?;
    let _aead = AeadAlgorithm::from_wire_id(buf[8])?;
    let enc_len = usize::from(u16::from_be_bytes([buf[9], buf[10]]));
    let expected_enc_len = kem.ciphertext_len();
    if enc_len != expected_enc_len {
        return Err(Error::InvalidLength {
            expected: expected_enc_len,
            actual: enc_len,
        });
    }
    let kid_len = if has_kid { KEY_ID_LEN } else { 0 };
    let header_end = V2_FIXED_HEADER_LEN
        .checked_add(kid_len)
        .and_then(|n| n.checked_add(enc_len))
        .ok_or(Error::InvalidCiphertext)?;
    let prefix_len = header_end
        .checked_add(COMMITMENT_LEN)
        .ok_or(Error::InvalidCiphertext)?;
    Ok(Some(prefix_len))
}

fn parse_stream_prefix(prefix: &[u8], require_commitment: bool) -> Result<ParsedStreamPrefix> {
    if prefix.len() < V2_FIXED_HEADER_LEN {
        return Err(Error::InvalidCiphertext);
    }
    if &prefix[..4] != ENVELOPE_MAGIC {
        return Err(Error::InvalidCiphertext);
    }
    if prefix[4] != ENVELOPE_VERSION_V2 {
        return Err(Error::UnsupportedVersion);
    }
    let flags = prefix[5];
    if (flags & FLAG_STREAM) == 0 {
        return Err(Error::UnsupportedVersion);
    }
    if (flags & !(FLAG_HAS_KID | FLAG_STREAM)) != 0 {
        return Err(Error::InvalidCiphertext);
    }
    let has_kid = (flags & FLAG_HAS_KID) != 0;
    let kem = KemAlgorithm::from_wire_id(u16::from_be_bytes([prefix[6], prefix[7]]))?;
    let aead = AeadAlgorithm::from_wire_id(prefix[8])?;
    let enc_len = usize::from(u16::from_be_bytes([prefix[9], prefix[10]]));
    let expected_enc_len = kem.ciphertext_len();
    if enc_len != expected_enc_len {
        return Err(Error::InvalidLength {
            expected: expected_enc_len,
            actual: enc_len,
        });
    }
    let kid_len = if has_kid { KEY_ID_LEN } else { 0 };
    let enc_start = V2_FIXED_HEADER_LEN + kid_len;
    let header_end = enc_start
        .checked_add(enc_len)
        .ok_or(Error::InvalidCiphertext)?;
    let prefix_len = header_end
        .checked_add(COMMITMENT_LEN)
        .ok_or(Error::InvalidCiphertext)?;

    let min_required = if require_commitment {
        prefix_len
    } else {
        header_end
    };
    if prefix.len() < min_required {
        return Err(Error::InvalidCiphertext);
    }

    let kid = if has_kid {
        let mut id = [0u8; KEY_ID_LEN];
        id.copy_from_slice(&prefix[V2_FIXED_HEADER_LEN..enc_start]);
        Some(id)
    } else {
        None
    };

    Ok(ParsedStreamPrefix {
        header: EnvelopeHeader::new_v2(kem, aead, enc_len, flags, kid),
        enc_start,
        header_end,
        prefix_len,
    })
}

/// Inspects unauthenticated metadata from a QAEN v2 streaming header (`H` or `H || C || ...`).
///
/// Rejects one-shot envelopes (`FLAG_STREAM` unset) with [`Error::UnsupportedVersion`].
pub fn inspect_stream_header(bytes: &[u8]) -> Result<EnvelopeHeader> {
    Ok(parse_stream_prefix(bytes, false)?.header)
}

#[inline]
fn derive_record_nonce(base_nonce: &[u8; 12], index: u32) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let idx_be = index.to_be_bytes();
    nonce[8] ^= idx_be[0];
    nonce[9] ^= idx_be[1];
    nonce[10] ^= idx_be[2];
    nonce[11] ^= idx_be[3];
    nonce
}

#[inline]
fn encode_record_header(
    index: u32,
    is_final: bool,
    payload_len: u32,
) -> [u8; STREAM_RECORD_HEADER_LEN] {
    let i_be = index.to_be_bytes();
    let n_be = payload_len.to_be_bytes();
    [
        i_be[0],
        i_be[1],
        i_be[2],
        i_be[3],
        if is_final {
            RECORD_FLAG_FINAL
        } else {
            RECORD_FLAG_CONTINUATION
        },
        n_be[0],
        n_be[1],
        n_be[2],
        n_be[3],
    ]
}

fn parse_record_header(hdr: &[u8; STREAM_RECORD_HEADER_LEN]) -> Result<(u32, bool, usize)> {
    let index = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let is_final = match hdr[4] {
        RECORD_FLAG_CONTINUATION => false,
        RECORD_FLAG_FINAL => true,
        _ => return Err(Error::InvalidCiphertext),
    };
    let n_u32 = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    let n = usize::try_from(n_u32).map_err(|_| Error::InvalidCiphertext)?;
    if is_final {
        if n >= STREAM_CHUNK_LEN {
            return Err(Error::InvalidCiphertext);
        }
    } else if n != STREAM_CHUNK_LEN {
        return Err(Error::InvalidCiphertext);
    }
    Ok((index, is_final, n))
}

/// Incremental QAEN v2 streaming sealer (`push` -> `finish`).
///
/// Consuming [`Self::finish`] emits the mandatory final record and wipes all keying material and
/// buffered plaintext. Dropping without calling `finish` also wipes all secrets.
pub struct EnvelopeStreamSealer {
    header: EnvelopeHeader,
    options: StreamOptions,
    key: SecretBytes<32>,
    base_nonce: SecretBytes<12>,
    /// Pre-allocated AEAD AAD buffer: `H || C[32] || T[32] || R_i[9]`.
    aead_aad_buf: Vec<u8>,
    /// Buffered plaintext waiting to form a complete `1 MiB` non-final record (always `< 1 MiB`).
    pending: SecretVec,
    next_index: u32,
    total_plaintext_len: u64,
    poisoned: bool,
}

impl fmt::Debug for EnvelopeStreamSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeStreamSealer")
            .field("header", &self.header)
            .field("next_index", &self.next_index)
            .field("total_plaintext_len", &self.total_plaintext_len)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl Drop for EnvelopeStreamSealer {
    fn drop(&mut self) {
        self.poison_and_wipe();
    }
}

impl EnvelopeStreamSealer {
    /// Initializes a QAEN v2 streaming sealer using caller-supplied `rng`.
    ///
    /// Returns `(sealer, prefix_bytes)` where `prefix_bytes` is `H || C[32]` and MUST be written
    /// at the start of the output stream before any bytes returned by [`Self::push`] or
    /// [`Self::finish`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_rng<R: CryptoRng>(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        options: StreamOptions,
        associated_data: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>)> {
        // Validate options and policy BEFORE touching RNG or allocating memory.
        options.validate_seal(aead, kid_mode, associated_data.len())?;
        policy.validate_kem(recipient.algorithm())?;

        let pk_hash = pk_hash_from_public(recipient);
        let (flags, kid_opt): (u8, Option<KeyId>) = match kid_mode {
            KidMode::Omit => (FLAG_STREAM, None),
            KidMode::Derived => (
                FLAG_STREAM | FLAG_HAS_KID,
                Some(derive_kid_from_pk_hash(&pk_hash)),
            ),
            KidMode::Explicit(id) => (FLAG_STREAM | FLAG_HAS_KID, Some(id)),
        };

        let ((mut prefix, header_len, kem_ct_len), ss) =
            recipient.encaps_with_output(policy, rng, |kem_ct| {
                let enc_len_u16 =
                    u16::try_from(kem_ct.len()).map_err(|_| Error::EncryptionFailed)?;
                let kid_len = if kid_opt.is_some() { KEY_ID_LEN } else { 0 };
                let header_len = V2_FIXED_HEADER_LEN
                    .checked_add(kid_len)
                    .and_then(|n| n.checked_add(kem_ct.len()))
                    .ok_or(Error::EncryptionFailed)?;
                let prefix_len = header_len
                    .checked_add(COMMITMENT_LEN)
                    .ok_or(Error::EncryptionFailed)?;

                let mut prefix = Vec::new();
                prefix
                    .try_reserve_exact(prefix_len)
                    .map_err(|_| Error::EncryptionFailed)?;
                prefix.extend_from_slice(ENVELOPE_MAGIC);
                prefix.push(ENVELOPE_VERSION_V2);
                prefix.push(flags);
                prefix.extend_from_slice(&recipient.algorithm().wire_id().to_be_bytes());
                prefix.push(aead.wire_id());
                prefix.extend_from_slice(&enc_len_u16.to_be_bytes());
                if let Some(kid) = kid_opt {
                    prefix.extend_from_slice(&kid);
                }
                prefix.extend_from_slice(kem_ct);
                Ok((prefix, header_len, kem_ct.len()))
            })?;

        let transcript = transcript_hash(&prefix[..header_len], &pk_hash, associated_data);
        let (key, base_nonce, commit) = derive_v2_material(ss.expose_secret(), &transcript);
        drop(ss);

        let mut commit_bytes = [0u8; COMMITMENT_LEN];
        commit_bytes.copy_from_slice(commit.expose_secret());
        drop(commit);

        let mut aead_aad_buf = build_v2_aead_aad(&prefix[..header_len], &commit_bytes, &transcript);
        aead_aad_buf.extend_from_slice(&[0u8; STREAM_RECORD_HEADER_LEN]);
        prefix.extend_from_slice(&commit_bytes);

        let header =
            EnvelopeHeader::new_v2(recipient.algorithm(), aead, kem_ct_len, flags, kid_opt);
        Ok((
            Self {
                header,
                options,
                key,
                base_nonce,
                aead_aad_buf,
                // Start empty and grow via `SecretVec` (which wipes old buffers on growth) so
                // small streams do not allocate/zeroize 1 MiB unnecessarily.
                pending: SecretVec::with_capacity(0),
                next_index: 0,
                total_plaintext_len: 0,
                poisoned: false,
            },
            prefix,
        ))
    }

    /// Initializes a QAEN v2 streaming sealer using the operating system CSPRNG.
    #[cfg(feature = "os-rng")]
    pub fn new(
        policy: SecurityPolicy,
        recipient: &AgilePublicKey,
        aead: AeadAlgorithm,
        kid_mode: KidMode,
        options: StreamOptions,
        associated_data: &[u8],
    ) -> Result<(Self, Vec<u8>)> {
        let mut rng = OsRng;
        Self::new_with_rng(
            policy,
            recipient,
            aead,
            kid_mode,
            options,
            associated_data,
            &mut rng,
        )
    }

    /// Returns the QAEN v2 streaming header metadata (`is_stream() == true`).
    #[inline]
    pub const fn header(&self) -> EnvelopeHeader {
        self.header
    }

    /// Returns the total plaintext bytes accepted so far.
    #[inline]
    pub const fn total_plaintext_len(&self) -> u64 {
        self.total_plaintext_len
    }

    /// Feeds plaintext bytes into the stream and returns zero or more complete authenticated
    /// non-final (`1 MiB`) ciphertext records.
    ///
    /// On any error, the sealer is permanently poisoned and all internal secrets and buffered
    /// plaintext are immediately zeroized.
    pub fn push(&mut self, mut plaintext: &[u8]) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(Error::EncryptionFailed);
        }
        let add_u64 = u64::try_from(plaintext.len()).map_err(|_| {
            self.poison_and_wipe();
            Error::EncryptionFailed
        })?;
        let new_total = match self.total_plaintext_len.checked_add(add_u64) {
            Some(v) if v <= self.options.max_total_plaintext_len => v,
            Some(v) => {
                self.poison_and_wipe();
                return Err(Error::InvalidLength {
                    expected: usize::try_from(self.options.max_total_plaintext_len)
                        .unwrap_or(usize::MAX),
                    actual: usize::try_from(v).unwrap_or(usize::MAX),
                });
            }
            None => {
                self.poison_and_wipe();
                return Err(Error::EncryptionFailed);
            }
        };

        if plaintext.is_empty() {
            return Ok(Vec::new());
        }

        let total_avail = self.pending.len().saturating_add(plaintext.len());
        let records_to_emit = total_avail / STREAM_CHUNK_LEN;
        let out_bytes = records_to_emit
            .checked_mul(STREAM_MAX_RECORD_WIRE_LEN)
            .ok_or_else(|| {
                self.poison_and_wipe();
                Error::EncryptionFailed
            })?;
        let mut out = Vec::new();
        if out_bytes > 0 && out.try_reserve_exact(out_bytes).is_err() {
            self.poison_and_wipe();
            return Err(Error::EncryptionFailed);
        }

        // Complete any previously buffered partial chunk first.
        if !self.pending.is_empty() && self.pending.len() + plaintext.len() >= STREAM_CHUNK_LEN {
            let need = STREAM_CHUNK_LEN - self.pending.len();
            self.pending.extend_from_slice(&plaintext[..need]);
            plaintext = &plaintext[need..];
            // Seal the completed 1 MiB pending block.
            if let Err(e) = self.seal_pending_chunk(&mut out, false) {
                self.poison_and_wipe();
                return Err(e);
            }
            self.pending.clear_and_zeroize();
        }

        // Seal full 1 MiB chunks directly from caller input without extra copying.
        while plaintext.len() >= STREAM_CHUNK_LEN {
            let (block, rest) = plaintext.split_at(STREAM_CHUNK_LEN);
            if let Err(e) = self.seal_slice_into(block, false, &mut out) {
                self.poison_and_wipe();
                return Err(e);
            }
            plaintext = rest;
        }

        // Buffer any remaining tail (< 1 MiB).
        if !plaintext.is_empty() {
            self.pending.extend_from_slice(plaintext);
        }
        self.total_plaintext_len = new_total;
        Ok(out)
    }

    /// Consumes the sealer, emits the mandatory final authenticated record (`0 <= n < 1 MiB`),
    /// and immediately wipes all secret state.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        if self.poisoned {
            self.poison_and_wipe();
            return Err(Error::EncryptionFailed);
        }
        let rec_len = STREAM_RECORD_HEADER_LEN + self.pending.len() + STREAM_TAG_LEN;
        let mut out = Vec::new();
        if out.try_reserve_exact(rec_len).is_err() {
            self.poison_and_wipe();
            return Err(Error::EncryptionFailed);
        }
        let res = self.seal_pending_chunk(&mut out, true);
        self.poison_and_wipe();
        res?;
        Ok(out)
    }

    fn seal_pending_chunk(&mut self, out: &mut Vec<u8>, is_final: bool) -> Result<()> {
        let index = self.next_index;
        self.next_index = index.checked_add(1).ok_or(Error::EncryptionFailed)?;
        let n_u32 = u32::try_from(self.pending.len()).map_err(|_| Error::EncryptionFailed)?;
        let rec_hdr = encode_record_header(index, is_final, n_u32);
        let aad_start = self.aead_aad_buf.len() - STREAM_RECORD_HEADER_LEN;
        self.aead_aad_buf[aad_start..].copy_from_slice(&rec_hdr);
        let nonce = derive_record_nonce(self.base_nonce.expose_secret(), index);

        out.extend_from_slice(&rec_hdr);
        let ct_start = out.len();
        out.resize(ct_start + self.pending.len() + STREAM_TAG_LEN, 0);
        let (ct_out, tag_out) = out[ct_start..].split_at_mut(self.pending.len());
        let io = InOutBuf::new(&self.pending[..], ct_out).map_err(|_| Error::EncryptionFailed)?;
        let tag = match self.header.aead() {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(self.key.expose_secret().into());
                cipher.encrypt_inout_detached((&nonce).into(), &self.aead_aad_buf, io)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(self.key.expose_secret().into());
                cipher.encrypt_inout_detached((&nonce).into(), &self.aead_aad_buf, io)
            }
        }
        .map_err(|_| Error::EncryptionFailed)?;
        tag_out.copy_from_slice(&tag);
        Ok(())
    }

    fn seal_slice_into(&mut self, block: &[u8], is_final: bool, out: &mut Vec<u8>) -> Result<()> {
        let index = self.next_index;
        self.next_index = index.checked_add(1).ok_or(Error::EncryptionFailed)?;
        let n_u32 = u32::try_from(block.len()).map_err(|_| Error::EncryptionFailed)?;
        let rec_hdr = encode_record_header(index, is_final, n_u32);
        let aad_start = self.aead_aad_buf.len() - STREAM_RECORD_HEADER_LEN;
        self.aead_aad_buf[aad_start..].copy_from_slice(&rec_hdr);
        let nonce = derive_record_nonce(self.base_nonce.expose_secret(), index);

        out.extend_from_slice(&rec_hdr);
        let ct_start = out.len();
        out.resize(ct_start + block.len() + STREAM_TAG_LEN, 0);
        let (ct_out, tag_out) = out[ct_start..].split_at_mut(block.len());
        let io = InOutBuf::new(block, ct_out).map_err(|_| Error::EncryptionFailed)?;
        let tag = match self.header.aead() {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(self.key.expose_secret().into());
                cipher.encrypt_inout_detached((&nonce).into(), &self.aead_aad_buf, io)
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(self.key.expose_secret().into());
                cipher.encrypt_inout_detached((&nonce).into(), &self.aead_aad_buf, io)
            }
        }
        .map_err(|_| Error::EncryptionFailed)?;
        tag_out.copy_from_slice(&tag);
        Ok(())
    }

    fn poison_and_wipe(&mut self) {
        self.poisoned = true;
        self.key.zeroize();
        self.base_nonce.zeroize();
        self.pending.clear_and_zeroize();
        self.aead_aad_buf.zeroize();
        self.aead_aad_buf.clear();
    }
}

/// Incremental QAEN v2 streaming opener (`new` -> `push`* -> `finish`).
///
/// # Provisional Output Warning
/// Every chunk returned by [`Self::push`] has passed per-record AEAD authentication, **but**
/// stream truncation (missing `final = 1` record) and trailing garbage are only definitively ruled
/// out when [`Self::finish`] returns `Ok(OpenStreamOutcome)`. Stage streamed output provisionally
/// and publish atomically only after `finish()` succeeds.
pub struct EnvelopeStreamOpener {
    header: EnvelopeHeader,
    options: StreamOptions,
    key_index: usize,
    attempts: usize,
    key: SecretBytes<32>,
    base_nonce: SecretBytes<12>,
    /// Pre-allocated AEAD AAD buffer: `H || C[32] || T[32] || R_i[9]`.
    aead_aad_buf: Vec<u8>,
    /// Partial record ciphertext buffer (strictly bounded to `<= STREAM_MAX_RECORD_WIRE_LEN`).
    pending: Vec<u8>,
    next_index: u32,
    total_plaintext_len: u64,
    record_count: u64,
    saw_final: bool,
    poisoned: bool,
}

impl fmt::Debug for EnvelopeStreamOpener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeStreamOpener")
            .field("header", &self.header)
            .field("next_index", &self.next_index)
            .field("total_plaintext_len", &self.total_plaintext_len)
            .field("record_count", &self.record_count)
            .field("saw_final", &self.saw_final)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl Drop for EnvelopeStreamOpener {
    fn drop(&mut self) {
        self.poison_and_wipe();
    }
}

impl EnvelopeStreamOpener {
    /// Initializes a QAEN v2 streaming opener from the exact `H || C[32]` `prefix` and a single
    /// recipient secret key.
    ///
    /// Validates `options`, `policy`, KEM algorithm match, and the 32-byte commitment tag `C` in
    /// constant time before accepting any ciphertext records.
    pub fn new(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        options: StreamOptions,
        prefix: &[u8],
        associated_data: &[u8],
    ) -> Result<Self> {
        let parsed = parse_stream_prefix(prefix, true)?;
        if prefix.len() != parsed.prefix_len {
            return Err(Error::InvalidCiphertext);
        }
        options.validate_open(&parsed.header, associated_data.len())?;
        policy.validate_kem(parsed.header.kem())?;
        if recipient_secret.algorithm() != parsed.header.kem() {
            return Err(Error::InvalidDecapsulationKey);
        }

        let pk_hash = pk_hash_from_secret(recipient_secret)?;
        Self::derive_from_key(
            policy,
            recipient_secret,
            &pk_hash,
            0,
            1,
            parsed,
            options,
            prefix,
            associated_data,
        )
    }

    /// Initializes a QAEN v2 streaming opener from the exact `H || C[32]` `prefix` using a
    /// [`KemKeyring`].
    ///
    /// Uses O(1) `(kem, kid)` lookup (trying at most 1 key with no fallback) when the stream
    /// header carries a `kid`, or tries up to `keyring.max_attempts_per_algorithm()` matching keys
    /// when `kid` is omitted.
    pub fn new_with_keyring(
        policy: SecurityPolicy,
        keyring: &KemKeyring,
        options: StreamOptions,
        prefix: &[u8],
        associated_data: &[u8],
    ) -> Result<Self> {
        let parsed = parse_stream_prefix(prefix, true)?;
        if prefix.len() != parsed.prefix_len {
            return Err(Error::InvalidCiphertext);
        }
        options.validate_open(&parsed.header, associated_data.len())?;
        policy.validate_kem(parsed.header.kem())?;

        let kem = parsed.header.kem();
        let max_attempts = keyring.max_attempts_per_algorithm();
        if max_attempts == 0 {
            return Err(Error::AuthenticationFailed);
        }

        if let Some(&kid) = parsed.header.kid() {
            let Some((slot_idx, key, pk_hash)) = keyring.lookup_by_kid(kem, kid) else {
                return Err(Error::AuthenticationFailed);
            };
            return Self::derive_from_key(
                policy,
                key,
                pk_hash,
                slot_idx,
                1,
                parsed,
                options,
                prefix,
                associated_data,
            );
        }

        for (idx, (key, pk_hash)) in keyring.iter_candidates(kem).take(max_attempts).enumerate() {
            if let Ok(opener) = Self::derive_from_key(
                policy,
                key,
                pk_hash,
                idx,
                idx + 1,
                parsed,
                options,
                prefix,
                associated_data,
            ) {
                return Ok(opener);
            }
        }
        Err(Error::AuthenticationFailed)
    }

    #[allow(clippy::too_many_arguments)]
    fn derive_from_key(
        policy: SecurityPolicy,
        recipient_secret: &AgileSecretKey,
        pk_hash: &[u8; 32],
        key_index: usize,
        attempts: usize,
        parsed: ParsedStreamPrefix,
        options: StreamOptions,
        prefix: &[u8],
        associated_data: &[u8],
    ) -> Result<Self> {
        let header_bytes = &prefix[..parsed.header_end];
        let kem_ct = &prefix[parsed.enc_start..parsed.header_end];
        let wire_commit: &[u8; COMMITMENT_LEN] = prefix
            [parsed.header_end..parsed.header_end + COMMITMENT_LEN]
            .try_into()
            .map_err(|_| Error::InvalidCiphertext)?;

        let ss = recipient_secret.decaps(policy, kem_ct)?;
        let transcript = transcript_hash(header_bytes, pk_hash, associated_data);
        let (key, base_nonce, expected_commit) =
            derive_v2_material(ss.expose_secret(), &transcript);
        drop(ss);

        let commit_ok = ct_eq_slice(expected_commit.expose_secret(), wire_commit).into_bool();
        drop(expected_commit);
        if !commit_ok {
            drop((key, base_nonce));
            return Err(Error::AuthenticationFailed);
        }

        let mut aead_aad_buf = build_v2_aead_aad(header_bytes, wire_commit, &transcript);
        aead_aad_buf.extend_from_slice(&[0u8; STREAM_RECORD_HEADER_LEN]);

        Ok(Self {
            header: parsed.header,
            options,
            key_index,
            attempts,
            key,
            base_nonce,
            aead_aad_buf,
            pending: Vec::new(),
            next_index: 0,
            total_plaintext_len: 0,
            record_count: 0,
            saw_final: false,
            poisoned: false,
        })
    }

    /// Returns the QAEN v2 streaming header metadata (`is_stream() == true`).
    #[inline]
    pub const fn header(&self) -> EnvelopeHeader {
        self.header
    }

    /// Returns `true` once the authenticated `final = 1` record has been received.
    #[inline]
    pub const fn is_finished(&self) -> bool {
        self.saw_final && !self.poisoned
    }

    /// Returns the total authenticated plaintext bytes emitted so far.
    #[inline]
    pub const fn total_plaintext_len(&self) -> u64 {
        self.total_plaintext_len
    }

    /// Feeds ciphertext record bytes (arbitrary chunking after `H || C[32]`) and returns zero or
    /// more individually authenticated plaintext bytes.
    ///
    /// Returned bytes are **provisional** until [`Self::finish`] succeeds. On any framing, order,
    /// limit, trailing-data, or AEAD error, any plaintext decrypted during this call is zeroized,
    /// the opener is permanently poisoned, and all internal secrets are wiped immediately.
    pub fn push(&mut self, mut input: &[u8]) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(Error::InvalidCiphertext);
        }
        if self.saw_final {
            if input.is_empty() {
                return Ok(Vec::new());
            }
            self.poison_and_wipe();
            return Err(Error::InvalidCiphertext);
        }
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let mut out_pt = SecretVec::with_capacity(0);

        loop {
            if self.saw_final {
                if !self.pending.is_empty() || !input.is_empty() {
                    self.poison_and_wipe();
                    return Err(Error::InvalidCiphertext);
                }
                break;
            }

            if !self.pending.is_empty() {
                match self.push_into_pending(input, &mut out_pt) {
                    Ok(Some(rest)) => {
                        input = rest;
                        continue;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        self.poison_and_wipe();
                        return Err(e);
                    }
                }
            }

            // `self.pending` is empty: inspect directly from `input`.
            if input.is_empty() {
                break;
            }
            if input.len() < STREAM_RECORD_HEADER_LEN {
                self.pending.extend_from_slice(input);
                break;
            }
            let rec_hdr: [u8; STREAM_RECORD_HEADER_LEN] =
                input[..STREAM_RECORD_HEADER_LEN].try_into().map_err(|_| {
                    self.poison_and_wipe();
                    Error::InvalidCiphertext
                })?;
            let (index, is_final, n) = match self.validate_record_header(&rec_hdr) {
                Ok(v) => v,
                Err(e) => {
                    self.poison_and_wipe();
                    return Err(e);
                }
            };
            let wire_len = STREAM_RECORD_HEADER_LEN + n + STREAM_TAG_LEN;
            if input.len() < wire_len {
                if self.pending.try_reserve(input.len()).is_err() {
                    self.poison_and_wipe();
                    return Err(Error::InvalidCiphertext);
                }
                self.pending.extend_from_slice(input);
                break;
            }
            let ct_and_tag = &input[STREAM_RECORD_HEADER_LEN..wire_len];
            input = &input[wire_len..];
            if let Err(e) = self.decrypt_record(index, is_final, &rec_hdr, ct_and_tag, &mut out_pt)
            {
                self.poison_and_wipe();
                return Err(e);
            }
        }

        Ok(out_pt.into_vec())
    }

    /// Completes a buffered partial record from `input`.
    /// Returns `Ok(Some(rest))` if a full record was decrypted and `rest` remains to be processed,
    /// or `Ok(None)` if `input` was exhausted without completing the record.
    fn push_into_pending<'a>(
        &mut self,
        mut input: &'a [u8],
        out_pt: &mut SecretVec,
    ) -> Result<Option<&'a [u8]>> {
        if self.pending.len() < STREAM_RECORD_HEADER_LEN {
            let take = (STREAM_RECORD_HEADER_LEN - self.pending.len()).min(input.len());
            self.pending.extend_from_slice(&input[..take]);
            input = &input[take..];
            if self.pending.len() < STREAM_RECORD_HEADER_LEN {
                return Ok(None);
            }
        }
        let rec_hdr: [u8; STREAM_RECORD_HEADER_LEN] = self.pending[..STREAM_RECORD_HEADER_LEN]
            .try_into()
            .map_err(|_| Error::InvalidCiphertext)?;
        let (index, is_final, n) = self.validate_record_header(&rec_hdr)?;
        let wire_len = STREAM_RECORD_HEADER_LEN + n + STREAM_TAG_LEN;
        let need = wire_len - self.pending.len();
        if input.len() < need {
            self.pending
                .try_reserve(input.len())
                .map_err(|_| Error::InvalidCiphertext)?;
            self.pending.extend_from_slice(input);
            return Ok(None);
        }
        self.pending
            .try_reserve(need)
            .map_err(|_| Error::InvalidCiphertext)?;
        self.pending.extend_from_slice(&input[..need]);
        input = &input[need..];

        let mut pending = core::mem::take(&mut self.pending);
        let ct_and_tag = &pending[STREAM_RECORD_HEADER_LEN..wire_len];
        let res = self.decrypt_record(index, is_final, &rec_hdr, ct_and_tag, out_pt);
        pending.clear();
        self.pending = pending;
        res?;
        Ok(Some(input))
    }

    /// Consumes the opener, verifies that the authenticated `final = 1` record was received with
    /// zero trailing bytes, wipes all remaining state, and returns [`OpenStreamOutcome`].
    ///
    /// Returns [`Error::InvalidCiphertext`] if the stream was truncated (no final record),
    /// contained trailing partial bytes, or was previously poisoned by an error.
    pub fn finish(mut self) -> Result<OpenStreamOutcome> {
        if self.poisoned || !self.saw_final || !self.pending.is_empty() {
            self.poison_and_wipe();
            return Err(Error::InvalidCiphertext);
        }
        let outcome = OpenStreamOutcome {
            header: self.header,
            key_index: self.key_index,
            attempts: self.attempts,
            total_plaintext_len: self.total_plaintext_len,
            record_count: self.record_count,
        };
        self.poison_and_wipe();
        Ok(outcome)
    }

    fn validate_record_header(
        &self,
        rec_hdr: &[u8; STREAM_RECORD_HEADER_LEN],
    ) -> Result<(u32, bool, usize)> {
        let (index, is_final, n) = parse_record_header(rec_hdr)?;
        if index != self.next_index {
            return Err(Error::InvalidCiphertext);
        }
        let n_u64 = u64::try_from(n).map_err(|_| Error::InvalidCiphertext)?;
        let new_total = self
            .total_plaintext_len
            .checked_add(n_u64)
            .ok_or(Error::InvalidCiphertext)?;
        if new_total > self.options.max_total_plaintext_len {
            return Err(Error::InvalidLength {
                expected: usize::try_from(self.options.max_total_plaintext_len)
                    .unwrap_or(usize::MAX),
                actual: usize::try_from(new_total).unwrap_or(usize::MAX),
            });
        }
        Ok((index, is_final, n))
    }

    fn decrypt_record(
        &mut self,
        index: u32,
        is_final: bool,
        rec_hdr: &[u8; STREAM_RECORD_HEADER_LEN],
        ct_and_tag: &[u8],
        out_pt: &mut SecretVec,
    ) -> Result<()> {
        let (ciphertext, tag) = ct_and_tag
            .split_last_chunk::<STREAM_TAG_LEN>()
            .ok_or(Error::InvalidCiphertext)?;
        let aad_start = self.aead_aad_buf.len() - STREAM_RECORD_HEADER_LEN;
        self.aead_aad_buf[aad_start..].copy_from_slice(rec_hdr);
        let nonce = derive_record_nonce(self.base_nonce.expose_secret(), index);

        let pt_dst = out_pt.extend_zeroed_mut(ciphertext.len());
        let io = InOutBuf::new(ciphertext, pt_dst).map_err(|_| Error::AuthenticationFailed)?;
        let verified = match self.header.aead() {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(self.key.expose_secret().into());
                cipher.decrypt_inout_detached((&nonce).into(), &self.aead_aad_buf, io, tag.into())
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(self.key.expose_secret().into());
                cipher.decrypt_inout_detached((&nonce).into(), &self.aead_aad_buf, io, tag.into())
            }
        };
        if verified.is_err() {
            return Err(Error::AuthenticationFailed);
        }

        self.next_index = index.checked_add(1).ok_or(Error::InvalidCiphertext)?;
        self.total_plaintext_len +=
            u64::try_from(ciphertext.len()).map_err(|_| Error::InvalidCiphertext)?;
        self.record_count += 1;
        if is_final {
            self.saw_final = true;
            // Wipe symmetric key material immediately once the final record is authenticated.
            self.key.zeroize();
            self.base_nonce.zeroize();
        }
        Ok(())
    }

    fn poison_and_wipe(&mut self) {
        self.poisoned = true;
        self.key.zeroize();
        self.base_nonce.zeroize();
        self.aead_aad_buf.zeroize();
        self.aead_aad_buf.clear();
        self.pending.clear();
    }
}
