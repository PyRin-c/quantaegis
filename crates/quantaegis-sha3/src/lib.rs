//! From-scratch, pure-Rust, `#![no_std]` implementation of **NIST FIPS 202**
//! (SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions).
//!
//! Provides the four FIPS 202 primitives required by **FIPS 203 (ML-KEM)**,
//! **FIPS 204 (ML-DSA)**, and **FIPS 205 (SLH-DSA)**:
//! - [`Sha3_256`] (`H` in ML-KEM, 32-byte digest, rate = 136 bytes)
//! - [`Sha3_512`] (`G` in ML-KEM, 64-byte digest, rate = 72 bytes)
//! - [`Shake128`] / [`Shake128Reader`] (`XOF` in ML-KEM, rate = 168 bytes)
//! - [`Shake256`] / [`Shake256Reader`] (`J` and `PRF` in ML-KEM, rate = 136 bytes)
//!
//! # Security Properties
//! - Zero external cryptographic dependencies; `#![forbid(unsafe_code)]`; `#![no_std]`.
//! - All internal `Keccak-f[1600]` states are automatically zeroized on drop.
//! - Constant-time bitwise permutation with no secret-dependent branching or table lookups.

#![no_std]
#![forbid(unsafe_code)]

mod keccak;
mod sponge;

use quantaegis_core::Zeroize;

use crate::sponge::{Sponge, XofReader};

/// Domain separation byte for SHA-3 fixed-output hashes (`01` suffix + `pad10*1` -> `0x06`).
const SHA3_DOMAIN: u8 = 0x06;

/// Domain separation byte for SHAKE XOFs (`1111` suffix + `pad10*1` -> `0x1F`).
const SHAKE_DOMAIN: u8 = 0x1F;

/// **SHA3-256** hash function (FIPS 202, Section 6.1).
///
/// Rate = 136 bytes (1088 bits), capacity = 64 bytes (512 bits), output = 32 bytes (256 bits).
pub struct Sha3_256 {
    sponge: Sponge<136, SHA3_DOMAIN>,
}

impl Sha3_256 {
    /// Output digest length in bytes (32).
    pub const DIGEST_LEN: usize = 32;

    /// Creates a new SHA3-256 hasher.
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// Absorbs `data` into the hasher state.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes the hash and returns the 32-byte digest.
    ///
    /// Finalizes `self.sponge` in place via `&mut` so `Drop` zeroizes the caller's original
    /// sponge state without creating an unzeroized stack copy.
    pub fn finalize(mut self) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        self.sponge.finalize_and_squeeze(&mut out);
        out
    }

    /// Computes `SHA3-256(data)` in one shot.
    pub fn digest(data: &[u8]) -> [u8; Self::DIGEST_LEN] {
        Self::digest_chunks(&[data])
    }

    /// Computes `SHA3-256(chunks[0] || chunks[1] || ...)` in one shot.
    ///
    /// Absorbs chunks directly into the Keccak state without a separate input buffer.
    pub fn digest_chunks(chunks: &[&[u8]]) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        let mut hasher = Self::new();
        hasher.sponge.absorb_chunks(chunks);
        hasher.sponge.finalize_and_squeeze(&mut out);
        out
    }
}

impl Default for Sha3_256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha3_256 {
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

/// **SHA3-512** hash function (FIPS 202, Section 6.1).
///
/// Rate = 72 bytes (576 bits), capacity = 128 bytes (1024 bits), output = 64 bytes (512 bits).
pub struct Sha3_512 {
    sponge: Sponge<72, SHA3_DOMAIN>,
}

impl Sha3_512 {
    /// Output digest length in bytes (64).
    pub const DIGEST_LEN: usize = 64;

    /// Creates a new SHA3-512 hasher.
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// Absorbs `data` into the hasher state.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes the hash and returns the 64-byte digest.
    ///
    /// Finalizes `self.sponge` in place via `&mut` so `Drop` zeroizes the caller's original
    /// sponge state without creating an unzeroized stack copy.
    pub fn finalize(mut self) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        self.sponge.finalize_and_squeeze(&mut out);
        out
    }

    /// Computes `SHA3-512(data)` in one shot.
    pub fn digest(data: &[u8]) -> [u8; Self::DIGEST_LEN] {
        Self::digest_chunks(&[data])
    }

    /// Computes `SHA3-512(chunks[0] || chunks[1] || ...)` directly into `out`.
    ///
    /// Absorbs chunks directly into the Keccak state without a separate input buffer.
    pub fn digest_chunks_into(chunks: &[&[u8]], out: &mut [u8; Self::DIGEST_LEN]) {
        let mut hasher = Self::new();
        hasher.sponge.absorb_chunks(chunks);
        hasher.sponge.finalize_and_squeeze(out);
    }

    /// Computes `SHA3-512(chunks[0] || chunks[1] || ...)` in one shot.
    ///
    /// Absorbs chunks directly into the Keccak state without a separate input buffer.
    pub fn digest_chunks(chunks: &[&[u8]]) -> [u8; Self::DIGEST_LEN] {
        let mut out = [0u8; Self::DIGEST_LEN];
        Self::digest_chunks_into(chunks, &mut out);
        out
    }
}

impl Default for Sha3_512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Sha3_512 {
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

/// **SHAKE128** extendable-output function (FIPS 202, Section 6.2).
///
/// Rate = 168 bytes (1344 bits), capacity = 32 bytes (256 bits).
pub struct Shake128 {
    sponge: Sponge<168, SHAKE_DOMAIN>,
}

impl Shake128 {
    /// Creates a new SHAKE128 instance in the absorbing phase.
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// Absorbs `data` into the XOF state.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes absorption and transitions to a streaming [`Shake128Reader`].
    ///
    /// Finalizes `self.sponge` in place via `&mut`, constructs the returned reader directly in
    /// the caller's return slot, and zeroizes the original `self.sponge` on drop.
    pub fn finalize_xof(mut self) -> Shake128Reader {
        self.sponge.finalize_absorb();
        Shake128Reader {
            reader: XofReader::from_state_array(self.sponge.state_array()),
        }
    }

    /// Absorbs `chunks` and returns a finalized [`Shake128Reader`].
    ///
    /// Absorbs chunks directly into the Keccak state without a separate input buffer.
    pub fn xof_reader_from_chunks(chunks: &[&[u8]]) -> Shake128Reader {
        let mut hasher = Self::new();
        hasher.sponge.absorb_chunks(chunks);
        hasher.sponge.finalize_absorb();
        Shake128Reader {
            reader: XofReader::from_state_array(hasher.sponge.state_array()),
        }
    }

    /// Computes `SHAKE128(data, out.len() * 8)` in one shot, writing into `out`.
    pub fn xof(data: &[u8], out: &mut [u8]) {
        Self::xof_chunks(&[data], out);
    }

    /// Finalizes absorption in place and squeezes `out.len()` bytes directly into `out`.
    ///
    /// Clears the state in place after writing the output. The next update starts
    /// a fresh message. To read more bytes from the same stream, use
    /// [`Self::finalize_xof`] and call `squeeze` on the returned reader.
    pub fn finalize_xof_into(&mut self, out: &mut [u8]) {
        self.sponge.finalize_and_squeeze(out);
        self.sponge.zeroize();
    }

    /// Computes `SHAKE128(chunks[0] || chunks[1] || ..., out.len() * 8)` in one shot.
    pub fn xof_chunks(chunks: &[&[u8]], out: &mut [u8]) {
        let mut hasher = Self::new();
        hasher.sponge.absorb_chunks(chunks);
        hasher.sponge.finalize_and_squeeze(out);
    }
}

impl Default for Shake128 {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Shake128 {
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

/// Streaming output reader for [`Shake128`].
///
/// Supports arbitrary chunk sizes (e.g., 168-byte rate blocks or 3-byte chunks) and zeroizes
/// its internal Keccak state automatically on drop.
pub struct Shake128Reader {
    reader: XofReader<168>,
}

impl Shake128Reader {
    /// Squeezes the next `out.len()` bytes from the XOF stream.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.reader.squeeze(out);
    }
}

impl Zeroize for Shake128Reader {
    fn zeroize(&mut self) {
        self.reader.zeroize();
    }
}

/// **SHAKE256** extendable-output function (FIPS 202, Section 6.2).
///
/// Rate = 136 bytes (1088 bits), capacity = 64 bytes (512 bits).
pub struct Shake256 {
    sponge: Sponge<136, SHAKE_DOMAIN>,
}

impl Shake256 {
    /// Creates a new SHAKE256 instance in the absorbing phase.
    pub const fn new() -> Self {
        Self {
            sponge: Sponge::new(),
        }
    }

    /// Absorbs `data` into the XOF state.
    pub fn update(&mut self, data: &[u8]) {
        self.sponge.absorb(data);
    }

    /// Finalizes absorption and transitions to a streaming [`Shake256Reader`].
    ///
    /// Finalizes `self.sponge` in place via `&mut`, constructs the returned reader directly in
    /// the caller's return slot, and zeroizes the original `self.sponge` on drop.
    pub fn finalize_xof(mut self) -> Shake256Reader {
        self.sponge.finalize_absorb();
        Shake256Reader {
            reader: XofReader::from_state_array(self.sponge.state_array()),
        }
    }

    /// Absorbs `chunks` and returns a finalized [`Shake256Reader`].
    ///
    /// Absorbs chunks directly into the Keccak state without a separate input buffer.
    pub fn xof_reader_from_chunks(chunks: &[&[u8]]) -> Shake256Reader {
        let mut hasher = Self::new();
        hasher.sponge.absorb_chunks(chunks);
        hasher.sponge.finalize_absorb();
        Shake256Reader {
            reader: XofReader::from_state_array(hasher.sponge.state_array()),
        }
    }

    /// Finalizes absorption in place and squeezes `out.len()` bytes directly into `out`.
    ///
    /// Clears the state in place after writing the output. The next update starts
    /// a fresh message. To read more bytes from the same stream, use
    /// [`Self::finalize_xof`] and call `squeeze` on the returned reader.
    pub fn finalize_xof_into(&mut self, out: &mut [u8]) {
        self.sponge.finalize_and_squeeze(out);
        self.sponge.zeroize();
    }

    /// Computes `SHAKE256(data, out.len() * 8)` in one shot, writing into `out`.
    pub fn xof(data: &[u8], out: &mut [u8]) {
        Self::xof_chunks(&[data], out);
    }

    /// Computes `SHAKE256(chunks[0] || chunks[1] || ..., out.len() * 8)` in one shot.
    ///
    /// Absorbs chunks directly into the Keccak state without a separate input buffer.
    pub fn xof_chunks(chunks: &[&[u8]], out: &mut [u8]) {
        let mut hasher = Self::new();
        hasher.sponge.absorb_chunks(chunks);
        hasher.sponge.finalize_and_squeeze(out);
    }
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Zeroize for Shake256 {
    fn zeroize(&mut self) {
        self.sponge.zeroize();
    }
}

/// Streaming output reader for [`Shake256`].
///
/// Zeroizes its internal Keccak state automatically on drop.
pub struct Shake256Reader {
    reader: XofReader<136>,
}

impl Shake256Reader {
    /// Squeezes the next `out.len()` bytes from the XOF stream.
    pub fn squeeze(&mut self, out: &mut [u8]) {
        self.reader.squeeze(out);
    }
}

impl Zeroize for Shake256Reader {
    fn zeroize(&mut self) {
        self.reader.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), N * 2);
        let bytes = hex.as_bytes();
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let hi = hex_nibble(bytes[2 * i]);
            let lo = hex_nibble(bytes[2 * i + 1]);
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => unreachable!("invalid hex character in test vector"),
        }
    }

    #[test]
    fn nist_sha3_256_known_answer_tests() {
        // Empty input ""
        assert_eq!(
            Sha3_256::digest(b""),
            hex_to_bytes::<32>("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );

        // "abc"
        assert_eq!(
            Sha3_256::digest(b"abc"),
            hex_to_bytes::<32>("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );

        // 448-bit standard message
        assert_eq!(
            Sha3_256::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            hex_to_bytes::<32>("41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376")
        );
    }

    #[test]
    fn nist_sha3_512_known_answer_tests() {
        // Empty input ""
        assert_eq!(
            Sha3_512::digest(b""),
            hex_to_bytes::<64>(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
                 15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
        );

        // "abc"
        assert_eq!(
            Sha3_512::digest(b"abc"),
            hex_to_bytes::<64>(
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
                 10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            )
        );
    }

    #[test]
    fn nist_shake128_known_answer_tests() {
        // Empty input "" (32 bytes)
        let mut out = [0u8; 32];
        Shake128::xof(b"", &mut out);
        assert_eq!(
            out,
            hex_to_bytes::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );

        // "abc" (32 bytes)
        Shake128::xof(b"abc", &mut out);
        assert_eq!(
            out,
            hex_to_bytes::<32>("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8")
        );
    }

    #[test]
    fn nist_shake256_known_answer_tests() {
        // Empty input "" (32 bytes)
        let mut out = [0u8; 32];
        Shake256::xof(b"", &mut out);
        assert_eq!(
            out,
            hex_to_bytes::<32>("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
        );

        // "abc" (32 bytes)
        Shake256::xof(b"abc", &mut out);
        assert_eq!(
            out,
            hex_to_bytes::<32>("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
        );
    }

    #[test]
    fn nist_multiblock_200byte_a3_vectors() {
        // 1600-bit (200-byte) 0xA3 message crosses the rate boundary of every FIPS 202 variant
        // (SHA3-512: 72B, SHA3-256 / SHAKE256: 136B, SHAKE128: 168B).
        let msg = [0xA3u8; 200];

        assert_eq!(
            Sha3_256::digest(&msg),
            hex_to_bytes::<32>("79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787")
        );

        assert_eq!(
            Sha3_512::digest(&msg),
            hex_to_bytes::<64>(
                "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8\
                 1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
            )
        );

        // 200-byte XOF outputs also cross the squeeze rate boundaries (168B and 136B).
        let mut shake128_out = [0u8; 200];
        Shake128::xof(&msg, &mut shake128_out);
        assert_eq!(
            shake128_out,
            hex_to_bytes::<200>(
                "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037\
                 cf232ef7164a6d1eb448c8908186ad852d3f85a5cf28da1ab6fe343817197846\
                 7f1c05d58c7ef38c284c41f6c2221a76f12ab1c04082660250802294fb871802\
                 13fdef5b0ecb7df50ca1f8555be14d32e10f6edcde892c09424b29f597afc270\
                 c904556bfcb47a7d40778d390923642b3cbd0579e60908d5a000c1d08b98ef93\
                 3f806445bf87f8b009ba9e94f7266122ed7ac24e5e266c42a82fa1bbefb7b8db\
                 0066e16a85e0493f"
            )
        );

        let mut shake256_out = [0u8; 200];
        Shake256::xof(&msg, &mut shake256_out);
        assert_eq!(
            shake256_out,
            hex_to_bytes::<200>(
                "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d\
                 2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b\
                 1048a7f64e1074cd629e85ad7566048efc4fb500b486a3309a8f26724c0ed628\
                 001a1099422468de726f1061d99eb9e93604d5aa7467d4b1bd6484582a384317\
                 d7f47d750b8f5499512bb85a226c4243556e696f6bd072c5aa2d9b69730244b5\
                 6853d16970ad817e213e470618178001c9fb56c54fefa5fee67d2da524bb3b0b\
                 61ef0e9114a92cdb"
            )
        );
    }

    #[test]
    fn streaming_absorb_and_squeeze_matches_oneshot_across_block_boundaries() {
        // Test crossing rate boundaries for all 4 algorithms (input > 168 bytes, output > 504 bytes)
        let mut msg = [0u8; 400];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).unwrap_or(0);
        }

        // SHA3-256: chunked 17 bytes vs one-shot
        let oneshot_256 = Sha3_256::digest(&msg);
        let mut h256 = Sha3_256::new();
        for chunk in msg.chunks(17) {
            h256.update(chunk);
        }
        assert_eq!(h256.finalize(), oneshot_256);

        // SHA3-512: chunked 13 bytes vs one-shot (rate = 72)
        let oneshot_512 = Sha3_512::digest(&msg);
        let mut h512 = Sha3_512::new();
        for chunk in msg.chunks(13) {
            h512.update(chunk);
        }
        assert_eq!(h512.finalize(), oneshot_512);

        // SHAKE128: absorb in 19-byte chunks, squeeze in 3-byte chunks (ML-KEM SampleNTT pattern)
        let mut oneshot_xof128 = [0u8; 512];
        Shake128::xof(&msg, &mut oneshot_xof128);

        let mut x128 = Shake128::new();
        for chunk in msg.chunks(19) {
            x128.update(chunk);
        }
        let mut reader128 = x128.finalize_xof();
        let mut streamed_xof128 = [0u8; 512];
        for chunk in streamed_xof128.chunks_mut(3) {
            reader128.squeeze(chunk);
        }
        assert_eq!(streamed_xof128, oneshot_xof128);

        // SHAKE256: absorb in 29-byte chunks, squeeze in 7-byte chunks across rate=136 boundary
        let mut oneshot_xof256 = [0u8; 512];
        Shake256::xof(&msg, &mut oneshot_xof256);

        let mut x256 = Shake256::new();
        for chunk in msg.chunks(29) {
            x256.update(chunk);
        }
        let mut reader256 = x256.finalize_xof();
        let mut streamed_xof256 = [0u8; 512];
        for chunk in streamed_xof256.chunks_mut(7) {
            reader256.squeeze(chunk);
        }
        assert_eq!(streamed_xof256, oneshot_xof256);
    }

    #[test]
    fn exact_rate_boundary_padding_consistency() {
        // Test lengths rate-1, rate, rate+1 for SHA3-256 (rate=136), SHA3-512 (rate=72), SHAKE128 (rate=168)
        for &len in &[
            0usize, 1, 7, 8, 33, 34, 64, 66, 71, 72, 73, 128, 135, 136, 137, 167, 168, 169,
        ] {
            let mut input = [0u8; 200];
            for (i, b) in input.iter_mut().enumerate() {
                *b = u8::try_from((i * 37 + 11) & 0xFF).unwrap_or(0);
            }
            let slice = &input[..len];

            let mut h1 = Sha3_256::new();
            for byte in slice {
                h1.update(&[*byte]);
            }
            assert_eq!(h1.finalize(), Sha3_256::digest(slice));

            let mut h2 = Sha3_512::new();
            for byte in slice {
                h2.update(&[*byte]);
            }
            assert_eq!(h2.finalize(), Sha3_512::digest(slice));

            let mut one128 = [0u8; 200];
            Shake128::xof(slice, &mut one128);
            let mut x128 = Shake128::new();
            for byte in slice {
                x128.update(&[*byte]);
            }
            let mut r128 = x128.finalize_xof();
            let mut stream128 = [0u8; 200];
            r128.squeeze(&mut stream128[..100]);
            r128.squeeze(&mut stream128[100..]);
            assert_eq!(stream128, one128);

            let mut one256 = [0u8; 200];
            Shake256::xof(slice, &mut one256);
            let mut x256 = Shake256::new();
            for byte in slice {
                x256.update(&[*byte]);
            }
            let mut r256 = x256.finalize_xof();
            let mut stream256 = [0u8; 200];
            r256.squeeze(&mut stream256[..67]);
            r256.squeeze(&mut stream256[67..]);
            assert_eq!(stream256, one256);
        }
    }

    #[test]
    fn chunked_inputs_match_streaming_for_all_alignments() {
        let mut buf = [0u8; 180];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = u8::try_from((i * 53 + 7) & 0xFF).unwrap_or(0);
        }
        // Exercise aligned (8/16/32B) and unaligned (1/3/5/7/13B) multi-chunk splits.
        let splits: &[&[usize]] = &[
            &[0, 0, 0],
            &[16, 32, 16],       // SLH-DSA-128 PRF/F (64B, 8-byte aligned)
            &[16, 32, 16, 16],   // SLH-DSA-128 H (80B, 8-byte aligned)
            &[32, 32, 32, 32],   // SLH-DSA-256 H (128B, 8-byte aligned)
            &[32, 2],            // ML-KEM / ML-DSA SampleNTT (34B)
            &[64, 2],            // ML-DSA ExpandMask / RejBounded (66B)
            &[32, 1],            // ML-KEM G(d || k) (33B)
            &[1, 7, 3, 13, 5],   // Unaligned fragments
            &[3, 16, 5, 32, 11], // Mixed unaligned + aligned
            &[70, 70],           // Crosses SHAKE256 rate (140B >= 136)
            &[90, 90],           // Crosses SHAKE128 rate (180B >= 168)
        ];
        for &lens in splits {
            let mut chunks: [&[u8]; 5] = [&[]; 5];
            let mut off = 0usize;
            for (idx, &l) in lens.iter().enumerate() {
                chunks[idx] = &buf[off..off + l];
                off += l;
            }
            let slice_chunks = &chunks[..lens.len()];
            let flat = &buf[..off];

            assert_eq!(
                Sha3_256::digest_chunks(slice_chunks),
                Sha3_256::digest(flat)
            );
            assert_eq!(
                Sha3_512::digest_chunks(slice_chunks),
                Sha3_512::digest(flat)
            );

            let mut got128 = [0u8; 200];
            let mut exp128 = [0u8; 200];
            Shake128::xof_chunks(slice_chunks, &mut got128);
            let mut s128 = Shake128::new();
            s128.update(flat);
            s128.finalize_xof().squeeze(&mut exp128);
            assert_eq!(got128, exp128);

            let mut got256 = [0u8; 200];
            let mut exp256 = [0u8; 200];
            Shake256::xof_chunks(slice_chunks, &mut got256);
            let mut s256 = Shake256::new();
            s256.update(flat);
            s256.finalize_xof().squeeze(&mut exp256);
            assert_eq!(got256, exp256);
        }
    }

    #[test]
    fn xof_reader_from_chunks_multiblock_over_200_bytes_matches_oneshot_and_kat() {
        // Multi-rate-block input (> 200 bytes) crosses both SHAKE128 (168B) and SHAKE256 (136B) rates.
        let mut msg = [0u8; 400];
        for (i, b) in msg.iter_mut().enumerate() {
            *b = u8::try_from((i * 41 + 13) & 0xFF).unwrap_or(0);
        }

        let splits: &[&[usize]] = &[
            &[200, 200],
            &[135, 1, 136, 128],
            &[167, 1, 168, 64],
            &[33, 71, 105, 191],
            &[1, 17, 168, 136, 78],
        ];

        let mut expected128 = [0u8; 512];
        Shake128::xof(&msg, &mut expected128);
        let mut expected256 = [0u8; 512];
        Shake256::xof(&msg, &mut expected256);

        for &lens in splits {
            let mut chunks: [&[u8]; 5] = [&[]; 5];
            let mut off = 0usize;
            for (idx, &l) in lens.iter().enumerate() {
                chunks[idx] = &msg[off..off + l];
                off += l;
            }
            assert_eq!(off, msg.len());
            let slice_chunks = &chunks[..lens.len()];

            let mut r128 = Shake128::xof_reader_from_chunks(slice_chunks);
            let mut got128 = [0u8; 512];
            for out_chunk in got128.chunks_mut(19) {
                r128.squeeze(out_chunk);
            }
            assert_eq!(got128, expected128);

            let mut r256 = Shake256::xof_reader_from_chunks(slice_chunks);
            let mut got256 = [0u8; 512];
            for out_chunk in got256.chunks_mut(17) {
                r256.squeeze(out_chunk);
            }
            assert_eq!(got256, expected256);
        }

        // Also cross-check against the NIST 200-byte 0xA3 multi-block KAT split across chunks.
        let a3_200 = [0xA3u8; 200];
        let a3_chunks: &[&[u8]] = &[&a3_200[..73], &a3_200[73..169], &a3_200[169..]];
        let mut kat128 = [0u8; 200];
        let mut kat128_ref = [0u8; 200];
        Shake128::xof(&a3_200, &mut kat128_ref);
        Shake128::xof_reader_from_chunks(a3_chunks).squeeze(&mut kat128);
        assert_eq!(kat128, kat128_ref);

        let mut kat256 = [0u8; 200];
        let mut kat256_ref = [0u8; 200];
        Shake256::xof(&a3_200, &mut kat256_ref);
        Shake256::xof_reader_from_chunks(a3_chunks).squeeze(&mut kat256);
        assert_eq!(kat256, kat256_ref);
    }

    #[test]
    fn split_chunks_match_streaming_at_all_offsets_and_rate_boundaries() {
        let mut input = [0u8; 169];
        for (byte, value) in input.iter_mut().zip(1u8..) {
            *byte = value;
        }
        for rate in [136, 168] {
            for len in [rate - 1, rate, rate + 1] {
                let msg = &input[..len];
                let mut expected = [0; 191];
                let mut actual = [0; 191];
                if rate == 136 {
                    let mut h = Shake256::new();
                    h.update(msg);
                    h.finalize_xof_into(&mut expected);
                } else {
                    let mut h = Shake128::new();
                    h.update(msg);
                    h.finalize_xof_into(&mut expected);
                }
                for i in 0..=len {
                    let chunks = [&msg[..i], &[][..], &msg[i..]];
                    if rate == 136 {
                        Shake256::xof_chunks(&chunks, &mut actual);
                    } else {
                        Shake128::xof_chunks(&chunks, &mut actual);
                    }
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn shake_readers_preserve_position_at_every_offset() {
        let mut expected = [0u8; 513];
        let mut actual = [0u8; 513];
        for rate in [136, 168] {
            if rate == 136 {
                Shake256::xof(b"test", &mut expected);
            } else {
                Shake128::xof(b"test", &mut expected);
            }
            for start in 0..=rate {
                for len in [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 17, rate - 1, rate, rate + 1] {
                    actual.fill(0x5a);
                    let (prefix, rest) = actual.split_at_mut(start);
                    let (part, tail) = rest.split_at_mut(len);
                    let parts = [prefix, &mut [], part, &mut [], tail];
                    if rate == 136 {
                        let mut r = Shake256::xof_reader_from_chunks(&[b"te", b"", b"st"]);
                        for dst in parts {
                            r.squeeze(dst);
                        }
                    } else {
                        let mut r = Shake128::xof_reader_from_chunks(&[b"te", b"", b"st"]);
                        for dst in parts {
                            r.squeeze(dst);
                        }
                    }
                    assert_eq!(
                        actual, expected,
                        "rate {rate}, offset {start}, length {len}"
                    );
                }
            }
        }
    }

    #[test]
    fn shake_in_place_finalization_resets_the_absorber() {
        let mut a = Shake128::default();
        let mut b = Shake256::default();
        let mut out = [0u8; 337];
        let mut expected = [0u8; 337];
        for len in [0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 337] {
            a.update(b"previous");
            b.update(b"previous");
            a.finalize_xof_into(&mut out[..len]);
            b.finalize_xof_into(&mut out[..len]);
            a.update(b"new");
            b.update(b"new");
            a.finalize_xof_into(&mut out);
            Shake128::xof(b"new", &mut expected);
            assert_eq!(out, expected);
            b.finalize_xof_into(&mut out);
            Shake256::xof(b"new", &mut expected);
            assert_eq!(out, expected);
        }
    }

    #[test]
    fn shake128_and_shake256_finalize_xof_into_matches_nist_kats() {
        // Empty input "" (32 bytes)
        let mut s128_empty = Shake128::new();
        let mut out32 = [0u8; 32];
        s128_empty.finalize_xof_into(&mut out32);
        assert_eq!(
            out32,
            hex_to_bytes::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        );

        // "abc" (32 bytes)
        let mut s128_abc = Shake128::new();
        s128_abc.update(b"a");
        s128_abc.update(b"bc");
        s128_abc.finalize_xof_into(&mut out32);
        assert_eq!(
            out32,
            hex_to_bytes::<32>("5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8")
        );

        // 200-byte 0xA3 multi-block KAT (200-byte squeeze crosses 168B rate)
        let msg = [0xA3u8; 200];
        let mut s128_200 = Shake128::new();
        s128_200.update(&msg[..100]);
        s128_200.update(&msg[100..]);
        let mut out200 = [0u8; 200];
        s128_200.finalize_xof_into(&mut out200);
        assert_eq!(
            out200,
            hex_to_bytes::<200>(
                "131ab8d2b594946b9c81333f9bb6e0ce75c3b93104fa3469d3917457385da037\
                 cf232ef7164a6d1eb448c8908186ad852d3f85a5cf28da1ab6fe343817197846\
                 7f1c05d58c7ef38c284c41f6c2221a76f12ab1c04082660250802294fb871802\
                 13fdef5b0ecb7df50ca1f8555be14d32e10f6edcde892c09424b29f597afc270\
                 c904556bfcb47a7d40778d390923642b3cbd0579e60908d5a000c1d08b98ef93\
                 3f806445bf87f8b009ba9e94f7266122ed7ac24e5e266c42a82fa1bbefb7b8db\
                 0066e16a85e0493f"
            )
        );

        // SHAKE256 finalize_xof_into KATs ("abc" + 200-byte 0xA3)
        let mut s256_abc = Shake256::new();
        s256_abc.update(b"abc");
        s256_abc.finalize_xof_into(&mut out32);
        assert_eq!(
            out32,
            hex_to_bytes::<32>("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")
        );

        let mut s256_200 = Shake256::new();
        s256_200.update(&msg);
        s256_200.finalize_xof_into(&mut out200);
        assert_eq!(
            out200,
            hex_to_bytes::<200>(
                "cd8a920ed141aa0407a22d59288652e9d9f1a7ee0c1e7c1ca699424da84a904d\
                 2d700caae7396ece96604440577da4f3aa22aeb8857f961c4cd8e06f0ae6610b\
                 1048a7f64e1074cd629e85ad7566048efc4fb500b486a3309a8f26724c0ed628\
                 001a1099422468de726f1061d99eb9e93604d5aa7467d4b1bd6484582a384317\
                 d7f47d750b8f5499512bb85a226c4243556e696f6bd072c5aa2d9b69730244b5\
                 6853d16970ad817e213e470618178001c9fb56c54fefa5fee67d2da524bb3b0b\
                 61ef0e9114a92cdb"
            )
        );
    }
}
