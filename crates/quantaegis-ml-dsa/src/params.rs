//! NIST FIPS 204 ML-DSA parameter sets (Table 1 and Table 2).

/// Field prime modulus `q = 2^23 - 2^13 + 1 = 8_380_417`.
pub(crate) const Q: u32 = 8_380_417;

/// Polynomial ring degree `n = 256`.
pub(crate) const N: usize = 256;

/// Dropped low-order bits from `t`: `d = 13`.
pub(crate) const D: u32 = 13;

/// Primitive 512-th root of unity modulo `q`: `zeta = 1753`.
pub(crate) const ZETA: u32 = 1753;

/// Multiplicative inverse of `n = 256` modulo `q`: `256^{-1} mod 8380417 = 8_347_681`.
pub(crate) const INV_N: u32 = 8_347_681;

/// Seed length `xi` in bytes (32 bytes = 256 bits).
pub const SEED_LEN: usize = 32;

/// Signing randomness length `rnd` in bytes (32 bytes = 256 bits).
pub const RND_LEN: usize = 32;

/// Public key hash `tr = SHAKE256(pk, 64)` length in bytes.
pub(crate) const TR_LEN: usize = 64;

/// Message representative `mu = SHAKE256(tr || M', 64)` length in bytes.
pub const MU_LEN: usize = 64;

/// Maximum context string length allowed by FIPS 204 Algorithm 2 & 3 (`255` bytes).
pub const MAX_CTX_LEN: usize = 255;

/// `GAMMA2` for ML-DSA-44: `(q - 1) / 88 = 95_232`.
pub(crate) const GAMMA2_44: u32 = (Q - 1) / 88;

/// `GAMMA2` for ML-DSA-65 and ML-DSA-87: `(q - 1) / 32 = 261_888`.
pub(crate) const GAMMA2_65_87: u32 = (Q - 1) / 32;

/// `GAMMA1` for ML-DSA-44: `2^17 = 131_072`.
pub(crate) const GAMMA1_44: u32 = 1 << 17;

/// `GAMMA1` for ML-DSA-65 and ML-DSA-87: `2^19 = 524_288`.
pub(crate) const GAMMA1_65_87: u32 = 1 << 19;

/// Encoded byte length of one `t1` polynomial (10 bits/coeff * 256 / 8 = 320 bytes).
pub(crate) const T1_POLY_LEN: usize = 320;

/// Encoded byte length of one `t0` polynomial (13 bits/coeff * 256 / 8 = 416 bytes).
pub(crate) const T0_POLY_LEN: usize = 416;

/// Parameter constants for **ML-DSA-44** (NIST Security Category 2).
pub(crate) mod p44 {
    use super::{GAMMA1_44, GAMMA2_44};

    pub(crate) const K: usize = 4;
    pub(crate) const L: usize = 4;
    pub(crate) const ETA: u32 = 2;
    pub(crate) const TAU: usize = 39;
    pub(crate) const BETA: u32 = 78;
    pub(crate) const GAMMA1: u32 = GAMMA1_44;
    pub(crate) const GAMMA2: u32 = GAMMA2_44;
    pub(crate) const OMEGA: usize = 80;
    pub(crate) const C_TILDE_LEN: usize = 32;
    pub(crate) const W1_LEN: usize = K * 192; // 768
    pub(crate) const PK_LEN: usize = 1312;
    pub(crate) const SK_LEN: usize = 2560;
    pub(crate) const SIG_LEN: usize = 2420;
}

/// Parameter constants for **ML-DSA-65** (NIST Security Category 3).
pub(crate) mod p65 {
    use super::{GAMMA1_65_87, GAMMA2_65_87};

    pub(crate) const K: usize = 6;
    pub(crate) const L: usize = 5;
    pub(crate) const ETA: u32 = 4;
    pub(crate) const TAU: usize = 49;
    pub(crate) const BETA: u32 = 196;
    pub(crate) const GAMMA1: u32 = GAMMA1_65_87;
    pub(crate) const GAMMA2: u32 = GAMMA2_65_87;
    pub(crate) const OMEGA: usize = 55;
    pub(crate) const C_TILDE_LEN: usize = 48;
    pub(crate) const W1_LEN: usize = K * 128; // 768
    pub(crate) const PK_LEN: usize = 1952;
    pub(crate) const SK_LEN: usize = 4032;
    pub(crate) const SIG_LEN: usize = 3309;
}

/// Parameter constants for **ML-DSA-87** (NIST Security Category 5).
pub(crate) mod p87 {
    use super::{GAMMA1_65_87, GAMMA2_65_87};

    pub(crate) const K: usize = 8;
    pub(crate) const L: usize = 7;
    pub(crate) const ETA: u32 = 2;
    pub(crate) const TAU: usize = 60;
    pub(crate) const BETA: u32 = 120;
    pub(crate) const GAMMA1: u32 = GAMMA1_65_87;
    pub(crate) const GAMMA2: u32 = GAMMA2_65_87;
    pub(crate) const OMEGA: usize = 75;
    pub(crate) const C_TILDE_LEN: usize = 64;
    pub(crate) const W1_LEN: usize = K * 128; // 1024
    pub(crate) const PK_LEN: usize = 2592;
    pub(crate) const SK_LEN: usize = 4896;
    pub(crate) const SIG_LEN: usize = 4627;
}
