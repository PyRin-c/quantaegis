//! NIST FIPS 203 (ML-KEM) parameter constants (Table 2).

/// Polynomial degree `n = 256` in `R_q = Z_q[X] / (X^256 + 1)`.
pub const N: usize = 256;

/// Prime modulus `q = 3329 = 2^8 * 13 + 1`.
pub const Q: u16 = 3329;

/// Prime modulus as `u32`.
pub const Q_U32: u32 = 3329;

/// Shared secret byte length (32 bytes across all ML-KEM parameter sets).
pub const SHARED_SECRET_LEN: usize = 32;

/// Random seed byte length (`d`, `z`, `m`, `rho`, `sigma` are all 32 bytes).
pub const SEED_LEN: usize = 32;

/// Encoded byte length of a single polynomial with 12-bit coefficients (`384` bytes).
pub const POLY_BYTES: usize = 384;

/// ML-KEM-512 parameter constants (NIST Security Category 1).
pub mod ml_kem_512 {
    /// Module rank `k = 2`.
    pub const K: usize = 2;
    /// CBD parameter `eta_1 = 3`.
    pub const ETA1: usize = 3;
    /// CBD parameter `eta_2 = 2`.
    pub const ETA2: usize = 2;
    /// Ciphertext `u` compression bits `d_u = 10`.
    pub const DU: usize = 10;
    /// Ciphertext `v` compression bits `d_v = 4`.
    pub const DV: usize = 4;
    /// Encapsulation key length in bytes (`384 * k + 32 = 800`).
    pub const EK_LEN: usize = 800;
    /// Decapsulation key length in bytes (`768 * k + 96 = 1632`).
    pub const DK_LEN: usize = 1632;
    /// Ciphertext length in bytes (`32 * (d_u * k + d_v) = 768`).
    pub const CT_LEN: usize = 768;
}

/// ML-KEM-768 parameter constants (NIST Security Category 3).
pub mod ml_kem_768 {
    /// Module rank `k = 3`.
    pub const K: usize = 3;
    /// CBD parameter `eta_1 = 2`.
    pub const ETA1: usize = 2;
    /// CBD parameter `eta_2 = 2`.
    pub const ETA2: usize = 2;
    /// Ciphertext `u` compression bits `d_u = 10`.
    pub const DU: usize = 10;
    /// Ciphertext `v` compression bits `d_v = 4`.
    pub const DV: usize = 4;
    /// Encapsulation key length in bytes (`384 * k + 32 = 1184`).
    pub const EK_LEN: usize = 1184;
    /// Decapsulation key length in bytes (`768 * k + 96 = 2400`).
    pub const DK_LEN: usize = 2400;
    /// Ciphertext length in bytes (`32 * (d_u * k + d_v) = 1088`).
    pub const CT_LEN: usize = 1088;
}

/// ML-KEM-1024 parameter constants (NIST Security Category 5).
pub mod ml_kem_1024 {
    /// Module rank `k = 4`.
    pub const K: usize = 4;
    /// CBD parameter `eta_1 = 2`.
    pub const ETA1: usize = 2;
    /// CBD parameter `eta_2 = 2`.
    pub const ETA2: usize = 2;
    /// Ciphertext `u` compression bits `d_u = 11`.
    pub const DU: usize = 11;
    /// Ciphertext `v` compression bits `d_v = 5`.
    pub const DV: usize = 5;
    /// Encapsulation key length in bytes (`384 * k + 32 = 1568`).
    pub const EK_LEN: usize = 1568;
    /// Decapsulation key length in bytes (`768 * k + 96 = 3168`).
    pub const DK_LEN: usize = 3168;
    /// Ciphertext length in bytes (`32 * (d_u * k + d_v) = 1568`).
    pub const CT_LEN: usize = 1568;
}
