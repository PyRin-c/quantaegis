//! NIST FIPS 205 SLH-DSA SHAKE parameter sets (Table 2).

/// Maximum context string length allowed by FIPS 205 Algorithms 22 & 24 (`255` bytes).
pub const MAX_CTX_LEN: usize = 255;

/// Winternitz parameter `w = 16` (`lg_w = 4`) across all FIPS 205 parameter sets.
pub(crate) const W: usize = 16;

/// Checksum chain count `len_2 = 3` across all FIPS 205 parameter sets (`n in {16, 24, 32}`).
pub(crate) const LEN2: usize = 3;

/// Parameter constants for **SLH-DSA-SHAKE-128s** (NIST Security Category 1, small signature).
pub(crate) mod shake_128s {
    pub(crate) const N: usize = 16;
    pub(crate) const H: usize = 63;
    pub(crate) const D: usize = 7;
    pub(crate) const HP: usize = 9; // h / d
    pub(crate) const A: usize = 12;
    pub(crate) const K: usize = 14;
    pub(crate) const M: usize = 30;
    pub(crate) const WOTS_LEN: usize = 35; // 2*N + 3
    pub(crate) const PK_LEN: usize = 32;
    pub(crate) const SK_LEN: usize = 64;
    pub(crate) const SIG_LEN: usize = 7_856;
}

/// Parameter constants for **SLH-DSA-SHAKE-128f** (NIST Security Category 1, fast signing).
pub(crate) mod shake_128f {
    pub(crate) const N: usize = 16;
    pub(crate) const H: usize = 66;
    pub(crate) const D: usize = 22;
    pub(crate) const HP: usize = 3;
    pub(crate) const A: usize = 6;
    pub(crate) const K: usize = 33;
    pub(crate) const M: usize = 34;
    pub(crate) const WOTS_LEN: usize = 35;
    pub(crate) const PK_LEN: usize = 32;
    pub(crate) const SK_LEN: usize = 64;
    pub(crate) const SIG_LEN: usize = 17_088;
}

/// Parameter constants for **SLH-DSA-SHAKE-192s** (NIST Security Category 3, small signature).
pub(crate) mod shake_192s {
    pub(crate) const N: usize = 24;
    pub(crate) const H: usize = 63;
    pub(crate) const D: usize = 7;
    pub(crate) const HP: usize = 9;
    pub(crate) const A: usize = 14;
    pub(crate) const K: usize = 17;
    pub(crate) const M: usize = 39;
    pub(crate) const WOTS_LEN: usize = 51;
    pub(crate) const PK_LEN: usize = 48;
    pub(crate) const SK_LEN: usize = 96;
    pub(crate) const SIG_LEN: usize = 16_224;
}

/// Parameter constants for **SLH-DSA-SHAKE-192f** (NIST Security Category 3, fast signing).
pub(crate) mod shake_192f {
    pub(crate) const N: usize = 24;
    pub(crate) const H: usize = 66;
    pub(crate) const D: usize = 22;
    pub(crate) const HP: usize = 3;
    pub(crate) const A: usize = 8;
    pub(crate) const K: usize = 33;
    pub(crate) const M: usize = 42;
    pub(crate) const WOTS_LEN: usize = 51;
    pub(crate) const PK_LEN: usize = 48;
    pub(crate) const SK_LEN: usize = 96;
    pub(crate) const SIG_LEN: usize = 35_664;
}

/// Parameter constants for **SLH-DSA-SHAKE-256s** (NIST Security Category 5, small signature).
pub(crate) mod shake_256s {
    pub(crate) const N: usize = 32;
    pub(crate) const H: usize = 64;
    pub(crate) const D: usize = 8;
    pub(crate) const HP: usize = 8;
    pub(crate) const A: usize = 14;
    pub(crate) const K: usize = 22;
    pub(crate) const M: usize = 47;
    pub(crate) const WOTS_LEN: usize = 67;
    pub(crate) const PK_LEN: usize = 64;
    pub(crate) const SK_LEN: usize = 128;
    pub(crate) const SIG_LEN: usize = 29_792;
}

/// Parameter constants for **SLH-DSA-SHAKE-256f** (NIST Security Category 5, fast signing).
pub(crate) mod shake_256f {
    pub(crate) const N: usize = 32;
    pub(crate) const H: usize = 68;
    pub(crate) const D: usize = 17;
    pub(crate) const HP: usize = 4;
    pub(crate) const A: usize = 9;
    pub(crate) const K: usize = 35;
    pub(crate) const M: usize = 49;
    pub(crate) const WOTS_LEN: usize = 67;
    pub(crate) const PK_LEN: usize = 64;
    pub(crate) const SK_LEN: usize = 128;
    pub(crate) const SIG_LEN: usize = 49_856;
}
