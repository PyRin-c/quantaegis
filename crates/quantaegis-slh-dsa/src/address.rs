//! FIPS 205 Section 4.2 & 4.3: 32-byte big-endian `ADRS` domain-separation address structure.

/// `ADRS` type constants (FIPS 205 Section 4.2).
pub(crate) const WOTS_HASH: u32 = 0;
pub(crate) const WOTS_PK: u32 = 1;
pub(crate) const TREE: u32 = 2;
pub(crate) const FORS_TREE: u32 = 3;
pub(crate) const FORS_ROOTS: u32 = 4;
pub(crate) const WOTS_PRF: u32 = 5;
pub(crate) const FORS_PRF: u32 = 6;

/// Uncompressed 32-byte `ADRS` used by all FIPS 205 Section 11.1 SHAKE instantiations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Adrs {
    bytes: [u8; 32],
}

impl Adrs {
    /// Creates a zero-initialized 32-byte address.
    #[inline]
    pub(crate) const fn zero() -> Self {
        Self { bytes: [0u8; 32] }
    }

    /// Returns the raw 32-byte big-endian representation.
    #[inline]
    pub(crate) const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Sets the 4-byte layer address (`bytes[0..4]`).
    #[inline]
    pub(crate) fn set_layer_address(&mut self, layer: u32) {
        self.bytes[0..4].copy_from_slice(&layer.to_be_bytes());
    }

    /// Sets the 12-byte tree address (`bytes[4..8] = 0`, `bytes[8..16] = tree`).
    #[inline]
    pub(crate) fn set_tree_address(&mut self, tree: u64) {
        self.bytes[4..8].fill(0);
        self.bytes[8..16].copy_from_slice(&tree.to_be_bytes());
    }

    /// Sets the 4-byte type (`bytes[16..20]`) and clears `bytes[20..32]` to zero (`setTypeAndClear`).
    #[inline]
    pub(crate) fn set_type_and_clear(&mut self, ty: u32) {
        self.bytes[16..20].copy_from_slice(&ty.to_be_bytes());
        self.bytes[20..32].fill(0);
    }

    /// Sets the 4-byte key pair address (`bytes[20..24]`).
    #[inline]
    pub(crate) fn set_key_pair_address(&mut self, kp: u32) {
        self.bytes[20..24].copy_from_slice(&kp.to_be_bytes());
    }

    /// Reads the 4-byte key pair address (`bytes[20..24]`).
    #[inline]
    pub(crate) fn get_key_pair_address(&self) -> u32 {
        u32::from_be_bytes([
            self.bytes[20],
            self.bytes[21],
            self.bytes[22],
            self.bytes[23],
        ])
    }

    /// Sets the 4-byte chain address (`bytes[24..28]`) for `WOTS_HASH` / `WOTS_PRF`.
    #[inline]
    pub(crate) fn set_chain_address(&mut self, chain: u32) {
        self.bytes[24..28].copy_from_slice(&chain.to_be_bytes());
    }

    /// Sets the 4-byte hash address (`bytes[28..32]`) for `WOTS_HASH`.
    #[inline]
    pub(crate) fn set_hash_address(&mut self, hash: u32) {
        self.bytes[28..32].copy_from_slice(&hash.to_be_bytes());
    }

    /// Sets the 4-byte tree height (`bytes[24..28]`) for `TREE` / `FORS_TREE`.
    #[inline]
    pub(crate) fn set_tree_height(&mut self, height: u32) {
        self.bytes[24..28].copy_from_slice(&height.to_be_bytes());
    }

    /// Sets the 4-byte tree index (`bytes[28..32]`) for `TREE` / `FORS_TREE` / `FORS_PRF`.
    #[inline]
    pub(crate) fn set_tree_index(&mut self, index: u32) {
        self.bytes[28..32].copy_from_slice(&index.to_be_bytes());
    }
}
