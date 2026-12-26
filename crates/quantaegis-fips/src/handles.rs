//! Module-owned opaque SSP handle table (`FipsModule` single owner).
//!
//! Every secret key (SSP) generated inside the FIPS 140-3 boundary lives in heap-boxed storage
//! owned exclusively by [`HandleTable`]. Callers receive only a copyable [`KeyHandle`] tagged with
//! unique table identity, slot index, monotonic generation, [`KeyAlgorithm`], and [`KeyUsage`].
//!
//! # Security Invariants
//! - Handles are exposed to callers **only after** key validation and PCT succeed.
//! - Every lookup verifies exact table identity (preventing cross-instance handle confusion),
//!   slot bounds, exact generation match, exact algorithm match, and exact usage match.
//! - Algorithm identity is always derived from the stored [`StoredKey`] variant and validated
//!   against permitted [`KeyUsage`] values at insertion time.
//! - Single-use ephemeral ML-KEM keys are consumed inside a scoped closure
//!   ([`HandleTable::consume_ephemeral`]) so the underlying SSP never escapes table ownership and
//!   is unconditionally zeroized on success, error, or unwind.
//! - Destroying a handle or zeroizing the entire table explicitly zeroizes the underlying key
//!   material and increments the slot generation so previously issued handles can never match again.

use crate::KemKeyUsage;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

use quantaegis_core::{Error, Result, SecretBytes, Zeroize};
use quantaegis_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_slh_dsa::{
    slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
    slh_dsa_shake_256f, slh_dsa_shake_256s,
};

/// Monotonic per-table identity counter (32-bit for full `#![no_std]` / Cortex-M4 compatibility;
/// refuses wraparound at `u32::MAX`).
static NEXT_TABLE_ID: AtomicU32 = AtomicU32::new(1);

/// Approved keyed algorithm stored behind a [`KeyHandle`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum KeyAlgorithm {
    /// FIPS 198-1 `HMAC-SHA-256` (256-bit key).
    HmacSha256,
    /// FIPS 203 `ML-KEM-512`.
    MlKem512,
    /// FIPS 203 `ML-KEM-768`.
    MlKem768,
    /// FIPS 203 `ML-KEM-1024`.
    MlKem1024,
    /// FIPS 204 `ML-DSA-44`.
    MlDsa44,
    /// FIPS 204 `ML-DSA-65`.
    MlDsa65,
    /// FIPS 204 `ML-DSA-87`.
    MlDsa87,
    /// FIPS 205 `SLH-DSA-SHAKE-128s`.
    SlhDsaShake128s,
    /// FIPS 205 `SLH-DSA-SHAKE-128f`.
    SlhDsaShake128f,
    /// FIPS 205 `SLH-DSA-SHAKE-192s`.
    SlhDsaShake192s,
    /// FIPS 205 `SLH-DSA-SHAKE-192f`.
    SlhDsaShake192f,
    /// FIPS 205 `SLH-DSA-SHAKE-256s`.
    SlhDsaShake256s,
    /// FIPS 205 `SLH-DSA-SHAKE-256f`.
    SlhDsaShake256f,
}

impl KeyAlgorithm {
    /// Returns `true` iff this algorithm is an FIPS 203 ML-KEM parameter set.
    #[inline]
    pub const fn is_ml_kem(self) -> bool {
        matches!(self, Self::MlKem512 | Self::MlKem768 | Self::MlKem1024)
    }

    /// Stable numeric wire discriminant for C ABI boundary serialization.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::HmacSha256 => 1,
            Self::MlKem512 => 2,
            Self::MlKem768 => 3,
            Self::MlKem1024 => 4,
            Self::MlDsa44 => 5,
            Self::MlDsa65 => 6,
            Self::MlDsa87 => 7,
            Self::SlhDsaShake128s => 8,
            Self::SlhDsaShake128f => 9,
            Self::SlhDsaShake192s => 10,
            Self::SlhDsaShake192f => 11,
            Self::SlhDsaShake256s => 12,
            Self::SlhDsaShake256f => 13,
        }
    }

    /// Checked conversion from a numeric wire discriminant.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::HmacSha256),
            2 => Some(Self::MlKem512),
            3 => Some(Self::MlKem768),
            4 => Some(Self::MlKem1024),
            5 => Some(Self::MlDsa44),
            6 => Some(Self::MlDsa65),
            7 => Some(Self::MlDsa87),
            8 => Some(Self::SlhDsaShake128s),
            9 => Some(Self::SlhDsaShake128f),
            10 => Some(Self::SlhDsaShake192s),
            11 => Some(Self::SlhDsaShake192f),
            12 => Some(Self::SlhDsaShake256s),
            13 => Some(Self::SlhDsaShake256f),
            _ => None,
        }
    }
}

/// Permitted operational usage bound to a [`KeyHandle`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum KeyUsage {
    /// 256-bit key for FIPS 198-1 `HMAC-SHA-256` generation and verification.
    HmacSha256,
    /// Static ML-KEM decapsulation key (reusable via `ml_kem_decaps`).
    MlKemStatic,
    /// Ephemeral ML-KEM decapsulation key (single-use ONLY via `ml_kem_decaps_ephemeral`,
    /// destroyed unconditionally on first decapsulation attempt per SP 800-227 §4.2).
    MlKemEphemeral,
    /// ML-DSA signing key.
    MlDsaSigning,
    /// SLH-DSA signing key.
    SlhDsaSigning,
}

impl KeyUsage {
    /// Stable numeric wire discriminant for C ABI boundary serialization.
    #[inline]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::HmacSha256 => 1,
            Self::MlKemStatic => 2,
            Self::MlKemEphemeral => 3,
            Self::MlDsaSigning => 4,
            Self::SlhDsaSigning => 5,
        }
    }

    /// Checked conversion from a numeric wire discriminant.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::HmacSha256),
            2 => Some(Self::MlKemStatic),
            3 => Some(Self::MlKemEphemeral),
            4 => Some(Self::MlDsaSigning),
            5 => Some(Self::SlhDsaSigning),
            _ => None,
        }
    }
}

/// Opaque, instance-bound, generation-checked reference to a secret key (SSP) owned by
/// [`crate::FipsModule`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub struct KeyHandle {
    table_id: u32,
    slot: u32,
    generation: u64,
    algorithm: KeyAlgorithm,
    usage: KeyUsage,
}

impl KeyHandle {
    /// Returns the approved algorithm bound to this handle.
    #[inline]
    pub const fn algorithm(self) -> KeyAlgorithm {
        self.algorithm
    }

    /// Returns the operational usage bound to this handle.
    #[inline]
    pub const fn usage(self) -> KeyUsage {
        self.usage
    }

    /// Decomposes this handle into stable raw integer parts `(table_id, slot, generation,
    /// algorithm, usage)` for crossing a C ABI boundary without exposing Rust struct layout.
    #[inline]
    pub const fn to_raw_parts(self) -> (u32, u32, u64, u8, u8) {
        (
            self.table_id,
            self.slot,
            self.generation,
            self.algorithm.to_u8(),
            self.usage.to_u8(),
        )
    }

    /// Reconstructs a [`KeyHandle`] from raw C ABI wire parts after validating algorithm and
    /// usage discriminants. Live slot, `table_id`, and `generation` validity are still enforced
    /// by the owning [`crate::FipsModule`] on every service call.
    #[inline]
    pub const fn from_raw_parts(
        table_id: u32,
        slot: u32,
        generation: u64,
        algorithm: u8,
        usage: u8,
    ) -> Option<Self> {
        let Some(algorithm) = KeyAlgorithm::from_u8(algorithm) else {
            return None;
        };
        let Some(usage) = KeyUsage::from_u8(usage) else {
            return None;
        };
        if table_id == 0 || generation == 0 {
            return None;
        }
        Some(Self {
            table_id,
            slot,
            generation,
            algorithm,
            usage,
        })
    }

    #[inline]
    pub(crate) const fn slot_index(self) -> usize {
        self.slot as usize
    }

    #[inline]
    pub(crate) const fn generation(self) -> u64 {
        self.generation
    }
}

/// Heap-boxed secret key material stored inside a [`HandleTable`] slot.
pub(crate) enum StoredKey {
    HmacSha256(Box<SecretBytes<32>>),
    MlKem512(Box<ml_kem_512::DecapsulationKey>, KemKeyUsage),
    MlKem768(Box<ml_kem_768::DecapsulationKey>, KemKeyUsage),
    MlKem1024(Box<ml_kem_1024::DecapsulationKey>, KemKeyUsage),
    MlDsa44(Box<ml_dsa_44::SigningKey>),
    MlDsa65(Box<ml_dsa_65::SigningKey>),
    MlDsa87(Box<ml_dsa_87::SigningKey>),
    SlhDsaShake128s(Box<slh_dsa_shake_128s::SigningKey>),
    SlhDsaShake128f(Box<slh_dsa_shake_128f::SigningKey>),
    SlhDsaShake192s(Box<slh_dsa_shake_192s::SigningKey>),
    SlhDsaShake192f(Box<slh_dsa_shake_192f::SigningKey>),
    SlhDsaShake256s(Box<slh_dsa_shake_256s::SigningKey>),
    SlhDsaShake256f(Box<slh_dsa_shake_256f::SigningKey>),
}

impl StoredKey {
    /// Derives the authoritative [`KeyAlgorithm`] directly from the stored key variant.
    #[inline]
    pub(crate) const fn algorithm(&self) -> KeyAlgorithm {
        match self {
            Self::HmacSha256(_) => KeyAlgorithm::HmacSha256,
            Self::MlKem512(..) => KeyAlgorithm::MlKem512,
            Self::MlKem768(..) => KeyAlgorithm::MlKem768,
            Self::MlKem1024(..) => KeyAlgorithm::MlKem1024,
            Self::MlDsa44(_) => KeyAlgorithm::MlDsa44,
            Self::MlDsa65(_) => KeyAlgorithm::MlDsa65,
            Self::MlDsa87(_) => KeyAlgorithm::MlDsa87,
            Self::SlhDsaShake128s(_) => KeyAlgorithm::SlhDsaShake128s,
            Self::SlhDsaShake128f(_) => KeyAlgorithm::SlhDsaShake128f,
            Self::SlhDsaShake192s(_) => KeyAlgorithm::SlhDsaShake192s,
            Self::SlhDsaShake192f(_) => KeyAlgorithm::SlhDsaShake192f,
            Self::SlhDsaShake256s(_) => KeyAlgorithm::SlhDsaShake256s,
            Self::SlhDsaShake256f(_) => KeyAlgorithm::SlhDsaShake256f,
        }
    }

    /// The exact usage is fixed by the key variant and, for ML-KEM, its lifecycle.
    #[inline]
    const fn usage(&self) -> KeyUsage {
        match self {
            Self::HmacSha256(_) => KeyUsage::HmacSha256,
            Self::MlKem512(_, usage) | Self::MlKem768(_, usage) | Self::MlKem1024(_, usage) => {
                usage.to_key_usage()
            }
            Self::MlDsa44(_) | Self::MlDsa65(_) | Self::MlDsa87(_) => KeyUsage::MlDsaSigning,
            Self::SlhDsaShake128s(_)
            | Self::SlhDsaShake128f(_)
            | Self::SlhDsaShake192s(_)
            | Self::SlhDsaShake192f(_)
            | Self::SlhDsaShake256s(_)
            | Self::SlhDsaShake256f(_) => KeyUsage::SlhDsaSigning,
        }
    }
}

impl Zeroize for StoredKey {
    fn zeroize(&mut self) {
        match self {
            Self::HmacSha256(k) => k.zeroize(),
            Self::MlKem512(k, _) => k.zeroize(),
            Self::MlKem768(k, _) => k.zeroize(),
            Self::MlKem1024(k, _) => k.zeroize(),
            Self::MlDsa44(k) => k.zeroize(),
            Self::MlDsa65(k) => k.zeroize(),
            Self::MlDsa87(k) => k.zeroize(),
            Self::SlhDsaShake128s(k) => k.zeroize(),
            Self::SlhDsaShake128f(k) => k.zeroize(),
            Self::SlhDsaShake192s(k) => k.zeroize(),
            Self::SlhDsaShake192f(k) => k.zeroize(),
            Self::SlhDsaShake256s(k) => k.zeroize(),
            Self::SlhDsaShake256f(k) => k.zeroize(),
        }
    }
}

impl Drop for StoredKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

struct Slot {
    /// Generation counter (`0` = never used; retired permanently if it reaches `u64::MAX`).
    generation: u64,
    entry: Option<StoredKey>,
}

/// Fixed-capacity, instance-bound, generation-checked table of module-owned SSP keys.
pub(crate) struct HandleTable {
    table_id: u32,
    slots: Vec<Slot>,
    active: usize,
    /// Lowest empty non-retired slot, or `slots.len()` when no slot is available.
    first_free: usize,
}

impl HandleTable {
    /// Fallibly allocates an empty handle table with fixed capacity `capacity` and a unique
    /// monotonic table identity.
    pub(crate) fn try_with_capacity(capacity: usize) -> Result<Self> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(capacity)
            .map_err(|_| Error::PolicyViolation)?;
        let mut cur = NEXT_TABLE_ID.load(Ordering::Relaxed);
        let table_id = loop {
            let next = cur.checked_add(1).ok_or(Error::PolicyViolation)?;
            match NEXT_TABLE_ID.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break cur,
                Err(observed) => cur = observed,
            }
        };
        for _ in 0..capacity {
            slots.push(Slot {
                generation: 0,
                entry: None,
            });
        }
        Ok(Self {
            table_id,
            slots,
            active: 0,
            first_free: 0,
        })
    }

    /// Returns the number of currently active key handles.
    #[inline]
    pub(crate) const fn active_count(&self) -> usize {
        self.active
    }

    /// Returns `true` iff at least one non-retired free slot is available for insertion.
    #[inline]
    pub(crate) fn has_free_slot(&self) -> bool {
        self.first_free < self.slots.len()
    }

    /// Inserts `key` with validated `usage` into a free non-retired slot and returns a fresh
    /// instance-bound, generation-tagged handle.
    ///
    /// Algorithm identity is derived directly from `key`. If `usage` is incompatible with `key` or
    /// the table is full, `key` is immediately zeroized and dropped.
    pub(crate) fn insert(&mut self, usage: KeyUsage, mut key: StoredKey) -> Result<KeyHandle> {
        let idx = self.first_free;
        if key.usage() != usage || !self.has_free_slot() {
            key.zeroize();
            return Err(Error::PolicyViolation);
        }
        let slot = &mut self.slots[idx];
        if slot.entry.is_some() || slot.generation == u64::MAX {
            key.zeroize();
            return Err(Error::PolicyViolation);
        }
        let handle = KeyHandle {
            table_id: self.table_id,
            slot: u32::try_from(idx).map_err(|_| Error::PolicyViolation)?,
            generation: slot.generation + 1,
            algorithm: key.algorithm(),
            usage,
        };
        slot.generation = handle.generation;
        slot.entry = Some(key);
        self.active += 1;
        self.first_free = if self.active == self.slots.len() {
            self.slots.len()
        } else {
            self.slots[idx + 1..]
                .iter()
                .position(|s| s.entry.is_none() && s.generation < u64::MAX)
                .map_or(self.slots.len(), |offset| idx + 1 + offset)
        };
        Ok(handle)
    }

    /// Borrows the [`StoredKey`] referenced by `handle` after verifying table identity, slot
    /// bounds, exact generation, exact algorithm, and exact usage.
    pub(crate) fn get(
        &self,
        handle: KeyHandle,
        expected_alg: KeyAlgorithm,
        expected_usage: KeyUsage,
    ) -> Result<&StoredKey> {
        if handle.table_id != self.table_id
            || handle.algorithm != expected_alg
            || handle.usage != expected_usage
        {
            return Err(Error::PolicyViolation);
        }
        let slot = self
            .slots
            .get(handle.slot_index())
            .ok_or(Error::PolicyViolation)?;
        if slot.generation != handle.generation() {
            return Err(Error::PolicyViolation);
        }
        let entry = slot.entry.as_ref().ok_or(Error::PolicyViolation)?;
        if entry.algorithm() != expected_alg || entry.usage() != expected_usage {
            return Err(Error::PolicyViolation);
        }
        Ok(entry)
    }

    /// Consumes a single-use ephemeral ML-KEM key inside a scoped closure `f`, unconditionally
    /// invalidating the handle before invoking `f` and zeroizing the key on success, error, or
    /// unwind (`SP 800-227 §4.2`).
    pub(crate) fn consume_ephemeral<F, R>(
        &mut self,
        handle: KeyHandle,
        expected_alg: KeyAlgorithm,
        f: F,
    ) -> Result<R>
    where
        F: FnOnce(&StoredKey) -> Result<R>,
    {
        if !expected_alg.is_ml_kem() {
            return Err(Error::PolicyViolation);
        }
        let mut entry = self.take(handle, expected_alg, KeyUsage::MlKemEphemeral)?;
        // StoredKey also zeroizes on Drop if the callback unwinds.
        let res = f(&entry);
        entry.zeroize();
        res
    }

    /// Destroys and zeroizes the single key referenced by `handle` and advances its slot generation.
    pub(crate) fn destroy(&mut self, handle: KeyHandle) -> Result<()> {
        self.take(handle, handle.algorithm, handle.usage)?.zeroize();
        Ok(())
    }

    fn take(
        &mut self,
        handle: KeyHandle,
        algorithm: KeyAlgorithm,
        usage: KeyUsage,
    ) -> Result<StoredKey> {
        self.get(handle, algorithm, usage)?;
        let idx = handle.slot_index();
        let slot = &mut self.slots[idx];
        let entry = slot.entry.take().ok_or(Error::PolicyViolation)?;
        slot.generation = slot.generation.saturating_add(1);
        if slot.generation < u64::MAX {
            self.first_free = self.first_free.min(idx);
        }
        self.active = self.active.saturating_sub(1);
        Ok(entry)
    }

    /// Zeroizes every stored key in the table and advances all occupied slot generations so no
    /// previously issued handle remains valid.
    #[inline(never)]
    pub(crate) fn zeroize_all(&mut self) {
        self.first_free = self.slots.len();
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if let Some(mut entry) = slot.entry.take() {
                entry.zeroize();
                slot.generation = slot.generation.saturating_add(1);
            }
            if slot.generation < u64::MAX {
                self.first_free = self.first_free.min(idx);
            }
        }
        self.active = 0;
    }
}

impl Zeroize for HandleTable {
    fn zeroize(&mut self) {
        self.zeroize_all();
    }
}

impl Drop for HandleTable {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

/// Fallibly heap-allocated byte buffer that unconditionally zeroizes its contents on `Drop`
/// (including early error returns and panic unwinds).
pub(crate) struct ZeroizingVec(Vec<u8>);

impl ZeroizingVec {
    pub(crate) fn from_vec(buf: Vec<u8>) -> Self {
        Self(buf)
    }

    /// Fallibly allocates a zero-initialized heap buffer of `len` bytes.
    pub(crate) fn try_zeroed(len: usize) -> Result<Self> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|_| Error::PolicyViolation)?;
        buf.resize(len, 0u8);
        Ok(Self(buf))
    }

    /// Fallibly clones `src` into a zeroizing heap buffer.
    pub(crate) fn try_from_slice(src: &[u8]) -> Result<Self> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(src.len())
            .map_err(|_| Error::PolicyViolation)?;
        buf.extend_from_slice(src);
        Ok(Self(buf))
    }
}

impl Deref for ZeroizingVec {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl DerefMut for ZeroizingVec {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Zeroize for ZeroizingVec {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(table: &mut HandleTable) -> Result<KeyHandle> {
        table.insert(
            KeyUsage::HmacSha256,
            StoredKey::HmacSha256(Box::new(SecretBytes::new([7; 32]))),
        )
    }

    #[test]
    fn first_free_tracks_holes_and_rejects_forged_or_stale_handles() -> Result<()> {
        let mut table = HandleTable::try_with_capacity(4)?;
        let first = issue(&mut table)?;
        let second = issue(&mut table)?;
        let third = issue(&mut table)?;
        let fourth = issue(&mut table)?;
        assert!(!table.has_free_slot());
        assert_eq!(issue(&mut table), Err(Error::PolicyViolation));
        for forged in [
            KeyHandle {
                usage: KeyUsage::MlKemEphemeral,
                ..first
            },
            KeyHandle {
                algorithm: KeyAlgorithm::MlKem768,
                ..first
            },
            KeyHandle {
                slot: u32::MAX,
                ..first
            },
        ] {
            assert_eq!(table.destroy(forged), Err(Error::PolicyViolation));
            assert!(!table.has_free_slot());
        }
        table.destroy(fourth)?;
        table.destroy(second)?;
        assert_eq!(issue(&mut table)?.slot, second.slot);
        assert_eq!(table.destroy(second), Err(Error::PolicyViolation));
        assert_eq!(issue(&mut table)?.slot, fourth.slot);
        table.zeroize_all();
        assert_eq!(table.active_count(), 0);
        assert_eq!(issue(&mut table)?.slot, first.slot);
        assert_eq!(table.destroy(first), Err(Error::PolicyViolation));
        assert_eq!(table.destroy(third), Err(Error::PolicyViolation));
        Ok(())
    }

    #[test]
    fn generation_exhaustion_survives_destroy_and_reset() -> Result<()> {
        let mut table = HandleTable::try_with_capacity(2)?;
        table.slots[0].generation = u64::MAX - 1;
        table.slots[1].generation = u64::MAX - 2;
        let last = issue(&mut table)?;
        assert_eq!(last.generation, u64::MAX);
        table.destroy(last)?;
        table.zeroize_all();
        assert_eq!(issue(&mut table)?.slot, 1);
        assert!(!table.has_free_slot());
        table.zeroize_all();
        assert!(!table.has_free_slot());
        assert_eq!(issue(&mut table), Err(Error::PolicyViolation));
        assert_eq!(table.active_count(), 0);
        Ok(())
    }
}
