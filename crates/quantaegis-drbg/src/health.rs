//! **NIST SP 800-90B Section 4.4** raw-noise continuous, startup, and on-demand health tests.
//!
//! # Critical FIPS 140-3 Scope Boundary
//! Per **NIST SP 800-90B Sections 4.2–4.4** and **CMVP FIPS 140-3 IG D.T / D.U**, the Repetition
//! Count Test (RCT) and Adaptive Proportion Test (APT) apply **exclusively to unconditioned raw
//! samples emitted directly by a physical or jitter noise source**.
//!
//! They MUST NOT be applied post-hoc to already-conditioned OS CSPRNG outputs (such as `getrandom`,
//! `BCryptGenRandom`, or `WebCrypto`) to claim ESV compliance.

use quantaegis_core::{Error, Result, Zeroize};

/// Minimum number of consecutive raw noise samples required for the SP 800-90B Section 4.3
/// startup health test (`1,024`).
pub const STARTUP_SAMPLE_COUNT: usize = 1_024;

/// Default SP 800-90B Section 4.4.2 Adaptive Proportion Test window size for non-binary
/// (multi-bit / byte) noise samples (`512`).
pub const APT_NON_BINARY_WINDOW: usize = 512;

/// SP 800-90B Section 4.4.2 Adaptive Proportion Test window size for binary (`0`/`1`) noise
/// samples (`1,024`).
pub const APT_BINARY_WINDOW: usize = 1_024;

/// Standard SP 800-90B Section 4.4.2 APT alphabet category locking the fixed window size `W`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AptSourceKind {
    /// Binary noise source (`0` / `1` samples): fixed window `W = 1,024`.
    Binary,
    /// Non-binary noise source (multi-bit symbols): fixed window `W = 512`.
    NonBinary,
}

impl AptSourceKind {
    /// Returns the SP 800-90B Section 4.4.2 mandated window size `W`.
    #[inline]
    pub const fn window_size(self) -> usize {
        match self {
            Self::Binary => APT_BINARY_WINDOW,
            Self::NonBinary => APT_NON_BINARY_WINDOW,
        }
    }
}

/// **SP 800-90B Section 4.4.1 Repetition Count Test (RCT)** for raw noise samples.
///
/// Fails permanently with [`Error::EntropyHealthCheckFailed`] if the same sample value repeats
/// `cutoff` or more consecutive times.
pub struct RepetitionCountTest {
    cutoff: u32,
    last_sample: u64,
    // Equals cutoff before the first sample. Zero permanently latches failure.
    remaining: u32,
}

impl RepetitionCountTest {
    /// Creates a new RCT with cutoff `C >= 2` (computed from the noise source's assessed
    /// min-entropy `H` and false-positive bound `alpha` per SP 800-90B §4.4.1).
    pub const fn new(cutoff: u32) -> Result<Self> {
        if cutoff < 2 {
            return Err(Error::DrbgInvalidRequest);
        }
        Ok(Self {
            cutoff,
            last_sample: 0,
            remaining: cutoff,
        })
    }

    /// Feeds one unconditioned raw noise sample into the RCT.
    ///
    /// Once failed, the test remains latched in the failure state.
    pub fn observe(&mut self, sample: u64) -> Result<()> {
        if self.is_failed() {
            return Err(Error::EntropyHealthCheckFailed);
        }
        if sample != self.last_sample {
            self.last_sample = sample;
            self.remaining = self.cutoff;
        }
        self.remaining -= 1;
        if self.is_failed() {
            return Err(Error::EntropyHealthCheckFailed);
        }
        Ok(())
    }

    /// Returns `true` if the RCT has latched a health-check failure.
    #[inline]
    pub const fn is_failed(&self) -> bool {
        self.remaining == 0
    }
}

impl Zeroize for RepetitionCountTest {
    #[inline]
    fn zeroize(&mut self) {
        core::slice::from_mut(&mut self.last_sample).zeroize();
        if !self.is_failed() {
            self.remaining = self.cutoff;
        }
    }
}

impl Drop for RepetitionCountTest {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// **SP 800-90B Section 4.4.2 Adaptive Proportion Test (APT)** for raw noise samples.
///
/// Counts occurrences of the first sample in each fixed window of size `window_size` (`512` for
/// non-binary sources or `1,024` for binary sources) and fails permanently with
/// [`Error::EntropyHealthCheckFailed`] if the count reaches `cutoff`.
pub struct AdaptiveProportionTest {
    window_size: usize,
    cutoff: u32,
    reference_sample: u64,
    // A zero balance records a permanent failure, even across zeroization.
    remaining_matches: u32,
    samples_in_window: usize,
}

impl AdaptiveProportionTest {
    /// Creates a new APT with `window_size >= 2` and `2 <= cutoff <= window_size`.
    ///
    /// For approved SP 800-90B noise sources, prefer [`Self::for_source_kind`] or
    /// [`RawNoiseHealthMonitor::new`], which lock `window_size` to `1,024` (binary) or `512`
    /// (non-binary).
    pub const fn new(window_size: usize, cutoff: u32) -> Result<Self> {
        if window_size < 2 || cutoff < 2 || (cutoff as usize) > window_size {
            return Err(Error::DrbgInvalidRequest);
        }
        Ok(Self {
            window_size,
            cutoff,
            reference_sample: 0,
            remaining_matches: cutoff,
            samples_in_window: 0,
        })
    }

    /// Creates an APT locked to the SP 800-90B Section 4.4.2 standard window for `kind`.
    pub const fn for_source_kind(kind: AptSourceKind, cutoff: u32) -> Result<Self> {
        Self::new(kind.window_size(), cutoff)
    }

    /// Feeds one unconditioned raw noise sample into the APT.
    ///
    /// Once failed, the test remains latched in the failure state.
    pub fn observe(&mut self, sample: u64) -> Result<()> {
        if self.is_failed() {
            return Err(Error::EntropyHealthCheckFailed);
        }
        if self.samples_in_window == 0 {
            self.reference_sample = sample;
            self.remaining_matches = self.cutoff - 1;
            self.samples_in_window = 1;
            return Ok(());
        }

        if sample == self.reference_sample {
            self.remaining_matches -= 1;
            if self.is_failed() {
                return Err(Error::EntropyHealthCheckFailed);
            }
        }

        self.samples_in_window += 1;
        if self.samples_in_window >= self.window_size {
            self.samples_in_window = 0;
            self.remaining_matches = self.cutoff;
            self.reference_sample = 0;
        }
        Ok(())
    }

    /// Returns `true` if the APT has latched a health-check failure.
    #[inline]
    pub const fn is_failed(&self) -> bool {
        self.remaining_matches == 0
    }
}

impl Zeroize for AdaptiveProportionTest {
    #[inline]
    fn zeroize(&mut self) {
        core::slice::from_mut(&mut self.reference_sample).zeroize();
        if !self.is_failed() {
            self.remaining_matches = self.cutoff;
        }
        self.samples_in_window = 0;
    }
}

impl Drop for AdaptiveProportionTest {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Lifecycle monitor connecting SP 800-90B startup, continuous, and on-demand health tests for an
/// unconditioned raw noise source.
///
/// Blocks readiness ([`Self::is_ready`] returns `false`) until [`STARTUP_SAMPLE_COUNT`] (`1,024`)
/// consecutive raw samples pass both RCT and APT, then seamlessly carries RCT/APT state into
/// continuous monitoring. Any failure latches permanently on the monitor.
pub struct RawNoiseHealthMonitor {
    rct: RepetitionCountTest,
    apt: AdaptiveProportionTest,
    startup_passed: usize,
}

impl RawNoiseHealthMonitor {
    /// Creates a new monitor with SP 800-90B mandated APT window (`1,024` binary / `512` non-binary)
    /// and assessed cutoffs derived from the noise source's min-entropy and false-positive bound.
    pub fn new(rct_cutoff: u32, kind: AptSourceKind, apt_cutoff: u32) -> Result<Self> {
        let rct = RepetitionCountTest::new(rct_cutoff)?;
        let apt = AdaptiveProportionTest::for_source_kind(kind, apt_cutoff)?;
        Ok(Self {
            rct,
            apt,
            startup_passed: 0,
        })
    }

    /// Observes one unconditioned raw noise sample.
    ///
    /// Returns:
    /// - `Ok(false)` while still executing the 1,024-sample startup test (output MUST remain blocked),
    /// - `Ok(true)` once startup has completed and continuous health holds,
    /// - `Err(Error::EntropyHealthCheckFailed)` on any RCT/APT failure (latched permanently).
    pub fn observe(&mut self, sample: u64) -> Result<bool> {
        if self.is_failed() {
            return Err(Error::EntropyHealthCheckFailed);
        }
        self.rct.observe(sample)?;
        self.apt.observe(sample)?;
        if self.startup_passed == STARTUP_SAMPLE_COUNT {
            return Ok(true);
        }
        self.startup_passed += 1;
        Ok(self.startup_passed == STARTUP_SAMPLE_COUNT)
    }

    /// Runs an SP 800-90B Section 4.2 on-demand health test over at least `1,024` consecutive raw
    /// samples; any failure permanently latches this monitor.
    pub fn run_on_demand_test(&mut self, samples: &[u64]) -> Result<()> {
        if self.is_failed() {
            return Err(Error::EntropyHealthCheckFailed);
        }
        if samples.len() < STARTUP_SAMPLE_COUNT {
            return Err(Error::DrbgInvalidRequest);
        }
        for &sample in samples {
            self.rct.observe(sample)?;
            self.apt.observe(sample)?;
        }
        // At least one full startup interval passed. A failure above stays latched.
        self.startup_passed = STARTUP_SAMPLE_COUNT;
        Ok(())
    }

    /// Returns `true` iff the 1,024-sample startup test has completed and no failure has latched.
    #[inline]
    pub const fn is_ready(&self) -> bool {
        !self.is_failed() && self.startup_passed >= STARTUP_SAMPLE_COUNT
    }

    /// Returns `true` iff a permanent health-check failure has latched.
    #[inline]
    pub const fn is_failed(&self) -> bool {
        self.rct.is_failed() || self.apt.is_failed()
    }
}

impl Zeroize for RawNoiseHealthMonitor {
    #[inline]
    fn zeroize(&mut self) {
        self.rct.zeroize();
        self.apt.zeroize();
        self.startup_passed = 0;
    }
}

impl Drop for RawNoiseHealthMonitor {
    #[inline]
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Runs a standalone **SP 800-90B Section 4.3 startup / on-demand health test** (RCT + APT) over
/// a slice of at least [`STARTUP_SAMPLE_COUNT`] (`1,024`) consecutive unconditioned raw samples.
pub fn run_raw_noise_health_test(
    samples: &[u64],
    rct_cutoff: u32,
    apt_window: usize,
    apt_cutoff: u32,
) -> Result<()> {
    if samples.len() < STARTUP_SAMPLE_COUNT {
        return Err(Error::DrbgInvalidRequest);
    }
    let mut rct = RepetitionCountTest::new(rct_cutoff)?;
    let mut apt = AdaptiveProportionTest::new(apt_window, apt_cutoff)?;
    for &sample in samples {
        rct.observe(sample)?;
        apt.observe(sample)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn short_binary_sequences_match_direct_counts() {
        for bits in 0..1024u64 {
            let samples: [u64; 10] = core::array::from_fn(|i| (bits >> i) & 1);
            for cutoff in 2..=4 {
                let mut rct = RepetitionCountTest::new(cutoff).expect("valid cutoff");
                let mut failed = false;
                for (i, &x) in samples.iter().enumerate() {
                    let run = samples[..=i].iter().rev().take_while(|&&y| x == y).count();
                    failed |= run >= cutoff as usize;
                    assert_eq!(rct.observe(x).is_err(), failed);
                    assert_eq!(rct.is_failed(), failed);
                }
                for window in cutoff as usize..=5 {
                    let mut apt = AdaptiveProportionTest::new(window, cutoff).expect("valid APT");
                    let mut failed = false;
                    for block in samples.chunks(window) {
                        for (i, &x) in block.iter().enumerate() {
                            let matches = block[..=i].iter().filter(|&&y| y == block[0]).count();
                            failed |= matches >= cutoff as usize;
                            assert_eq!(apt.observe(x).is_err(), failed);
                            assert_eq!(apt.is_failed(), failed);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn health_reset_clears_partial_counts_and_preserves_failure() {
        let mut m = RawNoiseHealthMonitor::new(2, AptSourceKind::Binary, 2).expect("valid");
        assert_eq!(m.observe(0), Ok(false));
        m.zeroize();
        assert_eq!(m.observe(0), Ok(false));
        assert_eq!(m.observe(1), Ok(false));
        assert_eq!(m.observe(0), Err(Error::EntropyHealthCheckFailed));
        assert!(!m.rct.is_failed());
        m.zeroize();
        assert!(m.is_failed());
        assert!(!m.is_ready());
        assert_eq!(
            m.run_on_demand_test(&[]),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert_eq!(m.observe(1), Err(Error::EntropyHealthCheckFailed));
        assert_eq!(m.rct.last_sample, 0);

        let mut rct = RepetitionCountTest::new(u32::MAX).expect("valid");
        let mut apt = AdaptiveProportionTest::new(usize::MAX, u32::MAX).expect("valid");
        for x in [0, 0, u64::MAX, u64::MAX] {
            assert_eq!(rct.observe(x), Ok(()));
            assert_eq!(apt.observe(x), Ok(()));
        }
    }

    #[test]
    fn rct_triggers_at_exact_cutoff_and_latches() {
        let mut rct = RepetitionCountTest::new(4).expect("valid cutoff");
        assert_eq!(rct.observe(7), Ok(()));
        assert_eq!(rct.observe(7), Ok(()));
        assert_eq!(rct.observe(7), Ok(()));
        assert_eq!(rct.observe(7), Err(Error::EntropyHealthCheckFailed));
        rct.zeroize();
        assert_eq!(rct.last_sample, 0);
        assert!(rct.is_failed());
        assert_eq!(rct.observe(8), Err(Error::EntropyHealthCheckFailed));
    }

    #[test]
    fn apt_triggers_on_exact_last_sample_of_window_and_resets_otherwise() {
        // Window size 4, cutoff 3: match on 1st, 2nd, and exact last (4th) sample fails.
        let mut apt = AdaptiveProportionTest::new(4, 3).expect("valid apt");
        assert_eq!(apt.observe(9), Ok(()));
        assert_eq!(apt.observe(9), Ok(()));
        assert_eq!(apt.observe(1), Ok(()));
        assert_eq!(apt.observe(9), Err(Error::EntropyHealthCheckFailed));
        apt.zeroize();
        assert_eq!(apt.reference_sample, 0);
        assert!(apt.is_failed());
        assert_eq!(apt.observe(2), Err(Error::EntropyHealthCheckFailed));

        // Window 1 passes (2 matches < 3), window resets cleanly for Window 2.
        let mut apt2 = AdaptiveProportionTest::new(4, 3).expect("valid apt");
        assert_eq!(apt2.observe(9), Ok(()));
        assert_eq!(apt2.observe(1), Ok(()));
        assert_eq!(apt2.observe(9), Ok(()));
        assert_eq!(apt2.observe(2), Ok(()));
        assert_eq!(apt2.observe(5), Ok(()));
        assert_eq!(apt2.observe(5), Ok(()));
        assert_eq!(apt2.observe(5), Err(Error::EntropyHealthCheckFailed));
    }

    #[test]
    fn startup_monitor_blocks_until_1024_and_catches_failure_on_1024th_sample() {
        // Fails on exact 1,024th sample via RCT (cutoff 4: samples 1020..1023 identical).
        let mut mon_fail =
            RawNoiseHealthMonitor::new(4, AptSourceKind::NonBinary, 325).expect("valid monitor");
        for i in 0..1_020u64 {
            assert_eq!(mon_fail.observe(i & 0xff), Ok(false));
            assert!(!mon_fail.is_ready());
        }
        assert_eq!(mon_fail.observe(0xfe), Ok(false));
        assert_eq!(mon_fail.observe(0xfe), Ok(false));
        assert_eq!(mon_fail.observe(0xfe), Ok(false));
        // 1,024th sample triggers RCT and permanently latches.
        assert_eq!(mon_fail.observe(0xfe), Err(Error::EntropyHealthCheckFailed));
        assert!(mon_fail.is_failed());
        assert!(!mon_fail.is_ready());
        assert_eq!(mon_fail.observe(0x01), Err(Error::EntropyHealthCheckFailed));

        // Clean 1,024 samples transition seamlessly into continuous monitoring.
        let mut mon_ok =
            RawNoiseHealthMonitor::new(4, AptSourceKind::NonBinary, 325).expect("valid monitor");
        for i in 0..1_023u64 {
            assert_eq!(mon_ok.observe(i & 0xff), Ok(false));
        }
        assert_eq!(mon_ok.observe(0xaa), Ok(true));
        assert!(mon_ok.is_ready());

        // Continuous state carries across the startup boundary (3 more 0xaa hits cutoff 4!).
        assert_eq!(mon_ok.observe(0xaa), Ok(true));
        assert_eq!(mon_ok.observe(0xaa), Ok(true));
        assert_eq!(mon_ok.observe(0xaa), Err(Error::EntropyHealthCheckFailed));
        assert!(!mon_ok.is_ready());
        assert!(mon_ok.is_failed());
    }

    #[test]
    fn standalone_startup_test_requires_at_least_1024_samples() {
        let short = [0u64; STARTUP_SAMPLE_COUNT - 1];
        assert_eq!(
            run_raw_noise_health_test(&short, 5, APT_NON_BINARY_WINDOW, 325),
            Err(Error::DrbgInvalidRequest)
        );

        let mut varied = [0u64; STARTUP_SAMPLE_COUNT];
        for (i, slot) in varied.iter_mut().enumerate() {
            *slot = (i as u64) & 0xff;
        }
        assert_eq!(
            run_raw_noise_health_test(&varied, 5, APT_NON_BINARY_WINDOW, 325),
            Ok(())
        );
    }

    #[test]
    fn on_demand_test_covers_pass_short_input_midstream_rct_apt_and_latch() {
        let mut varied = [0u64; STARTUP_SAMPLE_COUNT];
        for (i, slot) in varied.iter_mut().enumerate() {
            *slot = (i as u64) & 0xff;
        }

        // 1. Short input (1,023 samples) is rejected with DrbgInvalidRequest without latching,
        //    so a subsequent valid 1,024-sample on-demand test still succeeds and makes monitor ready.
        let mut mon =
            RawNoiseHealthMonitor::new(4, AptSourceKind::NonBinary, 325).expect("valid monitor");
        assert_eq!(
            mon.run_on_demand_test(&varied[..STARTUP_SAMPLE_COUNT - 1]),
            Err(Error::DrbgInvalidRequest)
        );
        assert!(!mon.is_failed());
        assert!(!mon.is_ready());

        assert_eq!(mon.run_on_demand_test(&varied), Ok(()));
        assert!(mon.is_ready());
        assert!(!mon.is_failed());
        assert_eq!(mon.observe(0x55), Ok(true));

        // 2. Mid-stream RCT failure inside run_on_demand_test latches permanently and rejects
        //    all subsequent retries (both valid >= 1,024 and short < 1,024 slices).
        let mut mon_rct =
            RawNoiseHealthMonitor::new(4, AptSourceKind::NonBinary, 325).expect("valid monitor");
        let mut bad_rct = varied;
        bad_rct[500] = 0xEE;
        bad_rct[501] = 0xEE;
        bad_rct[502] = 0xEE;
        bad_rct[503] = 0xEE;
        assert_eq!(
            mon_rct.run_on_demand_test(&bad_rct),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert!(mon_rct.is_failed());
        assert!(!mon_rct.is_ready());
        assert_eq!(
            mon_rct.run_on_demand_test(&varied),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert_eq!(
            mon_rct.run_on_demand_test(&varied[..STARTUP_SAMPLE_COUNT - 1]),
            Err(Error::EntropyHealthCheckFailed)
        );

        // 3. Mid-stream APT failure inside run_on_demand_test (no RCT violation) latches permanently
        //    and rejects subsequent retries.
        let mut mon_apt =
            RawNoiseHealthMonitor::new(10, AptSourceKind::NonBinary, 100).expect("valid monitor");
        let mut bad_apt = [0u64; STARTUP_SAMPLE_COUNT];
        for (i, slot) in bad_apt.iter_mut().enumerate() {
            // Alternating 0 and (i % 7 + 1) never repeats consecutively (RCT safe) yet puts
            // 256 zeros into the first 512-sample APT window (>= cutoff 100).
            *slot = if i % 2 == 0 { 0 } else { ((i % 7) + 1) as u64 };
        }
        assert_eq!(
            mon_apt.run_on_demand_test(&bad_apt),
            Err(Error::EntropyHealthCheckFailed)
        );
        assert!(mon_apt.is_failed());
        assert!(!mon_apt.is_ready());
        assert_eq!(
            mon_apt.run_on_demand_test(&varied),
            Err(Error::EntropyHealthCheckFailed)
        );
    }

    #[test]
    fn binary_apt_enforces_exact_1024_window_boundary_and_cutoff_validation() {
        assert_eq!(AptSourceKind::Binary.window_size(), APT_BINARY_WINDOW);
        assert_eq!(
            AptSourceKind::NonBinary.window_size(),
            APT_NON_BINARY_WINDOW
        );
        assert_eq!(
            AdaptiveProportionTest::for_source_kind(AptSourceKind::Binary, 1).err(),
            Some(Error::DrbgInvalidRequest)
        );
        assert_eq!(
            AdaptiveProportionTest::for_source_kind(AptSourceKind::Binary, 1_025).err(),
            Some(Error::DrbgInvalidRequest)
        );
        assert_eq!(
            AdaptiveProportionTest::for_source_kind(AptSourceKind::NonBinary, 513).err(),
            Some(Error::DrbgInvalidRequest)
        );
        assert_eq!(
            RepetitionCountTest::new(1).err(),
            Some(Error::DrbgInvalidRequest)
        );

        // Cutoff 520 over W = 1,024:
        // Window 1 has reference = 0 with exact 519 matches (cutoff - 1), including match #519 on
        // the exact 1,024th sample -> passes and resets cleanly for Window 2.
        let mut apt_pass =
            AdaptiveProportionTest::for_source_kind(AptSourceKind::Binary, 520).expect("valid apt");
        for i in 0..APT_BINARY_WINDOW {
            let sample = u64::from(!(i < 518 || i == APT_BINARY_WINDOW - 1));
            assert_eq!(apt_pass.observe(sample), Ok(()), "window 1 sample {i}");
        }
        assert!(!apt_pass.is_failed());

        // Window 2 starts fresh with reference = 1; 519 more ones (520th total) fail on exact
        // 1,024th sample of Window 2 and latch.
        for i in 0..(APT_BINARY_WINDOW - 1) {
            let sample = u64::from(i < 519);
            assert_eq!(apt_pass.observe(sample), Ok(()), "window 2 sample {i}");
        }
        assert_eq!(apt_pass.observe(1), Err(Error::EntropyHealthCheckFailed));
        assert!(apt_pass.is_failed());
        assert_eq!(apt_pass.observe(0), Err(Error::EntropyHealthCheckFailed));

        // RawNoiseHealthMonitor with AptSourceKind::Binary accepts balanced alternating bits
        // across 1,024 samples (512 matches < cutoff 520) and catches 520th match at sample 1,024.
        let mut mon = RawNoiseHealthMonitor::new(32, AptSourceKind::Binary, 520).expect("monitor");
        let mut balanced = [0u64; STARTUP_SAMPLE_COUNT];
        for (i, slot) in balanced.iter_mut().enumerate() {
            *slot = (i & 1) as u64;
        }
        assert_eq!(mon.run_on_demand_test(&balanced), Ok(()));
        assert!(mon.is_ready());
    }
}
