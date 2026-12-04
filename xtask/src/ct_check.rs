//! `dudect`-style statistical constant-time timing leakage checker (Welch's t-test with
//! randomized interleaving and percentile cropping to filter OS scheduling noise).
//!
//! - The number of measurements per class defaults to 100,000 and can be changed with
//!   `QUANTAEGIS_CT_SAMPLES` (e.g. `QUANTAEGIS_CT_SAMPLES=2000` for a quick smoke run).
//! - The class interleaving order is drawn from the OS RNG on every run.
//! - An experiment fails if the uncropped (full-sample) Welch t-statistic or any of the
//!   percentile-cropped t-statistics reaches the threshold, so a leak concentrated in the slowest
//!   few percent of one class cannot be cropped away.
//! - Three experiments are timed: ML-KEM-768 decapsulation of a valid versus a tampered
//!   ciphertext, ML-KEM-768 decapsulation under two secret vectors that share one public key and
//!   ciphertext, and the `quantaegis-core` `ct_eq_slice` / `ct_select_array` primitives. Nothing
//!   else (ML-KEM-512/1024, ML-DSA, SLH-DSA, the hybrids) is covered.
//!
//! Shared CI runners are noisy: run this as a scheduled job and keep its output as an artifact
//! rather than gating pull requests on it.
//!
//! Reference: Reparaz, Balasch, Verbauwhede — "Dude, is my code constant time?" (DATE 2017).

use std::env;
use std::hint::black_box;
use std::time::Instant;

use quantaegis_core::ct::{ct_eq_slice, ct_select_array};
use quantaegis_ml_kem::ml_kem_768;

/// Standard `dudect` threshold (`|t| < 4.5` indicates no statistically significant timing leak).
const DUDECT_THRESHOLD: f64 = 4.5;

/// Environment variable overriding the number of timing samples collected per class.
const SAMPLES_ENV: &str = "QUANTAEGIS_CT_SAMPLES";

/// Default number of samples per class.
const DEFAULT_SAMPLES_PER_CLASS: usize = 100_000;

/// Smallest accepted sample count (cropped tests need at least `MIN_CROPPED_SAMPLES` per class).
const MIN_SAMPLES_PER_CLASS: usize = 100;

/// Percentiles of the combined distribution used as crop thresholds.
const CROP_PERCENTILES: [usize; 4] = [50, 75, 90, 95];

/// Length of the secret vector `s_hat` at the start of an ML-KEM-768 decapsulation key
/// (FIPS 203: `384 * k` bytes, `k = 3`).
const S_HAT_LEN: usize = 384 * 3;

/// Minimum samples per class remaining after a crop for its t-statistic to be considered.
const MIN_CROPPED_SAMPLES: usize = 50;

#[derive(Default)]
struct Welford {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Welford {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let delta = x - self.mean;
        self.mean += delta / self.n;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
    }

    fn variance(&self) -> f64 {
        if self.n > 1.0 {
            self.m2 / (self.n - 1.0)
        } else {
            0.0
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn welch_t(samples_a: &[u64], samples_b: &[u64]) -> (f64, f64, f64) {
    let mut a = Welford::default();
    let mut b = Welford::default();
    for &x in samples_a {
        a.push(x as f64);
    }
    for &x in samples_b {
        b.push(x as f64);
    }
    let denom = (a.variance() / a.n + b.variance() / b.n).sqrt();
    let diff = a.mean - b.mean;
    let t = if denom > 0.0 {
        diff / denom
    } else if diff.abs() > 0.0 {
        // No variance (or an empty class, where `denom` is NaN) but different means: the classes
        // are perfectly separated. Report it as an unbounded statistic, not as "no difference".
        f64::INFINITY.copysign(diff)
    } else {
        0.0
    };
    (a.mean, b.mean, t)
}

/// Parses the per-class sample count from the raw `QUANTAEGIS_CT_SAMPLES` value (`None` = unset).
fn parse_samples(raw: Option<&str>) -> Result<usize, String> {
    let Some(raw) = raw else {
        return Ok(DEFAULT_SAMPLES_PER_CLASS);
    };
    let samples = raw
        .trim()
        .replace('_', "")
        .parse::<usize>()
        .map_err(|e| format!("invalid {SAMPLES_ENV} value `{raw}`: {e}"))?;
    if samples < MIN_SAMPLES_PER_CLASS {
        return Err(format!(
            "{SAMPLES_ENV}={samples} is too small (minimum {MIN_SAMPLES_PER_CLASS} samples per class)"
        ));
    }
    Ok(samples)
}

fn samples_per_class() -> Result<usize, String> {
    match env::var(SAMPLES_ENV) {
        Ok(raw) => parse_samples(Some(&raw)),
        Err(env::VarError::NotPresent) => parse_samples(None),
        Err(e) => Err(format!("{SAMPLES_ENV}: {e}")),
    }
}

/// Builds a balanced random class order (`samples_per_class` zeros and ones) from `random_bits`
/// (`total.div_ceil(8)` bytes).
fn class_order(samples_per_class: usize, random_bits: &[u8]) -> Vec<u8> {
    let total = samples_per_class * 2;
    let mut order = Vec::with_capacity(total);
    let mut c0 = 0usize;
    let mut c1 = 0usize;
    for i in 0..total {
        let bit = random_bits
            .get(i / 8)
            .map_or(0, |byte| (byte >> (i % 8)) & 1);
        if (bit == 0 && c0 < samples_per_class) || c1 >= samples_per_class {
            order.push(0u8);
            c0 += 1;
        } else {
            order.push(1u8);
            c1 += 1;
        }
    }
    order
}

/// Statistics of one experiment.
#[derive(Debug)]
struct Verdict {
    mean0: f64,
    mean1: f64,
    /// Welch t-statistic over all samples (no cropping).
    raw_t: f64,
    /// Largest `|t|` over the percentile-cropped sample sets.
    max_cropped_abs_t: f64,
    /// Percentile at which `max_cropped_abs_t` occurred (`None` if no crop had enough samples).
    worst_crop_pct: Option<usize>,
}

impl Verdict {
    /// Largest `|t|` over the full sample and every cropped sample set.
    fn max_abs_t(&self) -> f64 {
        self.raw_t.abs().max(self.max_cropped_abs_t)
    }

    /// Whether any statistic (full-sample or cropped) reaches the `dudect` threshold; a NaN
    /// statistic is treated as a failure.
    fn leaks(&self) -> bool {
        !(self.raw_t.abs() < DUDECT_THRESHOLD && self.max_cropped_abs_t < DUDECT_THRESHOLD)
    }
}

/// Computes the full-sample and percentile-cropped Welch t-statistics for two timing classes.
fn evaluate(t0_samples: &[u64], t1_samples: &[u64]) -> Verdict {
    let (mean0, mean1, raw_t) = welch_t(t0_samples, t1_samples);

    let mut combined = Vec::with_capacity(t0_samples.len() + t1_samples.len());
    combined.extend_from_slice(t0_samples);
    combined.extend_from_slice(t1_samples);
    combined.sort_unstable();

    let mut max_cropped_abs_t = 0.0f64;
    let mut worst_crop_pct = None;
    if !combined.is_empty() {
        for pct in CROP_PERCENTILES {
            let cutoff = combined[(combined.len() * pct) / 100];
            let a: Vec<u64> = t0_samples
                .iter()
                .copied()
                .filter(|&x| x <= cutoff)
                .collect();
            let b: Vec<u64> = t1_samples
                .iter()
                .copied()
                .filter(|&x| x <= cutoff)
                .collect();
            if a.len() >= MIN_CROPPED_SAMPLES && b.len() >= MIN_CROPPED_SAMPLES {
                let (_, _, t) = welch_t(&a, &b);
                if worst_crop_pct.is_none() || t.abs() > max_cropped_abs_t {
                    max_cropped_abs_t = t.abs();
                    worst_crop_pct = Some(pct);
                }
            }
        }
    }

    Verdict {
        mean0,
        mean1,
        raw_t,
        max_cropped_abs_t,
        worst_crop_pct,
    }
}

/// Runs one interleaved two-class timing experiment and fails if any Welch t-statistic (full-sample
/// or cropped at the 50/75/90/95th percentile) reaches the `dudect` threshold.
///
/// `prepare(class)` runs BEFORE starting the timer so Class 0 and Class 1 can operate on the
/// exact same aligned memory address (eliminating stack-offset / cache-set bias).
#[allow(clippy::cast_possible_truncation)]
fn run_dudect_experiment<S, Prep, Run>(
    name: &str,
    samples_per_class: usize,
    state: &mut S,
    mut prepare: Prep,
    mut execute: Run,
) -> Result<(), String>
where
    Prep: FnMut(&mut S, u8),
    Run: FnMut(&S),
{
    // Warm up CPU caches & branch predictors
    for _ in 0..100 {
        prepare(state, 0);
        execute(state);
        prepare(state, 1);
        execute(state);
    }

    // Fresh OS randomness for the class interleaving order on every run.
    let total = samples_per_class * 2;
    let mut rand_bits = vec![0u8; total.div_ceil(8)];
    getrandom::fill(&mut rand_bits).map_err(|e| format!("OS RNG failure: {e}"))?;
    let order = class_order(samples_per_class, &rand_bits);

    let mut t0_samples = Vec::with_capacity(samples_per_class);
    let mut t1_samples = Vec::with_capacity(samples_per_class);

    for class in order {
        prepare(state, class);
        let start = Instant::now();
        execute(state);
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if class == 0 {
            t0_samples.push(elapsed_ns);
        } else {
            t1_samples.push(elapsed_ns);
        }
    }

    let verdict = evaluate(&t0_samples, &t1_samples);
    let crop = verdict
        .worst_crop_pct
        .map_or_else(|| String::from("n/a"), |pct| format!("p{pct}"));
    println!(
        "  [INFO] {name}: n={samples_per_class}/class, mean0={:.1}ns, mean1={:.1}ns, raw_t={:+.2}, max_cropped_|t|={:.2} (at {crop})",
        verdict.mean0, verdict.mean1, verdict.raw_t, verdict.max_cropped_abs_t
    );

    if verdict.leaks() {
        return Err(format!(
            "{name} exceeded dudect threshold |t| < {DUDECT_THRESHOLD}: full-sample |t| = {:.2}, max cropped |t| = {:.2} (at {crop})",
            verdict.raw_t.abs(),
            verdict.max_cropped_abs_t
        ));
    }

    println!(
        "  [PASS] {name}: max(|raw t|, cropped |t|) = {:.2} < {DUDECT_THRESHOLD}",
        verdict.max_abs_t()
    );
    Ok(())
}

pub(crate) fn run() -> Result<(), String> {
    const DECAPS_BATCH: usize = 8;
    const CT_BATCH: usize = 512;

    println!("=== [CT Check] Statistical Constant-Time Timing Check (dudect Welch t-test) ===");
    let samples = samples_per_class()?;
    println!("  [INFO] {samples} samples per class (override with {SAMPLES_ENV}=<n>)");

    // Experiment 1: ML-KEM-768 Decaps (Valid ciphertext vs 1-bit tampered implicit rejection)
    let d_fix = [0x42u8; 32];
    let z_fix = [0x99u8; 32];
    let m_fix = [0x77u8; 32];
    let (ek, dk) = ml_kem_768::hazmat::keygen_internal(&d_fix, &z_fix);
    let (valid_ct, _ss) = ml_kem_768::hazmat::encaps_internal(&ek, &m_fix);
    let mut bad_bytes = *valid_ct.as_bytes();
    bad_bytes[0] ^= 0x01;
    let tampered_ct = ml_kem_768::Ciphertext::from_bytes(&bad_bytes).map_err(|e| e.to_string())?;

    let mut active_ct = valid_ct.clone();
    run_dudect_experiment(
        "ML-KEM-768 Decaps (valid vs implicit-rejection)",
        samples,
        &mut active_ct,
        |ct_slot, class| {
            *ct_slot = if class == 0 {
                valid_ct.clone()
            } else {
                tampered_ct.clone()
            };
        },
        |ct_slot| {
            for _ in 0..DECAPS_BATCH {
                let ss = ml_kem_768::hazmat::decaps_internal(black_box(&dk), black_box(ct_slot));
                black_box(ss);
            }
        },
    )?;

    // Experiment 2: ML-KEM-768 Decaps (same public key and ciphertext, different secret vector)
    //
    // Two independently generated keys cannot be compared directly: their public seeds `rho`
    // differ, and expanding the matrix from `rho` is rejection sampling whose number of steps is
    // specific to each (public) seed. With enough samples a t-test detects that public,
    // key-specific cost and fails without any secret-dependent leak. To isolate the secret, both
    // classes use the encapsulation key, `H(ek)`, `z` and ciphertext of key A. Class 1 replaces
    // only the secret vector `s_hat` (the first `384 * k` bytes of the FIPS 203 decapsulation
    // key) with the one of key B. It decrypts to a different message and takes the
    // implicit-rejection path, which experiment 1 covers on its own.
    let (ek_a, dk_a) = ml_kem_768::hazmat::keygen_internal(&[0u8; 32], &[0u8; 32]);
    let (_, dk_b) = ml_kem_768::hazmat::keygen_internal(&[0xA5u8; 32], &[0x5Au8; 32]);
    let (ct_a, _) = ml_kem_768::hazmat::encaps_internal(&ek_a, &[0xF0u8; 32]);
    let mut other_secret = *dk_a.expose_bytes();
    other_secret[..S_HAT_LEN].copy_from_slice(&dk_b.expose_bytes()[..S_HAT_LEN]);
    let dk_other =
        ml_kem_768::DecapsulationKey::from_bytes(&other_secret).map_err(|e| e.to_string())?;

    let mut exp2_dk =
        ml_kem_768::DecapsulationKey::from_bytes(dk_a.expose_bytes()).map_err(|e| e.to_string())?;
    run_dudect_experiment(
        "ML-KEM-768 Decaps (same public key, different secret vector)",
        samples,
        &mut exp2_dk,
        |dk_slot, class| {
            let src = if class == 0 { &dk_a } else { &dk_other };
            if let Ok(parsed) = ml_kem_768::DecapsulationKey::from_bytes(src.expose_bytes()) {
                *dk_slot = parsed;
            }
        },
        |dk_slot| {
            for _ in 0..DECAPS_BATCH {
                let ss = ml_kem_768::hazmat::decaps_internal(black_box(dk_slot), black_box(&ct_a));
                black_box(ss);
            }
        },
    )?;

    // Experiment 3: quantaegis-core ct_eq_slice + ct_select_array (equal 1088B vs first-byte mismatch)
    // Uses a single shared `b_buf` mutated before timing so address/cache alignment is identical.
    let a = [0x5Au8; 1088];
    let mut b_buf = [0x5Au8; 1088];
    let k_bar = [0x11u8; 32];
    let k_prime = [0x99u8; 32];

    run_dudect_experiment(
        "quantaegis-core ct_eq_slice + ct_select_array (1088B)",
        samples,
        &mut b_buf,
        |buf, class| {
            buf[0] = if class == 0 { 0x5A } else { 0x5B };
        },
        |buf| {
            for _ in 0..CT_BATCH {
                let eq = ct_eq_slice(black_box(&a), black_box(buf));
                let out = ct_select_array(black_box(&k_bar), black_box(&k_prime), eq);
                black_box(out);
            }
        },
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic jitter in `[base, base + 4]`.
    fn jittered(n: usize, base: u64) -> Vec<u64> {
        (0..n).map(|i| base + (i % 5) as u64).collect()
    }

    #[test]
    fn leak_visible_only_in_full_sample_fails() {
        // Class 1 is slow in ~6% of its runs; the outliers sit above every crop percentile, so all
        // cropped statistics compare two near-identical distributions while the full sample does not.
        let t0 = jittered(1_000, 100);
        let t1: Vec<u64> = jittered(1_000, 100)
            .into_iter()
            .enumerate()
            .map(|(i, x)| if i % 16 == 0 { 10_000 } else { x })
            .collect();
        let verdict = evaluate(&t0, &t1);
        assert!(
            verdict.max_cropped_abs_t < DUDECT_THRESHOLD,
            "cropped statistics should miss the leak: {verdict:?}"
        );
        assert!(verdict.raw_t.abs() >= DUDECT_THRESHOLD, "{verdict:?}");
        assert!(verdict.leaks(), "{verdict:?}");
    }

    #[test]
    fn zero_variance_with_different_means_fails() {
        // Perfectly separated classes have no variance; that must not read as "no difference".
        let verdict = evaluate(&[100; 1_000], &[200; 1_000]);
        assert!(verdict.raw_t.is_infinite(), "{verdict:?}");
        assert!(verdict.leaks(), "{verdict:?}");
        // An empty class is not evidence of constant time either.
        assert!(evaluate(&[], &[200; 1_000]).leaks());
        // Identical constant classes still pass.
        assert!(!evaluate(&[100; 1_000], &[100; 1_000]).leaks());
    }

    #[test]
    fn identical_distributions_pass() {
        let verdict = evaluate(&jittered(1_000, 100), &jittered(1_000, 100));
        assert!(!verdict.leaks(), "{verdict:?}");
        assert!(verdict.worst_crop_pct.is_some(), "{verdict:?}");
    }

    #[test]
    fn uniform_shift_fails_in_cropped_and_full_sample() {
        let verdict = evaluate(&jittered(1_000, 100), &jittered(1_000, 103));
        assert!(verdict.max_cropped_abs_t >= DUDECT_THRESHOLD, "{verdict:?}");
        assert!(verdict.raw_t.abs() >= DUDECT_THRESHOLD, "{verdict:?}");
        assert!(verdict.leaks());
    }

    #[test]
    fn nan_statistics_are_treated_as_leaks() {
        let verdict = Verdict {
            mean0: 0.0,
            mean1: 0.0,
            raw_t: f64::NAN,
            max_cropped_abs_t: 0.0,
            worst_crop_pct: None,
        };
        assert!(verdict.leaks());
    }

    #[test]
    fn class_order_is_balanced() {
        let bits = [0xFFu8; 10];
        let order = class_order(40, &bits);
        assert_eq!(order.len(), 80);
        let ones: usize = order.iter().map(|&c| usize::from(c)).sum();
        assert_eq!(ones, 40);
        assert!(order.iter().all(|&c| c <= 1));
        // All-ones bits pick class 1 until its quota is exhausted.
        assert!(order[..40].iter().all(|&c| c == 1));
    }

    const _: () = assert!(DEFAULT_SAMPLES_PER_CLASS >= 100_000);

    #[test]
    fn sample_count_is_configurable() {
        assert_eq!(parse_samples(None), Ok(DEFAULT_SAMPLES_PER_CLASS));
        assert_eq!(parse_samples(Some("5000")), Ok(5_000));
        assert_eq!(parse_samples(Some(" 1_000_000 ")), Ok(1_000_000));
        assert!(parse_samples(Some("99")).is_err());
        assert!(parse_samples(Some("lots")).is_err());
    }
}
