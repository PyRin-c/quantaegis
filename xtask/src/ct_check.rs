//! `dudect`-style statistical constant-time timing leakage checker (Welch's t-test with
//! randomized-pair interleaving and percentile cropping to filter OS scheduling noise).
//!
//! - The number of measurements per class defaults to 100,000 and can be changed with
//!   `QUANTAEGIS_CT_SAMPLES` (e.g. `QUANTAEGIS_CT_SAMPLES=2000` for a quick smoke run).
//! - Each `(Class 0, Class 1)` pair is executed in a fresh OS-random order (`(0, 1)` or `(1, 0)`)
//!   on every run so `|c0 - c1| <= 1` throughout the measurement, cancelling low-frequency CPU
//!   frequency and shared-VM load drift without introducing execution-order bias.
//! - An experiment fails if the uncropped (full-sample) Welch t-statistic or any of the
//!   percentile-cropped t-statistics reaches the threshold, so a leak concentrated in the slowest
//!   few percent of one class cannot be cropped away.
//! - Covers all three FIPS 203 ML-KEM parameter sets (`512`, `768`, `1024`: valid vs tampered
//!   implicit rejection, and same public key with different secret vectors), `X-Wing` decapsulation
//!   (valid vs tampered ML-KEM component, and valid vs all-zero X25519 ephemeral point),
//!   `SLH-DSA-SHAKE-128f` signing under two distinct secret keys with freshly randomized messages,
//!   and the `quantaegis-core` `ct_eq_slice` / `ct_select_array` primitives.
//!
//! Shared CI runners are noisy: run this as a scheduled job and keep its output as an artifact
//! rather than gating pull requests on it.
//!
//! Reference: Reparaz, Balasch, Verbauwhede — "Dude, is my code constant time?" (DATE 2017).

use std::env;
use std::hint::black_box;
use std::time::Instant;

use quantaegis_core::ct::{ct_eq_slice, ct_select_array};
use quantaegis_hybrid::xwing;
use quantaegis_ml_kem::{ml_kem_512, ml_kem_768, ml_kem_1024};
use quantaegis_slh_dsa::slh_dsa_shake_128f;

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

/// Maximum per-class samples for the slower SLH-DSA-SHAKE-128f experiment (~2 ms per sign)
/// so the full scheduled suite completes within a few minutes even at 100,000 base samples.
const MAX_SLH_DSA_SAMPLES: usize = 500;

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

/// Builds a balanced, drift-resistant randomized-pair class order (`2 * samples_per_class`
/// entries) from `random_bits` (`samples_per_class.div_ceil(8)` bytes).
///
/// Each pair executes both Class 0 and Class 1 in a fresh random order (`(0, 1)` or `(1, 0)`),
/// keeping `|c0 - c1| <= 1` at every point in the run. This eliminates both first-order cache
/// warming bias and the single-class tail run produced by independent coin flips, cancelling
/// low-frequency CPU frequency and shared-VM load drift across classes.
fn class_order(samples_per_class: usize, random_bits: &[u8]) -> Vec<u8> {
    let mut order = Vec::with_capacity(samples_per_class * 2);
    for i in 0..samples_per_class {
        let bit = random_bits
            .get(i / 8)
            .map_or(0, |byte| (byte >> (i % 8)) & 1);
        if bit == 0 {
            order.push(0u8);
            order.push(1u8);
        } else {
            order.push(1u8);
            order.push(0u8);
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

    // Fresh OS randomness for the randomized-pair interleaving order on every run.
    let mut rand_bits = vec![0u8; samples_per_class.div_ceil(8)];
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

macro_rules! run_ml_kem_ct_pair {
    ($label:literal, $mod_path:ident, $k:expr, $samples:expr, $batch:expr) => {{
        const S_HAT_LEN: usize = 384 * $k;

        // Valid ciphertext vs 1-bit tampered implicit rejection
        let d_fix = [0x42u8; 32];
        let z_fix = [0x99u8; 32];
        let m_fix = [0x77u8; 32];
        let (ek, dk) = $mod_path::hazmat::keygen_internal(&d_fix, &z_fix);
        let (valid_ct, _ss) = $mod_path::hazmat::encaps_internal(&ek, &m_fix);
        let mut bad_bytes = *valid_ct.as_bytes();
        bad_bytes[0] ^= 0x01;
        let tampered_ct =
            $mod_path::Ciphertext::from_bytes(&bad_bytes).map_err(|e| e.to_string())?;

        let mut active_ct = valid_ct.clone();
        run_dudect_experiment(
            concat!($label, " Decaps (valid vs implicit-rejection)"),
            $samples,
            &mut active_ct,
            |ct_slot, class| {
                *ct_slot = if class == 0 {
                    valid_ct.clone()
                } else {
                    tampered_ct.clone()
                };
            },
            |ct_slot| {
                for _ in 0..$batch {
                    let ss = $mod_path::hazmat::decaps_internal(black_box(&dk), black_box(ct_slot));
                    black_box(ss);
                }
            },
        )?;

        // Same public key & ciphertext (identical `rho`), different secret vector `s_hat`
        let (ek_a, dk_a) = $mod_path::hazmat::keygen_internal(&[0u8; 32], &[0u8; 32]);
        let (_, dk_b) = $mod_path::hazmat::keygen_internal(&[0xA5u8; 32], &[0x5Au8; 32]);
        let (ct_a, _) = $mod_path::hazmat::encaps_internal(&ek_a, &[0xF0u8; 32]);
        let mut other_secret = *dk_a.expose_bytes();
        other_secret[..S_HAT_LEN].copy_from_slice(&dk_b.expose_bytes()[..S_HAT_LEN]);
        let dk_other =
            $mod_path::DecapsulationKey::from_bytes(&other_secret).map_err(|e| e.to_string())?;

        let mut exp2_dk = $mod_path::DecapsulationKey::from_bytes(dk_a.expose_bytes())
            .map_err(|e| e.to_string())?;
        run_dudect_experiment(
            concat!($label, " Decaps (same public key, different secret vector)"),
            $samples,
            &mut exp2_dk,
            |dk_slot, class| {
                let src = if class == 0 { &dk_a } else { &dk_other };
                if let Ok(parsed) = $mod_path::DecapsulationKey::from_bytes(src.expose_bytes()) {
                    *dk_slot = parsed;
                }
            },
            |dk_slot| {
                for _ in 0..$batch {
                    let ss =
                        $mod_path::hazmat::decaps_internal(black_box(dk_slot), black_box(&ct_a));
                    black_box(ss);
                }
            },
        )?;
    }};
}

struct SlhState {
    sk: slh_dsa_shake_128f::SigningKey,
    msg: [u8; 32],
}

#[allow(clippy::too_many_lines)]
pub(crate) fn run() -> Result<(), String> {
    const DECAPS_BATCH: usize = 8;
    const DECAPS_1024_BATCH: usize = 4;
    const XWING_BATCH: usize = 2;
    const CT_BATCH: usize = 512;

    println!("=== [CT Check] Statistical Constant-Time Timing Check (dudect Welch t-test) ===");
    let samples = samples_per_class()?;
    println!("  [INFO] {samples} samples per class (override with {SAMPLES_ENV}=<n>)");

    // Experiments 1–6: FIPS 203 ML-KEM-512, ML-KEM-768, and ML-KEM-1024
    run_ml_kem_ct_pair!("ML-KEM-512", ml_kem_512, 2, samples, DECAPS_BATCH);
    run_ml_kem_ct_pair!("ML-KEM-768", ml_kem_768, 3, samples, DECAPS_BATCH);
    run_ml_kem_ct_pair!("ML-KEM-1024", ml_kem_1024, 4, samples, DECAPS_1024_BATCH);

    // Experiments 7–8: CFRG X-Wing Decaps (same dk/rho -> ML-KEM tampered & all-zero X25519 point)
    let (xwing_encap_key, xwing_decap_key) = xwing::hazmat::keygen_derand(&[0x7Fu8; 32]);
    let (xw_valid_ct, _) =
        xwing::hazmat::encaps_derand(&xwing_encap_key, &[0x3Eu8; 64]).map_err(|e| e.to_string())?;

    let mut xw_tampered_mlkem = *xw_valid_ct.as_bytes();
    xw_tampered_mlkem[0] ^= 0x01;
    let xw_ct_bad_mlkem =
        xwing::Ciphertext::from_bytes(&xw_tampered_mlkem).map_err(|e| e.to_string())?;
    let mut xw_slot = xw_valid_ct.clone();
    run_dudect_experiment(
        "X-Wing Decaps (valid vs ML-KEM-tampered implicit-rejection)",
        samples,
        &mut xw_slot,
        |ct_slot, class| {
            *ct_slot = if class == 0 {
                xw_valid_ct.clone()
            } else {
                xw_ct_bad_mlkem.clone()
            };
        },
        |ct_slot| {
            for _ in 0..XWING_BATCH {
                let ss =
                    xwing::hazmat::decaps_internal(black_box(&xwing_decap_key), black_box(ct_slot));
                let _ = black_box(ss);
            }
        },
    )?;

    let mut xw_zero_x25519 = *xw_valid_ct.as_bytes();
    xw_zero_x25519[ml_kem_768::CT_LEN..].fill(0);
    let xw_ct_zero_x = xwing::Ciphertext::from_bytes(&xw_zero_x25519).map_err(|e| e.to_string())?;
    run_dudect_experiment(
        "X-Wing Decaps (valid vs all-zero X25519 ephemeral point)",
        samples,
        &mut xw_slot,
        |ct_slot, class| {
            *ct_slot = if class == 0 {
                xw_valid_ct.clone()
            } else {
                xw_ct_zero_x.clone()
            };
        },
        |ct_slot| {
            for _ in 0..XWING_BATCH {
                let ss =
                    xwing::hazmat::decaps_internal(black_box(&xwing_decap_key), black_box(ct_slot));
                let _ = black_box(ss);
            }
        },
    )?;

    // Experiment 9: FIPS 205 SLH-DSA-SHAKE-128f Sign (different secret keys, randomized messages)
    //
    // Each measurement uses a fresh random 32-byte message so public WOTS+ base-16 digest sums
    // follow the identical distribution across both classes while isolating `SK.seed`/`SK.prf`.
    let (_, slh_sk_a) =
        slh_dsa_shake_128f::hazmat::keygen_internal(&[0x11u8; 16], &[0x22u8; 16], &[0x33u8; 16]);
    let (_, slh_sk_b) =
        slh_dsa_shake_128f::hazmat::keygen_internal(&[0xAAu8; 16], &[0xBBu8; 16], &[0x33u8; 16]);
    let slh_samples = samples.min(MAX_SLH_DSA_SAMPLES);
    let mut slh_state = SlhState {
        sk: slh_dsa_shake_128f::SigningKey::from_bytes(slh_sk_a.expose_bytes())
            .map_err(|e| e.to_string())?,
        msg: [0u8; 32],
    };
    run_dudect_experiment(
        "SLH-DSA-SHAKE-128f Sign (two secret keys, randomized 32B messages)",
        slh_samples,
        &mut slh_state,
        |st, class| {
            let src = if class == 0 { &slh_sk_a } else { &slh_sk_b };
            if let Ok(parsed) = slh_dsa_shake_128f::SigningKey::from_bytes(src.expose_bytes()) {
                st.sk = parsed;
            }
            let _ = getrandom::fill(&mut st.msg);
        },
        |st| {
            let sig = slh_dsa_shake_128f::hazmat::sign_internal(
                black_box(&st.sk),
                black_box(&st.msg),
                None,
            );
            black_box(sig);
        },
    )?;

    // Experiment 10: quantaegis-core ct_eq_slice + ct_select_array (equal 1088B vs first-byte mismatch)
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
    fn class_order_is_balanced_and_paired() {
        let bits = [0xAAu8; 5]; // alternating 0, 1, 0, 1, ... across 40 pairs
        let order = class_order(40, &bits);
        assert_eq!(order.len(), 80);
        let ones: usize = order.iter().map(|&c| usize::from(c)).sum();
        assert_eq!(ones, 40);
        assert!(order.iter().all(|&c| c <= 1));
        let (pairs, rem) = order.as_chunks::<2>();
        assert!(rem.is_empty());
        for (pair_idx, pair) in pairs.iter().enumerate() {
            if pair_idx % 2 == 0 {
                assert_eq!(pair, &[0, 1]);
            } else {
                assert_eq!(pair, &[1, 0]);
            }
        }

        // All-ones bits select (1, 0) for every pair while remaining balanced at every pair boundary.
        let ones_order = class_order(40, &[0xFFu8; 5]);
        let (ones_pairs, ones_rem) = ones_order.as_chunks::<2>();
        assert!(ones_rem.is_empty());
        assert!(ones_pairs.iter().all(|pair| pair == &[1, 0]));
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
