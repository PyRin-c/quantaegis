//! `dudect`-style statistical constant-time timing leakage checker (Welch's t-test with
//! randomized interleaving and percentile cropping to filter OS scheduling noise).
//!
//! Reference: Reparaz, Balasch, Verbauwhede — "Dude, is my code constant time?" (DATE 2017).

use std::hint::black_box;
use std::time::Instant;

use quantaegis_core::ct::{ct_eq_slice, ct_select_array};
use quantaegis_ml_kem::ml_kem_768;
use quantaegis_sha3::Shake128;

/// Standard `dudect` threshold (`|t| < 4.5` indicates no statistically significant timing leak).
const DUDECT_THRESHOLD: f64 = 4.5;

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
    let t = if denom > 0.0 {
        (a.mean - b.mean) / denom
    } else {
        0.0
    };
    (a.mean, b.mean, t)
}

/// Evaluates Welch's t-statistic across raw and cropped percentiles (50%, 75%, 90%, 95%)
/// to filter OS interrupts/context switches per the `dudect` paper.
///
/// `prepare(class)` runs BEFORE starting the timer so Class 0 and Class 1 can operate on the
/// exact same aligned memory address (eliminating stack-offset / cache-set bias).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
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

    let total = samples_per_class * 2;
    let mut order = Vec::with_capacity(total);
    let mut prng = Shake128::new().finalize_xof();
    let mut rand_bits = vec![0u8; total.div_ceil(8)];
    prng.squeeze(&mut rand_bits);

    let mut c0 = 0usize;
    let mut c1 = 0usize;
    for i in 0..total {
        let bit = (rand_bits[i / 8] >> (i % 8)) & 1;
        if (bit == 0 && c0 < samples_per_class) || c1 >= samples_per_class {
            order.push(0u8);
            c0 += 1;
        } else {
            order.push(1u8);
            c1 += 1;
        }
    }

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

    // Compute combined percentile cutoffs
    let mut combined = Vec::with_capacity(total);
    combined.extend_from_slice(&t0_samples);
    combined.extend_from_slice(&t1_samples);
    combined.sort_unstable();

    let (raw_m0, raw_m1, raw_t) = welch_t(&t0_samples, &t1_samples);

    let mut max_cropped_abs_t = 0.0f64;
    let mut worst_crop_pct = 0usize;
    for pct in [50usize, 75, 90, 95] {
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
        if a.len() >= 50 && b.len() >= 50 {
            let (_, _, t) = welch_t(&a, &b);
            if t.abs() > max_cropped_abs_t {
                max_cropped_abs_t = t.abs();
                worst_crop_pct = pct;
            }
        }
    }

    println!(
        "  [INFO] {name}: mean0={raw_m0:.1}ns, mean1={raw_m1:.1}ns, raw_t={raw_t:+.2}, max_cropped_|t|={max_cropped_abs_t:.2} (at p{worst_crop_pct})"
    );

    if max_cropped_abs_t >= DUDECT_THRESHOLD {
        return Err(format!(
            "{name} exceeded dudect threshold |t| < {DUDECT_THRESHOLD}: got {max_cropped_abs_t:.2}"
        ));
    }

    println!("  [PASS] {name}: |t| = {max_cropped_abs_t:.2} < {DUDECT_THRESHOLD}");
    Ok(())
}

pub(crate) fn run() -> Result<(), String> {
    const DECAPS_BATCH: usize = 8;
    const CT_BATCH: usize = 512;

    println!("=== [Phase 2] Statistical Constant-Time Timing Check (dudect Welch t-test) ===");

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
        1_000,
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

    // Experiment 2: ML-KEM-768 Decaps (All-zero seed key vs High-entropy random key)
    let (ek_zero, dk_zero) = ml_kem_768::hazmat::keygen_internal(&[0u8; 32], &[0u8; 32]);
    let (ct_zero, _) = ml_kem_768::hazmat::encaps_internal(&ek_zero, &[0u8; 32]);
    let (ek_rand, dk_rand) = ml_kem_768::hazmat::keygen_internal(&[0xA5u8; 32], &[0x5Au8; 32]);
    let (ct_rand, _) = ml_kem_768::hazmat::encaps_internal(&ek_rand, &[0xF0u8; 32]);

    let mut exp2_state = (
        ml_kem_768::DecapsulationKey::from_bytes(dk_zero.expose_bytes())
            .map_err(|e| e.to_string())?,
        ct_zero.clone(),
    );
    run_dudect_experiment(
        "ML-KEM-768 Decaps (zero-seed key vs random key)",
        1_000,
        &mut exp2_state,
        |(dk_slot, ct_slot), class| {
            let (src_dk, src_ct) = if class == 0 {
                (dk_zero.expose_bytes(), &ct_zero)
            } else {
                (dk_rand.expose_bytes(), &ct_rand)
            };
            if let Ok(parsed) = ml_kem_768::DecapsulationKey::from_bytes(src_dk) {
                *dk_slot = parsed;
            }
            *ct_slot = src_ct.clone();
        },
        |(dk_slot, ct_slot)| {
            for _ in 0..DECAPS_BATCH {
                let ss =
                    ml_kem_768::hazmat::decaps_internal(black_box(dk_slot), black_box(ct_slot));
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
        1_000,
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
