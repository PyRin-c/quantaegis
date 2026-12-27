//! Latency and buffer sizes for KEM, signing, hashing and SDK envelopes.
//! Time only successful operations. Check representative outputs outside the timed loops.

use std::hint::black_box;
use std::process::Command;
use std::time::Instant;

use quantaegis_core::{CryptoRng, Error, Kem, Result as PqcResult, SharedSecret, Signature};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024};
use quantaegis_sdk::{AeadAlgorithm, AgileKeyPair, Envelope, KemAlgorithm, SecurityPolicy};
use quantaegis_sha3::{Sha3_256, Shake128};

struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> PqcResult<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

const WARMUP: usize = 100;

#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn measure_us<T>(
    name: &str,
    iters: usize,
    mut f: impl FnMut() -> PqcResult<T>,
) -> Result<(), String> {
    let mut checked = |phase: &str| {
        let output = f().map_err(|error| format!("{name} ({phase}): {error}"))?;
        black_box(&output);
        Ok::<(), String>(())
    };
    for _ in 0..WARMUP {
        checked("warmup")?;
    }

    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        checked("sampling")?;
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_secs = total_start.elapsed().as_secs_f64();

    samples_ns.sort_unstable();
    let median_us = samples_ns[iters / 2] as f64 / 1_000.0;
    let p95_us = samples_ns[(iters * 95) / 100] as f64 / 1_000.0;
    let mean_us = (samples_ns.iter().sum::<u64>() as f64 / iters as f64) / 1_000.0;
    let ops_per_sec = (iters as f64) / total_secs;

    println!(
        "  {name:<26} median={median_us:7.2} us  mean={mean_us:7.2} us  p95={p95_us:7.2} us  ({ops_per_sec:8.0} ops/s, n={iters})"
    );
    Ok(())
}

fn bench_kem<K: Kem<SharedSecret = SharedSecret>>(
    label: &str,
    rng: &mut OsRng,
) -> Result<(), String> {
    const ITERS: usize = 2_000;
    let (ek, dk) = K::keygen(rng).map_err(|e| e.to_string())?;
    let ct = {
        let (ct, expected) = K::encaps(&ek, rng).map_err(|e| e.to_string())?;
        let actual = K::decaps(&dk, &ct).map_err(|e| e.to_string())?;
        if !expected.ct_eq(&actual).into_bool() {
            return Err(format!("{label} round trip failed"));
        }
        ct
    };
    measure_us(&format!("{label} KeyGen"), ITERS, || K::keygen(rng))?;
    measure_us(&format!("{label} Encaps"), ITERS, || {
        K::encaps(black_box(&ek), rng)
    })?;
    measure_us(&format!("{label} Decaps"), ITERS, || {
        K::decaps(black_box(&dk), black_box(&ct))
    })
}

// Concrete signing keys expose the two caller-owned output APIs outside the Signature trait.
macro_rules! bench_dsa {
    ($scheme:ident, $module:ident, $label:literal, $msg:expr, $rng:expr) => {{
        use quantaegis_ml_dsa::$module::{SIG_LEN, SIGNING_WORKSPACE_WORDS, Signature as Sig};
        const ITERS: usize = 300;
        let rng = $rng;
        let msg = $msg;
        let (vk, sk) = $scheme::keygen(rng).map_err(|e| e.to_string())?;
        let sig = $scheme::sign(&sk, msg, b"", rng).map_err(|e| e.to_string())?;
        vk.verify(msg, b"", &sig).map_err(|e| e.to_string())?;
        measure_us(concat!($label, " KeyGen"), ITERS, || $scheme::keygen(rng))?;
        measure_us(concat!($label, " Sign"), ITERS, || {
            $scheme::sign(black_box(&sk), black_box(msg), b"", rng)
        })?;
        measure_us(concat!($label, " Verify"), ITERS, || {
            vk.verify(black_box(msg), b"", black_box(&sig))
        })?;

        // Reuse the output and (optionally) one public matrix per worker. Every call
        // still draws fresh randomness and recomputes its own public matrix.
        let mut output = vec![0; SIG_LEN];
        let verify = |out: &[u8]| Sig::from_bytes(out).and_then(|s| vk.verify(msg, b"", &s));
        sk.sign_into(msg, b"", rng, &mut output)
            .and_then(|()| verify(&output))
            .map_err(|e| e.to_string())?;
        println!(
            "  {} output={SIG_LEN} B, optional workspace={} B",
            $label,
            SIGNING_WORKSPACE_WORDS * size_of::<u32>()
        );
        measure_us(concat!($label, " sign_into"), ITERS, || {
            sk.sign_into(black_box(msg), b"", rng, black_box(&mut output))
        })?;
        let mut matrix = vec![0; SIGNING_WORKSPACE_WORDS];
        output.fill(0);
        sk.sign_into_with_workspace(msg, b"", rng, &mut output, &mut matrix)
            .and_then(|()| verify(&output))
            .map_err(|e| e.to_string())?;
        measure_us(concat!($label, " sign_into + workspace"), ITERS, || {
            sk.sign_into_with_workspace(
                black_box(msg),
                b"",
                rng,
                black_box(&mut output),
                black_box(&mut matrix),
            )
        })?;
    }};
}

fn bench_envelopes() -> Result<(), String> {
    let policy = SecurityPolicy::Permissive;
    let kp = AgileKeyPair::generate(policy, KemAlgorithm::MlKem768).map_err(|e| e.to_string())?;
    let aad = b"order=42";
    for (name, aead) in [
        ("AES-GCM", AeadAlgorithm::Aes256Gcm),
        ("ChaCha", AeadAlgorithm::ChaCha20Poly1305),
    ] {
        for n in [0, 64, 1024, 65_536, 1_048_576] {
            let input = vec![0x42; n];
            let seal = || Envelope::seal(policy, &kp.public, aead, black_box(&input), aad);
            let packet = seal().map_err(|e| e.to_string())?;
            let open = || Envelope::open(policy, &kp.secret, black_box(&packet), aad);
            if open().map_err(|e| e.to_string())? != input {
                return Err(format!("SDK {name} round trip failed at {n} B"));
            }
            let iters = if n < 65_536 { 1_001 } else { 101 };
            println!(
                "  ML-KEM-768 {name} input={n} B, packet={} B, AAD={} B",
                packet.len(),
                aad.len()
            );
            measure_us(&format!("SDK {name} Seal {n} B"), iters, seal)?;
            measure_us(&format!("SDK {name} Open {n} B"), iters, open)?;
        }
    }
    Ok(())
}

pub(crate) fn run() -> Result<(), String> {
    let debug = cfg!(debug_assertions);
    println!(
        "=== [Bench] Rust {}-{} debug_assertions={debug} warmup={WARMUP} ===",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    let mut rng = OsRng;
    bench_kem::<MlKem512>("ML-KEM-512", &mut rng)?;
    bench_kem::<MlKem768>("ML-KEM-768", &mut rng)?;
    bench_kem::<MlKem1024>("ML-KEM-1024", &mut rng)?;
    let msg = b"FIPS 204 ML-DSA benchmark payload (64 bytes for signing test!!)";
    bench_dsa!(MlDsa44, ml_dsa_44, "ML-DSA-44", msg, &mut rng);
    bench_dsa!(MlDsa65, ml_dsa_65, "ML-DSA-65", msg, &mut rng);
    bench_dsa!(MlDsa87, ml_dsa_87, "ML-DSA-87", msg, &mut rng);
    bench_envelopes()?;

    let buf_1k = [0xA3u8; 1024];
    let mut out_1k = [0u8; 1024];
    measure_us("SHA3-256   (1 KiB)", 5_000, || {
        Ok(Sha3_256::digest(black_box(&buf_1k)))
    })?;
    measure_us("SHAKE128   (1 KiB -> 1 KiB)", 5_000, || {
        Shake128::xof(black_box(&buf_1k), black_box(&mut out_1k));
        Ok(())
    })?;

    // Side-by-side Go stdlib crypto/mlkem reference (if `go` is installed)
    if let Ok(output) = Command::new("go")
        .args(["run", "tests/interop/go_mlkem_interop.go", "--bench"])
        .output()
        && output.status.success()
    {
        println!("--- Reference: Go stdlib crypto/mlkem (same machine) ---");
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            println!("  {line}");
        }
    }
    if let Ok(output) = Command::new("go")
        .args(["run", "tests/interop/go_mldsa_interop.go", "--bench"])
        .output()
        && output.status.success()
    {
        println!("--- Reference: Go stdlib crypto/mldsa (same machine) ---");
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            println!("  {line}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_abort_before_reporting_latency() {
        for failure in [1, WARMUP, WARMUP + 1, WARMUP + 2] {
            let mut calls = 0;
            let result = measure_us("test", 3, || {
                calls += 1;
                if calls == failure {
                    Err(Error::RngFailure)
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert_eq!(calls, failure);
        }
    }
}
