//! Release performance benchmarks for `quantaegis-ml-kem` (512/768/1024), `quantaegis-sha3`,
//! and optional side-by-side comparison against Go's `crypto/mlkem`.

use std::hint::black_box;
use std::process::Command;
use std::time::Instant;

use quantaegis_core::{CryptoRng, Error, Kem, Result as PqcResult, Signature};
use quantaegis_ml_dsa::{MlDsa44, MlDsa65, MlDsa87};
use quantaegis_ml_kem::{MlKem512, MlKem768, MlKem1024};
use quantaegis_sha3::{Sha3_256, Shake128};

struct OsRng;

impl CryptoRng for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> PqcResult<()> {
        getrandom::fill(dest).map_err(|_| Error::RngFailure)
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
fn measure_us<F: FnMut()>(name: &str, iters: usize, mut f: F) {
    // Warmup
    for _ in 0..100 {
        f();
    }

    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        f();
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_secs = total_start.elapsed().as_secs_f64();

    samples_ns.sort_unstable();
    let median_us = samples_ns[iters / 2] as f64 / 1_000.0;
    let p95_us = samples_ns[(iters * 95) / 100] as f64 / 1_000.0;
    let mean_us = (samples_ns.iter().sum::<u64>() as f64 / iters as f64) / 1_000.0;
    let ops_per_sec = (iters as f64) / total_secs;

    println!(
        "  {name:<26} median={median_us:7.2} us  mean={mean_us:7.2} us  p95={p95_us:7.2} us  ({ops_per_sec:8.0} ops/s)"
    );
}

#[allow(clippy::too_many_lines)]
pub(crate) fn run() -> Result<(), String> {
    const ITERS: usize = 2_000;
    const DSA_ITERS: usize = 300;
    println!("=== [Phase 2] Performance Benchmarks (Rust pure-scalar #![forbid(unsafe_code)]) ===");
    let mut rng = OsRng;

    // ML-KEM-512
    let (ek512, dk512) = MlKem512::keygen(&mut rng).map_err(|e| e.to_string())?;
    let (ct512, _) = MlKem512::encaps(&ek512, &mut rng).map_err(|e| e.to_string())?;
    measure_us("ML-KEM-512  KeyGen", ITERS, || {
        let res = MlKem512::keygen(&mut rng);
        black_box(&res);
    });
    measure_us("ML-KEM-512  Encaps", ITERS, || {
        let res = MlKem512::encaps(black_box(&ek512), &mut rng);
        black_box(&res);
    });
    measure_us("ML-KEM-512  Decaps", ITERS, || {
        let res = MlKem512::decaps(black_box(&dk512), black_box(&ct512));
        black_box(&res);
    });

    // ML-KEM-768
    let (ek768, dk768) = MlKem768::keygen(&mut rng).map_err(|e| e.to_string())?;
    let (ct768, _) = MlKem768::encaps(&ek768, &mut rng).map_err(|e| e.to_string())?;
    measure_us("ML-KEM-768  KeyGen", ITERS, || {
        let res = MlKem768::keygen(&mut rng);
        black_box(&res);
    });
    measure_us("ML-KEM-768  Encaps", ITERS, || {
        let res = MlKem768::encaps(black_box(&ek768), &mut rng);
        black_box(&res);
    });
    measure_us("ML-KEM-768  Decaps", ITERS, || {
        let res = MlKem768::decaps(black_box(&dk768), black_box(&ct768));
        black_box(&res);
    });

    // ML-KEM-1024
    let (ek1024, dk1024) = MlKem1024::keygen(&mut rng).map_err(|e| e.to_string())?;
    let (ct1024, _) = MlKem1024::encaps(&ek1024, &mut rng).map_err(|e| e.to_string())?;
    measure_us("ML-KEM-1024 KeyGen", ITERS, || {
        let res = MlKem1024::keygen(&mut rng);
        black_box(&res);
    });
    measure_us("ML-KEM-1024 Encaps", ITERS, || {
        let res = MlKem1024::encaps(black_box(&ek1024), &mut rng);
        black_box(&res);
    });
    measure_us("ML-KEM-1024 Decaps", ITERS, || {
        let res = MlKem1024::decaps(black_box(&dk1024), black_box(&ct1024));
        black_box(&res);
    });

    // ML-DSA-44 / 65 / 87 (FIPS 204)
    let msg = b"FIPS 204 ML-DSA benchmark payload (64 bytes for signing test!!)";
    let (vk44, sk44) = MlDsa44::keygen(&mut rng).map_err(|e| e.to_string())?;
    let sig44 = MlDsa44::sign(&sk44, msg, b"", &mut rng).map_err(|e| e.to_string())?;
    measure_us("ML-DSA-44   KeyGen", DSA_ITERS, || {
        let res = MlDsa44::keygen(&mut rng);
        black_box(&res);
    });
    measure_us("ML-DSA-44   Sign", DSA_ITERS, || {
        let res = MlDsa44::sign(black_box(&sk44), black_box(msg), b"", &mut rng);
        black_box(&res);
    });
    measure_us("ML-DSA-44   Verify", DSA_ITERS, || {
        let res = MlDsa44::verify(black_box(&vk44), black_box(msg), b"", black_box(&sig44));
        black_box(&res);
    });

    let (vk65, sk65) = MlDsa65::keygen(&mut rng).map_err(|e| e.to_string())?;
    let sig65 = MlDsa65::sign(&sk65, msg, b"", &mut rng).map_err(|e| e.to_string())?;
    measure_us("ML-DSA-65   KeyGen", DSA_ITERS, || {
        let res = MlDsa65::keygen(&mut rng);
        black_box(&res);
    });
    measure_us("ML-DSA-65   Sign", DSA_ITERS, || {
        let res = MlDsa65::sign(black_box(&sk65), black_box(msg), b"", &mut rng);
        black_box(&res);
    });
    measure_us("ML-DSA-65   Verify", DSA_ITERS, || {
        let res = MlDsa65::verify(black_box(&vk65), black_box(msg), b"", black_box(&sig65));
        black_box(&res);
    });

    let (vk87, sk87) = MlDsa87::keygen(&mut rng).map_err(|e| e.to_string())?;
    let sig87 = MlDsa87::sign(&sk87, msg, b"", &mut rng).map_err(|e| e.to_string())?;
    measure_us("ML-DSA-87   KeyGen", DSA_ITERS, || {
        let res = MlDsa87::keygen(&mut rng);
        black_box(&res);
    });
    measure_us("ML-DSA-87   Sign", DSA_ITERS, || {
        let res = MlDsa87::sign(black_box(&sk87), black_box(msg), b"", &mut rng);
        black_box(&res);
    });
    measure_us("ML-DSA-87   Verify", DSA_ITERS, || {
        let res = MlDsa87::verify(black_box(&vk87), black_box(msg), b"", black_box(&sig87));
        black_box(&res);
    });

    // FIPS 202 (1 KiB)
    let buf_1k = [0xA3u8; 1024];
    let mut out_1k = [0u8; 1024];
    measure_us("SHA3-256   (1 KiB)", 5_000, || {
        let d = Sha3_256::digest(black_box(&buf_1k));
        black_box(d);
    });
    measure_us("SHAKE128   (1 KiB -> 1 KiB)", 5_000, || {
        Shake128::xof(black_box(&buf_1k), black_box(&mut out_1k));
    });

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
