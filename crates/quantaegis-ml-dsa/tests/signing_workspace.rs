//! Regression tests for the public caller-owned signing workspace.
#![allow(clippy::expect_used)]

use quantaegis_core::{CryptoRng, Error, Result};
use quantaegis_ml_dsa::ml_dsa_65::{SIG_LEN, SIGNING_WORKSPACE_WORDS, Signature, hazmat};

struct TestRng {
    calls: usize,
    fail: bool,
}

impl CryptoRng for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<()> {
        self.calls += 1;
        dest.fill(0x51);
        if self.fail {
            Err(Error::RngFailure)
        } else {
            Ok(())
        }
    }
}

#[test]
fn workspace_validation_leaves_buffers_and_rng_untouched() {
    let (_, sk) = hazmat::keygen_internal(&[0x21; 32]);
    let mut rng = TestRng {
        calls: 0,
        fail: false,
    };
    let mut output = [0xa5; SIG_LEN];
    let mut words = vec![u32::MAX; SIGNING_WORKSPACE_WORDS - 1];
    let result = sk.sign_into_with_workspace(b"data", b"", &mut rng, &mut output, &mut words);
    assert_eq!(
        result,
        Err(Error::InvalidLength {
            expected: SIGNING_WORKSPACE_WORDS * size_of::<u32>(),
            actual: (SIGNING_WORKSPACE_WORDS - 1) * size_of::<u32>(),
        })
    );
    assert_eq!(rng.calls, 0);
    assert!(words.iter().all(|&word| word == u32::MAX));
    assert_eq!(output, [0xa5; SIG_LEN]);

    words.push(u32::MAX);
    assert_eq!(
        sk.sign_into_with_workspace(
            b"data",
            b"",
            &mut rng,
            &mut output[..SIG_LEN - 1],
            &mut words
        ),
        Err(Error::InvalidLength {
            expected: SIG_LEN,
            actual: SIG_LEN - 1
        })
    );
    let mut oversize_output = [0x5au8; SIG_LEN + 1];
    assert_eq!(
        sk.sign_into_with_workspace(b"data", b"", &mut rng, &mut oversize_output, &mut words),
        Err(Error::InvalidLength {
            expected: SIG_LEN,
            actual: SIG_LEN + 1
        })
    );
    assert!(oversize_output.iter().all(|&byte| byte == 0x5a));
    assert!(words.iter().all(|&word| word == u32::MAX));
    assert_eq!(
        sk.sign_into_with_workspace(b"data", &[0; 256], &mut rng, &mut output, &mut words),
        Err(Error::ContextTooLong {
            max: 255,
            actual: 256
        })
    );
    assert_eq!(rng.calls, 0);

    rng.fail = true;
    assert_eq!(
        sk.sign_into_with_workspace(b"data", b"", &mut rng, &mut output, &mut words),
        Err(Error::RngFailure)
    );
    assert_eq!(rng.calls, 1);
    assert!(words.iter().all(|&word| word == u32::MAX));
    assert_eq!(output, [0xa5; SIG_LEN]);
}

#[test]
fn workspace_can_be_reused_for_different_keys() {
    let mut words = vec![u32::MAX; SIGNING_WORKSPACE_WORDS + 3];
    let mut output = [0; SIG_LEN];
    for seed in [[0x16; 32], [0x17; 32], [0x16; 32]] {
        let (vk, sk) = hazmat::keygen_internal(&seed);
        let mut rng = TestRng {
            calls: 0,
            fail: false,
        };
        let expected = sk
            .sign(b"data", b"release", &mut rng)
            .expect("standard signature");
        sk.sign_into_with_workspace(b"data", b"release", &mut rng, &mut output, &mut words)
            .expect("workspace signature");
        assert_eq!(rng.calls, 2);
        assert_eq!(&output, expected.as_bytes());
        let sig = Signature::from_bytes(&output).expect("signature decoding");
        vk.verify(b"data", b"release", &sig)
            .expect("verify signature");
        assert_eq!(&words[SIGNING_WORKSPACE_WORDS..], &[u32::MAX; 3]);
    }
}

#[test]
fn exact_workspace_len_succeeds() {
    let (vk, sk) = hazmat::keygen_internal(&[0x33; 32]);
    let mut rng = TestRng {
        calls: 0,
        fail: false,
    };
    let mut exact_words = vec![u32::MAX; SIGNING_WORKSPACE_WORDS];
    let mut output = [0u8; SIG_LEN];

    let expected = sk
        .sign(b"exact-boundary", b"ctx", &mut rng)
        .expect("standard signature");
    sk.sign_into_with_workspace(
        b"exact-boundary",
        b"ctx",
        &mut rng,
        &mut output,
        &mut exact_words,
    )
    .expect("exact-size workspace must succeed");

    assert_eq!(rng.calls, 2);
    assert_eq!(&output, expected.as_bytes());
    let sig = Signature::from_bytes(&output).expect("signature decoding");
    vk.verify(b"exact-boundary", b"ctx", &sig)
        .expect("verify signature");
}
