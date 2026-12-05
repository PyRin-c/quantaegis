# Official Cryptographic Test Vector Provenance

Every vector file in this directory is extracted verbatim (zero manual edits) from the pinned
official upstream commits listed below. Binary payloads are base64-encoded for compactness,
and large deterministic outputs (expanded keys, ML-DSA / SLH-DSA signatures, ML-KEM ciphertexts)
are verified against their 256-bit SHA3-256 digests (`*_sha3`) computed directly from the
upstream expected outputs.

## Pinned Upstream Sources

- **NIST ACVP-Server**: `https://github.com/usnistgov/ACVP-Server` @ `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
- **C2SP Wycheproof (`testvectors_v1`)**: `https://github.com/C2SP/wycheproof` @ `c0cfeee0654850a5f407628a00381e6e685227cd`
- **X-Wing Hybrid KEM (`draft-connolly-cfrg-xwing-kem-11`)**: `https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem` @ `984c2f7a93b8f8d8f8073ebb53f9f4ce50b5babd`
- **IETF LAMPS Composite ML-DSA (`RFC 10073` / `draft-ietf-lamps-pq-composite-sigs-19`)**: `https://github.com/lamps-wg/draft-composite-sigs` @ `7b2bf64dc4a7df710c19ca330adc15a4163100bb`

## Vector Inventory

| Local File | Upstream Source | Upstream Commit | Source SHA-256 (prefix) | Test Cases |
| :--- | :--- | :--- | :--- | ---: |
| `acvp_fips202_sha3_shake.txt` | usnistgov/ACVP-Server (SHA3-256-2.0) | `c719d09ba78c` | `prompt=1dd47c747b93dfde.. exp=f3d600d1cd031bb3..` | 152 |
| `acvp_fips202_sha3_shake.txt` | usnistgov/ACVP-Server (SHA3-512-2.0) | `c719d09ba78c` | `prompt=670801995987d9f8.. exp=a6bd247f6d0b45b0..` | 87 |
| `acvp_fips202_sha3_shake.txt` | usnistgov/ACVP-Server (SHAKE-128-FIPS202) | `c719d09ba78c` | `prompt=afebc2a6b0366ff7.. exp=aa71446ad7a6f700..` | 269 |
| `acvp_fips202_sha3_shake.txt` | usnistgov/ACVP-Server (SHAKE-256-FIPS202) | `c719d09ba78c` | `prompt=b9d6e0e74cbfe485.. exp=7a346ad391c2e945..` | 41 |
| `acvp_sha2_256_hmac.txt` | usnistgov/ACVP-Server (SHA2-256-1.0, byte-aligned AFT + MCT; 4 LDT excluded) | `c719d09ba78c` | `prompt=9c4ec74e526cced8.. exp=776688ef7b6e4dd1..` | 513 |
| `acvp_sha2_256_hmac.txt` | usnistgov/ACVP-Server (HMAC-SHA2-256-2.0) | `c719d09ba78c` | `prompt=6302c808c1bc8ef0.. exp=58b09db89059c31d..` | 150 |
| `acvp_sp800_90a_hmac_drbg.txt` | usnistgov/ACVP-Server (hmacDRBG-SP800-90Ar1, SHA2-256, `reSeed=true`) | `c719d09ba78c` | `prompt=0117c6c1dc0bf2f4.. exp=6f2d0faf6f89839c..` | 60 |
| `acvp_fips203_mlkem.txt` | usnistgov/ACVP-Server (ML-KEM-keyGen-FIPS203) | `c719d09ba78c` | `prompt=41fba17a98bd1f19.. exp=f88e02c023e01202..` | 75 |
| `acvp_fips203_mlkem.txt` | usnistgov/ACVP-Server (ML-KEM-encapDecap-FIPS203) | `c719d09ba78c` | `prompt=ace9bd00814c71c9.. exp=47709884b4d8b462..` | 165 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_512_keygen_seed_test.json) | `c0cfeee06548` | `877ae6f5550d0e80..` | 100 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_512_encaps_test.json) | `c0cfeee06548` | `85a69664f2e8243f..` | 261 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_512_semi_expanded_decaps_test.json) | `c0cfeee06548` | `bb90c7997dc3695e..` | 9 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_512_test.json) | `c0cfeee06548` | `18bc5455d5bf8226..` | 200 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_768_keygen_seed_test.json) | `c0cfeee06548` | `fde5abe284396f4c..` | 100 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_768_encaps_test.json) | `c0cfeee06548` | `9d4381f94c40853b..` | 265 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_768_semi_expanded_decaps_test.json) | `c0cfeee06548` | `e4438ab7d4dd7b6a..` | 9 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_768_test.json) | `c0cfeee06548` | `c59c067ae794c343..` | 201 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_1024_keygen_seed_test.json) | `c0cfeee06548` | `cd9241bf5d65a78e..` | 100 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_1024_encaps_test.json) | `c0cfeee06548` | `da41e8daf57e40a6..` | 269 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_1024_semi_expanded_decaps_test.json) | `c0cfeee06548` | `a4a7c88152df3d8d..` | 9 |
| `wycheproof_mlkem.txt` | C2SP/wycheproof (mlkem_1024_test.json) | `c0cfeee06548` | `17c5b764d78c0552..` | 202 |
| `acvp_fips204_mldsa.txt` | usnistgov/ACVP-Server (ML-DSA-keyGen-FIPS204) | `c719d09ba78c` | `prompt=e452891e6849605e.. exp=2de20e48f07d0e38..` | 75 |
| `acvp_fips204_mldsa.txt` | usnistgov/ACVP-Server (ML-DSA-sigGen-FIPS204, non-preHash) | `c719d09ba78c` | `prompt=ac916a58f4db15d3.. exp=17bf0355c6e30c58..` | 270 |
| `acvp_fips204_mldsa.txt` | usnistgov/ACVP-Server (ML-DSA-sigVer-FIPS204, non-preHash) | `c719d09ba78c` | `prompt=c079f98addbde09b.. exp=09404115e6ae01df..` | 135 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_44_verify_test.json) | `c0cfeee06548` | `f70759c95146ff30..` | 180 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_44_sign_seed_test.json) | `c0cfeee06548` | `cc12df1c6c7dd559..` | 86 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_44_sign_noseed_test.json) | `c0cfeee06548` | `82191a3caf22c00a..` | 73 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_65_verify_test.json) | `c0cfeee06548` | `1ca235f61928421a..` | 210 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_65_sign_seed_test.json) | `c0cfeee06548` | `e26b2bb9ab8d45ed..` | 105 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_65_sign_noseed_test.json) | `c0cfeee06548` | `a83aa58a50bad259..` | 78 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_87_verify_test.json) | `c0cfeee06548` | `54adffe10f6dad79..` | 241 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_87_sign_seed_test.json) | `c0cfeee06548` | `6e801c2916fee64e..` | 96 |
| `wycheproof_mldsa.txt` | C2SP/wycheproof (mldsa_87_sign_noseed_test.json) | `c0cfeee06548` | `911e90bfc5a40e1e..` | 69 |
| `wycheproof_mldsa_der.txt` | C2SP/wycheproof (mldsa_{44,65,87} SPKI/PKCS#8 DER) | `c0cfeee06548` | `extracted from above` | 133 |
| `acvp_fips205_slhdsa_keygen_siggen.txt` | usnistgov/ACVP-Server (SLH-DSA-keyGen-FIPS205, SHAKE) | `c719d09ba78c` | `prompt=20a6614abc77fb6e.. exp=d3f5ba0b5e729b1d..` | 60 |
| `acvp_fips205_slhdsa_keygen_siggen.txt` | usnistgov/ACVP-Server (SLH-DSA-sigGen-FIPS205, SHAKE non-preHash) | `c719d09ba78c` | `prompt=b261941fdb250fa3.. exp=4e0954ddcb751fd0..` | 168 |
| `acvp_fips205_slhdsa_sigver_{fast,small}.txt` | usnistgov/ACVP-Server (SLH-DSA-sigVer-FIPS205, SHAKE non-preHash) | `c719d09ba78c` | `prompt=42c00dcb860901b3.. exp=f7a5744806df55bd..` | 168 |
| `xwing_draft11.txt` | dconnolly/draft-connolly-cfrg-xwing-kem (-11) | `984c2f7a93b8` | `409efe197550b229..` | 3 |
| `composite_rfc10073.txt` | lamps-wg/draft-composite-sigs (RFC 10073 / -19) | `7b2bf64dc4a7` | `a60f697f9fd94c3c..` | 2 |
| `wycheproof_classical.txt` | C2SP/wycheproof (x25519_test.json) | `c0cfeee06548` | `35c3f5231cf25cc6..` | 518 |
| `wycheproof_classical.txt` | C2SP/wycheproof (ed25519_test.json) | `c0cfeee06548` | `ea80ffebac085e21..` | 210 |
| `wycheproof_classical.txt` | C2SP/wycheproof (aes_gcm_test.json, AES-256-GCM-96) | `c0cfeee06548` | `985e5ecc172e181e..` | 66 |
| `wycheproof_classical.txt` | C2SP/wycheproof (chacha20_poly1305_test.json) | `c0cfeee06548` | `fe61d25f90e1bde4..` | 316 |

**Total official test cases ingested: 6,499**
