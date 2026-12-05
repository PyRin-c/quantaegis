#!/bin/bash -eu
cd "$SRC/quantaegis"

cargo fuzz build -O

for target in \
  ml_kem_parse_decaps \
  sdk_der_pem_decode \
  envelope_inspect_open \
  ml_dsa_verify \
  slh_dsa_verify \
  composite_verify; do
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$target" "$OUT/"
done

if command -v zip >/dev/null 2>&1; then
  zip -j "$OUT/envelope_inspect_open_seed_corpus.zip" \
    crates/quantaegis-sdk/tests/fixtures/envelope_v1/corpus/*
fi
