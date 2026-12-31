// Bidirectional HPKE Base one-shot interoperability helper backed by Go 1.26+ stdlib `crypto/hpke`.
//
// Supports:
//   - ML-KEM-768 / HKDF-SHA256 / AES-256-GCM (0x0041 / 0x0001 / 0x0002)
//   - MLKEM768-X25519 (X-Wing) / HKDF-SHA256 / AES-256-GCM (0x647A / 0x0001 / 0x0002)
//
// Usage:
//   go run tests/interop/go_hpke_interop.go open <mlkem768|xwing> <seed_hex> <info_hex> <aad_hex> <enc_hex> <ct_hex>
package main

import (
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/hex"
	"fmt"
	"os"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid hex: %v\n", err)
		os.Exit(1)
	}
	return b
}

func main() {
	if len(os.Args) != 8 || os.Args[1] != "open" {
		fmt.Fprintf(os.Stderr, "usage: go_hpke_interop open <mlkem768|xwing> <seed_hex> <info_hex> <aad_hex> <enc_hex> <ct_hex>\n")
		os.Exit(2)
	}
	suite := os.Args[2]
	seed := mustHex(os.Args[3])
	info := mustHex(os.Args[4])
	aad := mustHex(os.Args[5])
	enc := mustHex(os.Args[6])
	ct := mustHex(os.Args[7])

	var sk hpke.PrivateKey
	var err error
	switch suite {
	case "mlkem768":
		dk, err2 := mlkem.NewDecapsulationKey768(seed)
		if err2 != nil {
			fmt.Fprintf(os.Stderr, "mlkem768 key: %v\n", err2)
			os.Exit(1)
		}
		sk, err = hpke.NewMLKEMPrivateKey(dk)
	case "xwing":
		sk, err = hpke.MLKEM768X25519().NewPrivateKey(seed)
	default:
		fmt.Fprintf(os.Stderr, "unknown suite: %s\n", suite)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "hpke private key: %v\n", err)
		os.Exit(1)
	}

	rec, err := hpke.NewRecipient(enc, sk, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewRecipient: %v\n", err)
		os.Exit(1)
	}
	pt, err := rec.Open(aad, ct)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Open: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(hex.EncodeToString(pt))
}
