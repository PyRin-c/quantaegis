// Live bidirectional FIPS 204 ML-DSA-44 / 65 / 87 interoperability helper using Go 1.26+
// standard library `crypto/mldsa`.
//
// Line protocol (stdin -> stdout):
//   KEYGEN_SIGN <44|65|87> <msg_hex> <ctx_hex>  -> OK <pk_hex> <sig_hex>
//   VERIFY      <44|65|87> <pk_hex> <msg_hex> <ctx_hex> <sig_hex> -> OK | ERR <reason>
//   QUIT
//
// Optional CLI mode:
//   go run tests/interop/go_mldsa_interop.go --bench
package main

import (
	"bufio"
	"crypto/mldsa"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"
)

func parseParams(s string) (mldsa.Parameters, bool) {
	switch s {
	case "44":
		return mldsa.MLDSA44(), true
	case "65":
		return mldsa.MLDSA65(), true
	case "87":
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

func runBench() {
	const iters = 400
	msg := []byte("FIPS 204 ML-DSA benchmark payload (64 bytes for signing test!!)")
	for _, spec := range []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	} {
		sk, err := mldsa.GenerateKey(spec.params)
		if err != nil {
			panic(err)
		}
		pk := sk.PublicKey()
		sig, err := sk.Sign(nil, msg, nil)
		if err != nil {
			panic(err)
		}

		t0 := time.Now()
		for i := 0; i < iters; i++ {
			if _, err := mldsa.GenerateKey(spec.params); err != nil {
				panic(err)
			}
		}
		kgUs := float64(time.Since(t0).Microseconds()) / float64(iters)

		t0 = time.Now()
		for i := 0; i < iters; i++ {
			if _, err := sk.Sign(nil, msg, nil); err != nil {
				panic(err)
			}
		}
		signUs := float64(time.Since(t0).Microseconds()) / float64(iters)

		t0 = time.Now()
		for i := 0; i < iters; i++ {
			if err := mldsa.Verify(pk, msg, sig, nil); err != nil {
				panic(err)
			}
		}
		verUs := float64(time.Since(t0).Microseconds()) / float64(iters)

		fmt.Printf(
			"Go %-9s KeyGen=%6.2fus (%6.0f ops/s)  Sign=%6.2fus (%6.0f ops/s)  Verify=%6.2fus (%6.0f ops/s)\n",
			spec.name,
			kgUs, 1e6/kgUs,
			signUs, 1e6/signUs,
			verUs, 1e6/verUs,
		)
	}
}

func decodeOptionalHex(s string) ([]byte, error) {
	if s == "-" {
		return nil, nil
	}
	return hex.DecodeString(s)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--bench" {
		runBench()
		return
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	w := bufio.NewWriter(os.Stdout)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		switch fields[0] {
		case "QUIT":
			return
		case "KEYGEN_SIGN":
			if len(fields) != 4 {
				fmt.Fprintln(w, "ERR bad_args")
				w.Flush()
				continue
			}
			params, ok := parseParams(fields[1])
			if !ok {
				fmt.Fprintln(w, "ERR bad_params")
				w.Flush()
				continue
			}
			msg, err1 := decodeOptionalHex(fields[2])
			ctx, err2 := decodeOptionalHex(fields[3])
			if err1 != nil || err2 != nil {
				fmt.Fprintln(w, "ERR bad_hex")
				w.Flush()
				continue
			}
			sk, err := mldsa.GenerateKey(params)
			if err != nil {
				fmt.Fprintf(w, "ERR %v\n", err)
				w.Flush()
				continue
			}
			sig, err := sk.Sign(nil, msg, &mldsa.Options{Context: string(ctx)})
			if err != nil {
				fmt.Fprintf(w, "ERR %v\n", err)
				w.Flush()
				continue
			}
			fmt.Fprintf(w, "OK %s %s\n", hex.EncodeToString(sk.PublicKey().Bytes()), hex.EncodeToString(sig))
			w.Flush()
		case "VERIFY":
			if len(fields) != 6 {
				fmt.Fprintln(w, "ERR bad_args")
				w.Flush()
				continue
			}
			params, ok := parseParams(fields[1])
			if !ok {
				fmt.Fprintln(w, "ERR bad_params")
				w.Flush()
				continue
			}
			pkBytes, err1 := hex.DecodeString(fields[2])
			msg, err2 := decodeOptionalHex(fields[3])
			ctx, err3 := decodeOptionalHex(fields[4])
			sig, err4 := hex.DecodeString(fields[5])
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
				fmt.Fprintln(w, "ERR bad_hex")
				w.Flush()
				continue
			}
			pk, err := mldsa.NewPublicKey(params, pkBytes)
			if err != nil {
				fmt.Fprintf(w, "ERR %v\n", err)
				w.Flush()
				continue
			}
			if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: string(ctx)}); err != nil {
				fmt.Fprintf(w, "ERR %v\n", err)
			} else {
				fmt.Fprintln(w, "OK")
			}
			w.Flush()
		default:
			fmt.Fprintln(w, "ERR unknown_cmd")
			w.Flush()
		}
	}
}
