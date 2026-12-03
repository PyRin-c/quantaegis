// Bidirectional ML-KEM-768 / ML-KEM-1024 interoperability & benchmark helper
// backed by Go's official FIPS 140 standard library `crypto/mlkem`.
//
// Line protocol (stdin -> stdout):
//   ENCAPS <768|1024> <ek_hex>           -> OK <ct_hex> <ss_hex>  | ERR <msg>
//   KEYGEN <768|1024>                    -> OK <seed_hex> <ek_hex> | ERR <msg>
//   DECAPS <768|1024> <seed_hex> <ct_hex>-> OK <ss_hex>           | ERR <msg>
//   BENCH                                -> prints median/mean us for 768 & 1024
//   QUIT                                 -> exits cleanly
package main

import (
	"bufio"
	"crypto/mlkem"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"
)

func benchOp(iters int, fn func()) (float64, float64) {
	// Warmup
	for i := 0; i < 100; i++ {
		fn()
	}
	start := time.Now()
	for i := 0; i < iters; i++ {
		fn()
	}
	elapsed := time.Since(start)
	usPerOp := float64(elapsed.Nanoseconds()) / float64(iters) / 1000.0
	opsPerSec := float64(iters) / elapsed.Seconds()
	return usPerOp, opsPerSec
}

func runBench() {
	const iters = 5000

	dk768, err := mlkem.GenerateKey768()
	if err != nil {
		panic(err)
	}
	ek768 := dk768.EncapsulationKey()
	_, ct768 := ek768.Encapsulate()

	kg768Us, kg768Ops := benchOp(iters, func() {
		if _, err := mlkem.GenerateKey768(); err != nil {
			panic(err)
		}
	})
	en768Us, en768Ops := benchOp(iters, func() {
		_, _ = ek768.Encapsulate()
	})
	de768Us, de768Ops := benchOp(iters, func() {
		if _, err := dk768.Decapsulate(ct768); err != nil {
			panic(err)
		}
	})

	dk1024, err := mlkem.GenerateKey1024()
	if err != nil {
		panic(err)
	}
	ek1024 := dk1024.EncapsulationKey()
	_, ct1024 := ek1024.Encapsulate()

	kg1024Us, kg1024Ops := benchOp(iters, func() {
		if _, err := mlkem.GenerateKey1024(); err != nil {
			panic(err)
		}
	})
	en1024Us, en1024Ops := benchOp(iters, func() {
		_, _ = ek1024.Encapsulate()
	})
	de1024Us, de1024Ops := benchOp(iters, func() {
		if _, err := dk1024.Decapsulate(ct1024); err != nil {
			panic(err)
		}
	})

	fmt.Printf("Go ML-KEM-768  KeyGen=%6.2fus (%7.0f ops/s)  Encaps=%6.2fus (%7.0f ops/s)  Decaps=%6.2fus (%7.0f ops/s)\n",
		kg768Us, kg768Ops, en768Us, en768Ops, de768Us, de768Ops)
	fmt.Printf("Go ML-KEM-1024 KeyGen=%6.2fus (%7.0f ops/s)  Encaps=%6.2fus (%7.0f ops/s)  Decaps=%6.2fus (%7.0f ops/s)\n",
		kg1024Us, kg1024Ops, en1024Us, en1024Ops, de1024Us, de1024Ops)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--bench" {
		runBench()
		return
	}

	scanner := bufio.NewScanner(os.Stdin)
	// Allow hex payloads up to 16 KB per line
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	writer := bufio.NewWriter(os.Stdout)

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}

		switch fields[0] {
		case "QUIT":
			return
		case "KEYGEN":
			if len(fields) != 2 {
				fmt.Fprintln(writer, "ERR invalid KEYGEN args")
			} else if fields[1] == "768" {
				dk, err := mlkem.GenerateKey768()
				if err != nil {
					fmt.Fprintf(writer, "ERR %v\n", err)
				} else {
					fmt.Fprintf(writer, "OK %s %s\n",
						hex.EncodeToString(dk.Bytes()),
						hex.EncodeToString(dk.EncapsulationKey().Bytes()))
				}
			} else if fields[1] == "1024" {
				dk, err := mlkem.GenerateKey1024()
				if err != nil {
					fmt.Fprintf(writer, "ERR %v\n", err)
				} else {
					fmt.Fprintf(writer, "OK %s %s\n",
						hex.EncodeToString(dk.Bytes()),
						hex.EncodeToString(dk.EncapsulationKey().Bytes()))
				}
			} else {
				fmt.Fprintln(writer, "ERR unsupported variant")
			}
		case "ENCAPS":
			if len(fields) != 3 {
				fmt.Fprintln(writer, "ERR invalid ENCAPS args")
			} else {
				ekBytes, err := hex.DecodeString(fields[2])
				if err != nil {
					fmt.Fprintf(writer, "ERR %v\n", err)
				} else if fields[1] == "768" {
					ek, err := mlkem.NewEncapsulationKey768(ekBytes)
					if err != nil {
						fmt.Fprintf(writer, "ERR %v\n", err)
					} else {
						ss, ct := ek.Encapsulate()
						fmt.Fprintf(writer, "OK %s %s\n",
							hex.EncodeToString(ct), hex.EncodeToString(ss))
					}
				} else if fields[1] == "1024" {
					ek, err := mlkem.NewEncapsulationKey1024(ekBytes)
					if err != nil {
						fmt.Fprintf(writer, "ERR %v\n", err)
					} else {
						ss, ct := ek.Encapsulate()
						fmt.Fprintf(writer, "OK %s %s\n",
							hex.EncodeToString(ct), hex.EncodeToString(ss))
					}
				} else {
					fmt.Fprintln(writer, "ERR unsupported variant")
				}
			}
		case "DECAPS":
			if len(fields) != 4 {
				fmt.Fprintln(writer, "ERR invalid DECAPS args")
			} else {
				seedBytes, err1 := hex.DecodeString(fields[2])
				ctBytes, err2 := hex.DecodeString(fields[3])
				if err1 != nil || err2 != nil {
					fmt.Fprintln(writer, "ERR invalid hex")
				} else if fields[1] == "768" {
					dk, err := mlkem.NewDecapsulationKey768(seedBytes)
					if err != nil {
						fmt.Fprintf(writer, "ERR %v\n", err)
					} else {
						ss, err := dk.Decapsulate(ctBytes)
						if err != nil {
							fmt.Fprintf(writer, "ERR %v\n", err)
						} else {
							fmt.Fprintf(writer, "OK %s\n", hex.EncodeToString(ss))
						}
					}
				} else if fields[1] == "1024" {
					dk, err := mlkem.NewDecapsulationKey1024(seedBytes)
					if err != nil {
						fmt.Fprintf(writer, "ERR %v\n", err)
					} else {
						ss, err := dk.Decapsulate(ctBytes)
						if err != nil {
							fmt.Fprintf(writer, "ERR %v\n", err)
						} else {
							fmt.Fprintf(writer, "OK %s\n", hex.EncodeToString(ss))
						}
					}
				} else {
					fmt.Fprintln(writer, "ERR unsupported variant")
				}
			}
		default:
			fmt.Fprintln(writer, "ERR unknown command")
		}
		writer.Flush()
	}
}
