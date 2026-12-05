// RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
// Go crypto/mlkem side: derives the decapsulation key from the 64-byte seed in each vector line
// (Go exposes seed-based keys only) and prints the shared secret for the ciphertext.
package main

import (
	"bufio"
	"crypto/mlkem"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

func main() {
	path := "vectors.txt"
	if len(os.Args) > 1 {
		path = os.Args[1]
	}
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) != 4 {
			continue
		}
		seed, _ := hex.DecodeString(p[0])
		ct, _ := hex.DecodeString(p[2])
		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			fmt.Println("ERROR")
			continue
		}
		ss, err := dk.Decapsulate(ct)
		if err != nil {
			fmt.Println("ERROR")
			continue
		}
		fmt.Println(hex.EncodeToString(ss))
	}
}
