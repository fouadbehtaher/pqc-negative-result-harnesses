// RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
// X-Wing differential, CIRCL side (github.com/cloudflare/circl at 31be93db4772d9482a06c44eb2ed134fdacd2a2b).
// For 3 fixed seeds it prints one JSON object per key: public key, deterministic encapsulation
// (64-byte encapsulation seed), the CIRCL decapsulation of 80 single-bit-flipped ciphertexts, and of an
// all-zero ciphertext. The Node side (compare_noble.mjs) recomputes every value with @noble/post-quantum.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"

	"github.com/cloudflare/circl/kem/xwing"
)

type Case struct {
	Kind string `json:"kind"`
	CT   string `json:"ct"`
	SS   string `json:"ss"` // empty when CIRCL returned an error
	Err  string `json:"err,omitempty"`
}
type Key struct {
	Seed  string `json:"seed"`
	ESeed string `json:"eseed"`
	PK    string `json:"pk"`
	CT    string `json:"ct"`
	SS    string `json:"ss"`
	Cases []Case `json:"cases"`
}

func main() {
	rng := rand.New(rand.NewSource(20261204))
	sch := xwing.Scheme()
	enc := json.NewEncoder(os.Stdout)
	for k := 0; k < 3; k++ {
		seed := make([]byte, xwing.SeedSize)
		eseed := make([]byte, xwing.EncapsulationSeedSize)
		rng.Read(seed)
		rng.Read(eseed)
		pk, sk := sch.DeriveKeyPair(seed)
		pkb, _ := pk.MarshalBinary()
		ct, ss, err := sch.EncapsulateDeterministically(pk, eseed)
		if err != nil {
			panic(err)
		}
		key := Key{Seed: hex.EncodeToString(seed), ESeed: hex.EncodeToString(eseed),
			PK: hex.EncodeToString(pkb), CT: hex.EncodeToString(ct), SS: hex.EncodeToString(ss)}
		dec := func(kind string, c []byte) {
			s, err := sch.Decapsulate(sk, c)
			cs := Case{Kind: kind, CT: hex.EncodeToString(c)}
			if err != nil {
				cs.Err = err.Error()
			} else {
				cs.SS = hex.EncodeToString(s)
			}
			key.Cases = append(key.Cases, cs)
		}
		for _, pos := range rng.Perm(len(ct) * 8)[:80] {
			b := append([]byte(nil), ct...)
			b[pos/8] ^= 1 << (pos % 8)
			dec("bitflip", b)
		}
		dec("allzero", make([]byte, len(ct)))
		if err := enc.Encode(key); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
}
