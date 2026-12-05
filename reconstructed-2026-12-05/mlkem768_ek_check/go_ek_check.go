// RECONSTRUCTION (written 2026-12-05 for the deposit; not the original Dec 4 file).
// Same test as pqclean_ek_check.c, Go crypto/mlkem side: NewEncapsulationKey768 on a key whose
// coefficient 0 was overwritten. Go is expected to reject coefficients >= q.
package main

import (
	"crypto/mlkem"
	"fmt"
)

func setCoeff0(ek []byte, v uint) {
	c1 := uint(ek[1]>>4) | uint(ek[2])<<4
	ek[0] = byte(v & 0xff)
	ek[1] = byte((v >> 8) | ((c1 & 0xf) << 4))
	ek[2] = byte(c1 >> 4)
}

func main() {
	cases := []int{-1, 3328, 3329, 4095}
	for _, c := range cases {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			panic(err)
		}
		ek := dk.EncapsulationKey().Bytes()
		if c >= 0 {
			setCoeff0(ek, uint(c))
		}
		_, err = mlkem.NewEncapsulationKey768(ek)
		name := "unmodified"
		if c >= 0 {
			name = fmt.Sprint(c)
		}
		if err != nil {
			fmt.Printf("go       coeff0=%s rejected: %v\n", name, err)
		} else {
			fmt.Printf("go       coeff0=%s accepted\n", name)
		}
	}
}
