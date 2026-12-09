// SPDX-FileCopyrightText: © 2026 The Katzenpost Authors
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

import "crypto/aes"

// nistDRBG is the AES-256 CTR_DRBG without derivation function from the
// NIST PQC KAT generator (rng.c). Each Read is one randombytes call.
type nistDRBG struct {
	key [32]byte
	v   [16]byte
}

func newNISTDRBG(entropy []byte) *nistDRBG {
	d := new(nistDRBG)
	d.update(entropy)
	return d
}

func (d *nistDRBG) incV() {
	for j := 15; j >= 0; j-- {
		if d.v[j] == 0xff {
			d.v[j] = 0
		} else {
			d.v[j]++
			break
		}
	}
}

func (d *nistDRBG) update(provided []byte) {
	c, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	var temp [48]byte
	for i := 0; i < 3; i++ {
		d.incV()
		c.Encrypt(temp[16*i:], d.v[:])
	}
	for i := range provided {
		temp[i] ^= provided[i]
	}
	copy(d.key[:], temp[:32])
	copy(d.v[:], temp[32:])
}

func (d *nistDRBG) Read(x []byte) (int, error) {
	c, err := aes.NewCipher(d.key[:])
	if err != nil {
		panic(err)
	}
	var block [16]byte
	n := len(x)
	for off := 0; off < n; off += 16 {
		d.incV()
		c.Encrypt(block[:], d.v[:])
		copy(x[off:], block[:])
	}
	d.update(nil)
	return n, nil
}
