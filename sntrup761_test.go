// SPDX-FileCopyrightText: © 2026 The Katzenpost Authors
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

import (
	"crypto/rand"
	"errors"
	"testing"
)

func TestSizes(t *testing.T) {
	if PublicKeySize != 1158 || PrivateKeySize != 1763 || CiphertextSize != 1039 || SharedKeySize != 32 {
		t.Fatal("sizes differ from the sntrup761 specification")
	}
}

func TestRoundTrip(t *testing.T) {
	for i := 0; i < 20; i++ {
		pk, sk, err := GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ct, k, err := Encapsulate(rand.Reader, pk)
		if err != nil {
			t.Fatal(err)
		}
		if *Decapsulate(ct, sk) != *k {
			t.Fatal("decapsulation mismatch")
		}
	}
}

// A tampered ciphertext must give a key that differs from the sender's,
// is the same every time for the same ciphertext, and depends on rho.
func TestImplicitRejection(t *testing.T) {
	pk, sk, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ct, k, err := Encapsulate(rand.Reader, pk)
	if err != nil {
		t.Fatal(err)
	}
	for _, pos := range []int{0, 500, CiphertextSize - 1} {
		bad := *ct
		bad[pos] ^= 1
		k1 := Decapsulate(&bad, sk)
		if *k1 == *k {
			t.Fatalf("byte %d: tampered ciphertext gave the sender's key", pos)
		}
		if *Decapsulate(&bad, sk) != *k1 {
			t.Fatalf("byte %d: rejection key is not deterministic", pos)
		}
		sk2 := *sk
		sk2[secretKeyRhoOffset] ^= 1
		if *Decapsulate(&bad, &sk2) == *k1 {
			t.Fatalf("byte %d: rejection key does not depend on rho", pos)
		}
	}
	var zero Ciphertext
	if *Decapsulate(&zero, sk) == *Decapsulate(ct, sk) {
		t.Fatal("all-zero ciphertext gave the valid key")
	}
}

func TestCheck(t *testing.T) {
	_, sk, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !sk.Check() {
		t.Fatal("fresh key fails Check")
	}
	sk[secretKeyPubOffset] ^= 1
	if sk.Check() {
		t.Fatal("corrupted key passes Check")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestRNGFailure(t *testing.T) {
	if _, _, err := GenerateKey(failingReader{}); err == nil {
		t.Fatal("GenerateKey: expected error")
	}
	pk, _, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Encapsulate(failingReader{}, pk); err == nil {
		t.Fatal("Encapsulate: expected error")
	}
}

func TestSortUint32(t *testing.T) {
	for n := 0; n < 100; n++ {
		x := make([]uint32, n)
		var b [4]byte
		for i := range x {
			rand.Read(b[:])
			x[i] = uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
		}
		sortUint32(x)
		for i := 1; i < n; i++ {
			if x[i-1] > x[i] {
				t.Fatalf("n=%d: not sorted at %d", n, i)
			}
		}
	}
}

func BenchmarkGenerateKey(b *testing.B) {
	for i := 0; i < b.N; i++ {
		GenerateKey(rand.Reader)
	}
}

func BenchmarkEncapsulate(b *testing.B) {
	pk, _, _ := GenerateKey(rand.Reader)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Encapsulate(rand.Reader, pk)
	}
}

func BenchmarkDecapsulate(b *testing.B) {
	pk, sk, _ := GenerateKey(rand.Reader)
	ct, _, _ := Encapsulate(rand.Reader, pk)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Decapsulate(ct, sk)
	}
}
