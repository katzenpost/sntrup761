// SPDX-FileCopyrightText: © 2026 The Katzenpost Authors
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// testdata/kat_kem.rsp.gz is the official NIST round-3 known-answer file,
// https://ntruprime.cr.yp.to/nist/ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp.html,
// which draft-josefsson-ntruprime-streamlined cites as [sntrup761kat]
// and whose first two entries it reproduces.
const officialKATSHA256 = "e720b256c12c50fa4281708342aae2c6a47b01ae83b152f3fd03d7680e376172"

func readOfficialKAT(t *testing.T) []byte {
	f, err := os.Open("testdata/kat_kem.rsp.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != officialKATSHA256 {
		t.Fatal("testdata/kat_kem.rsp.gz is not the official KAT file")
	}
	return b
}

// generateKAT runs PQCgenKAT_kem: it writes n entries in the rsp format.
func generateKAT(t *testing.T, n int) []byte {
	var out bytes.Buffer
	h := func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
	var entropy [48]byte
	for i := range entropy {
		entropy[i] = byte(i)
	}
	master := newNISTDRBG(entropy[:])
	fmt.Fprintf(&out, "# kem/sntrup761\n\n")
	for i := 0; i < n; i++ {
		var seed [48]byte
		master.Read(seed[:])
		fmt.Fprintf(&out, "count = %d\nseed = %s\n", i, h(seed[:]))
		rng := newNISTDRBG(seed[:])
		pk, sk, err := GenerateKey(rng)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "pk = %s\nsk = %s\n", h(pk[:]), h(sk[:]))
		ct, k, err := Encapsulate(rng, pk)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "ct = %s\nss = %s\n\n", h(ct[:]), h(k[:]))
		if *Decapsulate(ct, sk) != *k {
			t.Fatalf("count %d: decapsulation mismatch", i)
		}
		if !sk.Check() || *sk.Public() != *pk {
			t.Fatalf("count %d: private key does not carry its public key", i)
		}
	}
	return out.Bytes()
}

func TestOfficialKAT(t *testing.T) {
	want := readOfficialKAT(t)
	got := generateKAT(t, 100)
	if !bytes.Equal(got, want) {
		gl := strings.Split(string(got), "\n")
		wl := strings.Split(string(want), "\n")
		for i := range wl {
			if i >= len(gl) || gl[i] != wl[i] {
				t.Fatalf("first difference at line %d:\n got %.120s\nwant %.120s", i+1, gl[min(i, len(gl)-1)], wl[i])
			}
		}
		t.Fatal("output differs from the official KAT")
	}
}
