// SPDX-FileCopyrightText: © 2026 The Katzenpost Authors
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type opensshVector struct {
	StreamKeyByte int    `json:"stream_key_byte"`
	TamperedByte  int    `json:"tampered_byte"`
	PK            string `json:"pk"`
	SK            string `json:"sk"`
	CT            string `json:"ct"`
	SS            string `json:"ss"`
	SSTampered    string `json:"ss_tampered"`
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// TestOpenSSHVectors checks key generation, encapsulation, decapsulation
// and implicit rejection against vectors emitted by OpenSSH's own
// sntrup761.c (see testdata/openssh), fed the same AES-256-CTR stream.
func TestOpenSSHVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/openssh_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []opensshVector
	if err := json.Unmarshal(b, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) == 0 {
		t.Fatal("no vectors")
	}
	unhex := func(s string) []byte {
		x, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, v := range vs {
		key := bytes.Repeat([]byte{byte(v.StreamKeyByte)}, 32)
		blk, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		stream := cipher.StreamReader{S: cipher.NewCTR(blk, make([]byte, 16)), R: zeroReader{}}
		pk, sk, err := GenerateKey(stream)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pk[:], unhex(v.PK)) || !bytes.Equal(sk[:], unhex(v.SK)) {
			t.Fatalf("vector %d: key pair differs from OpenSSH", v.StreamKeyByte)
		}
		ct, k, err := Encapsulate(stream, pk)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(ct[:], unhex(v.CT)) || !bytes.Equal(k[:], unhex(v.SS)) {
			t.Fatalf("vector %d: encapsulation differs from OpenSSH", v.StreamKeyByte)
		}
		if !bytes.Equal(Decapsulate(ct, sk)[:], unhex(v.SS)) {
			t.Fatalf("vector %d: decapsulation differs from OpenSSH", v.StreamKeyByte)
		}
		ct[v.TamperedByte] ^= 1
		if !bytes.Equal(Decapsulate(ct, sk)[:], unhex(v.SSTampered)) {
			t.Fatalf("vector %d: implicit rejection differs from OpenSSH", v.StreamKeyByte)
		}
	}
}
