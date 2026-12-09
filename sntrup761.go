// SPDX-FileCopyrightText: © 2026 The Katzenpost Authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package sntrup761 implements the Streamlined NTRU Prime sntrup761 KEM,
// the parameter set OpenSSH uses in sntrup761x25519-sha512 and that
// draft-josefsson-ntruprime-streamlined specifies.
//
// It is a pure Go port of the public domain "compact" reference
// implementation by Bernstein, Chuengsatiansup, Lange and van Vredendaal,
// as carried in supercop-20240808 and OpenSSH's sntrup761.c, and it
// reproduces the official NIST round-3 known-answer tests byte for byte.
//
// Decapsulation uses implicit rejection: it never fails, and a ciphertext
// that does not decrypt and re-encrypt to itself yields a pseudorandom key
// derived from a secret value in the private key.
//
// This is not round-1 sntrup4591761 (github.com/katzenpost/sntrup4591761):
// the sizes, hashing and wire format differ.
package sntrup761

import (
	"io"
)

const (
	// PublicKeySize is the size of an encoded public key in bytes.
	PublicKeySize = publicKeyBytes // 1158

	// PrivateKeySize is the size of an encoded private key in bytes.
	PrivateKeySize = secretKeyBytes // 1763

	// CiphertextSize is the size of a ciphertext in bytes.
	CiphertextSize = ciphertextBytes // 1039

	// SharedKeySize is the size of a shared key in bytes.
	SharedKeySize = sharedSecretBytes // 32
)

type (
	// PublicKey is an encoded sntrup761 public key.
	PublicKey [PublicKeySize]byte

	// PrivateKey is an encoded sntrup761 private key. It holds the
	// secret polynomials, a copy of the public key, the implicit
	// rejection secret rho and a hash of the public key.
	PrivateKey [PrivateKeySize]byte

	// Ciphertext is an sntrup761 ciphertext.
	Ciphertext [CiphertextSize]byte

	// SharedKey is a shared key established by the KEM.
	SharedKey [SharedKeySize]byte
)

// GenerateKey generates a key pair using randomness from rng. It reads
// from rng as the NIST round-3 reference calls randombytes: 761 4-byte
// reads per attempt at the polynomial g (repeated, rarely, until g is
// invertible mod 3), 761 4-byte reads for f, then one 191-byte read for
// rho, 6279 bytes in all when the first g is invertible. Fed the same byte stream,
// it gives the same keys as the reference and OpenSSH.
func GenerateKey(rng io.Reader) (*PublicKey, *PrivateKey, error) {
	pk := new(PublicKey)
	sk := new(PrivateKey)
	if err := kemKeypair(rng, pk[:], sk[:]); err != nil {
		clear(sk[:])
		return nil, nil, err
	}
	return pk, sk, nil
}

// Encapsulate generates a shared key and its ciphertext for pk, reading
// 3044 bytes from rng as 761 4-byte reads.
func Encapsulate(rng io.Reader, pk *PublicKey) (*Ciphertext, *SharedKey, error) {
	ct := new(Ciphertext)
	k := new(SharedKey)
	if err := kemEnc(rng, ct[:], k[:], pk[:]); err != nil {
		return nil, nil, err
	}
	return ct, k, nil
}

// Decapsulate returns the shared key in ct. It always returns a key; an
// invalid ciphertext gives a pseudorandom key unrelated to any sender's
// (implicit rejection), selected in constant time.
func Decapsulate(ct *Ciphertext, sk *PrivateKey) *SharedKey {
	k := new(SharedKey)
	kemDec(k[:], ct[:], sk[:])
	return k
}

// Public returns the public key held in the private key.
func (sk *PrivateKey) Public() *PublicKey {
	pk := new(PublicKey)
	copy(pk[:], sk[secretKeyPubOffset:secretKeyPubOffset+publicKeyBytes])
	return pk
}

// Check reports whether the hash of the public key held in sk matches
// the hash stored beside it, as a cheap consistency check on a private
// key read from storage. It does not validate the secret polynomials.
func (sk *PrivateKey) Check() bool {
	var h [hashBytes]byte
	hashPrefix(h[:], 4, sk[secretKeyPubOffset:secretKeyPubOffset+publicKeyBytes])
	var d byte
	for i := range h {
		d |= h[i] ^ sk[secretKeyHashOff+i]
	}
	return d == 0
}
