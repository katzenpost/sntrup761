// SPDX-FileCopyrightText: Daniel J. Bernstein, Chitchanok Chuengsatiansup, Tanja Lange, Christine van Vredendaal (public domain reference)
// SPDX-FileCopyrightText: © 2026 The Katzenpost Authors (Go port)
// SPDX-License-Identifier: AGPL-3.0-only

package sntrup761

// This file is a Go port of the sntrup761 "compact" reference
// implementation from supercop-20240808 (crypto_kem/sntrup761/compact),
// as shipped, public domain, in OpenSSH's sntrup761.c. The structure and
// names follow that file so the two can be read side by side. Secret
// dependent branches and memory accesses are avoided in the same places
// the C avoids them; only the public key-generation retry loop branches.

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"io"
)

const (
	p   = 761
	q   = 4591
	w   = 286
	q12 = (q - 1) / 2

	hashBytes          = 32
	smallBytes         = (p + 3) / 4 // 191
	rqBytes            = 1158
	roundedBytes       = 1007
	secretKeysBytes    = 2 * smallBytes
	confirmBytes       = 32
	publicKeyBytes     = rqBytes
	ciphertextBytes    = roundedBytes + confirmBytes
	secretKeyBytes     = secretKeysBytes + publicKeyBytes + smallBytes + hashBytes
	sharedSecretBytes  = 32
	rhoBytes           = smallBytes
	secretKeyPubOffset = secretKeysBytes
	secretKeyRhoOffset = secretKeyPubOffset + publicKeyBytes
	secretKeyHashOff   = secretKeyRhoOffset + rhoBytes
)

type small = int8
type fq = int16

// int16NegativeMask returns -1 if x < 0 and 0 otherwise.
func int16NegativeMask(x int16) int16 { return x >> 15 }

// int16NonzeroMask returns -1 if x != 0 and 0 otherwise.
func int16NonzeroMask(x int16) int16 {
	return int16((int32(x) | -int32(x)) >> 31)
}

// int32Minmax sets *a to min(*a, *b) and *b to max(*a, *b) in constant time.
func int32Minmax(a, b *int32) {
	x, y := int64(*a), int64(*b)
	c := (y - x) >> 63 // -1 if y < x
	d := (x ^ y) & c
	*a = int32(x ^ d)
	*b = int32(y ^ d)
}

// sortInt32 is djbsort's portable4 constant-time sorting network.
func sortInt32(x []int32) {
	n := len(x)
	if n < 2 {
		return
	}
	top := 1
	for top < n-top {
		top += top
	}
	for pp := top; pp >= 1; pp >>= 1 {
		i := 0
		for i+2*pp <= n {
			for j := i; j < i+pp; j++ {
				int32Minmax(&x[j], &x[j+pp])
			}
			i += 2 * pp
		}
		for j := i; j < n-pp; j++ {
			int32Minmax(&x[j], &x[j+pp])
		}

		i = 0
		j := 0
	outer:
		for qq := top; qq > pp; qq >>= 1 {
			if j != i {
				for {
					if j == n-qq {
						continue outer
					}
					a := x[j+pp]
					for r := qq; r > pp; r >>= 1 {
						int32Minmax(&a, &x[j+r])
					}
					x[j+pp] = a
					j++
					if j == i+pp {
						i += 2 * pp
						break
					}
				}
			}
			for i+pp <= n-qq {
				for j = i; j < i+pp; j++ {
					a := x[j+pp]
					for r := qq; r > pp; r >>= 1 {
						int32Minmax(&a, &x[j+r])
					}
					x[j+pp] = a
				}
				i += 2 * pp
			}
			j = i
			for j < n-qq {
				a := x[j+pp]
				for r := qq; r > pp; r >>= 1 {
					int32Minmax(&a, &x[j+r])
				}
				x[j+pp] = a
				j++
			}
		}
	}
}

func sortUint32(x []uint32) {
	y := make([]int32, len(x))
	for j := range x {
		y[j] = int32(x[j] ^ 0x80000000)
	}
	sortInt32(y)
	for j := range x {
		x[j] = uint32(y[j]) ^ 0x80000000
		y[j] = 0
	}
}

func f3Freeze(x int32) small {
	return small(x - 3*((10923*x+16384)>>15))
}

func fqFreeze(x int32) fq {
	const q16 = (0x10000 + q/2) / q
	const q20 = (0x100000 + q/2) / q
	const q28 = (0x10000000 + q/2) / q
	x -= q * ((q16 * x) >> 16)
	x -= q * ((q20 * x) >> 20)
	return fq(x - q*((q28*x+0x8000000)>>28))
}

// weightwMask returns 0 if r has exactly w nonzero coefficients, -1 otherwise.
func weightwMask(r []small) int16 {
	weight := int16(0)
	for i := 0; i < p; i++ {
		weight += int16(r[i] & 1)
	}
	return int16NonzeroMask(weight - w)
}

func uint32DivmodUint14(x uint32, m uint16) (uint32, uint16) {
	v := uint32(0x80000000) / uint32(m)
	qpart := uint32((uint64(x) * uint64(v)) >> 31)
	x -= qpart * uint32(m)
	quot := qpart
	qpart = uint32((uint64(x) * uint64(v)) >> 31)
	x -= qpart * uint32(m)
	quot += qpart
	x -= uint32(m)
	quot++
	mask := uint32(int32(x) >> 31)
	x += mask & uint32(m)
	quot += mask
	return quot, uint16(x)
}

func uint32ModUint14(x uint32, m uint16) uint16 {
	_, r := uint32DivmodUint14(x, m)
	return r
}

// encode writes the mixed-radix encoding of R (each R[i] < M[i]) to out
// and returns the remainder of out.
func encode(out []byte, R, M []uint16) []byte {
	n := len(R)
	if n == 1 {
		r, m := R[0], M[0]
		for m > 1 {
			out[0] = byte(r)
			out = out[1:]
			r >>= 8
			m = (m + 255) >> 8
		}
		return out
	}
	if n > 1 {
		R2 := make([]uint16, (n+1)/2)
		M2 := make([]uint16, (n+1)/2)
		i := 0
		for ; i < n-1; i += 2 {
			m0 := uint32(M[i])
			r := uint32(R[i]) + uint32(R[i+1])*m0
			m := uint32(M[i+1]) * m0
			for m >= 16384 {
				out[0] = byte(r)
				out = out[1:]
				r >>= 8
				m = (m + 255) >> 8
			}
			R2[i/2] = uint16(r)
			M2[i/2] = uint16(m)
		}
		if i < n {
			R2[i/2] = R[i]
			M2[i/2] = M[i]
		}
		return encode(out, R2, M2)
	}
	return out
}

// decode inverts encode, writing len(M) values to out.
func decode(out []uint16, S []byte, M []uint16) {
	n := len(M)
	if n == 1 {
		switch {
		case M[0] == 1:
			out[0] = 0
		case M[0] <= 256:
			out[0] = uint32ModUint14(uint32(S[0]), M[0])
		default:
			out[0] = uint32ModUint14(uint32(S[0])+uint32(S[1])<<8, M[0])
		}
	}
	if n > 1 {
		R2 := make([]uint16, (n+1)/2)
		M2 := make([]uint16, (n+1)/2)
		bottomr := make([]uint16, n/2)
		bottomt := make([]uint32, n/2)
		i := 0
		for ; i < n-1; i += 2 {
			m := uint32(M[i]) * uint32(M[i+1])
			switch {
			case m > 256*16383:
				bottomt[i/2] = 256 * 256
				bottomr[i/2] = uint16(S[0]) + 256*uint16(S[1])
				S = S[2:]
				M2[i/2] = uint16((((m + 255) >> 8) + 255) >> 8)
			case m >= 16384:
				bottomt[i/2] = 256
				bottomr[i/2] = uint16(S[0])
				S = S[1:]
				M2[i/2] = uint16((m + 255) >> 8)
			default:
				bottomt[i/2] = 1
				bottomr[i/2] = 0
				M2[i/2] = uint16(m)
			}
		}
		if i < n {
			M2[i/2] = M[i]
		}
		decode(R2, S, M2)
		o := 0
		for i = 0; i < n-1; i += 2 {
			r := uint32(bottomr[i/2])
			r += bottomt[i/2] * uint32(R2[i/2])
			r1, r0 := uint32DivmodUint14(r, M[i])
			r1 = uint32(uint32ModUint14(r1, M[i+1]))
			out[o] = r0
			out[o+1] = uint16(r1)
			o += 2
		}
		if i < n {
			out[o] = R2[i/2]
		}
	}
}

func r3FromRq(out []small, r []fq) {
	for i := 0; i < p; i++ {
		out[i] = f3Freeze(int32(r[i]))
	}
}

func r3Mult(h, f, g []small) {
	var fg [p + p - 1]int32
	for i := 0; i < p; i++ {
		for j := 0; j < p; j++ {
			fg[i+j] += int32(f[i]) * int32(g[j])
		}
	}
	for i := p; i < p+p-1; i++ {
		fg[i-p] += fg[i]
	}
	for i := p; i < p+p-1; i++ {
		fg[i-p+1] += fg[i]
	}
	for i := 0; i < p; i++ {
		h[i] = f3Freeze(fg[i])
	}
}

// r3Recip sets out to 1/in in R/3 and returns 0 if in is invertible,
// -1 otherwise.
func r3Recip(out, in []small) int16 {
	var f, g, v, r [p + 1]small
	delta := int16(1)
	r[0] = 1
	f[0] = 1
	f[p-1] = -1
	f[p] = -1
	for i := 0; i < p; i++ {
		g[p-1-i] = in[i]
	}
	g[p] = 0
	for loop := 0; loop < 2*p-1; loop++ {
		for i := p; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0
		sign := -int32(g[0]) * int32(f[0])
		swap := int16NegativeMask(-delta) & int16NonzeroMask(int16(g[0]))
		delta ^= swap & (delta ^ -delta)
		delta++
		s8 := small(swap)
		for i := 0; i < p+1; i++ {
			t := s8 & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = s8 & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}
		for i := 0; i < p+1; i++ {
			g[i] = f3Freeze(int32(g[i]) + sign*int32(f[i]))
		}
		for i := 0; i < p+1; i++ {
			r[i] = f3Freeze(int32(r[i]) + sign*int32(v[i]))
		}
		for i := 0; i < p; i++ {
			g[i] = g[i+1]
		}
		g[p] = 0
	}
	sign := f[0]
	for i := 0; i < p; i++ {
		out[i] = sign * v[p-1-i]
	}
	return int16NonzeroMask(delta)
}

func rqMultSmall(h, f []fq, g []small) {
	var fg [p + p - 1]int32
	for i := 0; i < p; i++ {
		for j := 0; j < p; j++ {
			fg[i+j] += int32(f[i]) * int32(g[j])
		}
	}
	for i := p; i < p+p-1; i++ {
		fg[i-p] += fg[i]
	}
	for i := p; i < p+p-1; i++ {
		fg[i-p+1] += fg[i]
	}
	for i := 0; i < p; i++ {
		h[i] = fqFreeze(fg[i])
	}
}

func rqMult3(h, f []fq) {
	for i := 0; i < p; i++ {
		h[i] = fqFreeze(3 * int32(f[i]))
	}
}

func fqRecip(a1 fq) fq {
	ai := a1
	for i := 1; i < q-2; i++ {
		ai = fqFreeze(int32(a1) * int32(ai))
	}
	return ai
}

// rqRecip3 sets out to 1/(3*in) in R/q.
func rqRecip3(out []fq, in []small) int16 {
	var f, g, v, r [p + 1]fq
	delta := int16(1)
	r[0] = fqRecip(3)
	f[0] = 1
	f[p-1] = -1
	f[p] = -1
	for i := 0; i < p; i++ {
		g[p-1-i] = fq(in[i])
	}
	g[p] = 0
	for loop := 0; loop < 2*p-1; loop++ {
		for i := p; i > 0; i-- {
			v[i] = v[i-1]
		}
		v[0] = 0
		swap := int16NegativeMask(-delta) & int16NonzeroMask(g[0])
		delta ^= swap & (delta ^ -delta)
		delta++
		for i := 0; i < p+1; i++ {
			t := swap & (f[i] ^ g[i])
			f[i] ^= t
			g[i] ^= t
			t = swap & (v[i] ^ r[i])
			v[i] ^= t
			r[i] ^= t
		}
		f0 := int32(f[0])
		g0 := int32(g[0])
		for i := 0; i < p+1; i++ {
			g[i] = fqFreeze(f0*int32(g[i]) - g0*int32(f[i]))
		}
		for i := 0; i < p+1; i++ {
			r[i] = fqFreeze(f0*int32(r[i]) - g0*int32(v[i]))
		}
		for i := 0; i < p; i++ {
			g[i] = g[i+1]
		}
		g[p] = 0
	}
	scale := fqRecip(f[0])
	for i := 0; i < p; i++ {
		out[i] = fqFreeze(int32(scale) * int32(v[p-1-i]))
	}
	return int16NonzeroMask(delta)
}

func round(out, a []fq) {
	for i := 0; i < p; i++ {
		out[i] = a[i] - fq(f3Freeze(int32(a[i])))
	}
}

func shortFromList(out []small, in []uint32) {
	var L [p]uint32
	for i := 0; i < w; i++ {
		L[i] = in[i] & ^uint32(1)
	}
	for i := w; i < p; i++ {
		L[i] = (in[i] & ^uint32(3)) | 1
	}
	sortUint32(L[:])
	for i := 0; i < p; i++ {
		out[i] = small(L[i]&3) - 1
	}
	clear(L[:])
}

// hashPrefix returns the first 32 bytes of SHA-512(b || in).
func hashPrefix(out []byte, b byte, in ...[]byte) {
	h := sha512.New()
	h.Write([]byte{b})
	for _, x := range in {
		h.Write(x)
	}
	var sum [sha512.Size]byte
	h.Sum(sum[:0])
	copy(out, sum[:hashBytes])
	clear(sum[:])
}

// randomList reads p little-endian 32-bit words from rng, one 4-byte read
// per word, as urandom32 in the NIST round-3 reference does. For a plain
// byte stream this is the same as one 3044-byte read (OpenSSH's
// randombytes(L, sizeof L)); it matters only for a generator whose output
// depends on how it is called, such as the NIST KAT CTR_DRBG.
func randomList(rng io.Reader, L []uint32) error {
	var buf [4]byte
	defer clear(buf[:])
	for i := 0; i < p; i++ {
		if _, err := io.ReadFull(rng, buf[:]); err != nil {
			return err
		}
		L[i] = binary.LittleEndian.Uint32(buf[:])
	}
	return nil
}

func shortRandom(rng io.Reader, out []small) error {
	var L [p]uint32
	defer clear(L[:])
	if err := randomList(rng, L[:]); err != nil {
		return err
	}
	shortFromList(out, L[:])
	return nil
}

func smallRandom(rng io.Reader, out []small) error {
	var L [p]uint32
	defer clear(L[:])
	if err := randomList(rng, L[:]); err != nil {
		return err
	}
	for i := 0; i < p; i++ {
		out[i] = small((((L[i] & 0x3fffffff) * 3) >> 30)) - 1
	}
	return nil
}

func keyGen(rng io.Reader, h []fq, f, ginv []small) error {
	var g [p]small
	var finv [p]fq
	defer clear(g[:])
	defer clear(finv[:])
	for {
		if err := smallRandom(rng, g[:]); err != nil {
			return err
		}
		// The result is declassified in the reference: whether a random
		// g is invertible reveals nothing about the key that is kept.
		if r3Recip(ginv, g[:]) == 0 {
			break
		}
	}
	if err := shortRandom(rng, f); err != nil {
		return err
	}
	rqRecip3(finv[:], f)
	rqMultSmall(h, finv[:], g[:])
	return nil
}

func encrypt(c []fq, r []small, h []fq) {
	var hr [p]fq
	rqMultSmall(hr[:], h, r)
	round(c, hr[:])
}

func decrypt(r []small, c []fq, f, ginv []small) {
	var cf, cf3 [p]fq
	var e, ev [p]small
	rqMultSmall(cf[:], c, f)
	rqMult3(cf3[:], cf[:])
	r3FromRq(e[:], cf3[:])
	r3Mult(ev[:], e[:], ginv)
	mask := small(weightwMask(ev[:]))
	for i := 0; i < w; i++ {
		r[i] = ((ev[i] ^ 1) & ^mask) ^ 1
	}
	for i := w; i < p; i++ {
		r[i] = ev[i] & ^mask
	}
	clear(cf[:])
	clear(cf3[:])
	clear(e[:])
	clear(ev[:])
}

func smallEncode(s []byte, f []small) {
	k := 0
	for i := 0; i < p/4; i++ {
		var x byte
		for j := 0; j < 4; j++ {
			x += byte(f[k]+1) << (2 * j)
			k++
		}
		s[i] = x
	}
	s[p/4] = byte(f[k] + 1)
}

func smallDecode(f []small, s []byte) {
	k := 0
	for i := 0; i < p/4; i++ {
		x := s[i]
		for j := 0; j < 4; j++ {
			f[k] = small((x>>(2*j))&3) - 1
			k++
		}
	}
	f[k] = small(s[p/4]&3) - 1
}

func rqEncode(s []byte, r []fq) {
	var R, M [p]uint16
	for i := 0; i < p; i++ {
		R[i] = uint16(r[i] + q12)
		M[i] = q
	}
	encode(s, R[:], M[:])
}

func rqDecode(r []fq, s []byte) {
	var R, M [p]uint16
	for i := 0; i < p; i++ {
		M[i] = q
	}
	decode(R[:], s, M[:])
	for i := 0; i < p; i++ {
		r[i] = fq(R[i]) - q12
	}
}

func roundedEncode(s []byte, r []fq) {
	var R, M [p]uint16
	for i := 0; i < p; i++ {
		R[i] = uint16(((int32(r[i]) + q12) * 10923) >> 15)
		M[i] = (q + 2) / 3
	}
	encode(s, R[:], M[:])
}

func roundedDecode(r []fq, s []byte) {
	var R, M [p]uint16
	for i := 0; i < p; i++ {
		M[i] = (q + 2) / 3
	}
	decode(R[:], s, M[:])
	for i := 0; i < p; i++ {
		r[i] = fq(R[i])*3 - q12
	}
}

func zKeyGen(rng io.Reader, pk, sk []byte) error {
	var h [p]fq
	var f, v [p]small
	defer clear(f[:])
	defer clear(v[:])
	if err := keyGen(rng, h[:], f[:], v[:]); err != nil {
		return err
	}
	rqEncode(pk, h[:])
	smallEncode(sk, f[:])
	smallEncode(sk[smallBytes:], v[:])
	return nil
}

func zEncrypt(C []byte, r []small, pk []byte) {
	var h, c [p]fq
	rqDecode(h[:], pk)
	encrypt(c[:], r, h[:])
	roundedEncode(C, c[:])
}

func zDecrypt(r []small, C []byte, sk []byte) {
	var f, v [p]small
	var c [p]fq
	smallDecode(f[:], sk)
	smallDecode(v[:], sk[smallBytes:])
	roundedDecode(c[:], C)
	decrypt(r, c[:], f[:], v[:])
	clear(f[:])
	clear(v[:])
}

func hashConfirm(h, r, cache []byte) {
	var x [hashBytes * 2]byte
	hashPrefix(x[:hashBytes], 3, r)
	copy(x[hashBytes:], cache)
	hashPrefix(h, 2, x[:])
	clear(x[:])
}

func hashSession(k []byte, b byte, y, z []byte) {
	var x [hashBytes]byte
	hashPrefix(x[:], 3, y)
	hashPrefix(k, b, x[:], z)
	clear(x[:])
}

// kemKeypair is crypto_kem_sntrup761_keypair. It reads 3044 bytes from
// rng per attempt at g (usually one or two), 3044 bytes for f, then 191
// bytes for rho, each as a single read.
func kemKeypair(rng io.Reader, pk, sk []byte) error {
	if err := zKeyGen(rng, pk, sk); err != nil {
		return err
	}
	copy(sk[secretKeyPubOffset:], pk[:publicKeyBytes])
	if _, err := io.ReadFull(rng, sk[secretKeyRhoOffset:secretKeyRhoOffset+rhoBytes]); err != nil {
		return err
	}
	hashPrefix(sk[secretKeyHashOff:], 4, pk[:publicKeyBytes])
	return nil
}

func hide(c, rEnc []byte, r []small, pk, cache []byte) {
	smallEncode(rEnc, r)
	zEncrypt(c, r, pk)
	hashConfirm(c[ciphertextBytes-confirmBytes:], rEnc, cache)
}

// kemEnc is crypto_kem_sntrup761_enc. It reads 3044 bytes from rng.
func kemEnc(rng io.Reader, c, k, pk []byte) error {
	var r [p]small
	var rEnc [smallBytes]byte
	var cache [hashBytes]byte
	defer clear(r[:])
	defer clear(rEnc[:])
	hashPrefix(cache[:], 4, pk[:publicKeyBytes])
	if err := shortRandom(rng, r[:]); err != nil {
		return err
	}
	hide(c, rEnc[:], r[:], pk, cache[:])
	hashSession(k, 1, rEnc[:], c[:ciphertextBytes])
	return nil
}

// kemDec is crypto_kem_sntrup761_dec. It never fails: on a ciphertext
// that does not re-encrypt to itself it returns a key derived from the
// secret rho (implicit rejection), selected in constant time.
func kemDec(k, c, sk []byte) {
	pk := sk[secretKeyPubOffset : secretKeyPubOffset+publicKeyBytes]
	rho := sk[secretKeyRhoOffset : secretKeyRhoOffset+rhoBytes]
	cache := sk[secretKeyHashOff : secretKeyHashOff+hashBytes]
	var r [p]small
	var rEnc [smallBytes]byte
	var cnew [ciphertextBytes]byte
	defer clear(r[:])
	defer clear(rEnc[:])
	defer clear(cnew[:])
	zDecrypt(r[:], c, sk)
	hide(cnew[:], rEnc[:], r[:], pk, cache)
	// mask is 0 if c == cnew and 0xff otherwise.
	mask := byte(subtle.ConstantTimeCompare(c[:ciphertextBytes], cnew[:]) - 1)
	for i := 0; i < smallBytes; i++ {
		rEnc[i] ^= mask & (rEnc[i] ^ rho[i])
	}
	// b is 1 on success and 0 on rejection, as 1 + mask in the reference.
	b := 1 + mask
	hashSession(k, b, rEnc[:], c[:ciphertextBytes])
}
