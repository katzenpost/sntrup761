# sntrup761

Pure Go implementation of the Streamlined NTRU Prime KEM **sntrup761**, the
parameter set used by OpenSSH (`sntrup761x25519-sha512`) and specified in
[draft-josefsson-ntruprime-streamlined](https://datatracker.ietf.org/doc/draft-josefsson-ntruprime-streamlined/).

```go
pk, sk, err := sntrup761.GenerateKey(rand.Reader)
ct, k, err := sntrup761.Encapsulate(rand.Reader, pk)
k2 := sntrup761.Decapsulate(ct, sk) // never fails: implicit rejection
```

| | bytes |
|---|---|
| public key | 1158 |
| private key | 1763 |
| ciphertext | 1039 |
| shared key | 32 |

## Source

A line-by-line port of the public domain "compact" reference implementation
by Daniel J. Bernstein, Chitchanok Chuengsatiansup, Tanja Lange and Christine
van Vredendaal, from supercop-20240808 (`crypto_kem/sntrup761/compact`) as
carried in OpenSSH's `sntrup761.c`. No cgo.

Secret-dependent work is branch-free as in the reference: the sorting network
(djbsort), the reciprocal computations, the weight check, the ciphertext
comparison (`crypto/subtle`) and the implicit-rejection selection. The only
branch on a random value is the key-generation retry when g is not invertible
mod 3, which the reference declassifies too. Encoding and decoding run on
public data only.

## Tests

- `TestOfficialKAT` regenerates all 100 entries of the official NIST round-3
  known-answer file (`testdata/kat_kem.rsp.gz`, from
  <https://ntruprime.cr.yp.to/nist/ntruprime-20201007/KAT/kem/sntrup761/kat_kem.rsp.html>,
  SHA-256 `e720b256…6172`) with the NIST CTR_DRBG and compares byte for byte.
  The first two entries are the test vectors in the IETF draft.
- `TestOpenSSHVectors` checks key pairs, ciphertexts, shared keys and implicit
  rejection keys against vectors emitted by OpenSSH's own `sntrup761.c`
  (`testdata/openssh/`).

Randomness is read as the NIST reference reads it, in 4-byte words; for any
plain byte stream that equals OpenSSH's single 3044-byte read.

This is not round-1 sntrup4591761
([katzenpost/sntrup4591761](https://github.com/katzenpost/sntrup4591761)):
sizes, hashing and wire format differ, and round 1 has no implicit rejection.

## License

The reference code is public domain; this port is AGPL-3.0-only (see LICENSE).
