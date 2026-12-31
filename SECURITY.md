# Security Policy

## Reporting Security Vulnerabilities

If you discover a security vulnerability in go-qrllib, please report it
responsibly:

1. **Do NOT open a public issue**
2. Email security concerns to [security@theqrl.org](mailto:security@theqrl.org)
3. Or report via
   [https://www.theqrl.org/security-report/](https://www.theqrl.org/security-report/)
4. Include detailed steps to reproduce
5. Allow reasonable time for a fix before public disclosure

---

## Threat Model

### Assumptions

This library assumes:

1. **Trusted execution environment** - The code runs on a system not compromised
   by malware
2. **Secure random source** - `crypto/rand` provides cryptographically secure
   randomness
3. **No physical access attacks** - Attacker cannot probe hardware or extract
   memory
4. **Correct usage** - Caller follows documented usage patterns (especially for
   XMSS)

### What This Library Protects Against

| Threat | Protection |
| --- | --- |
| Quantum computer attacks on signatures | Post-quantum algorithms (ML-DSA, SPHINCS+, XMSS) |
| Signature forgery | Cryptographic hardness assumptions |
| Timing side-channels in verification | All verification uses constant-time comparison (`subtle.ConstantTimeCompare`) |
| Key material in memory after use | `Zeroize()` methods |
| Non-canonical signature acceptance | Strict signature validation |

### What This Library Does NOT Protect Against

| Threat | Mitigation |
| --- | --- |
| Compromised system/malware | Use hardware security modules |
| Side-channel attacks via Go runtime | GC, compiler optimisations, and goroutine scheduling may introduce timing variation outside this library's control |
| XMSS index reuse | Caller must manage state correctly |
| Weak random number generation | Ensure `crypto/rand` works correctly |
| Memory not being zeroed by GC | Go limitation; use with HSM for high security |
| Brute-force verification attempts | Implement rate limiting at application layer |

---

## Security Properties by Algorithm

### ML-DSA-87 (FIPS 204)

| Property | Status |
| --- | --- |
| Post-quantum secure | Yes (Module-LWE assumption) |
| EUF-CMA secure | Yes |
| Deterministic signing | **Hedged by default** as per FIPS 204: each call mixes fresh `crypto/rand` randomness into the per-signature `RND_BYTES`, so two calls with the same `(key, ctx, message)` produce distinct signatures (both verify under the same public key). FIPS 204 deterministic mode (`rnd = 32 zero bytes`) is available as an explicit opt-in via `MLDSA87.SignDeterministic(ctx, msg)` for protocols where determinism is itself a requirement (RANDAO-style verifiable beacon contributions, test-vector reproduction). Equivalent at the wire level to `crypto.Signer.Sign(zeroReader, ...)` — both paths route into the same internal entry point. |
| `crypto.Signer.Sign` rand handling | The caller-supplied `io.Reader` is honoured: non-nil → its bytes drive `RND_BYTES`; nil → `crypto/rand` is used. |
| Stateless | Yes |
| Side-channel resistant | Branchless arithmetic in signing path; see [details below](#constant-time-operations) |
| Signature malleability | No (canonical encoding enforced) |
| Public-key validation | `Verify`/`Open` take a `*PublicKey`, obtainable only from `ParsePublicKey` or `MLDSA87.PublicKey`; both reject a weak key, one under which the verifier would accept a signature anyone can compute. A t1 coefficient is large when it lies in `[96, 415]` or `[608, 927]` (two `HighBits` bands from zero under both the direct and the `2^-1` parity mechanism); a key is weak unless at least 76 (= ω + 1) of its 2048 coefficients are large. Honest keys have about 1280, so rejection of a generated key is a sub-2⁻⁸⁰⁰ event. The FIPS 204 primitive is unchanged: Algorithm 8 has no key check, and Wycheproof requires the all-zero key (tcId 66, 174) and the all-1023 key (tcId 240) to verify. rust-qrllib, qrypto.js and wallet.js apply the same rule against `crypto/ml_dsa_87/testdata/weak_public_key_vectors.json`. The zero value `PublicKey{}` is rejected. |

**Security Level**: NIST Level 5 (equivalent to AES-256)

### SPHINCS+-256s (SPHINCS+ submission, pre-FIPS)

| Property | Status |
| --- | --- |
| Post-quantum secure | Yes (hash function security) |
| EUF-CMA secure | Yes |
| Deterministic signing | Optional (randomized by default) |
| Stateless | Yes |
| Side-channel resistant | Hash-based, inherently resistant |
| Signature malleability | No (hash-based, canonical) |

**Security Level**: NIST Level 5

### XMSS (legacy, v1 → v2 migration)

| Property | Status |
| --- | --- |
| Post-quantum secure | Yes (hash function security) |
| EUF-CMA secure | Yes, IF index never reused |
| Deterministic signing | Yes |
| Stateless | **NO - STATEFUL** |
| Side-channel resistant | Hash-based, inherently resistant |
| Signature malleability | No (hash-based, canonical) |

**Security Level**: Configurable based on parameters

**CRITICAL**: XMSS security is COMPLETELY BROKEN if the same index is used
twice.

#### Scope: XMSS in this library is a v1 → v2 migration vehicle

The XMSS implementation in `go-qrllib` exists for one purpose: to
keep QRL v1 mainnet addresses parseable, verifiable, and (for their
owners) signable during the ongoing migration to **ML-DSA-87
(FIPS 204)**. New signature issuance on QRL uses ML-DSA-87. XMSS in
this library is not intended as a standards-tracking implementation
and is not recommended for new wallets.

#### Parameter-set provenance

The library exposes three hash-function options:

| HashFunction | Status |
| --- | --- |
| `SHA2_256` | XMSS-SHA2_*_256 family — RFC 8391 (Aug 2018) signature format. See "Standards alignment" below for the relationship to SP 800-208. |
| `SHAKE_128` | SHAKE128 with a 32-byte output: the hash of the RFC 8391 (Aug 2018) XMSS-SHAKE_*_256 family, where "256" is the output length in bits. **Retained for legacy compatibility from QRL's pre-standardisation XMSS implementation.** Not part of NIST SP 800-208. With a 32-byte output it offers approximately 64-bit quantum security under a Grover-style attack — theoretically reduced relative to SHAKE_256 / SHA2_256 (~128-bit quantum). **Not recommended for new wallets.** Existing v1 mainnet addresses minted under SHAKE_128 must continue to be parseable, verifiable and signable, which is the only reason this option survives. |
| `SHAKE_256` | SHAKE256 with a 32-byte output. RFC 8391 has no parameter set for this combination (it uses SHAKE256 only for its 64-byte sets). SP 800-208 later added a 32-byte SHAKE256 family; see "Standards alignment" below for why this library does not follow SP 800-208 key generation. |

Signatures produced by go-qrllib for the **XMSS-SHA2_10_256** and
**XMSS-SHAKE_10_256** parameter sets match the RFC 8391 (August 2018)
signature format and verify under the reference implementation, and
the reverse (see `.github/cross-verify/README.md`). The
`crypto/xmss/rfc8391` sub-package that the check runs through maps the
RFC's OIDs 1–3 to `SHA2_256` and 7–9 to `SHAKE_128`, and requires a
signature to have the length the OID's tree height fixes. It is a CI
bridge: QRL addresses are verified through `crypto/xmss` and the QRL
descriptor, not through it.
The keypair-derivation surface diverges from the reference in two
distinct ways:

1. **Layout conventions**: the 48-byte QRL seed is SHAKE-256-expanded
   into the 96 bytes (SK_SEED || SK_PRF || PUB_SEED) the reference
   takes directly, and the QRL public key is prefixed with a 3-byte
   QRL descriptor rather than a 4-byte RFC 8391 OID. The
   [`crypto/xmss/rfc8391`](../crypto/xmss/rfc8391/) sub-package
   exposes a 96-byte direct-seed entry point and OID-form public-key
   marshalling that bridge both conventions, and is what the
   bidirectional cross-verify CI uses on the go-qrllib side.

2. **`expand_seed` construction**: the WOTS+ secret-key derivation
   follows the original RFC 8391 (Aug 2018), not the NIST SP 800-208
   (Oct 2020) refinement. This is because QRL's XMSS implementation
   predates both standards and the v1 mainnet keypair derivation
   depends on the original construction; adopting the SP 800-208
   refinement would alter the keypair derived from any given v1 seed
   and is therefore not appropriate for a deployed scheme. This is
   an algorithmic difference and is *not* something the `rfc8391`
   sub-package can bridge and the sub-package addresses layout
   conventions only. The cross-verify CI accommodates the difference
   by pinning `xmss-reference` to commit `7793c40` (the last revision
   on the original construction) so the bidirectional check aligns
   with the construction this library targets. See "Standards
   alignment" below for the deeper discussion.

#### Standards alignment

The implementation predates RFC 8391 (August 2018) and follows the
original RFC 8391 `expand_seed` construction. It does not track later
refinements such as NIST SP 800-208 (October 2020), which adjusted
`expand_seed` to take additional inputs. Applying that refinement
would alter the keypair derived from any given v1 seed and is
therefore not appropriate here. The cross-implementation verification
CI in `.github/cross-verify/` pins `xmss-reference` to commit
`7793c40` (the last revision on the original spec) so the
bidirectional cross-verify aligns with the construction this library
targets.

---

### ML-KEM-1024 (FIPS 203)

ML-KEM-1024 is the NIST Module-Lattice-Based Key-Encapsulation Mechanism (FIPS
203). It is provided as a key-establishment **primitive** in `crypto/mlkem1024`;
it is **not** a signature scheme and is **not** currently part of the QRL wallet
or address layer.

- **Provenance**: a restructured port of Go's FIPS-validated `crypto/mlkem`
  (standard library), with performance-oriented internal changes (lazy NTT
  reduction, fused base multiply, hand-unrolled bit-packing) verified
  bit-for-bit against the standard library and against the NIST ACVP vectors
  (KeyGen, Encapsulation, Decapsulation, and encapsulation/decapsulation
  key-check cases).
- **IND-CCA2 / implicit rejection**: decapsulation uses the Fujisaki–Okamoto
  transform with a constant-time re-encryption comparison (`crypto/subtle`); on
  a ciphertext mismatch it returns a pseudorandom shared secret derived from the
  secret rejection value `z` (`SHAKE256(z‖ct)`) — never an error and never the
  real key — with no secret-dependent branching.
- **Input validation**: encapsulation keys, decapsulation-key seeds, and
  ciphertexts are length-checked at the API boundary and return typed errors
  (never panic). Decoded encapsulation-key coefficients are rejected if any is ≥
  q, preventing acceptance of malformed keys.
- **Zeroization**: `DecapsulationKey.Zeroize()` wipes the secret seeds (`d`,
  `z`) and the secret vector `s`; the encapsulation/decapsulation paths
  additionally wipe the transient decrypted message and FO hash buffers on a
  best-effort basis (see [Key Zeroization](#key-zeroization)).
- **Randomness**: key generation and encapsulation draw from `crypto/rand`; a
  failure of the system entropy source surfaces as an error rather than silently
  producing low-entropy keys.

---

### Falcon-1024 (round-3 submission, pre-FIPS 206)

| Property | Status |
| --- | --- |
| Post-quantum secure | Yes (NTRU lattice assumptions) |
| EUF-CMA secure | Yes, per the Falcon specification |
| Deterministic signing | No. Each signature draws a 40-byte nonce and then a 48-byte sampler seed from the caller's `io.Reader` (nil selects `crypto/rand`). The sampler seed is as sensitive as the private key for the signature it produces; a reader that repeats bytes belongs in tests only. The nonce must not repeat while the seed changes: two signatures of one message under one nonce differ by a short vector of the private lattice. A caller that wants deterministic signatures derives both values from a pseudorandom function of the key and the message. |
| Stateless | Yes |
| Side-channel resistant | Verification is integer-only. Key generation and signing use native `float64` and, like the reference, are not constant-time; see [details below](#constant-time-operations). |
| Signature malleability | No: the compressed encoding rejects a `-0` coefficient, magnitudes above 2047, non-zero padding bits and trailing bytes, and both framings require the signature to consume exactly the bytes it claims, so a signature has exactly one accepted encoding. PQClean's falcon-1024 verifier and liboqs also accept the polynomial zero-padded to the 1,280-byte falcon-padded-1024 length, in both framings; this package rejects that form. The accepted set is frozen by `crypto/internal/falcon1024/testdata/signature_encoding_vectors.json`, which every QRL client must reproduce, and the cross-verification job pins both behaviours (go-qrllib rejects the padded forms, PQClean accepts them). Tests: `TestSignatureEncodingVectors`, `TestZeroPaddedSignaturesAreRejected`. |
| Public-key validation | `NewPublicKey` (and `ValidatePublicKey`, for callers holding raw bytes) rejects weak keys, those under which the verifier would accept a signature anyone can compute. A key `h = a/c` with a small polynomial `a` and a small integer `c` publishes a short basis of its lattice (the rotations of `(-a, c)`), and rounding a message hash against it gives a signature inside the norm bound whenever `184 <= ‖a‖² + c² <= 823,237`; every constant and monomial key is of that form (98.6% of the constants `k` in `[1, q)` forge end to end, the rest have an even shorter lattice vector). The rule: with `h` centred, the key is weak if for some integer `c` in `[1, 1024]` the squared norm of the centred coefficients of `c·h`, plus `c²`, is at most `2^30`. Honest keys have `‖c·h‖² ≈ 1.29·10^10` for every `c`; the chance that a generated key is rejected is below `2^-1562`. The same rule runs on the public half of an imported private key and in key generation; the primitive verifier is unchanged. Like the ML-DSA-87 rule it is sufficient, not complete: a key built as `a/b` for a sparse non-integer `b` is not caught. The rule is integer-only and must be applied identically by every QRL client, against `crypto/internal/falcon1024/testdata/weak_public_key_vectors.json`. Error: wraps `ErrWeakPublicKey`. Tests: `validate_test.go`. |
| Private-key import | `NewPrivateKey` recomputes G as the reference `crypto_sign` does and then applies three checks the reference does not: the public half must pass the weak-key rule; (f, g, F, G) must solve the NTRU equation `f·G − g·F = q` (an encoding whose F is replaced, by `x·F`, `−F` or `f` say, derives the correct public key and passes every other check, but its basis cannot sign: the norm check never passes, or the sampler never produces a sample); and (f, g) must satisfy the key-generation bounds, squared norm below 16823 and orthogonalised Gram-Schmidt norm below 16822.4121. Every key the reference or this package generates passes. Signing is bounded twice, at 128 attempts and at 2^16 sampler draws per coordinate (a generated key needs about 1.7), and returns `ErrSigningFailed` when either bound is hit, so a basis built outside the import checks cannot make signing spin on any architecture. Tests: `TestNewPrivateKeyRequiresNTRUSolution`, `TestSamplerDrawBoundEndsSigning`, `TestSamplerDrawsPerCoordinate`; the shared weak-key vectors carry the substituted-F encodings as `invalid`. |
| Domain separation | None in the primitive: the signed input is the nonce followed by the message, as the round-3 submission defines it. A protocol that signs several kinds of data with one key must prefix its own domain separator, as the wallet layer does for ML-DSA-87 with a descriptor-derived context. FIPS 206 adds a context string and changes the hashing, so the prefix will need revisiting when the standard is final. |
| Standard status | Falcon as submitted to round 3 of the NIST competition (specification v1.2), bit for bit with the reference implementation (size constants from PQClean's api.h): the round-3 KAT is regenerated in the test suite (`TestFalconRound3KATDigest`) and CI compares keys and signatures byte for byte with PQClean on amd64, amd64 with fused multiply-add and arm64. FIPS 206 (FN-DSA) is still a draft and is announced to differ from the submission in details. |

**Security Level**: NIST Level 5

## Address Security

### Address Derivation

QRL v2.0 addresses are 64 bytes, derived as:

```text
Address = SHAKE256(Descriptor || PK)[:64]
```

The 64-byte (512-bit) address exceeds **NIST Category 5** post-quantum collision
resistance. NIST Category 5 targets 256-bit classical / 128-bit quantum
security; the previous 48-byte (384-bit) size met that target and the 64-byte
size provides additional headroom so the address never becomes the weakest link
in the security chain (the underlying signature schemes — ML-DSA-87 and
SPHINCS+-256s — both target NIST Level 5).

String form: `"Q" + hex(address)` = 129 characters.

### EIP-55-style Checksum

QRL v2 addresses support an EIP-55-style mixed-case checksum to detect
transcription errors. The scheme is identical across `@theqrl/wallet.js`,
`go-qrllib`, and `rust-qrllib`: the case-selection nibbles are drawn from
**SHAKE-256** of the UTF-8 bytes of the 128-character lowercase hex body
(no `"Q"` prefix), with `dkLen = AddressSize` (64 bytes = 128 nibbles). For
each hex character: if it is a letter (`a`-`f`) and the corresponding nibble
is `≥ 8`, it is uppercased; otherwise it stays lowercase. The `"Q"` prefix
is always uppercase on output and is not part of the checksum input.

| Helper | Behavior |
| --- | --- |
| `common.ToChecksumAddress(addr)` | Emits the canonical checksummed mixed-case form. |
| `(w *Wallet) GetChecksumAddressStr()` | Convenience wrapper on the wallet. |
| `common.IsValidAddress(s)` | **Permissive**: accepts all-lowercase, all-uppercase, or correctly-checksummed mixed case. Mixed case with a bad checksum is rejected. |
| `common.IsValidChecksumAddress(s)` | **Strict**: returns true only for the exact canonical form (uppercase `Q`, hex body case-for-case identical to `ToChecksumAddress` output). |

This is a typo-detection layer, not an authentication mechanism. An attacker
who controls the address-display path can always show a correctly-checksummed
address of their choosing. The lowercase form remains a valid encoding;
applications that want stronger guarantees against transcription errors should
require checksummed input via `IsValidChecksumAddress`.

A digit substitution is not detected (digits carry no checksum information); a
case flip on a hex letter is detected with probability ≈ 15/16 per affected
letter.

---

## Cryptographic Implementation Details

### Constant-Time Operations

**Constant-time (no data-dependent branches):**

- **Signature verification**: challenge comparison via
  `subtle.ConstantTimeCompare` (ML-DSA-87, SPHINCS+)
- **NTT/inverse NTT**: fixed loop bounds, no data-dependent branches
- **Polynomial norm checks**: branchless violation-flag accumulator: iterates
  all N coefficients regardless of outcome, sign extraction via arithmetic shift
  (`polyChkNorm` in ML-DSA-87)
- **Field decomposition**: `Power2Round`, `Decompose`, `MakeHint`, `UseHint` all
  use mask-based conditional selection with no branches on coefficient values
  (see `crypto/internal/lattice/rounding.go`)
- **Public key equality**: `PublicKey.Equal` uses
  `subtle.ConstantTimeCompare`

**Inherently variable-time (not secret-dependent):**

- **Rejection sampling loop** in signing: the number of iterations before a
  valid signature is found varies per attempt. FIPS 204 Appendix C acknowledges
  this is not a side-channel concern: the rejection probability depends on
  public parameters and random nonces, not on the secret key
- **SHAKE-256 / SHA-3 operations**: assumed constant-time for a given input
  length (provided by the Go standard library's `crypto/sha3`)

**Go runtime caveats:**

The above properties describe the library's own code. The Go runtime may
introduce timing variation through garbage collection pauses, goroutine
scheduling, and compiler optimisations (e.g., bounds-check elimination may alter
branch patterns). These are outside this library's control. For environments
where hardware-level constant-time guarantees are required, use a hardware
security module.

**Falcon-1024**: verification is integer-only (NTT mod q and a saturating
squared-norm sum). Key generation and signing use native `float64`; like the
reference implementation they are not constant-time. The Gaussian sampler
keeps the reference's control flow (its only data-dependent branches, the
`BerExp` byte loop and the rejection loop, are in the C code too) and the
compiled code was checked for additional branches on arm64 and amd64 v3, but
the timing of hardware floating-point operations is outside the library's
control. Do not run Falcon signing where a co-resident attacker can time it.

### Signature Canonicality

All signature schemes enforce canonical encoding, verified by comprehensive
negative tests:

**ML-DSA-87**:

- Hint indices stored in strictly increasing order
- z coefficients bounded by `GAMMA1 - BETA`
- Zero padding enforced in hint section
- Cumulative counts must be non-decreasing and ≤ OMEGA

**SPHINCS+ / XMSS**:

- Hash-based signatures are inherently canonical
- Fixed signature sizes enforced

**Falcon-1024**:

- Compressed `s2`: a `-0` coefficient, a magnitude above 2047, non-zero
  padding bits and bytes left after the last coefficient are rejected
  (`comp_decode` rules)
- Signed message: the two-byte length field must match the signature exactly;
  a detached signature must consume every byte after the nonce
- Public key: every 14-bit coefficient must be below q; private key: the
  five-bit `-16` and eight-bit `-128` encodings are rejected (`trim_i8_decode`
  rules)

#### Canonicality Test Coverage

Non-canonical encodings are rejected by the verification functions. This is
verified by:

| Test File | Coverage |
| --- | --- |
| [`crypto/ml_dsa_87/canonicality_test.go`](crypto/ml_dsa_87/canonicality_test.go) | Truncation, hint ordering, padding, cumulative counts |
| [`crypto/sphincsplus_256s/canonicality_test.go`](crypto/sphincsplus_256s/canonicality_test.go) | Truncation, FORS/WOTS/auth path corruption |
| [`crypto/xmss/canonicality_test.go`](crypto/xmss/canonicality_test.go) | Truncation, index/R/WOTS/auth path corruption, height validation |
| [`crypto/internal/falcon1024/codec_test.go`](crypto/internal/falcon1024/codec_test.go), [`hardening_test.go`](crypto/internal/falcon1024/hardening_test.go), [`crypto/falcon1024/fuzz_test.go`](crypto/falcon1024/fuzz_test.go) | Truncation, minus-zero, padding bits, trailing bytes, over-long unary runs, length-field edges, forbidden key encodings; the internal fuzz targets `FuzzDetachedSignatureCanonical` and `FuzzSignedMessageCanonical` decode and re-encode every input the codec accepts and require the bytes to match, and the public targets check that an accepted signature keeps the framing and verifies for no other message |

Run canonicality tests:

```bash
go test -v -run TestCanonicality ./crypto/...
```

### Key Zeroization

All crypto types implement `Zeroize()` to clear the secret-key and seed
fields of the instance. Internally these route through the package's
shared `zeroBytes` helper so the wipe behaviour is defined in one place:

```go
func (d *MLDSA87) Zeroize() {
    zeroBytes(d.sk[:])
    zeroBytes(d.seed[:])
}
```

`zeroBytes` overwrites the slice in place and uses `runtime.KeepAlive`
to prevent the compiler from eliding the writes as a dead store.

In addition to instance-level `Zeroize()`, both **signing AND key-generation**
paths
automatically zeroise their secret temporaries via deferred cleanup
when they return. This reduces the window for secret intermediates
persisting in freed memory:

- **ML-DSA-87 signing** (`cryptoSignSignatureInternal`): `key`, `rhoPrime`,
  `s1`, `s2`, `t0`, and the last attempt's mask `y` and response `z`
- **ML-DSA-87 key generation** (`cryptoSignKeypair`): `key`, `rhoPrime`, `s1`,
  `s1hat`, `s2`, `t0`
- **ML-DSA-87 hex-seed parsing** (`NewMLDSA87FromHexSeed`): the heap-allocated
  `unsizedSeed` byte slice (also when the input is malformed and only a
  prefix was decoded) and the temporary fixed-size seed array
- **ML-DSA-87 constructors** (`New`, `NewMLDSA87FromSeed`): the
  constructor-local `sk`/`seed` array copies are wiped once the returned
  instance owns them
- **ML-DSA-87 SHAKE pool**: pooled SHAKE256 states are `Reset()` before being
  returned to the pool, so sponge state that absorbed secret material never
  lingers between uses
- **ML-KEM-1024 K-PKE internals** (`pkeKeyGen`/`pkeEncrypt`/`pkeDecrypt`):
  seed/noise/message-derived polynomial intermediates (`gInput`, `G`, `e`, `y`,
  `e1`, `e2`, `mu`, `v`, `acc`) are wiped data-independently
- **SPHINCS+**: `ctx.SkSeed`
- **Falcon-1024 `PrivateKey.Zeroize`**: the encoded key, the FFT basis and the
  LDL tree; the public key is kept and signing afterwards returns
  `ErrSecretKeyZeroized`
- **Falcon-1024 signing** (`signCore`, `sign`, `signAttempt`): the sampler
  seed, its SHAKE state, the 56-byte copy the ChaCha20 sampler is seeded
  from, the sampler state and buffer, and the target, sample and lattice
  vectors
- **Falcon-1024 key generation and import** (`NewPrivateKeyFromSeed`,
  `NewPrivateKey`, `initPrivateKey`, `expandPrivateKey`, `solveNTRU`): f, g,
  F, G and their NTT and FFT forms, the Montgomery-form temporaries of the
  batched inversion that derives the public key, the scratch of the NTRU
  equation check, the Gram matrix, the LDL scratch and the NTRU solver
  workspace

#### Guarantee boundary (best-effort under Go's memory model)

Zeroisation in this library is **best-effort**, not absolute. Go's
runtime may copy values during garbage collection, escape analysis,
slice growth, or interface boxing; any such copy that occurred
*before* the zeroisation executes is outside the library's control
and remains in memory until that copy is itself overwritten or
reclaimed. The `runtime.KeepAlive` calls in `zeroBytes` and the
`zeroPoly` family defeat **dead-store elimination by the compiler**
for the explicit overwrite, but they do **not** address
**runtime-side duplication** of the underlying data.

What this means in practice:

- Calling `Zeroize` (or letting a signing-path defer fire) closes the
  obvious window where secret material sits in process memory after
  it has finished being used. This is a useful defence-in-depth
  measure for short-lived signers and against memory-disclosure bugs
  in the host process.
- It does **NOT** guarantee that no copy of the secret survives
  anywhere in the address space. Workloads with adversaries that
  have physical or kernel-level memory access (cold-boot attacks,
  `/proc/<pid>/mem`, hibernation images, swap files) need a
  hardware security module for hard guarantees.

For highest security, combine in-library zeroisation with HSM-backed
key storage, locked memory pages (`mlock`/`VirtualLock`), and
swap-disabled hosts.

---

## XMSS State Management Security

### Index Persistence Requirements

The XMSS index MUST be persisted to durable storage before using any signature:

```text
1. Generate signature (index auto-increments)
2. Persist new index to durable storage
3. Verify persistence succeeded
4. Only then use/broadcast the signature
```

### Failure Modes

| Scenario | Risk | Mitigation |
| --- | --- | --- |
| Power loss during signing | Index may not persist | Persist before using signature |
| Concurrent signing | Race condition on index | Never sign concurrently |
| Backup restoration | May reuse old index | Track "high water mark" separately |
| Database rollback | May reuse indices | Use append-only index storage |

### Recommended Architecture

For production XMSS usage:

1. **Use append-only storage** for index tracking
2. **Implement "high water mark"** that can never decrease
3. **Log all signing operations** for audit
4. **Monitor remaining signatures** (2^height limit)
5. **Plan key rotation** before exhaustion

---

## API Precondition Guarantees

Every public verification and "open" function in the library treats malformed
inputs as a refusal, **never as a panic**. The following preconditions are
checked at the API boundary:

### Panic policy

The library distinguishes two failure classes:

- **Malformed user input**: nil pointers, wrong-size buffers, unsupported
  parameter values supplied through the public API. Always surfaces as a typed
  error or a `false` / `nil` return; **never panics**. The tables below
  enumerate the specific cases.
- **Invariant violations**: internal preconditions that should never fail if the
  rest of the library is correct (e.g. an unrecognised `HashFunction` reaching
  the dispatch switch *after* the public constructor's validation guard, or
  `xmss/params.go`'s exact-match switch on the WOTS `w` reaching its default
  for a value outside {4, 16, 256}; the exported verifiers accept `w = 16`
  only). These
  **panic with a clear message**; they exist as crash-early tripwires so that
  any future regression which bypasses an upstream guard fails loudly in tests
  rather than silently corrupting key material in production.

Existing invariant-panic sites include `crypto/xmss/params.go` (WOTS parameter
values), `crypto/xmss/hash.go:coreHash` (HashFunction dispatch),
`crypto/xmss/xmss_fast.go:treeHashSetup` (Height bounds), several SHAKE I/O
sites in `crypto/sphincsplus_256s/hash_shake.go` (cryptographic-primitive errors
that the SHA-3 contract guarantees do not occur), and in
`crypto/internal/falcon1024` the NTRU solver scratch allocators
(`ntru.go`: `uint32Scratch.take`, `fprScratch.take`) and `fft.go:ffLDLFFT`
(short LDL scratch), whose sizes are static for n = 1024 and never depend on
input. All carry comments explaining what upstream invariant is being enforced;
the Falcon sites are exercised under `recover` by `TestScratchExhaustionPanics`.

| Function | Nil public key | Wrong-size signature | Oversized context | Verification failure |
| --- | --- | --- | --- | --- |
| `crypto/ml_dsa_87.Verify` | returns `false` | returns `false` | returns `false` | returns `false` |
| `crypto/ml_dsa_87.Open` | `(nil, ErrPublicKeyNil)` | `(nil, ErrInvalidSignatureSize)` | `(nil, ErrInvalidContext)` | `(nil, ErrInvalidSignature)` |
| `crypto/sphincsplus_256s.Verify` | returns `false` | returns `false` | n/a | returns `false` |
| `crypto/sphincsplus_256s.Open` | `(nil, ErrPublicKeyNil)` | `(nil, ErrInvalidSignatureSize)` | n/a | `(nil, ErrInvalidSignature)` |
| `crypto/xmss.Verify` | n/a (slice; len-checked) | returns `false` | n/a | returns `false` |
| `legacywallet/xmss.Verify` | n/a (value type) | returns `false` | n/a | returns `false` |
| `wallet/ml_dsa_87.Verify` | returns `false` | returns `false` | n/a | returns `false` |
| `wallet/sphincsplus_256s.Verify` | returns `false` | returns `false` | n/a | returns `false` |
| `crypto/falcon1024.Verify` | returns `false` | returns `false` | n/a | returns `false` |
| `crypto/falcon1024.Open` | `(nil, ErrPublicKeyNil)` | `(nil, ErrInvalidSignatureSize)` below the 42-byte prefix; `(nil, ErrInvalidSignature)` for any other malformed encoding | n/a | `(nil, ErrInvalidSignature)` |

XMSS preconditions: `crypto/xmss.Verify` and `VerifyWithCustomWOTSParamW`
return `false` for an invalid `HashFunction` or a public key that is not
exactly 64 bytes. `XMSSFastGenKeyPair` and
`XMSSFastGenKeyPairFromExpandedSeed` return `ErrUnsupportedParameterSet` for
a nil parameter set, `ErrBufferTooSmall` for a short `pk`/`sk`,
`ErrInvalidBDSParams` for a nil `bdsState`, one built for a different
`(h, n, k)`, or `h ≤ k`, and `ErrInvalidSeed` for a nil expanded seed, all
before anything is written. `NewWOTSParams` matches `w` exactly against
{4, 16, 256} before it panics as an invariant tripwire; the exported callers
that take a width from the caller (`VerifyWithCustomWOTSParamW`,
`GetHeightFromSigSize`) accept `w = 16` only, the one width keys can be
generated with, and return `false` or `ErrUnsupportedParameterSet` for any
other. The XMSS fuzzers pass
the hash-function and WOTS `w` selectors unmasked. Tests:
`crypto/xmss/verify_preconditions_test.go`, `crypto/xmss/params_test.go`.

XMSS size limits: slice lengths are checked at full width before the
construction's 32-bit arithmetic sees them. `crypto/xmss.Verify`,
`legacywallet/xmss.Verify` and `crypto/xmss/rfc8391.Verify` return `false`
for a signature longer than `xmss.MaxSignatureSize` (3,140 bytes, the
signature of a height-30 tree), and `crypto/xmss.Verify` returns `false` for
a message longer than `xmss.MaxMessageSize` (2³² − 129 bytes). `XMSS.Sign`
returns `ErrSigningFailed` wrapping `ErrMessageTooLong` for such a message
and leaves the one-time index unchanged. `rfc8391.Verify` also returns
`false` when the signature length is not the one fixed by the tree height of
the public key's OID. Tests: `crypto/xmss/input_limits_test.go`,
`TestVerify_SignatureLengthMustMatchOIDHeight`.

Nil receivers (ML-DSA-87): methods on a nil `*MLDSA87` follow the same rule
as nil arguments. `Sign`, `SignDeterministic` and `SignAttached` return
`ErrSecretKeyNil`, `Zeroize` is a no-op, `PublicKey` returns nil and the
accessors return zero values; `(*PublicKey).Bytes` on a nil key returns the
zero array and `Equal` returns false. Tests:
`crypto/ml_dsa_87/nil_receiver_test.go`.

v1 descriptor parity: `legacywallet/xmss` accepts what the v1 (QRL mainnet)
node accepted, per qrllib v1.2.4, so every funded v1 address stays
migratable. Reserved byte 2 is ignored on parse and written as 0; the
address-format nibble is checked only at address derivation, not in `Verify`.
Tests: `legacywallet/xmss/v1_mainnet_parity_test.go`.

Keypair lifecycle (ML-DSA-87): a zero-value `MLDSA87{}` or `Wallet{}` that
never went through a constructor signs with `ErrKeyUninitialised` and its
`PublicKey()` is nil; after `Zeroize`, `Sign`, `SignDeterministic`,
`SignAttached` and `CryptoSigner.Sign` return `ErrSecretKeyZeroized` and no
signature, while the public key stays available. `NewCryptoSigner(nil)`
yields a signer whose `Public` is nil and whose `Sign` returns
`ErrSecretKeyNil`. `MLDSA87.PublicKey` re-validates the key bytes on the
way out, so no path hands a caller an unvalidated `*PublicKey`. Every
`Wallet` method is nil-safe: on a nil `*Wallet` or `Wallet{}` the getters
return zero values (`""` for the address strings) and `GetExtendedSeed`,
`GetHexSeed` and `GetMnemonic` return `ErrKeyUninitialised`. `GetPK` returns
the all-zero `PK{}` there, which is itself a rejected weak key. Regression
tests: `lifecycle_test.go`, `TestWallet_ZeroValue`, and
`TestWallet_SignDeterministic_AfterZeroize`.

Keypair lifecycle (Falcon-1024): the same three states as ML-DSA-87. A nil
`*falcon1024.PublicKey` or `*PrivateKey` is refused with `ErrPublicKeyNil`
or `ErrSecretKeyNil`; a zero value that never went through a constructor is
uninitialised, so `Open` returns `ErrInvalidPublicKey`, `Sign` and
`SignDetached` return `ErrKeyUninitialised` and `Public` is nil; in both
cases `Verify` returns `false`, `Bytes` returns nil and `Equal` returns
`false`. After `PrivateKey.Zeroize`, `Sign` and `SignDetached` return
`ErrSecretKeyZeroized`, `Bytes` returns nil, `Equal` is `false`, and the
public key stays available (`Public` returns a copy, so holding it does not
keep the private key reachable); `Zeroize` is idempotent. The internal
package keeps the state in a `keyState` enum (uninitialised, ready,
zeroized) exactly as `crypto/ml_dsa_87` does. Regression tests:
`crypto/falcon1024/nil_pk_test.go`, `lifecycle_test.go`,
`crypto/internal/falcon1024/hardening_test.go`.

Secret keys (ML-DSA-87): every signing path first checks that each `s1`
and `s2` coefficient lies in `[-ETA, ETA]` (`ValidateSecretKey`, returning
`ErrInvalidSecretKey`); an out-of-range coefficient would break the
`‖z‖∞ < GAMMA1 − BETA` bound the rejection loop relies on. The loop itself
is bounded at 1024 attempts and returns `ErrSigningFailed` beyond that.
For a valid key the acceptance probability per attempt is about 0.26
regardless of the key, so the bound is a sub-2⁻⁴⁴⁰ event in honest use; it
exists so that a crafted `t0` cannot make signing spin. The ML-DSA-87 checks
sit at the raw-key signing primitive so any future import path inherits them.
They cover what can be checked without recomputing the public key: whether
`t0` and `tr` are consistent with `rho`, `s1` and `s2` is not verified. An
inconsistent key is accepted and signs (with `t0` forced to its extremes the
per-attempt acceptance falls from about 0.25 to about 0.09, so signing takes
about three times longer and stays far inside the attempt bound). A wrong
`tr` changes the challenge, so none of its signatures verify under the key's
own public half; a wrong `t0` only changes the hints, so a small change
leaves most signatures valid and a large one leaves none. Nothing in this
library imports raw ML-DSA-87 secret keys; an import path that does should
recompute the public key from `rho`, `s1` and `s2` and compare `t0` and `tr`,
inside the signing primitive where the matrix is already expanded, at about a
tenth of the signing cost.
Regression tests: `secretkey_test.go`.

Secret keys (Falcon-1024): `crypto/falcon1024.NewPrivateKey` is the one path
that imports raw secret-key bytes. Besides the reference's own checks (the
`trim_i8` encoding rules, f invertible mod q, the recomputed G within ±127)
it requires the public half to pass the weak-key rule, the four polynomials
to solve the NTRU equation f·G − g·F = q, and (f, g) to satisfy the
key-generation bounds; signing is bounded at 128 attempts and at 2^16 sampler
draws per coordinate (`ErrSigningFailed`); see "Falcon-1024" above.
Regression tests: `TestNewPrivateKeyRejectsOutOfBoundEncodings`,
`TestNewPrivateKeyRequiresNTRUSolution`, `TestSignLoopIsBounded`,
`TestSamplerDrawBoundEndsSigning`.

The crypto-level `Open` functions return `([]byte, error)`. Each failure mode
surfaces a distinct typed sentinel from `cryptoerrors`, so callers that need to
log or route on specific failure types can use `errors.Is(err,
cryptoerrors.ErrPublicKeyNil)` etc. Callers that don't care which failure
occurred can write `msg, _ := Open(...)` and treat `msg == nil` as "did not
verify". Falcon-1024 wraps the same sentinels: `ErrPublicKeyNil`,
`ErrSecretKeyNil`, `ErrKeyUninitialised`, `ErrSecretKeyZeroized`,
`ErrInvalidPublicKey`, `ErrInvalidSecretKey`, `ErrInvalidSignatureSize` (a
signature or signed message shorter than its fixed prefix),
`ErrInvalidSignature`, `ErrInvalidSeed`, `ErrSigningFailed` (also for a
signature that does not fit its encoding) and `ErrSeedGeneration` (a failing
randomness reader, with the reader's error kept in the chain).

Internal entry points (`cryptoSignVerify`, `cryptoSignOpen`) carry the same
nil-PK guard as defense-in-depth and surface the same typed sentinels.

`crypto/ml_dsa_87.Verify` and `Open` additionally refuse a zero-value or
otherwise unvalidated `*PublicKey` — one not produced by `ParsePublicKey` or
`MLDSA87.PublicKey`: `Verify` returns `false`, `Open` returns
`(nil, ErrInvalidPublicKey)`. `ParsePublicKey` itself returns
`ErrInvalidPublicKey` for a wrong-length input and `ErrWeakPublicKey` for a
weak key. Regression tests: `publickey_test.go`
(`TestPublicKey_ZeroValueRejected`, `TestParsePublicKey_*`).

Regression tests in each affected package (`nil_pk_test.go`) exercise the nil-pk
path with a recover-and-fail-on-panic harness so a future edit that removes the
guard fails CI immediately.

#### Information-leakage considerations

The typed errors returned by `Open` describe (a) the caller's own input shape —
nil pointer, oversized context, undersized signature buffer — or (b) the boolean
verification outcome. **None is computed from secret material**, so no error
path constitutes a verification oracle that could help an attacker forge
signatures: the underlying ML-DSA / SPHINCS+ schemes are EUF-CMA secure, and an
attacker with unlimited Verify queries learns nothing useful from a "valid input
shape, invalid signature" error that they would not learn from `Verify`
returning `false`.

The fast-fail vs slow-fail timing distinction (early input-shape errors vs full
verification then `ErrInvalidSignature`) reveals only input-shape information
that the attacker supplied themselves. Within the slow-fail path the
constant-time-comparison properties documented above ensure no further timing
leak based on secret state.

Callers forwarding these errors to untrusted clients should follow standard Go
server-side practice of mapping internal errors to coarser external messages.

### Constructor preconditions (XMSS parameter validation)

XMSS constructors additionally validate parameter-set identifiers at the API
boundary. The contract is: every exported XMSS constructor MUST call
`HashFunction.IsValid()` and `Height.IsValid()` on its caller-supplied values
*before* deriving any key material; an invalid value MUST surface as a typed
error (`cryptoerrors.ErrInvalidHashFunction` or `cryptoerrors.ErrInvalidHeight`)
rather than producing a degenerate zero-rooted XMSS at signing time.

Raw-seed constructors (`InitializeTree`, `XMSSFastGenKeyPair`)
additionally enforce `len(seed) == 48` (`xmss.SeedSize`), returning
`cryptoerrors.ErrInvalidSeed` otherwise — any other length would be
silently SHAKE256-expanded into a working tree carrying less entropy
than the caller believes. Regression tests live in
`crypto/xmss/seed_validation_test.go`.

| Constructor | HashFunction validated | Height validated |
| --- | --- | --- |
| `crypto/xmss.InitializeTree` | yes | yes |
| `crypto/xmss.XMSSFastGenKeyPair` / `XMSSFastGenKeyPairFromExpandedSeed` | yes | yes |
| `legacywallet/xmss.NewWalletFromSeed` | yes (defence-in-depth) | yes (existing `height > MaxHeight` check) |
| `legacywallet/xmss.NewWalletFromExtendedSeed` | yes (via descriptor parser → `xmss.ToHashFunction`) | yes (same path) |
| `legacywallet/xmss.NewWalletFromHeight` | yes (delegates to `NewWalletFromSeed`) | yes (same) |

Two internal defence-in-depth tripwires back the contract:

1. **`crypto/xmss.coreHash`** dispatch `switch` carries a `default:` panic that
   fires immediately if any future regression lets an invalid `HashFunction`
   reach the hash function with no upstream guard. Without this default case the
   buffer would be left zero-initialised (the original audit defect).
2. **`crypto/xmss.InitializeTree`** post-construction non-zero-root check, which
   asserts the constructed Merkle root is not all-zero before returning the
   XMSS. Catches any *other* future regression in the key-derivation pipeline
   that produces an unconstructed root.

Regression tests live in `crypto/xmss/hash_function_validation_test.go` and
`legacywallet/xmss/hash_function_validation_test.go`; together they cover every
invalid `uint8` value cast to `HashFunction`, the `coreHash` tripwire, and a
positive cross-seed-distinct-roots invariant for each valid hash function.

---

## Dependency Security

### Direct Dependencies

**None.** go-qrllib has zero third-party dependencies: all cryptographic
primitives come from the Go standard library (`crypto/sha3`, `crypto/rand`,
`crypto/subtle`, `crypto/sha256`). `go.mod` contains no `require`
directives and there is no `go.sum`.

### Supply Chain Security

- Zero third-party modules — the supply-chain surface is the Go toolchain itself
- `go mod verify` runs in CI to detect tampering
- Dependabot monitors GitHub Actions (and any future module) updates
- **Sigstore attestations** for all release artifacts
- **SLSA Level 3 provenance** for build verification
- **SBOM** published in SPDX and CycloneDX formats

---

## Release Verification

All releases include cryptographic attestations and checksums for verification.

### Verifying with GitHub CLI

```bash
# Verify attestation for go.mod (go.sum no longer exists — zero dependencies)
gh attestation verify go.mod --owner theQRL

# Verify SBOM attestation
gh attestation verify sbom-spdx.json --owner theQRL
```

### Verifying Checksums

Download and verify checksums from the release:

```bash
# Download checksums file
curl -LO https://github.com/theQRL/go-qrllib/releases/download/vX.Y.Z/checksums-sha256.txt

# Verify go.mod
sha256sum -c checksums-sha256.txt
```

### Verifying SLSA Provenance

```bash
# Install slsa-verifier
go install github.com/slsa-framework/slsa-verifier/v2/cli/slsa-verifier@latest

# Download provenance
curl -LO https://github.com/theQRL/go-qrllib/releases/download/vX.Y.Z/provenance.intoto.jsonl

# Verify provenance
slsa-verifier verify-artifact go.mod \
  --provenance-path provenance.intoto.jsonl \
  --source-uri github.com/theQRL/go-qrllib
```

### Software Bill of Materials (SBOM)

Each release includes SBOMs in two formats:

- **SPDX**: `sbom-spdx.json`
- **CycloneDX**: `sbom-cyclonedx.json`

These can be analyzed with tools like:

```bash
# Using grype for vulnerability scanning
grype sbom:sbom-spdx.json

# Using syft for inspection
syft convert sbom-cyclonedx.json -o table
```

### What Gets Attested

| Artifact | Attestation Type | Purpose |
| --- | --- | --- |
| `go.mod` | Build provenance | Verify module definition (no dependencies, so no `go.sum`) |
| `checksums-sha256.txt` | Build provenance | Integrity verification |
| `sbom-spdx.json` | SBOM | Software composition |
| `sbom-cyclonedx.json` | SBOM | Software composition |
| Source code | SLSA provenance | Build reproducibility |

### Trust Model

Attestations are signed using GitHub's Sigstore integration:

- **Identity**: GitHub Actions OIDC token
- **Transparency**: Logged in Sigstore's Rekor transparency log
- **Verification**: Proves release came from official CI workflow

This provides equivalent (or stronger) guarantees than GPG-signed tags:

- No key management or distribution required
- Tied to repository's GitHub Actions identity
- Publicly auditable via transparency logs

---

## Secure Development Practices

### Code Quality

- **golangci-lint** enforces code quality
- **go test -race** detects race conditions
- **govulncheck** scans for known vulnerabilities
- **Fuzz testing** for parsing robustness

### Review Requirements

All changes to cryptographic code require:

1. Code review by maintainers
2. Passing CI (lint, test, vulncheck)
3. No new security warnings

---

## Version Support

| Version | Supported |
| --- | --- |
| Latest | Yes |
| Previous minor | Security fixes only |
| Older | No |

---

## Contact

For security concerns, contact
[security@theqrl.org](mailto:security@theqrl.org).
