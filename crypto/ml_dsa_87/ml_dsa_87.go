// Package ml_dsa_87 implements the ML-DSA-87 digital signature algorithm
// as specified in FIPS 204 (Module-Lattice-Based Digital Signature Standard).
//
// Section numbers in this repository refer to the final standard (NIST FIPS
// 204, published 2024-08-13): §3.4 "Hedged and Deterministic Signing",
// §3.6.1 "Randomness Generation", §3.6.2 "Public-Key and Signature Length
// Checks". The 2023 initial public draft had no §3.4 of that name; it covered
// hedged and deterministic signing under §3.5.1 "Randomness Generation", which
// is where older "§3.5" citations came from. Do not cite the draft.
//
// # API Difference: Context Parameter
//
// Unlike the other signature packages in go-qrllib (SPHINCS+, XMSS),
// ML-DSA-87 requires a context parameter (ctx) in Sign, Verify, SignAttached, and Open
// functions. This is mandated by FIPS 204 for domain separation.
//
// The context parameter:
//   - Is a byte slice of 0-255 bytes
//   - Is prepended to the message hash as [0x00, len(ctx), ...ctx]
//   - Enables domain separation between different applications
//   - QRL wallet uses ctx = ['Z', 'O', 'N', 'D'] for blockchain transactions
//
// Why other packages don't have context:
//   - SPHINCS+: pre-FIPS hash-based signature (context not part of spec)
//   - XMSS: RFC 8391 hash-based signature (uses hash function selector instead)
//
// The wallet layer (wallet/ml_dsa_87) abstracts this by hardcoding the context,
// providing a consistent Sign(message) API to callers.
//
// # Signing Mode (Hedged by Default)
//
// Public ML-DSA-87 signing — [MLDSA87.Sign], [MLDSA87.SignAttached],
// the `wallet/ml_dsa_87` Sign wrapper, and the [crypto.Signer]-style
// [CryptoSigner.Sign] — is **hedged by default** per FIPS 204 §3.4 (the
// recommended mode). Each call mixes fresh `crypto/rand` randomness
// into the per-signature `RND_BYTES` value, so two calls with the
// same `(key, ctx, message)` produce **distinct** signatures, both of
// which verify under the same public key. Verification is unchanged
// and existing verifiers — on-chain or off — are unaffected.
//
// FIPS-204-deterministic signing is available for callers that need
// it (RANDAO-style verifiable beacon contributions, test-vector
// reproduction) via two equivalent paths:
//
//   - [MLDSA87.SignDeterministic] — thin convenience helper that
//     signs with `rnd = 32 zero bytes`. Recommended entry point when
//     the deterministic property is itself a protocol requirement.
//   - [CryptoSigner.Sign] with an `io.Reader` that returns
//     deterministic bytes (e.g. `bytes.NewReader(make([]byte, 32))`).
//     Useful when integrating with code that already uses Go's
//     `crypto.Signer` interface and expects to drive randomness via
//     the `rand` parameter.
//
// Both paths route into the same internal entry point and produce
// byte-identical signatures for byte-identical input. Default-hedged
// signing remains the recommended mode for general-purpose use; the
// deterministic helpers exist as documented opt-in escape hatches
// rather than as alternatives to be picked casually. See SECURITY.md
// for the full discussion (TOB-QRLLIB-6).
//
// [crypto.Signer.Sign] also honours its `rand io.Reader` parameter:
// when non-nil, its bytes drive `RND_BYTES`; when nil, `crypto/rand`
// is used.
//
// # Public Keys
//
// [Verify] and [Open] take a *[PublicKey] rather than raw bytes. Outside
// this package one can only be obtained from [ParsePublicKey], for bytes
// received from elsewhere, or [MLDSA87.PublicKey], for a keypair you hold.
// Both run [ValidatePublicKey], so a key that reaches the verifier has
// already been checked. The zero values PublicKey{} and MLDSA87{} are
// rejected: the former by [Verify] and [Open], the latter by returning nil
// from [MLDSA87.PublicKey] and an error from its signing methods.
//
// Validation rejects weak keys, those whose t1 has fewer than 76 large
// coefficients (see [ValidatePublicKey] for the rule); key generation
// never produces one. The FIPS 204 primitive underneath does not check
// keys, as the standard specifies, and the C2SP/wycheproof vectors
// require it to accept the all-zero key (tcId 66 and 174) and the
// all-1023 key (tcId 240), so the check runs at construction instead.
// rust-qrllib and qrypto.js/wallet.js apply the same rule against the same
// test vectors.
//
// Secret keys only ever come from a seed, but the signing primitive still
// checks that every s1 and s2 coefficient is within [-ETA, ETA]
// ([ValidateSecretKey]) and bounds its rejection loop, so a raw key that
// reached it by any future path could neither weaken the signature nor
// make signing spin.
//
// # Thread Safety
//
// An MLDSA87 instance is safe for concurrent reads (GetPK, PublicKey, GetSK,
// GetSeed), but Sign and SignAttached should not be called concurrently on
// the same instance. PublicKey values are immutable once constructed. The
// package-level Verify and Open functions are safe for concurrent use.
package ml_dsa_87

import (
	"crypto/rand"
	"encoding/hex"
	"strings"

	cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"
)

// MLDSA87 holds an ML-DSA-87 keypair. Signing is **hedged by default**
// (per FIPS 204 §3.4 — the recommended mode); the previous
// `randomizedSigning bool` field was removed in TOB-QRLLIB-6 alongside
// the dead deterministic-default path. Callers needing
// FIPS-204-deterministic signing for test-vector reproduction
// (ACVP / KAT) call the unexported [cryptoSignSignatureWithRnd] with
// rnd=zero directly.
//
// A keypair is usable only between construction ([New],
// [NewMLDSA87FromSeed], [NewMLDSA87FromHexSeed]) and [MLDSA87.Zeroize].
// The zero value MLDSA87{} is not a keypair: its signing methods return
// [cryptoerrors.ErrKeyUninitialised] and [MLDSA87.PublicKey] returns nil.
// After Zeroize the signing methods return
// [cryptoerrors.ErrSecretKeyZeroized]; the public key stays available.
type MLDSA87 struct {
	pk    [CRYPTO_PUBLIC_KEY_BYTES]uint8
	sk    [CRYPTO_SECRET_KEY_BYTES]uint8
	seed  [SEED_BYTES]uint8
	state keyState
}

// keyState tracks the keypair lifecycle. The zero value is deliberately
// keyStateUninitialised, so a MLDSA87{} declared outside a constructor is
// inert rather than a keypair with all-zero material.
type keyState uint8

const (
	keyStateUninitialised keyState = iota
	keyStateReady
	keyStateZeroized
)

// signable reports whether the keypair may sign. A nil receiver is refused
// with ErrSecretKeyNil, like a nil key passed to the raw-key primitives.
func (d *MLDSA87) signable() error {
	if d == nil {
		return cryptoerrors.ErrSecretKeyNil
	}
	switch d.state {
	case keyStateReady:
		return nil
	case keyStateZeroized:
		return cryptoerrors.ErrSecretKeyZeroized
	default:
		return cryptoerrors.ErrKeyUninitialised
	}
}

func New() (*MLDSA87, error) {
	var sk [CRYPTO_SECRET_KEY_BYTES]uint8
	var pk [CRYPTO_PUBLIC_KEY_BYTES]uint8
	var seed [SEED_BYTES]uint8

	_, err := rand.Read(seed[:])
	if err != nil {
		//coverage:ignore
		//rationale: crypto/rand.Read only fails if system entropy source is broken
		return nil, cryptoerrors.ErrSeedGeneration
	}

	if _, err := cryptoSignKeypair(&seed, &pk, &sk); err != nil {
		//coverage:ignore
		//rationale: cryptoSignKeypair only fails if sha3 operations fail, which never happens
		return nil, err
	}

	// Uphold the PublicKey validation invariant at generation time. A
	// generated key with t1 == 0 has probability ~2^-20480.
	if err := ValidatePublicKey(&pk); err != nil {
		//coverage:ignore
		//rationale: t1 == 0 from key generation is a ~2^-20480 event; unreachable
		zeroBytes(sk[:])
		zeroBytes(seed[:])
		return nil, cryptoerrors.ErrKeyGeneration
	}

	d := &MLDSA87{pk: pk, sk: sk, seed: seed, state: keyStateReady}
	// Wipe the constructor-local copies now that they live in the
	// returned instance (the NewMLDSA87FromHexSeed pattern, TOB-QRLLIB-10).
	zeroBytes(sk[:])
	zeroBytes(seed[:])
	return d, nil
}

func NewMLDSA87FromSeed(seed [SEED_BYTES]uint8) (*MLDSA87, error) {
	var sk [CRYPTO_SECRET_KEY_BYTES]uint8
	var pk [CRYPTO_PUBLIC_KEY_BYTES]uint8

	if _, err := cryptoSignKeypair(&seed, &pk, &sk); err != nil {
		//coverage:ignore
		//rationale: cryptoSignKeypair only fails if sha3 operations fail, which never happens
		return nil, err
	}

	// Uphold the PublicKey validation invariant at generation time. A
	// generated key with t1 == 0 has probability ~2^-20480.
	if err := ValidatePublicKey(&pk); err != nil {
		//coverage:ignore
		//rationale: t1 == 0 from key generation is a ~2^-20480 event; unreachable
		zeroBytes(sk[:])
		zeroBytes(seed[:])
		return nil, cryptoerrors.ErrKeyGeneration
	}

	d := &MLDSA87{pk: pk, sk: sk, seed: seed, state: keyStateReady}
	// seed is a by-value parameter, so this wipes only the local copy.
	zeroBytes(sk[:])
	zeroBytes(seed[:])
	return d, nil
}

func NewMLDSA87FromHexSeed(hexSeed string) (*MLDSA87, error) {
	if strings.HasPrefix(hexSeed, "0x") || strings.HasPrefix(hexSeed, "0X") {
		hexSeed = hexSeed[2:]
	}
	unsizedSeed, err := hex.DecodeString(hexSeed)
	// The decoded seed is secret material; wipe the heap-allocated
	// intermediate buffer once we no longer need it. This is registered
	// before the error check because hex.DecodeString returns the bytes
	// it decoded ahead of a malformed character. The fixed-size
	// stack array `seed` is also wiped after key derivation completes —
	// NewMLDSA87FromSeed copies it into the returned struct, so the
	// local copy is no longer needed after that call. Best-effort under
	// Go's memory model (see SECURITY.md and MLDSA87.Zeroize).
	// (TOB-QRLLIB-10)
	defer zeroBytes(unsizedSeed)
	if err != nil {
		// hex.DecodeString's error echoes input characters; return the
		// sanitized sentinel instead.
		return nil, cryptoerrors.ErrInvalidHexSeed
	}

	if len(unsizedSeed) != SEED_BYTES {
		return nil, cryptoerrors.ErrInvalidSeed
	}
	var seed [SEED_BYTES]uint8
	defer zeroBytes(seed[:])

	copy(seed[:], unsizedSeed)
	return NewMLDSA87FromSeed(seed)
}

// GetPK returns the packed public key. A nil receiver yields the zero array.
func (d *MLDSA87) GetPK() [CRYPTO_PUBLIC_KEY_BYTES]uint8 {
	if d == nil {
		return [CRYPTO_PUBLIC_KEY_BYTES]uint8{}
	}
	return d.pk
}

// GetSK returns the packed secret key. A nil receiver yields the zero array.
func (d *MLDSA87) GetSK() [CRYPTO_SECRET_KEY_BYTES]uint8 {
	if d == nil {
		return [CRYPTO_SECRET_KEY_BYTES]uint8{}
	}
	return d.sk
}

// GetSeed returns the seed the keypair was derived from. A nil receiver
// yields the zero array.
func (d *MLDSA87) GetSeed() [SEED_BYTES]uint8 {
	if d == nil {
		return [SEED_BYTES]uint8{}
	}
	return d.seed
}

// GetHexSeed returns the seed as a 0x-prefixed hex string, or "" for a nil
// receiver.
func (d *MLDSA87) GetHexSeed() string {
	if d == nil {
		return ""
	}
	seed := d.GetSeed()
	return "0x" + hex.EncodeToString(seed[:])
}

// SignAttached signs message with the FIPS 204 context ctx and returns
// `signature || message` as a single attached-signature byte string.
//
// Use [MLDSA87.Sign] (and [Verify]) for the *detached* form, where the
// signature and message are kept as separate values; use SignAttached
// (and [Open]) when a single self-contained byte string is convenient
// — for example when storing or transmitting a signed message over a
// channel that does not have a place for a side-channel signature.
//
// SignAttached has no confidentiality property; the message bytes are
// embedded in the result in the clear. Renamed during
// TOB-QRLLIB-12 to remove the misleading AEAD-style connotation.
//
// Signing is hedged (FIPS 204 §3.4): the per-signature RND_BYTES are
// drawn from crypto/rand, so two SignAttached calls with the same
// (ctx, message) under the same key produce distinct signatures, both
// of which verify under the same public key. (TOB-QRLLIB-6.)
func (d *MLDSA87) SignAttached(ctx, message []uint8) ([]uint8, error) {
	if err := d.signable(); err != nil {
		return nil, err
	}
	return cryptoSign(message, ctx, &d.sk)
}

// Sign the message with the given context, and return a detached signature.
// The ctx parameter is required by FIPS 204 for domain separation (max 255 bytes).
// ML-DSA-87 detached signatures are fixed-size: exactly CRYPTO_BYTES (4,627) bytes.
//
// Signing is hedged (FIPS 204 §3.4): the per-signature RND_BYTES are
// drawn from crypto/rand, so two Sign calls with the same
// (ctx, message) under the same key produce distinct signatures, both
// of which verify under the same public key. (TOB-QRLLIB-6.)
func (d *MLDSA87) Sign(ctx, message []uint8) ([CRYPTO_BYTES]uint8, error) {
	var signature [CRYPTO_BYTES]uint8
	if err := d.signable(); err != nil {
		return signature, err
	}

	sm, err := cryptoSign(message, ctx, &d.sk)
	if err == nil {
		copy(signature[:CRYPTO_BYTES], sm[:CRYPTO_BYTES])
	}
	return signature, err
}

// SignDeterministic produces an ML-DSA-87 signature using the FIPS 204
// §3.4 deterministic mode (per-signature RND_BYTES = 32 zero bytes).
// Two SignDeterministic calls with the same (key, ctx, message) produce
// byte-identical signatures.
//
// **Use this only when the deterministic property is itself a security
// or protocol requirement** — for example, RANDAO-style verifiable
// beacon contributions where each validator must produce the same
// signature for the same input, or test-vector reproduction. For all
// other use cases (general-purpose signing, blockchain transactions,
// signed messages, document signing) prefer [MLDSA87.Sign], which is
// hedged by default per FIPS 204 §3.4 and provides additional
// resistance to side-channel and fault-injection attacks (TOB-QRLLIB-6).
//
// Verification does not depend on signing mode: a signature produced
// by SignDeterministic verifies under [Verify] / [Open] with the same
// public key, just as a hedged signature does.
//
// Equivalent to calling [crypto.Signer.Sign] (via [NewCryptoSigner])
// with an [io.Reader] that returns 32 zero bytes; this method is the
// thin convenience wrapper for callers that don't need the
// crypto.Signer plumbing.
func (d *MLDSA87) SignDeterministic(ctx, message []uint8) ([CRYPTO_BYTES]uint8, error) {
	var signature [CRYPTO_BYTES]uint8
	if err := d.signable(); err != nil {
		return signature, err
	}
	var rnd [RND_BYTES]uint8 // zero — FIPS 204 §3.4 deterministic mode
	if err := cryptoSignSignatureWithRnd(signature[:], message, ctx, &d.sk, rnd); err != nil {
		return signature, err
	}
	return signature, nil
}

// Open verifies an attached-signature byte string produced by
// [MLDSA87.SignAttached] (i.e. `signature || message`) under pk and the
// FIPS 204 context ctx, and returns the recovered plaintext message on
// success.
//
// The returned message is the same bytes that were originally signed —
// it is *not* decrypted; this scheme has no confidentiality property,
// the message bytes were already in plaintext inside signatureMessage.
//
// Returns a typed error distinguishing each failure mode (TOB-QRLLIB-14):
//
//   - [cryptoerrors.ErrPublicKeyNil] if pk is nil
//   - [cryptoerrors.ErrInvalidContext] if len(ctx) > 255
//   - [cryptoerrors.ErrInvalidSignatureSize] if signatureMessage is shorter than CRYPTO_BYTES
//   - [cryptoerrors.ErrInvalidSignature] if the signature does not verify under pk
//
// On any error the returned message slice is nil. Callers that don't
// need to distinguish failure modes can use `msg, _ := Open(...)` and
// check `msg != nil`.
//
// pk is a validated [PublicKey]. Key validation happens in
// [ParsePublicKey] / key generation, never here, so the primitive stays a
// conformant FIPS 204 Algorithm 8 implementation.
func Open(ctx, signatureMessage []uint8, pk *PublicKey) ([]uint8, error) {
	if pk == nil {
		return nil, cryptoerrors.ErrPublicKeyNil
	}
	if !pk.valid {
		// Zero-value PublicKey{}: never passed through a validating
		// constructor, and its bytes are a weak key.
		return nil, cryptoerrors.ErrInvalidPublicKey
	}
	return cryptoSignOpen(signatureMessage, ctx, &pk.packed)
}

// Verify checks the signature against the message and public key with the given context.
// The ctx parameter must match the context used during signing (FIPS 204 requirement).
// Returns false if pk is nil rather than panicking. (TOB-QRLLIB-11)
//
// Verify is a conformant implementation of FIPS 204 Algorithm 8 and does
// no key validation itself. pk is a [PublicKey], which outside this
// package can only be obtained through [ParsePublicKey] or
// [MLDSA87.PublicKey], so it has already been checked; a zero-value
// PublicKey{} is rejected. See [ValidatePublicKey] for what the check
// rejects and why it is kept out of the primitive.
func Verify(ctx, message []uint8, signature [CRYPTO_BYTES]uint8, pk *PublicKey) bool {
	if pk == nil || !pk.valid {
		// nil, or the zero value PublicKey{}, which never passed through a
		// validating constructor.
		return false
	}
	result, err := cryptoSignVerify(signature, message, ctx, &pk.packed)
	if err != nil {
		return false
	}
	return result
}

// ExtractMessage extracts message from Signature attached with message.
// Returns nil if the input is too short to contain a valid signature.
func ExtractMessage(signatureMessage []uint8) []uint8 {
	if len(signatureMessage) < CRYPTO_BYTES {
		return nil
	}
	return signatureMessage[CRYPTO_BYTES:]
}

// ExtractSignature extracts signature from Signature attached with message.
// Returns nil if the input is too short to contain a valid signature.
func ExtractSignature(signatureMessage []uint8) []uint8 {
	if len(signatureMessage) < CRYPTO_BYTES {
		return nil
	}
	return signatureMessage[:CRYPTO_BYTES]
}

// Zeroize clears the secret-key and seed fields of the MLDSA87 instance.
// Call this when the instance is no longer needed.
//
// # Guarantee boundary (best-effort under Go's memory model)
//
// Zeroisation in this library is **best-effort**, not absolute. Go's
// runtime is free to copy values during garbage collection, escape
// analysis, slice growth, or interface boxing; any such copy that
// occurred before Zeroize executes is outside the library's control
// and remains in memory until that copy is itself overwritten or
// reclaimed. The package's [zeroBytes] helper uses [runtime.KeepAlive]
// to defeat dead-store elimination for the explicit overwrite, which
// addresses compiler-side erasure but not runtime-side duplication.
//
// What this means in practice:
//
//   - Calling Zeroize closes the obvious window where d.sk and d.seed
//     sit in process memory after the keypair has finished being used.
//     This is a useful defence-in-depth measure for short-lived signers
//     and against memory-disclosure bugs in the host process.
//   - It does NOT guarantee that no copy of the secret survives anywhere
//     in the address space. Workloads with adversaries that have
//     physical or kernel-level memory access (cold-boot, /proc/<pid>/mem,
//     hibernation images, swap files) need a hardware security module
//     for hard guarantees.
//
// After Zeroize the keypair refuses to sign: [MLDSA87.Sign],
// [MLDSA87.SignDeterministic], [MLDSA87.SignAttached] and
// [CryptoSigner.Sign] return [cryptoerrors.ErrSecretKeyZeroized], rather
// than silently signing with the cleared material. [MLDSA87.PublicKey]
// keeps working, since the public key is not secret. Zeroize is
// idempotent.
//
// See SECURITY.md ("Key Zeroization") for the full discussion.
func (d *MLDSA87) Zeroize() {
	if d == nil {
		return
	}
	zeroBytes(d.sk[:])
	zeroBytes(d.seed[:])
	d.state = keyStateZeroized
}
