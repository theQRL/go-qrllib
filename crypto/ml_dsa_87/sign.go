package ml_dsa_87

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"runtime"

	cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"
)

// zeroBytes overwrites b with zeros. runtime.KeepAlive prevents the compiler
// from eliding the writes as a dead store.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(&b)
}

func zeroPoly(p *poly) {
	for i := range p.coeffs {
		p.coeffs[i] = 0
	}
	runtime.KeepAlive(p)
}

func zeroPolyVecL(v *polyVecL) {
	for i := range v.vec {
		zeroPoly(&v.vec[i])
	}
}

func zeroPolyVecK(v *polyVecK) {
	for i := range v.vec {
		zeroPoly(&v.vec[i])
	}
}

// Take a random seed, and compute sk/pk pair.
func cryptoSignKeypair(seed *[SEED_BYTES]uint8, pk *[CRYPTO_PUBLIC_KEY_BYTES]uint8, sk *[CRYPTO_SECRET_KEY_BYTES]uint8) (*[SEED_BYTES]uint8, error) {
	var tr [TR_BYTES]uint8
	var rho, key [SEED_BYTES]uint8
	var rhoPrime [CRH_BYTES]uint8

	var mat [K]polyVecL
	var s1, s1hat polyVecL
	var s2, t1, t0 polyVecK

	// Zeroize secret intermediates when key generation completes.
	// Mirrors the cleanup pattern in cryptoSignSignatureInternal so both
	// paths handle their unpacked secret material consistently. Go's GC
	// may copy values before zeroization executes, so this is a
	// best-effort reduction of the in-memory exposure window rather than
	// a guarantee — see SECURITY.md and MLDSA87.Zeroize for the exact
	// boundary. (TOB-QRLLIB-10)
	defer func() {
		zeroBytes(key[:])
		zeroBytes(rhoPrime[:])
		zeroPolyVecL(&s1)
		zeroPolyVecL(&s1hat)
		zeroPolyVecK(&s2)
		zeroPolyVecK(&t0)
	}()

	if seed == nil {
		//coverage:ignore
		//rationale: all public API callers (New, NewMLDSA87FromSeed) always provide a seed
		seed = new([SEED_BYTES]uint8)
		_, err := rand.Read(seed[:])
		if err != nil {
			//coverage:ignore
			//rationale: crypto/rand.Read only fails if system entropy source is broken
			return nil, cryptoerrors.ErrSeedGeneration
		}
	}
	/* Expand 32 bytes of randomness into rho, rhoprime and key */
	state := getShake256()
	defer putShake256(state)
	if _, err := state.Write(seed[:]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return nil, err
	}
	extraData := []byte{K, L}
	if _, err := state.Write(extraData); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return nil, err
	}
	if _, err := state.Read(rho[:]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Read never returns an error for XOF
		return nil, err
	}
	if _, err := state.Read(rhoPrime[:]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Read never returns an error for XOF
		return nil, err
	}
	if _, err := state.Read(key[:]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Read never returns an error for XOF
		return nil, err
	}

	/* Expand matrix */
	if err := polyVecMatrixExpand(&mat, &rho); err != nil {
		//coverage:ignore
		//rationale: polyVecMatrixExpand's sha3 operations never return errors
		return nil, err
	}

	/* Sample short vectors s1 and s2 */
	if err := polyVecLUniformETA(&s1, &rhoPrime, 0); err != nil {
		//coverage:ignore
		//rationale: polyVecLUniformETA's sha3 operations never return errors
		return nil, err
	}
	if err := polyVecKUniformETA(&s2, &rhoPrime, L); err != nil {
		//coverage:ignore
		//rationale: polyVecKUniformETA's sha3 operations never return errors
		return nil, err
	}

	/* Matrix-vector multiplication */
	s1hat = s1
	polyVecLNTT(&s1hat)
	polyVecMatrixPointWiseMontgomery(&t1, &mat, &s1hat)
	polyVecKReduce(&t1)
	polyVecKInvNTTToMont(&t1)

	/* Add noise vector s2 */
	polyVecKAdd(&t1, &t1, &s2)

	/* Extract t1 and write public key */
	polyVecKCAddQ(&t1)
	polyVecKPower2Round(&t1, &t0, &t1)
	packPk(pk, rho, &t1)

	/* Compute tr = CRH(rho, t1) and write secret key */
	copy(tr[:], sha3.SumSHAKE256(pk[:], TR_BYTES))
	packSk(sk, rho, tr, key, &t0, &s1, &s2)

	return seed, nil
}

// signMaxAttempts bounds the rejection-sampling loop in
// cryptoSignSignatureAttempts. FIPS 204 loops until a candidate is
// accepted; for ML-DSA-87 a candidate is accepted with probability about
// 0.26 per attempt (3.85 expected attempts, FIPS 204 Table 2), and that
// probability does not depend on the key as long as s1 and s2 are in
// range, which validateSecretKeyVecs guarantees. The chance that a valid
// key needs more than 1024 attempts is below 0.74^1024 < 2^-440, so the
// bound never fires in honest use. It exists so that a secret key whose
// other fields are adversarial (for example a t0 chosen to force more than
// OMEGA hints on most attempts) yields ErrSigningFailed instead of
// spinning.
const signMaxAttempts = 1024

func cryptoSignSignatureInternal(sig, m []uint8, pre []uint8, rnd [RND_BYTES]uint8, sk *[CRYPTO_SECRET_KEY_BYTES]uint8) error {
	return cryptoSignSignatureAttempts(sig, m, pre, rnd, sk, signMaxAttempts)
}

// cryptoSignSignatureAttempts is the FIPS 204 Algorithm 7 loop with an
// attempt bound. It rejects a secret key whose s1 or s2 has a coefficient
// outside [-ETA, ETA] before doing any work.
func cryptoSignSignatureAttempts(sig, m []uint8, pre []uint8, rnd [RND_BYTES]uint8, sk *[CRYPTO_SECRET_KEY_BYTES]uint8, maxAttempts int) error {
	var rho, key [SEED_BYTES]uint8
	var tr [TR_BYTES]uint8
	var mu, rhoPrime [CRH_BYTES]uint8
	var s1, y, z polyVecL
	var mat [K]polyVecL
	var s2, t0, w1, h, w0 polyVecK
	var cp poly
	var nonce uint16

	unpackSk(&rho, &tr, &key, &t0, &s1, &s2, sk)

	// Zeroize secret temporaries on every return, including a rejected key.
	// Go's GC may copy values before zeroization, but this still reduces
	// the window for secrets persisting in freed memory.
	defer func() {
		zeroBytes(key[:])
		zeroBytes(rhoPrime[:])
		zeroPolyVecL(&s1)
		zeroPolyVecK(&s2)
		zeroPolyVecK(&t0)
		// The mask y and the response z = y + c*s1 of the last attempt.
		// z is copied into sig before this runs when the attempt was
		// accepted.
		zeroPolyVecL(&y)
		zeroPolyVecL(&z)
	}()

	// The defer above must stay ahead of this return: it is what wipes the
	// unpacked key when validation rejects it.
	if err := validateSecretKeyVecs(&s1, &s2); err != nil {
		return err
	}

	/* Compute mu = CRH(tr, 0, ctxlen, ctx, msg) */
	state := getShake256()
	defer putShake256(state)
	_, _ = state.Write(tr[:])
	_, _ = state.Write(pre)
	_, _ = state.Write(m)
	_, _ = state.Read(mu[:]) // ShakeHash.Read never returns an error

	/* Compute rhoprime = CRH(key, rnd, mu) */
	state.Reset() // Reuse pooled hasher
	_, _ = state.Write(key[:])
	_, _ = state.Write(rnd[:])
	_, _ = state.Write(mu[:])
	_, _ = state.Read(rhoPrime[:]) // ShakeHash.Read never returns an error

	/* Expand matrix and transform vectors */
	if err := polyVecMatrixExpand(&mat, &rho); err != nil {
		//coverage:ignore
		//rationale: polyVecMatrixExpand's sha3 operations never return errors
		return err
	}
	polyVecLNTT(&s1)
	polyVecKNTT(&s2)
	polyVecKNTT(&t0)

	attempts := 0
rej:
	if attempts >= maxAttempts {
		return cryptoerrors.ErrSigningFailed
	}
	attempts++

	/* Sample intermediate vector y */
	polyVecLUniformGamma1(&y, rhoPrime, nonce)
	nonce++

	/* Matrix-vector multiplication */
	z = y
	polyVecLNTT(&z)
	polyVecMatrixPointWiseMontgomery(&w1, &mat, &z)
	polyVecKReduce(&w1)
	polyVecKInvNTTToMont(&w1)

	/* Decompose w and call the random oracle */
	polyVecKCAddQ(&w1)
	polyVecKDecompose(&w1, &w0, &w1)
	if err := polyVecKPackW1(sig[:K*POLY_W1_PACKED_BYTES], &w1); err != nil {
		//coverage:ignore
		//rationale: sig buffer is always correctly sized for K*POLY_W1_PACKED_BYTES
		return err
	}

	state.Reset() // Reuse pooled hasher
	if _, err := state.Write(mu[:]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return err
	}
	if _, err := state.Write(sig[:K*POLY_W1_PACKED_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return err
	}
	if _, err := state.Read(sig[:C_TILDE_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Read never returns an error for XOF
		return err
	}
	if err := polyChallenge(&cp, sig[:C_TILDE_BYTES]); err != nil {
		//coverage:ignore
		//rationale: polyChallenge's sha3 operations never return errors
		return err
	}
	polyNTT(&cp)

	/* Compute z, reject if it reveals secret */
	polyVecLPointWisePolyMontgomery(&z, &cp, &s1)
	polyVecLInvNTTToMont(&z)
	polyVecLAdd(&z, &z, &y)
	polyVecLReduce(&z)
	if polyVecLChkNorm(&z, GAMMA1-BETA) != 0 {
		goto rej
	}

	/* Check that subtracting cs2 does not change high bits of w and low bits
	 * do not reveal secret information */
	polyVecKPointWisePolyMontgomery(&h, &cp, &s2)
	polyVecKInvNTTToMont(&h)
	polyVecKSub(&w0, &w0, &h)
	polyVecKReduce(&w0)
	if polyVecKChkNorm(&w0, GAMMA2-BETA) != 0 {
		goto rej
	}

	/* Compute hints for w1 */
	polyVecKPointWisePolyMontgomery(&h, &cp, &t0)
	polyVecKInvNTTToMont(&h)
	polyVecKReduce(&h)
	if polyVecKChkNorm(&h, GAMMA2) != 0 {
		//coverage:ignore
		//rationale: unreachable for any decodable t0: each coefficient of c*t0 is a sum of TAU terms of magnitude at most 2^(D-1), so its norm is at most TAU*2^(D-1) = 245760 < GAMMA2 = 261888
		goto rej
	}

	polyVecKAdd(&w0, &w0, &h)
	n := polyVecKMakeHint(&h, &w0, &w1)
	if n > OMEGA {
		goto rej
	}
	var c [C_TILDE_BYTES]uint8
	copy(c[:], sig[:C_TILDE_BYTES])
	if err := packSig(sig[:CRYPTO_BYTES], c, &z, &h); err != nil {
		//coverage:ignore
		//rationale: packSig only fails for invalid buffer size, but sig is always correctly sized
		return err
	}
	return nil
}

// cryptoSignSignature is the standard hedged-signing entry point. It
// reads RND_BYTES from crypto/rand and calls
// [cryptoSignSignatureWithRnd]. Per FIPS 204 §3.4, hedged (randomised)
// signing reduces side-channel and fault-injection leverage relative
// to the deterministic variant; all public ML-DSA-87 signing in this
// library uses this path. (TOB-QRLLIB-6.)
//
// Callers needing an explicit rnd value (the crypto.Signer.Sign
// caller-supplied io.Reader path; ACVP / KAT determinism tests with
// rnd=zero) call [cryptoSignSignatureWithRnd] directly.
func cryptoSignSignature(sig, m []uint8, ctx []uint8, sk *[CRYPTO_SECRET_KEY_BYTES]uint8) error {
	var rnd [RND_BYTES]uint8
	if _, err := rand.Read(rnd[:]); err != nil {
		//coverage:ignore
		//rationale: crypto/rand.Read only fails if system entropy source is broken
		return cryptoerrors.ErrSeedGeneration
	}
	return cryptoSignSignatureWithRnd(sig, m, ctx, sk, rnd)
}

// cryptoSignSignatureWithRnd signs m using the explicit rnd value
// (FIPS 204 §3.4; rnd is mixed into the deterministic signing nonce).
// Pass an all-zero rnd for FIPS-204-deterministic signing (used by
// ACVP / KAT vectors); pass entropy from crypto/rand or an
// authenticated source for hedged signing. The crypto.Signer wrapper
// uses this path when the caller supplies an io.Reader.
func cryptoSignSignatureWithRnd(sig, m []uint8, ctx []uint8, sk *[CRYPTO_SECRET_KEY_BYTES]uint8, rnd [RND_BYTES]uint8) error {
	if len(ctx) > 255 {
		return cryptoerrors.ErrInvalidContext
	}
	pre := make([]uint8, len(ctx)+2)
	pre[0] = 0
	pre[1] = uint8(len(ctx))
	copy(pre[2:], ctx)
	return cryptoSignSignatureInternal(sig, m, pre[:], rnd, sk)
}

// attached sig wrappers
func cryptoSign(msg []uint8, ctx []uint8, sk *[CRYPTO_SECRET_KEY_BYTES]uint8) ([]uint8, error) {
	sm := make([]uint8, CRYPTO_BYTES+len(msg))
	copy(sm[CRYPTO_BYTES:], msg)
	err := cryptoSignSignature(sm[:CRYPTO_BYTES], sm[CRYPTO_BYTES:], ctx, sk)
	if err != nil {
		for i := range sm {
			sm[i] = 0
		}
		return nil, err
	}
	return sm, nil
}

func cryptoSignVerifyInternal(sig [CRYPTO_BYTES]uint8, m []uint8, pre []uint8, pk *[CRYPTO_PUBLIC_KEY_BYTES]uint8) (bool, error) {
	var buf [K * POLY_W1_PACKED_BYTES]uint8
	var rho [SEED_BYTES]uint8
	var mu [CRH_BYTES]uint8
	var c, c2 [C_TILDE_BYTES]uint8
	var cp poly
	var mat [K]polyVecL
	var z polyVecL
	var t1, w1, h polyVecK

	unpackPk(&rho, &t1, pk)
	if unpackSig(&c, &z, &h, sig) != 0 {
		return false, nil
	}
	if polyVecLChkNorm(&z, GAMMA1-BETA) != 0 {
		return false, nil
	}

	/* Compute CRH(H(rho, t1), pre, msg) */
	copy(mu[:TR_BYTES], sha3.SumSHAKE256(pk[:CRYPTO_PUBLIC_KEY_BYTES], TR_BYTES))
	state := getShake256()
	defer putShake256(state)
	if _, err := state.Write(mu[:TR_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return false, err
	}
	if _, err := state.Write(pre); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return false, err
	}
	if _, err := state.Write(m); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return false, err
	}
	if _, err := state.Read(mu[:CRH_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Read never returns an error for XOF
		return false, err
	}

	/* Matrix-vector multiplication; compute Az - c2^dt1 */
	if err := polyChallenge(&cp, c[:]); err != nil {
		//coverage:ignore
		//rationale: polyChallenge's sha3 operations never return errors
		return false, err
	}
	if err := polyVecMatrixExpand(&mat, &rho); err != nil {
		//coverage:ignore
		//rationale: polyVecMatrixExpand's sha3 operations never return errors
		return false, err
	}

	polyVecLNTT(&z)
	polyVecMatrixPointWiseMontgomery(&w1, &mat, &z)

	polyNTT(&cp)
	polyVecKShiftL(&t1)
	polyVecKNTT(&t1)
	polyVecKPointWisePolyMontgomery(&t1, &cp, &t1)

	polyVecKSub(&w1, &w1, &t1)
	polyVecKReduce(&w1)
	polyVecKInvNTTToMont(&w1)

	/* Reconstruct w1 */
	polyVecKCAddQ(&w1)
	polyVecKUseHint(&w1, &w1, &h)
	if err := polyVecKPackW1(buf[:], &w1); err != nil {
		//coverage:ignore
		//rationale: buf is always correctly sized for K*POLY_W1_PACKED_BYTES
		return false, err
	}

	/* Call random oracle and verify challenge */
	state.Reset() // Reuse pooled hasher
	if _, err := state.Write(mu[:CRH_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return false, err
	}
	if _, err := state.Write(buf[:K*POLY_W1_PACKED_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Write never returns an error per Go's hash.Hash contract
		return false, err
	}
	if _, err := state.Read(c2[:C_TILDE_BYTES]); err != nil {
		//coverage:ignore
		//rationale: sha3.ShakeHash.Read never returns an error for XOF
		return false, err
	}

	// Use constant-time comparison to prevent timing side-channel attacks
	return subtle.ConstantTimeCompare(c[:], c2[:]) == 1, nil
}

func cryptoSignVerify(sig [CRYPTO_BYTES]uint8, m []uint8, ctx []uint8, pk *[CRYPTO_PUBLIC_KEY_BYTES]uint8) (bool, error) {
	// Defense-in-depth nil-check (TOB-QRLLIB-11). The public Verify/Open
	// wrappers also check, but this internal entry point is reachable
	// from crypto.Signer (via cryptoSign etc.) and any future caller.
	if pk == nil {
		return false, cryptoerrors.ErrPublicKeyNil
	}
	if len(ctx) > 255 {
		return false, cryptoerrors.ErrInvalidContext
	}

	pre := make([]uint8, len(ctx)+2)
	pre[0] = 0
	pre[1] = uint8(len(ctx))
	copy(pre[2:], ctx)

	return cryptoSignVerifyInternal(sig, m, pre[:], pk)
}

func cryptoSignOpen(sm []uint8, ctx []uint8, pk *[CRYPTO_PUBLIC_KEY_BYTES]uint8) ([]uint8, error) {
	// Defense-in-depth nil-check (TOB-QRLLIB-11); see cryptoSignVerify.
	if pk == nil {
		return nil, cryptoerrors.ErrPublicKeyNil
	}
	if len(sm) < CRYPTO_BYTES {
		return nil, cryptoerrors.ErrInvalidSignatureSize
	}

	var sig [CRYPTO_BYTES]uint8
	msg := make([]uint8, len(sm)-CRYPTO_BYTES)

	copy(sig[:], sm)
	copy(msg, sm[CRYPTO_BYTES:])

	result, err := cryptoSignVerify(sig, msg, ctx, pk)
	if err != nil {
		return nil, err
	}
	if !result {
		return nil, cryptoerrors.ErrInvalidSignature
	}

	return msg, nil
}
