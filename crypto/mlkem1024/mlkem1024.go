// Package mlkem1024 provides ML-KEM-1024 key encapsulation primitives as defined in FIPS 203.
package mlkem1024

import (
	"fmt"

	cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"
	"github.com/theQRL/go-qrllib/crypto/internal/mlkem1024"
)

const (
	// SeedSize is the size in bytes of the seed used to deterministically generate
	// an ML-KEM-1024 decapsulation key.
	SeedSize = 64

	// SharedKeySize is the size in bytes of an ML-KEM-1024 shared secret.
	SharedKeySize = 32

	// CiphertextSize is the size in bytes of an ML-KEM-1024 ciphertext.
	CiphertextSize = 1568

	// EncapsulationKeySize is the size in bytes of an encoded ML-KEM-1024
	// encapsulation key.
	EncapsulationKeySize = 1568
)

// DecapsulationKey is an ML-KEM-1024 private key used to decapsulate
// ciphertexts and recover shared secrets.
type DecapsulationKey struct {
	key *mlkem1024.DecapsulationKey
}

// NewDecapsulationKey returns the decapsulation key deterministically generated
// from seed, which must be a SeedSize-byte value in d || z form.
func NewDecapsulationKey(seed []byte) (*DecapsulationKey, error) {
	key, err := mlkem1024.NewDecapsulationKey(seed)
	if err != nil {
		return nil, err
	}
	return &DecapsulationKey{key}, nil
}

// Decapsulate recovers the shared secret from an ML-KEM-1024 ciphertext using
// the decapsulation key.
func (dk *DecapsulationKey) Decapsulate(ciphertext []byte) (sharedKey []byte, err error) {
	if dk == nil {
		return nil, cryptoerrors.ErrSecretKeyNil
	}
	if dk.key == nil {
		return nil, cryptoerrors.ErrKeyUninitialised
	}
	return dk.key.Decapsulate(ciphertext)
}

// EncapsulationKey returns the public encapsulation key corresponding to dk,
// or nil if dk is nil or uninitialised.
func (dk *DecapsulationKey) EncapsulationKey() *EncapsulationKey {
	if dk == nil || dk.key == nil {
		return nil
	}
	return &EncapsulationKey{dk.key.EncapsulationKey()}
}

// Bytes returns the decapsulation key seed in d || z form, or nil if dk is
// nil or uninitialised.
func (dk *DecapsulationKey) Bytes() []byte {
	if dk == nil || dk.key == nil {
		return nil
	}
	return dk.key.Bytes()
}

// Zeroize overwrites the decapsulation key's secret material with zeros on a
// best-effort basis (see [github.com/theQRL/go-qrllib/SECURITY.md] on the
// guarantee boundary under Go's memory model). Use it when the key is no
// longer needed. Calling Zeroize on a nil or uninitialised key is a no-op.
func (dk *DecapsulationKey) Zeroize() {
	if dk == nil || dk.key == nil {
		return
	}
	dk.key.Zeroize()
}

// EncapsulationKey is an ML-KEM-1024 public key used to encapsulate shared
// secrets for the corresponding decapsulation key.
type EncapsulationKey struct {
	key *mlkem1024.EncapsulationKey
}

// NewEncapsulationKey constructs an encapsulation key from its
// EncapsulationKeySize-byte encoded form.
func NewEncapsulationKey(ekBytes []byte) (*EncapsulationKey, error) {
	key, err := mlkem1024.NewEncapsulationKey(ekBytes)
	if err != nil {
		return nil, err
	}
	return &EncapsulationKey{key}, nil
}

// Encapsulate produces a shared secret and ciphertext pair using this
// encapsulation key.
func (ek *EncapsulationKey) Encapsulate() (sharedKey, ciphertext []byte, err error) {
	if ek == nil {
		return nil, nil, cryptoerrors.ErrPublicKeyNil
	}
	if ek.key == nil {
		return nil, nil, fmt.Errorf("ml-kem-1024: %w", cryptoerrors.ErrInvalidPublicKey)
	}
	return ek.key.Encapsulate()
}

// Bytes returns the encoded form of the encapsulation key, or nil if ek is
// nil or uninitialised.
func (ek *EncapsulationKey) Bytes() []byte {
	if ek == nil || ek.key == nil {
		return nil
	}
	return ek.key.Bytes()
}

// GenerateKey generates a new ML-KEM-1024 decapsulation key.
func GenerateKey() (*DecapsulationKey, error) {
	key, err := mlkem1024.GenerateKey()
	if err != nil {
		//coverage:ignore
		//rationale: internal GenerateKey only errors if crypto/rand.Read fails (system entropy broken)
		return nil, err
	}
	return &DecapsulationKey{key}, nil
}
