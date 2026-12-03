package mlkem1024_test

import (
	"errors"
	"testing"

	cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"
	"github.com/theQRL/go-qrllib/crypto/mlkem1024"
)

func TestNilAndUninitialisedReceiversDoNotPanic(t *testing.T) {
	ct := make([]byte, mlkem1024.CiphertextSize)

	t.Run("nil DecapsulationKey", func(t *testing.T) {
		var dk *mlkem1024.DecapsulationKey
		if _, err := dk.Decapsulate(ct); !errors.Is(err, cryptoerrors.ErrSecretKeyNil) {
			t.Errorf("Decapsulate on nil: err = %v, want ErrSecretKeyNil", err)
		}
		if dk.EncapsulationKey() != nil {
			t.Error("EncapsulationKey on nil returned non-nil")
		}
		if dk.Bytes() != nil {
			t.Error("Bytes on nil returned non-nil")
		}
		dk.Zeroize()
	})

	t.Run("zero-value DecapsulationKey", func(t *testing.T) {
		dk := &mlkem1024.DecapsulationKey{}
		if _, err := dk.Decapsulate(ct); !errors.Is(err, cryptoerrors.ErrKeyUninitialised) {
			t.Errorf("Decapsulate on zero value: err = %v, want ErrKeyUninitialised", err)
		}
		if dk.EncapsulationKey() != nil {
			t.Error("EncapsulationKey on zero value returned non-nil")
		}
		if dk.Bytes() != nil {
			t.Error("Bytes on zero value returned non-nil")
		}
		dk.Zeroize()
	})

	t.Run("nil EncapsulationKey", func(t *testing.T) {
		var ek *mlkem1024.EncapsulationKey
		if _, _, err := ek.Encapsulate(); !errors.Is(err, cryptoerrors.ErrPublicKeyNil) {
			t.Errorf("Encapsulate on nil: err = %v, want ErrPublicKeyNil", err)
		}
		if ek.Bytes() != nil {
			t.Error("Bytes on nil returned non-nil")
		}
	})

	t.Run("zero-value EncapsulationKey", func(t *testing.T) {
		ek := &mlkem1024.EncapsulationKey{}
		if _, _, err := ek.Encapsulate(); !errors.Is(err, cryptoerrors.ErrInvalidPublicKey) {
			t.Errorf("Encapsulate on zero value: err = %v, want ErrInvalidPublicKey", err)
		}
		if ek.Bytes() != nil {
			t.Error("Bytes on zero value returned non-nil")
		}
	})
}
