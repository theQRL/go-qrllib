package wallet

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"
	"github.com/theQRL/go-qrllib/wallet/common"
	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
	"github.com/theQRL/go-qrllib/wallet/common/wallettype"
	"github.com/theQRL/go-qrllib/wallet/ml_dsa_87"
	"github.com/theQRL/go-qrllib/wallet/sphincsplus_256s"
)

func TestAddressRejectsWeakMLDSA87Keys(t *testing.T) {
	desc := descriptor.Descriptor{byte(wallettype.ML_DSA_87), 0, 0}
	for _, value := range []byte{0x00, 0xff} {
		pk := bytes.Repeat([]byte{value}, ml_dsa_87.PKSize)
		check := func(name string, addr [common.AddressSize]byte, err error) {
			t.Helper()
			if !errors.Is(err, cryptoerrors.ErrWeakPublicKey) || addr != [common.AddressSize]byte{} {
				t.Errorf("%s with repeated %02x: expected no address and ErrWeakPublicKey, got %x, %v", name, value, addr, err)
			}
		}

		addr, err := GetAddressFromPKAndDescriptor(pk, desc)
		check("GetAddressFromPKAndDescriptor", addr, err)
		addr, err = common.GetAddress(pk, desc)
		check("common.GetAddress", addr, err)
		// PK is an array, so callers can construct one without BytesToPK.
		addr, err = ml_dsa_87.GetMLDSA87Address(ml_dsa_87.PK(pk), ml_dsa_87.Descriptor(desc))
		check("GetMLDSA87Address", addr, err)
	}
}

func TestGetAddressFromPKAndDescriptor_InvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		name        string
		desc        descriptor.Descriptor
		size        int
		wantSizeErr bool
	}{
		{"short public key", descriptor.Descriptor{1, 0, 0}, ml_dsa_87.PKSize - 1, true},
		{"long public key", descriptor.Descriptor{1, 0, 0}, ml_dsa_87.PKSize + 1, true},
		{"reserved type", descriptor.Descriptor{0, 0, 0}, ml_dsa_87.PKSize, false},
		{"reserved type before key size", descriptor.Descriptor{0, 0, 0}, 32, false},
		{"unknown type", descriptor.Descriptor{255, 0, 0}, ml_dsa_87.PKSize, false},
		{"first metadata byte", descriptor.Descriptor{1, 1, 0}, ml_dsa_87.PKSize, false},
		{"second metadata byte", descriptor.Descriptor{1, 0, 1}, ml_dsa_87.PKSize, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pk := bytes.Repeat([]byte{0x42}, tc.size)
			addr, err := GetAddressFromPKAndDescriptor(pk, tc.desc)
			if addr != [common.AddressSize]byte{} {
				t.Errorf("invalid input returned an address: %x", addr)
			}

			// Compare the wrapped cause. The outer message mentions both inputs.
			wt := wallettype.WalletType(tc.desc.Type())
			want := fmt.Sprintf(common.ErrInvalidDescriptor, wt)
			if tc.wantSizeErr {
				want = fmt.Sprintf(common.ErrInvalidPKSize, wt, tc.size, ml_dsa_87.PKSize)
			}
			if cause := errors.Unwrap(err); cause == nil || cause.Error() != want {
				t.Errorf("got %v, want an error wrapping %q", err, want)
			}
		})
	}
}

func TestGetAddressFromPKAndDescriptor_MLDSA87(t *testing.T) {
	wallet, err := ml_dsa_87.NewWallet()
	if err != nil {
		t.Fatalf("failed to create wallet: %v", err)
	}

	pk := wallet.GetPK()
	desc := wallet.GetDescriptor().ToDescriptor()

	addr, err := GetAddressFromPKAndDescriptor(pk[:], desc)
	if err != nil {
		t.Fatalf("GetAddressFromPKAndDescriptor failed: %v", err)
	}

	walletAddr := wallet.GetAddress()
	if addr != walletAddr {
		t.Error("address mismatch between GetAddressFromPKAndDescriptor and wallet.GetAddress")
	}
}

func TestGetAddressFromPKAndDescriptor_RejectsSPHINCS(t *testing.T) {
	wallet, err := sphincsplus_256s.NewWallet()
	if err != nil {
		t.Fatalf("failed to create wallet: %v", err)
	}

	pk := wallet.GetPK()
	desc := wallet.GetDescriptor().ToDescriptor()

	if _, err := GetAddressFromPKAndDescriptor(pk[:], desc); err == nil {
		t.Fatal("GetAddressFromPKAndDescriptor accepted reserved SPHINCS+ descriptor")
	}
}

func TestGetAddressFromPKAndDescriptor_CrossAlgorithm(t *testing.T) {
	mlWallet, _ := ml_dsa_87.NewWallet()
	sphincsWallet, _ := sphincsplus_256s.NewWallet()

	mlPK := mlWallet.GetPK()
	sphincsPK := sphincsWallet.GetPK()

	mlAddr, err := GetAddressFromPKAndDescriptor(mlPK[:], mlWallet.GetDescriptor().ToDescriptor())
	if err != nil {
		t.Fatalf("GetAddressFromPKAndDescriptor failed for ML-DSA-87: %v", err)
	}

	if _, err := GetAddressFromPKAndDescriptor(sphincsPK[:], sphincsWallet.GetDescriptor().ToDescriptor()); err == nil {
		t.Fatal("GetAddressFromPKAndDescriptor accepted reserved SPHINCS+ descriptor")
	}
	if mlAddr == sphincsWallet.GetAddress() {
		t.Error("ML-DSA top-level address should differ from package-local SPHINCS+ address")
	}
}
