package sphincsplus_256s

import (
	"fmt"

	"github.com/theQRL/go-qrllib/wallet/common"
	"github.com/theQRL/go-qrllib/wallet/common/wallettype"
)

// GetSphincsPlus256sAddress returns [common.ErrWalletTypeNotIssuable] while
// the SPHINCS+ wallet type is reserved, just like the wallet constructors.
func GetSphincsPlus256sAddress(pk PK, descriptor Descriptor) ([common.AddressSize]uint8, error) {
	var address [common.AddressSize]uint8
	if !issuable() {
		return address, fmt.Errorf("%w: %s", common.ErrWalletTypeNotIssuable, wallettype.SPHINCSPLUS_256S)
	}
	if !descriptor.IsValid() {
		return address, fmt.Errorf(common.ErrInvalidDescriptor, wallettype.SPHINCSPLUS_256S)
	}
	return common.UnsafeGetAddress(pk[:], descriptor.ToDescriptor()), nil
}
