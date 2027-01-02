package wallet

import (
	"fmt"

	"github.com/theQRL/go-qrllib/wallet/common"
	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
)

// GetAddressFromPKAndDescriptor validates the public key and wallet descriptor
// before deriving the address. It wraps errors from [common.GetAddress] so
// callers can use errors.Is to identify a weak public key.
func GetAddressFromPKAndDescriptor(pk []uint8, desc descriptor.Descriptor) ([common.AddressSize]uint8, error) {
	addr, err := common.GetAddress(pk, desc)
	if err != nil {
		return addr, fmt.Errorf("invalid pk or descriptor: %w", err)
	}
	return addr, nil
}
