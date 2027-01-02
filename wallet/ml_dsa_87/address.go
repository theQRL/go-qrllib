package ml_dsa_87

import "github.com/theQRL/go-qrllib/wallet/common"

// GetMLDSA87Address derives the QRL address for pk, rejecting invalid
// descriptors and weak public keys even if pk was built without [BytesToPK].
func GetMLDSA87Address(pk PK, descriptor Descriptor) ([common.AddressSize]uint8, error) {
	return common.GetAddress(pk[:], descriptor.ToDescriptor())
}
