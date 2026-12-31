package xmss

import cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"

type Height uint8

// ToHeight converts a uint8 to a Height, returning an error if invalid.
// Valid heights are even numbers from 2 to MaxHeight (30).
func ToHeight(val uint8) (Height, error) {
	h := Height(val)
	if !h.IsValid() {
		return 0, cryptoerrors.ErrInvalidHeight
	}
	return h, nil
}

// UInt32ToHeight converts a uint32 to a Height, returning an error if invalid.
func UInt32ToHeight(val uint32) (Height, error) {
	if val > MaxHeight {
		return 0, cryptoerrors.ErrInvalidHeight
	}
	return ToHeight(uint8(val))
}

// HeightFromDescriptorByte extracts a Height from a descriptor byte.
// Returns an error if the extracted height is invalid.
func HeightFromDescriptorByte(val uint8) (Height, error) {
	return ToHeight((val & 0x0f) << 1)
}

// ToDescriptorByte converts the height to its descriptor byte representation.
// Returns an error if the height is invalid.
func (h Height) ToDescriptorByte() (byte, error) {
	if !h.IsValid() {
		return 0, cryptoerrors.ErrInvalidHeight
	}
	return uint8((h >> 1) & 0x0f), nil
}

func (h Height) ToUInt32() uint32 {
	return uint32(h)
}

func (h Height) IsValid() bool {
	if h > MaxHeight || h < 2 || h%2 != 0 {
		return false
	}
	return true
}

// GetHeightFromSigSize calculates the tree height from a signature size.
// Returns an error if the signature size is invalid or wotsParamW is not
// the supported width, WOTSParamW (16); the width is a caller-supplied value
// and must not reach the NewWOTSParams tripwire.
//
// sigSize is a uint32: a caller holding a slice must check that its length
// is at most MaxSignatureSize before converting it.
func GetHeightFromSigSize(sigSize, wotsParamW uint32) (Height, error) {
	if wotsParamW != WOTSParamW {
		return 0, cryptoerrors.ErrUnsupportedParameterSet
	}
	wotsParam := NewWOTSParams(WOTSParamN, wotsParamW)
	signatureBaseSize := calculateSignatureBaseSize(wotsParam.keySize)
	if sigSize < signatureBaseSize {
		return 0, cryptoerrors.ErrInvalidSignatureSize
	}

	if (sigSize-4)%32 != 0 {
		return 0, cryptoerrors.ErrInvalidSignatureSize
	}

	return UInt32ToHeight((sigSize - signatureBaseSize) / 32)
}
