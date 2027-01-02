package common

import (
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
)

type Seed [SeedSize]byte

func ToSeed(seedBytes []byte) (Seed, error) {
	var seed Seed

	if len(seedBytes) != SeedSize {
		return seed, fmt.Errorf("invalid seed size %d, expected %d", len(seedBytes), SeedSize)
	}

	copy(seed[:], seedBytes)
	return seed, nil
}

func (s Seed) ToBytes() []byte {
	return s[:]
}

// HashSHAKE256_32 returns SHAKE256(descriptor || seed, 32): the first 32
// bytes of SHAKE-256 output over the 3-byte wallet descriptor followed by the
// raw seed bytes, with no other prefix or separator. It is the ML-DSA-87
// key-generation seed; see the package doc "Seed Derivation" section.
//
// The XOF output is read straight into the returned array, so the length is
// fixed by the type and no slice-to-array conversion is needed by callers.
func (s Seed) HashSHAKE256_32(d descriptor.Descriptor) [32]byte {
	var out [32]byte
	hashSHAKE256Into(out[:], d, &s)
	return out
}

// HashSHAKE256_96 returns SHAKE256(descriptor || seed, 96) for the
// experimental SPHINCS+-256s wallet.
func (s Seed) HashSHAKE256_96(d descriptor.Descriptor) [96]byte {
	var out [96]byte
	hashSHAKE256Into(out[:], d, &s)
	return out
}

func hashSHAKE256Into(out []byte, d descriptor.Descriptor, seed *Seed) {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(d[:])    // SHAKE.Write never returns an error
	_, _ = h.Write(seed[:]) // SHAKE.Write never returns an error
	_, _ = h.Read(out)      // SHAKE.Read always fills the buffer and never returns an error
}

// trimHexPrefix removes at most one leading "0x"/"0X".
//
// At most one is the point. Chaining TrimPrefix("0X") into TrimPrefix("0x")
// strips a doubled prefix, so "0X0x" + a valid body would parse here while the
// wallet-level constructors — which strip exactly one — reject it. A doubled
// prefix is not a valid text form for any field in this library, and the two
// layers disagreeing about it is the entry-point divergence this package
// exists to prevent.
func trimHexPrefix(s string) string {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		return s[2:]
	}
	return s
}

func HexStrToSeed(hexStr string) (Seed, error) {
	hexStr = trimHexPrefix(hexStr)

	seedBytes, err := hex.DecodeString(hexStr)
	if err != nil {
		return Seed{}, err
	}
	return ToSeed(seedBytes)
}
