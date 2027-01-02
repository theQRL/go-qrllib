package common

import (
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/theQRL/go-qrllib/crypto/ml_dsa_87"
	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
	"github.com/theQRL/go-qrllib/wallet/common/wallettype"
)

// UnsafeGetAddress hashes a descriptor and public key that the caller has
// already validated, including key length and strength. Wallets use it for
// their own generated keys. Use [GetAddress] for untrusted inputs.
func UnsafeGetAddress(pk []byte, desc descriptor.Descriptor) [AddressSize]byte {
	//noinspection GoBoolExpressions
	if AddressSize > 64 {
		//coverage:ignore
		//rationale: compile-time assertion, AddressSize is a constant (64) which is <= 64
		panic("AddressSize must be <= 64")
	}

	sh := sha3.NewSHAKE256()
	_, _ = sh.Write(desc.ToBytes())
	_, _ = sh.Write(pk)

	var addr [AddressSize]byte
	_, _ = sh.Read(addr[:]) // take the first N bytes
	return addr
}

// GetAddress derives an address from a caller-supplied public key. It rejects
// unsupported descriptors, incorrect key lengths and weak ML-DSA-87 keys.
func GetAddress(pk []byte, desc descriptor.Descriptor) ([AddressSize]byte, error) {
	var addr [AddressSize]byte
	wt := wallettype.WalletType(desc.Type())
	if !desc.IsValid() || wt != wallettype.ML_DSA_87 {
		return addr, fmt.Errorf(ErrInvalidDescriptor, wt)
	}
	if len(pk) != MLDSA87PKSize {
		return addr, fmt.Errorf(ErrInvalidPKSize, wt, len(pk), MLDSA87PKSize)
	}

	// The length check above makes this array conversion safe. Validate and hash the same copy.
	key := [MLDSA87PKSize]byte(pk)
	if err := ml_dsa_87.ValidatePublicKey(&key); err != nil {
		return addr, fmt.Errorf(ErrWeakPublicKey, wt, err)
	}
	return UnsafeGetAddress(key[:], desc), nil
}

/*
EIP-55-style mixed-case checksum (QRL variant).

Identical algorithm across @theqrl/wallet.js, go-qrllib, and rust-qrllib so the
same address bytes produce the same checksummed string in every implementation:

  - Hash:  SHAKE-256 of the UTF-8 bytes of the 128-character lowercase hex
           (no "Q" prefix), with dkLen = AddressSize, giving exactly one nibble
           per hex character.
  - Rule:  for each hex character, if it is a letter ('a'-'f') and the
           corresponding nibble of the hash is >= 8, uppercase it; otherwise
           leave it lowercase.
  - "Q":   always uppercase on output; not part of the checksum input. Input
           parsing accepts uppercase "Q" only on the strict check
           (IsValidChecksumAddress) and continues to require "Q" on
           IsValidAddress (matching the prior Go convention).

IsValidAddress accepts all-lowercase, all-uppercase, and correctly-checksummed
mixed-case hex bodies. Mixed-case bodies whose checksum does not validate are
rejected, mirroring how Ethereum tooling treats EIP-55 addresses.
*/

const hexLen = AddressSize * 2

// checksummedHex computes the canonical mixed-case form of a 128-character
// lowercase hex body. Internal helper; assumes lowerHex is exactly hexLen
// lowercase hex characters.
func checksummedHex(lowerHex string) string {
	sh := sha3.NewSHAKE256()
	_, _ = sh.Write([]byte(lowerHex))
	var hash [AddressSize]byte
	_, _ = sh.Read(hash[:])

	out := make([]byte, len(lowerHex))
	for i := 0; i < len(lowerHex); i++ {
		c := lowerHex[i]
		if c >= 'a' && c <= 'f' {
			var nibble byte
			if i&1 == 0 {
				nibble = hash[i>>1] >> 4
			} else {
				nibble = hash[i>>1] & 0x0f
			}
			if nibble >= 8 {
				out[i] = c - ('a' - 'A')
				continue
			}
		}
		out[i] = c
	}
	return string(out)
}

// ToChecksumAddress returns the EIP-55-style mixed-case checksummed string
// form of an address. The returned string always uses uppercase "Q".
func ToChecksumAddress(addr [AddressSize]byte) string {
	return "Q" + checksummedHex(hex.EncodeToString(addr[:]))
}

// IsValidAddress validates a QRL address string.
//
// A valid address has the format "Q" followed by AddressSize*2 hex characters.
// The hex body must be one of:
//   - all lowercase (case-uniform), or
//   - all uppercase (case-uniform), or
//   - mixed-case matching the EIP-55-style checksum (see checksummedHex).
//
// Mixed-case strings that do not match the checksum are rejected. This is the
// permissive check; use IsValidChecksumAddress to require a properly
// checksummed string.
func IsValidAddress(addr string) bool {
	// Check length: "Q" prefix + hex-encoded address (2 chars per byte)
	expectedLen := 1 + hexLen
	if len(addr) != expectedLen {
		return false
	}

	// Check Q prefix
	if addr[0] != 'Q' {
		return false
	}

	body := addr[1:]
	if _, err := hex.DecodeString(body); err != nil {
		return false
	}

	lower := strings.ToLower(body)
	if body == lower || body == strings.ToUpper(body) {
		return true
	}
	// Mixed case — must satisfy the EIP-55-style checksum.
	return body == checksummedHex(lower)
}

// IsValidChecksumAddress is the strict check: it returns true only when
// addr exactly matches the canonical checksummed form produced by
// ToChecksumAddress. The "Q" prefix must be uppercase and the hex body
// must match character-for-character. All-lowercase and all-uppercase
// addresses that contain letters return false; digit-only hex bodies have
// no checksum information and return true when the rest of the format is
// valid.
func IsValidChecksumAddress(addr string) bool {
	if len(addr) != 1+hexLen {
		return false
	}
	if addr[0] != 'Q' {
		return false
	}
	body := addr[1:]
	if _, err := hex.DecodeString(body); err != nil {
		return false
	}
	return body == checksummedHex(strings.ToLower(body))
}
