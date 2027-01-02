// Package common provides shared types and utilities for QRL wallet implementations.
//
// This package contains:
//
//   - Address validation and generation utilities
//   - Common seed handling for different wallet types
//   - Domain-separated signing-context construction ([SigningContext])
//   - Shared error messages and constants
//
// # Signing Context
//
// [SigningContext] returns the fixed-length byte string
//
//	"ZOND" || SigningContextVersion || descriptor   (8 bytes)
//
// used by wallet packages to bind a signature cryptographically to its
// descriptor. ML-DSA-87 uses it as the FIPS 204 ctx parameter; SPHINCS+-256s
// prepends it to the message. Wallet-type-specific packages call this helper
// internally and callers should not usually need to construct it themselves.
// Bumping SigningContextVersion breaks signature compatibility and requires a
// coordinated consensus activation.
//
// # Address Format
//
// QRL address bytes are generated from public keys with a descriptor prefix.
// The string form used by modern wallet packages prepends "Q" and hex-encodes
// the address bytes. The exact byte format depends on the wallet type:
//
//   - Legacy XMSS (byte form):
//     Descriptor + SHA256(PK) + Checksum (39 bytes total)
//
//   - ML-DSA-87 and SPHINCS+-256s (byte form):
//     SHAKE256(Descriptor || PK)[:64] (64 bytes total)
//
// Addresses are validated using [IsValidAddress]. Both [IsValidAddress] and
// [IsValidChecksumAddress] apply the exact 129-character rule to the string as
// given: no normalization is performed, so surrounding whitespace and a
// lowercase "q" prefix are rejected. Trimming hand-entered text is an
// input-layer concern. For address generation:
//
//   - Use [GetAddress] for untrusted inputs. It validates the descriptor,
//     public key length and ML-DSA-87 key strength.
//   - Use [UnsafeGetAddress] only when the descriptor and public key have already
//     been validated by the caller (wallet implementations rely on this fast-path).
//
// For example:
//
//	if !common.IsValidAddress(addr) {
//	    return errors.New("invalid QRL address")
//	}
//
// # Extended Seed Text Form
//
// [ExtendedSeed.ToHex] emits the canonical text form: lowercase "0x" followed
// by 2*ExtendedSeedSize lowercase hex characters. This is the only form the
// library emits, and it is what the wallet packages' GetHexSeed returns.
//
// [NewExtendedSeedFromHexString] accepts that form unchanged. It removes an
// optional "0x"/"0X" prefix before applying the exact-length check — checking
// the length first would reject the library's own canonical output as a length
// error — and accepts uppercase hex. Whitespace and separator characters are
// rejected; normalizing hand-entered text is an input-layer concern.
//
// # Seed Derivation
//
// QRL wallets use a common 48-byte seed. Every wallet type derives its
// key-generation seed by one rule, domain-separated by the wallet's full 3-byte
// descriptor:
//
//	key_seed = SHAKE-256(descriptor || seed, n)
//
// The input is the 3 descriptor bytes followed by the 48 raw seed bytes (the
// 51-byte extended seed), with no other prefix or separator:
//
//   - ML-DSA-87:     n = 32 ([Seed.HashSHAKE256_32])
//   - SPHINCS+-256s (experimental): n = 96 ([Seed.HashSHAKE256_96])
//
// The descriptor is the one the wallet carries, the same bytes that feed the
// address derivation and the signing context, so wallets that differ in any
// descriptor byte derive unrelated keys from the same seed. Legacy XMSS
// wallets (package legacywallet) use the seed bytes directly.
package common
