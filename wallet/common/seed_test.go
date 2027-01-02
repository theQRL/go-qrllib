package common

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
)

func TestToSeed_Valid(t *testing.T) {
	seedBytes := make([]byte, SeedSize)
	for i := range seedBytes {
		seedBytes[i] = byte(i)
	}

	seed, err := ToSeed(seedBytes)
	if err != nil {
		t.Fatalf("ToSeed failed: %v", err)
	}

	if !bytes.Equal(seed[:], seedBytes) {
		t.Error("seed bytes mismatch")
	}
}

func TestToSeed_InvalidSize(t *testing.T) {
	tests := []struct {
		name string
		size int
	}{
		{"too short", SeedSize - 1},
		{"too long", SeedSize + 1},
		{"empty", 0},
		{"half size", SeedSize / 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seedBytes := make([]byte, tt.size)
			_, err := ToSeed(seedBytes)
			if err == nil {
				t.Errorf("expected error for size %d", tt.size)
			}
		})
	}
}

func TestSeed_ToBytes(t *testing.T) {
	var seed Seed
	for i := range seed {
		seed[i] = byte(i * 3)
	}

	bytes := seed.ToBytes()
	if len(bytes) != SeedSize {
		t.Errorf("ToBytes length: got %d, want %d", len(bytes), SeedSize)
	}

	for i := range seed {
		if bytes[i] != seed[i] {
			t.Errorf("ToBytes mismatch at %d: got %d, want %d", i, bytes[i], seed[i])
		}
	}
}

// Descriptors used by the seed-derivation tests: the default ML-DSA-87 and
// SPHINCS+-256s wallet descriptors.
var (
	testMLDSA87Descriptor  = descriptor.Descriptor{1, 0, 0}
	testSPHINCSDescriptor  = descriptor.Descriptor{0, 0, 0}
	testSpecConformanceHex = "f29f58aff0b00de2844f7e20bd9eeaacc379150043beeb328335817512b29fbb7184da84a092f842b2a06d72a24a5d28"
)

func TestSeed_HashSHAKE256(t *testing.T) {
	var seed Seed
	for i := range seed {
		seed[i] = byte(i)
	}
	d := testSPHINCSDescriptor

	// Test various output sizes
	sizes := []uint32{16, 32, 64, 96, 128}
	for _, size := range sizes {
		hash := seed.HashSHAKE256(d, size)
		if uint32(len(hash)) != size {
			t.Errorf("SHAKE256(%d) size: got %d, want %d", size, len(hash), size)
		}
	}

	// Deterministic
	hash1 := seed.HashSHAKE256(d, 32)
	hash2 := seed.HashSHAKE256(d, 32)
	if !bytes.Equal(hash1, hash2) {
		t.Error("SHAKE256 hash should be deterministic")
	}

	// Different seed produces different hash
	var seed2 Seed
	seed2[0] = 1
	hash3 := seed2.HashSHAKE256(d, 32)
	if bytes.Equal(hash1, hash3) {
		t.Error("different seeds should produce different hashes")
	}

	// Different descriptor produces different hash for the same seed
	if bytes.Equal(hash1, seed.HashSHAKE256(testMLDSA87Descriptor, 32)) {
		t.Error("different descriptors should produce different hashes")
	}
}

func TestSeed_HashSHAKE256_32(t *testing.T) {
	var seed Seed
	for i := range seed {
		seed[i] = byte(i)
	}
	d := testMLDSA87Descriptor

	hash1 := seed.HashSHAKE256_32(d)
	hash2 := seed.HashSHAKE256_32(d)

	// Deterministic
	if hash1 != hash2 {
		t.Error("SHAKE256_32 hash should be deterministic")
	}

	// Byte-for-byte equal to the variable-length form at 32 bytes
	if !bytes.Equal(hash1[:], seed.HashSHAKE256(d, 32)) {
		t.Error("HashSHAKE256_32(d) should equal HashSHAKE256(d, 32)")
	}

	// Different seed produces different hash
	var seed2 Seed
	seed2[0] = 1
	if hash1 == seed2.HashSHAKE256_32(d) {
		t.Error("different seeds should produce different hashes")
	}

	// Every descriptor byte is part of the domain separation: changing any
	// one of the three gives a different output for the same seed.
	for i := range d {
		other := d
		other[i] ^= 0x01
		if hash1 == seed.HashSHAKE256_32(other) {
			t.Errorf("changing descriptor byte %d should change the hash", i)
		}
	}
}

// TestSeed_HashSHAKE256_KnownAnswer pins SHAKE256(descriptor || seed, n) for
// the spec conformance seed: 3 descriptor bytes, then the 48 raw seed bytes,
// with no other prefix or separator. The expected values were computed
// independently of this package with Python's
// hashlib.shake_256(bytes.fromhex(descriptor + seed)).hexdigest(n).
func TestSeed_HashSHAKE256_KnownAnswer(t *testing.T) {
	seed, err := HexStrToSeed(testSpecConformanceHex)
	if err != nil {
		t.Fatalf("HexStrToSeed: %v", err)
	}

	// ML-DSA-87: descriptor 010000, n = 32.
	const want32 = "6c5e4ee9d432d2a7b8bc8340f483df360228201964baa46d964b8f30032a4a1d"
	got32 := seed.HashSHAKE256_32(testMLDSA87Descriptor)
	if hex.EncodeToString(got32[:]) != want32 {
		t.Errorf("HashSHAKE256_32(010000) = %x, want %s", got32, want32)
	}

	// SPHINCS+-256s: descriptor 000000, n = 96.
	const want96 = "5546e229d5b1c49550665ddaa20cf22b4c3785e31b51fc4d90014dcc26f29bdf1fb04082b4826a418b8e6d311a971401311394a5bb67543c8fba31ce91cd675bdd5e9e6fa3e7e4d382c0cb4cb3d15ea080fd5ac09b424860366d0f79481d5b0e"
	if got96 := hex.EncodeToString(seed.HashSHAKE256(testSPHINCSDescriptor, 96)); got96 != want96 {
		t.Errorf("HashSHAKE256(000000, 96) = %s, want %s", got96, want96)
	}
}

func TestHexStrToSeed_Valid(t *testing.T) {
	var originalSeed Seed
	for i := range originalSeed {
		originalSeed[i] = byte(i)
	}
	hexStr := hex.EncodeToString(originalSeed[:])

	seed, err := HexStrToSeed(hexStr)
	if err != nil {
		t.Fatalf("HexStrToSeed failed: %v", err)
	}

	if seed != originalSeed {
		t.Error("decoded seed mismatch")
	}
}

func TestHexStrToSeed_With0xPrefix(t *testing.T) {
	var originalSeed Seed
	for i := range originalSeed {
		originalSeed[i] = byte(i)
	}
	hexStr := "0x" + hex.EncodeToString(originalSeed[:])

	seed, err := HexStrToSeed(hexStr)
	if err != nil {
		t.Fatalf("HexStrToSeed with 0x prefix failed: %v", err)
	}

	if seed != originalSeed {
		t.Error("decoded seed mismatch")
	}
}

// TestHexStrToSeed_DoubledPrefix locks the single-strip rule: exactly one
// "0x"/"0X" is removed, so a doubled prefix is rejected here just as it is by
// the wallet-level constructors. Chained TrimPrefix calls used to strip
// "0X0x" and accept the result.
func TestHexStrToSeed_DoubledPrefix(t *testing.T) {
	var seed Seed
	for i := range seed {
		seed[i] = byte(i)
	}
	body := hex.EncodeToString(seed[:])

	for _, prefix := range []string{"0x0x", "0X0x", "0x0X", "0X0X"} {
		t.Run(prefix, func(t *testing.T) {
			if _, err := HexStrToSeed(prefix + body); err == nil {
				t.Errorf("HexStrToSeed(%q + body) should reject a doubled prefix", prefix)
			}
		})
	}
}

func TestHexStrToSeed_InvalidHex(t *testing.T) {
	invalidHex := strings.Repeat("zz", SeedSize)
	_, err := HexStrToSeed(invalidHex)
	if err == nil {
		t.Error("expected error for invalid hex")
	}
}

func TestHexStrToSeed_WrongLength(t *testing.T) {
	tests := []struct {
		name   string
		hexStr string
	}{
		{"too short", strings.Repeat("ab", SeedSize-1)},
		{"too long", strings.Repeat("ab", SeedSize+1)},
		{"empty", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := HexStrToSeed(tt.hexStr)
			if err == nil {
				t.Error("expected error for wrong length")
			}
		})
	}
}

func TestHexStrToSeed_UppercaseHex(t *testing.T) {
	var originalSeed Seed
	for i := range originalSeed {
		originalSeed[i] = byte(i)
	}
	hexStr := strings.ToUpper(hex.EncodeToString(originalSeed[:]))

	seed, err := HexStrToSeed(hexStr)
	if err != nil {
		t.Fatalf("HexStrToSeed with uppercase failed: %v", err)
	}

	if seed != originalSeed {
		t.Error("decoded seed mismatch")
	}
}
