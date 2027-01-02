package common

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
	"github.com/theQRL/go-qrllib/wallet/common/wallettype"
)

// Cross-implementation parity vectors. Identical bytes must produce identical
// checksummed strings in @theqrl/wallet.js, go-qrllib, and rust-qrllib. If any
// of these strings diverge between the three implementations the EIP-55-style
// scheme is broken at the spec level; do not patch one side to fit the other
// without coordinating with the others.
var parityVectors = []struct {
	name        string
	lower       string
	checksummed string
}{
	{
		name:        "ML-DSA-87 wallet 1",
		lower:       "Qb08ac5336f828984808066e492749479e6bfe7492c045dc615c753576dc55343f9c07b3f390eb0903d537860a455b9d79f5508ead1d15d1e6d7bff1abe3952cb",
		checksummed: "Qb08ac5336F828984808066E492749479e6bFe7492C045dC615c753576dC55343f9c07B3F390eB0903d537860a455B9d79f5508EaD1d15d1E6d7bFF1Abe3952cB",
	},
	{
		name:        "ML-DSA-87 wallet 2",
		lower:       "Q11a27e9a80339b5d7030772402edf07b7cccd8e9edde3e4df2bdc5ef6028138e1077e670466d0ed96b7d7a915db6302f944d496d6f0988202ecf69ff03c95fc3",
		checksummed: "Q11a27E9A80339B5D7030772402Edf07b7cCcd8E9eddE3e4df2bdc5Ef6028138E1077E670466D0Ed96B7d7A915DB6302F944d496D6f0988202Ecf69FF03C95fC3",
	},
	{
		name:        "ML-DSA-87 wallet 3",
		lower:       "Q287ad1fa569170380a436031f47d05bdca10a870a23d69405ae831367df7d2fd6da1868507b74fbac9fc30da7fba17a6fd3c8906fee2122a4dd08aace1497712",
		checksummed: "Q287ad1fA569170380a436031f47D05BDca10A870a23d69405AE831367Df7D2FD6da1868507b74FBAc9fc30da7FBa17a6fd3c8906fEE2122a4Dd08aAcE1497712",
	},
	{
		name:        "ML-DSA-87 wallet 4",
		lower:       "Q98ef915a137d45e0269e2a95eb68cf62fe467ed8710b4a45667bdebabe9a60770c0a2e1b91031065648cd65d33aaca3465c9e49091d2af5b9de4e01d4e06bd64",
		checksummed: "Q98eF915A137d45e0269E2A95Eb68cF62fE467eD8710B4A45667Bdebabe9a60770c0A2e1b91031065648cd65d33aAcA3465c9E49091d2af5b9de4e01D4e06bD64",
	},
	{
		name:        "ML-DSA-87 wallet 5",
		lower:       "Q4663df6258c064fc20db7219bc20123f363bd99096f5ed8062e47918a48bd811993bdba47d2f0de8aae9a9a6d68521463de955fe6a320b7c8a148475897e10e2",
		checksummed: "Q4663DF6258C064Fc20DB7219Bc20123f363bD99096F5eD8062E47918A48bD811993BDBa47D2F0DE8AAe9A9a6D68521463DE955fe6a320b7c8a148475897E10e2",
	},
	{
		name:        "all-zero",
		lower:       "Q" + strings.Repeat("0", hexLen),
		checksummed: "Q" + strings.Repeat("0", hexLen),
	},
	{
		name:        "all-ff",
		lower:       "Q" + strings.Repeat("f", hexLen),
		checksummed: "QFFFfFFFFffFfffFfffFfFFfFFFFfffFFffFFfFfFFfFfFFfffFfFFFfFfFffFfFffffFfFFffFFFfFFFfFfffffFFFfffFffFfFfFFFFFfFFFFFFfFfFffFFFfffFfFF",
	},
}

func mustDecodeAddr(t *testing.T, lowerStr string) [AddressSize]byte {
	t.Helper()
	bytes, err := hex.DecodeString(lowerStr[1:])
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var addr [AddressSize]byte
	copy(addr[:], bytes)
	return addr
}

func TestIsValidAddress(t *testing.T) {
	// Valid address: "Q" + 128 hex chars (64 bytes * 2)
	validAddr := "Q" + strings.Repeat("ab", AddressSize)

	tests := []struct {
		name     string
		addr     string
		expected bool
	}{
		{
			name:     "valid address (all lowercase)",
			addr:     validAddr,
			expected: true,
		},
		{
			name:     "valid address with uppercase hex",
			addr:     "Q" + strings.Repeat("AB", AddressSize),
			expected: true,
		},
		{
			// Mixed-case input now requires a valid EIP-55 checksum. A naive
			// "aB" repeat will not match the SHAKE-256-derived nibble pattern
			// and must be rejected.
			name:     "invalid - mixed case hex without valid checksum",
			addr:     "Q" + strings.Repeat("aB", AddressSize),
			expected: false,
		},
		{
			name:     "valid - canonical checksummed form",
			addr:     parityVectors[0].checksummed,
			expected: true,
		},
		{
			name:     "invalid - missing Q prefix",
			addr:     strings.Repeat("ab", AddressSize+1),
			expected: false,
		},
		{
			name:     "invalid - lowercase q prefix",
			addr:     "q" + strings.Repeat("ab", AddressSize),
			expected: false,
		},
		{
			name:     "invalid - too short",
			addr:     "Q" + strings.Repeat("ab", AddressSize-1),
			expected: false,
		},
		{
			name:     "invalid - too long",
			addr:     "Q" + strings.Repeat("ab", AddressSize+1),
			expected: false,
		},
		{
			name:     "invalid - non-hex characters",
			addr:     "Q" + strings.Repeat("zz", AddressSize),
			expected: false,
		},
		{
			name:     "invalid - empty string",
			addr:     "",
			expected: false,
		},
		{
			name:     "invalid - just Q",
			addr:     "Q",
			expected: false,
		},
		{
			name:     "invalid - contains spaces",
			addr:     "Q" + strings.Repeat("ab", AddressSize-1) + " a",
			expected: false,
		},
		// Surrounding whitespace is rejected at the core boundary: the
		// length check applies to the string as given. Trimming user input
		// is an input-layer concern (wallet.js does it there), and a core
		// validator that trimmed silently would let a non-canonical string
		// reach storage and comparison.
		{
			name:     "invalid - leading whitespace",
			addr:     " " + validAddr,
			expected: false,
		},
		{
			name:     "invalid - trailing whitespace",
			addr:     validAddr + " ",
			expected: false,
		},
		{
			name:     "invalid - trailing newline",
			addr:     validAddr + "\n",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsValidAddress(tt.addr); got != tt.expected {
				t.Errorf("IsValidAddress(%q) = %v, want %v", tt.addr, got, tt.expected)
			}
		})
	}
}

func TestIsValidAddressLength(t *testing.T) {
	// Verify expected address length: Q + (AddressSize * 2) hex chars
	expectedLen := 1 + AddressSize*2

	validAddr := "Q" + strings.Repeat("00", AddressSize)
	if len(validAddr) != expectedLen {
		t.Errorf("Expected address length %d, got %d", expectedLen, len(validAddr))
	}

	if !IsValidAddress(validAddr) {
		t.Error("Address with correct length should be valid")
	}
}

func TestToChecksumAddressMatchesParityVectors(t *testing.T) {
	for _, v := range parityVectors {
		t.Run(v.name, func(t *testing.T) {
			addr := mustDecodeAddr(t, v.lower)
			got := ToChecksumAddress(addr)
			if got != v.checksummed {
				t.Errorf("checksum mismatch:\n  got  %s\n  want %s", got, v.checksummed)
			}
		})
	}
}

func TestIsValidChecksumAddress(t *testing.T) {
	v := parityVectors[0]
	upper := "Q" + strings.ToUpper(v.lower[1:])
	tests := []struct {
		name     string
		addr     string
		expected bool
	}{
		{name: "canonical checksummed form", addr: v.checksummed, expected: true},
		{name: "strict: rejects all-lowercase with letters", addr: v.lower, expected: false},
		{name: "strict: rejects all-uppercase with letters", addr: upper, expected: false},
		{name: "strict: rejects lowercase q prefix", addr: "q" + v.checksummed[1:], expected: false},
		{name: "rejects too short", addr: "Q" + strings.Repeat("0", 127), expected: false},
		{name: "rejects non-hex", addr: "Q" + strings.Repeat("g", 128), expected: false},
		{name: "digit-only is valid (no checksum information)", addr: "Q" + strings.Repeat("0123456789", 12) + "01234567", expected: true},
		{name: "all-zero is valid", addr: "Q" + strings.Repeat("0", 128), expected: true},
		{name: "strict: rejects leading whitespace", addr: " " + v.checksummed, expected: false},
		{name: "strict: rejects trailing whitespace", addr: v.checksummed + " ", expected: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsValidChecksumAddress(tt.addr); got != tt.expected {
				t.Errorf("IsValidChecksumAddress(%q) = %v, want %v", tt.addr, got, tt.expected)
			}
		})
	}
}

func TestStringToAddressAcceptsChecksummedAndUniformCase(t *testing.T) {
	for _, v := range parityVectors {
		t.Run(v.name, func(t *testing.T) {
			if !IsValidAddress(v.lower) {
				t.Errorf("lowercase form rejected: %s", v.lower)
			}
			if !IsValidAddress(v.checksummed) {
				t.Errorf("checksummed form rejected: %s", v.checksummed)
			}
			upper := "Q" + strings.ToUpper(v.lower[1:])
			if !IsValidAddress(upper) {
				t.Errorf("uppercase form rejected: %s", upper)
			}
		})
	}
}

func TestAddressRejectsChecksumMutations(t *testing.T) {
	// The full wallet vector and both mutations are pinned by the specification.
	suffix, ok := strings.CutPrefix(parityVectors[0].checksummed, "Qb08a")
	if !ok {
		t.Fatal("unexpected full wallet checksum prefix")
	}
	for _, prefix := range []string{"QB08a", "Qb18a"} {
		corrupted := prefix + suffix
		if IsValidAddress(corrupted) || IsValidChecksumAddress(corrupted) {
			t.Errorf("accepted checksum mutation %s", prefix)
		}
	}
}

func TestAddressRejectsChecksumCaseFlip(t *testing.T) {
	for _, v := range parityVectors {
		body := []byte(v.checksummed[1:])
		i := bytes.IndexAny(body, "abcdefABCDEF")
		if i < 0 {
			continue // Digit-only addresses have no checksum letters.
		}
		body[i] ^= 'a' ^ 'A'
		corrupted := "Q" + string(body)
		if IsValidChecksumAddress(corrupted) {
			t.Errorf("%s: strict validator accepted a case flip", v.name)
		}
		// The permissive validator also accepts uniform-case hex.
		if bytes.ContainsAny(body, "abcdef") && bytes.ContainsAny(body, "ABCDEF") && IsValidAddress(corrupted) {
			t.Errorf("%s: permissive validator accepted a mixed-case checksum error", v.name)
		}
	}
}

func TestGetAddressMLDSA87(t *testing.T) {
	descBytes := descriptor.GetDescriptorBytes(wallettype.ML_DSA_87, [2]byte{0x00, 0x00})
	desc := descriptor.New(descBytes)
	pk := bytes.Repeat([]byte{0x42}, MLDSA87PKSize)

	got, err := GetAddress(pk, desc)
	if err != nil {
		t.Fatalf("GetAddress returned error: %v", err)
	}

	want := UnsafeGetAddress(pk, desc)
	if got != want {
		t.Error("GetAddress output mismatch with UnsafeGetAddress")
	}
}

func TestGetAddressRejectsSphincsPlus256s(t *testing.T) {
	descBytes := descriptor.GetDescriptorBytes(wallettype.SPHINCSPLUS_256S, [2]byte{0x00, 0x00})
	desc := descriptor.New(descBytes)
	pk := make([]byte, SPHINCSPlus256sPKSize)

	if _, err := GetAddress(pk, desc); err == nil {
		t.Fatal("GetAddress accepted reserved SPHINCSPLUS_256S descriptor")
	}
}

func TestGetAddressInvalidDescriptor(t *testing.T) {
	desc := descriptor.New([descriptor.DescriptorSize]byte{0xFF, 0x00, 0x00})
	_, err := GetAddress(make([]byte, 64), desc)
	if err == nil {
		t.Error("Expected error for invalid descriptor")
	}
}

func TestGetAddressInvalidPKSize(t *testing.T) {
	descBytes := descriptor.GetDescriptorBytes(wallettype.ML_DSA_87, [2]byte{0x00, 0x00})
	desc := descriptor.New(descBytes)
	_, err := GetAddress(make([]byte, 32), desc)
	if err == nil {
		t.Error("Expected error for invalid public key size")
	}
}
