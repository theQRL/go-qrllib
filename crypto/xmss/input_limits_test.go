package xmss

import (
	"errors"
	"math"
	"testing"

	cryptoerrors "github.com/theQRL/go-qrllib/crypto/errors"
)

// Tests for the size and width limits of the public verify and sign entry
// points: the only Winternitz parameter is 16, and signature and message
// lengths are bounded by MaxSignatureSize and MaxMessageSize.

// largeBuffer returns a zeroed slice of n bytes whose first bytes are prefix.
// The pages past the prefix are never written, so the allocation is cheap on
// a 64-bit host; the test is skipped where it cannot be made.
func largeBuffer(t *testing.T, n uint64, prefix []byte) []byte {
	t.Helper()
	if testing.Short() {
		t.Skip("allocates more than 4 GiB of address space")
	}
	if n > uint64(math.MaxInt) {
		t.Skip("slice length does not fit in int on this platform")
	}
	buf := make([]byte, n)
	copy(buf, prefix)
	return buf
}

func TestMaxSignatureSize_MatchesTallestTree(t *testing.T) {
	params := NewXMSSParams(WOTSParamN, MaxHeight, WOTSParamW, WOTSParamK)
	if got := getSignatureSize(params); got != MaxSignatureSize {
		t.Errorf("MaxSignatureSize = %d, want %d (signature size at MaxHeight)", MaxSignatureSize, got)
	}
}

func TestVerifyWithCustomWOTSParamW_AcceptsOnlyDefaultWidth(t *testing.T) {
	msg, sig, pk := newVerifyFixture(t)

	if !VerifyWithCustomWOTSParamW(SHAKE_256, msg, sig, pk, WOTSParamW) {
		t.Fatal("VerifyWithCustomWOTSParamW(w=16) = false, want true")
	}
	for _, w := range []uint32{0, 1, 4, 5, 15, 17, 255, 256, 257, math.MaxUint32} {
		if VerifyWithCustomWOTSParamW(SHAKE_256, msg, sig, pk, w) {
			t.Errorf("VerifyWithCustomWOTSParamW(w=%d) = true, want false", w)
		}
	}
}

func TestChecksumShift(t *testing.T) {
	// The checksum occupies len2*logW bits: 10 at w=4, 12 at w=16 and 16 at
	// w=256, serialised into two bytes.
	for _, tc := range []struct{ w, want uint32 }{{4, 6}, {16, 4}, {256, 0}} {
		if got := checksumShift(NewWOTSParams(WOTSParamN, tc.w)); got != tc.want {
			t.Errorf("checksumShift(w=%d) = %d, want %d", tc.w, got, tc.want)
		}
	}
}

func TestVerify_SignatureLengthLimit(t *testing.T) {
	msg, sig, pk := newVerifyFixture(t)

	// One byte past the largest signature, with valid bytes at the front.
	over := make([]byte, MaxSignatureSize+1)
	copy(over, sig)
	if Verify(SHAKE_256, msg, over, pk) {
		t.Error("Verify(signature of MaxSignatureSize+1 bytes) = true, want false")
	}

	// A length that is the valid signature's length modulo 2^32.
	huge := largeBuffer(t, 1<<32+uint64(len(sig)), sig)
	if noPanicBool(t, "Verify(signature longer than 4 GiB)", func() bool {
		return Verify(SHAKE_256, msg, huge, pk)
	}) {
		t.Error("Verify(valid signature followed by 4 GiB) = true, want false")
	}
}

func TestVerify_MessageLengthLimit(t *testing.T) {
	msg, sig, pk := newVerifyFixture(t)

	// A length that is the signed message's length modulo 2^32.
	huge := largeBuffer(t, 1<<32+uint64(len(msg)), msg)
	if noPanicBool(t, "Verify(message longer than 4 GiB)", func() bool {
		return Verify(SHAKE_256, huge, sig, pk)
	}) {
		t.Error("Verify(signed message followed by 4 GiB) = true, want false")
	}

	justOver := MaxMessageSize + 1
	if noPanicBool(t, "Verify(message of MaxMessageSize+1 bytes)", func() bool {
		return Verify(SHAKE_256, huge[:justOver], sig, pk)
	}) {
		t.Error("Verify(message of MaxMessageSize+1 bytes) = true, want false")
	}
}

func TestSign_MessageLengthLimit(t *testing.T) {
	seed := make([]byte, SeedSize)
	tree, err := InitializeTree(4, SHAKE_256, seed)
	if err != nil {
		t.Fatalf("InitializeTree: %v", err)
	}
	before := tree.GetIndex()

	sig, err := tree.Sign(largeBuffer(t, MaxMessageSize+1, nil))
	if !errors.Is(err, cryptoerrors.ErrMessageTooLong) || !errors.Is(err, cryptoerrors.ErrSigningFailed) {
		t.Errorf("Sign(message of MaxMessageSize+1 bytes) error = %v, want ErrSigningFailed wrapping ErrMessageTooLong", err)
	}
	if sig != nil {
		t.Error("Sign returned a signature for a refused message")
	}
	if got := tree.GetIndex(); got != before {
		t.Errorf("index after refused Sign = %d, want %d (unchanged)", got, before)
	}
}
