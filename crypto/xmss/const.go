package xmss

const (
	offsetIDX     = 0
	offsetSKSeed  = offsetIDX + 4
	offsetSKPRF   = offsetSKSeed + 32
	offsetPubSeed = offsetSKPRF + 32
	offsetRoot    = offsetPubSeed + 32
)

const (
	MaxHeight = 30 // MaxHeight set to 30, as lastNode datatype is uint32 anything more than height 30 will result into overflow
)

// MaxSignatureSize is the size in bytes of the largest signature the
// package produces or accepts: the signature of a tree of MaxHeight.
// A signature is index(4) || R(32) || WOTS+ signature(67*32) ||
// authentication path(h*32).
const MaxSignatureSize = 4 + 32 + 67*32 + MaxHeight*32

// MaxMessageSize is the largest message, in bytes, that Sign and Verify
// accept. The message hash is computed over one buffer holding a
// 128-byte prefix followed by the message, and the construction counts
// that buffer in 32 bits. Sign returns ErrMessageTooLong for a longer
// message and Verify returns false.
const MaxMessageSize uint64 = 1<<32 - 1 - 4*32

// SeedSize is the required length in bytes of the caller-supplied seed
// for the QRL pre-standardisation derivation convention: exactly 48
// bytes, SHAKE256-expanded into the 96 bytes of randomness
// (SK_SEED || SK_PRF || PUB_SEED) the construction consumes. Other
// lengths are rejected at the API boundary rather than silently
// expanded with less entropy than the caller believes.
const SeedSize = 48
