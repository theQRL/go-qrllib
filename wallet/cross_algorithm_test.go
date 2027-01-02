package wallet_test

import (
	"bytes"
	"testing"

	"github.com/theQRL/go-qrllib/crypto/ml_dsa_87"
	"github.com/theQRL/go-qrllib/crypto/sphincsplus_256s"
	"github.com/theQRL/go-qrllib/wallet/common"
	"github.com/theQRL/go-qrllib/wallet/common/descriptor"
	"github.com/theQRL/go-qrllib/wallet/common/wallettype"
	ml_dsa_wallet "github.com/theQRL/go-qrllib/wallet/ml_dsa_87"
	sphincs_wallet "github.com/theQRL/go-qrllib/wallet/sphincsplus_256s"
)

// TestSeedDerivationAcrossAlgorithms pins how the same raw seed is turned into
// key material by each wallet type. Both use SHAKE-256(descriptor || seed, n)
// with the wallet's own 3-byte descriptor (ML-DSA-87: n = 32, SPHINCS+:
// n = CRYPTO_SEEDBYTES), so the descriptor domain-separates the derived key
// seeds: the same raw seed yields unrelated key material for each wallet type.
func TestSeedDerivationAcrossAlgorithms(t *testing.T) {
	// Create identical seed for both algorithms
	var seed common.Seed
	for i := range seed {
		seed[i] = byte(i)
	}

	// Create wallets from same seed
	mlWallet, err := ml_dsa_wallet.NewWalletFromSeed(seed)
	if err != nil {
		t.Fatalf("failed to create ML-DSA-87 wallet: %v", err)
	}

	sphincsWallet, err := sphincs_wallet.NewWalletFromSeed(seed)
	if err != nil {
		t.Fatalf("failed to create SPHINCS+ wallet: %v", err)
	}

	// Verify raw seeds are identical
	if mlWallet.GetSeed() != sphincsWallet.GetSeed() {
		t.Error("raw seeds should be identical")
	}

	mlDesc := mlWallet.GetDescriptor().ToDescriptor()
	sphincsDesc := sphincsWallet.GetDescriptor().ToDescriptor()
	if mlDesc == sphincsDesc {
		t.Fatal("wallet descriptors should differ between algorithms")
	}

	// The ML-DSA-87 wallet keypair is the one generated from
	// SHAKE256(descriptor || seed, 32) with the wallet's own descriptor.
	mlSeed := seed.HashSHAKE256_32(mlDesc)
	mlKey, err := ml_dsa_87.NewMLDSA87FromSeed(mlSeed)
	if err != nil {
		t.Fatalf("failed to create ML-DSA-87 key from the derived seed: %v", err)
	}
	if mlWallet.GetPK() != mlKey.GetPK() {
		t.Error("ML-DSA-87 wallet public key should be derived from SHAKE256(descriptor || seed, 32)")
	}

	// Likewise the SPHINCS+ wallet keypair comes from
	// SHAKE256(descriptor || seed, CRYPTO_SEEDBYTES) with its own descriptor.
	sphincsSeedMaterial := seed.HashSHAKE256(sphincsDesc, sphincsplus_256s.CRYPTO_SEEDBYTES)
	var sphincsSeed [sphincsplus_256s.CRYPTO_SEEDBYTES]uint8
	if copy(sphincsSeed[:], sphincsSeedMaterial) != len(sphincsSeed) {
		t.Fatalf("SPHINCS+ seed material length: got %d, want %d", len(sphincsSeedMaterial), len(sphincsSeed))
	}
	sphincsKey, err := sphincsplus_256s.NewSphincsPlus256sFromSeed(sphincsSeed)
	if err != nil {
		t.Fatalf("failed to create SPHINCS+ key from the derived seed: %v", err)
	}
	if sphincsWallet.GetPK() != sphincsKey.GetPK() {
		t.Error("SPHINCS+ wallet public key should be derived from SHAKE256(descriptor || seed, CRYPTO_SEEDBYTES)")
	}

	// Domain separation: the ML-DSA-87 key seed is not a prefix of the SPHINCS+
	// seed material, and does not occur anywhere inside it.
	if bytes.Equal(mlSeed[:], sphincsSeedMaterial[:len(mlSeed)]) {
		t.Error("ML-DSA-87 key seed must not equal the first 32 bytes of the SPHINCS+ seed material")
	}
	if bytes.Contains(sphincsSeedMaterial, mlSeed[:]) {
		t.Error("ML-DSA-87 key seed must not appear within the SPHINCS+ seed material")
	}

	// Verify public keys are different (different algorithms, different keys)
	// Keys have different sizes, so they must be different
	mlPKLen := len(mlWallet.GetPK())
	sphincsPKLen := len(sphincsWallet.GetPK())
	if mlPKLen == sphincsPKLen {
		t.Errorf("public key sizes should differ: ML-DSA=%d, SPHINCS+=%d",
			mlPKLen, sphincsPKLen)
	}

	// Addresses should be different (different PKs and descriptors)
	if mlWallet.GetAddress() == sphincsWallet.GetAddress() {
		t.Error("addresses from different algorithms should differ")
	}
}

// TestCrossAlgorithmVerificationRejection ensures that signatures from one
// algorithm are rejected when verified with another algorithm's verifier.
func TestCrossAlgorithmVerificationRejection(t *testing.T) {
	message := []byte("cross-algorithm test message")

	// Create wallets
	mlWallet, err := ml_dsa_wallet.NewWallet()
	if err != nil {
		t.Fatalf("failed to create ML-DSA-87 wallet: %v", err)
	}

	sphincsWallet, err := sphincs_wallet.NewWallet()
	if err != nil {
		t.Fatalf("failed to create SPHINCS+ wallet: %v", err)
	}

	// Sign with ML-DSA-87
	mlSig, err := mlWallet.Sign(message)
	if err != nil {
		t.Fatalf("ML-DSA-87 signing failed: %v", err)
	}

	// Sign with SPHINCS+
	sphincsSig, err := sphincsWallet.Sign(message)
	if err != nil {
		t.Fatalf("SPHINCS+ signing failed: %v", err)
	}

	// Verify ML-DSA signature with ML-DSA verifier (should pass)
	mlPK := mlWallet.GetPK()
	mlDesc := mlWallet.GetDescriptor().ToDescriptor()
	if !ml_dsa_wallet.Verify(message, mlSig[:], &mlPK, mlDesc) {
		t.Error("ML-DSA signature should verify with ML-DSA verifier")
	}

	// Verify SPHINCS+ signature with SPHINCS+ verifier (should pass)
	sphincsPK := sphincsWallet.GetPK()
	sphincsDesc := sphincsWallet.GetDescriptor().ToDescriptor()
	if !sphincs_wallet.Verify(message, sphincsSig[:], &sphincsPK, sphincsDesc) {
		t.Error("SPHINCS+ signature should verify with SPHINCS+ verifier")
	}

	// Cross-verify ML-DSA signature with SPHINCS+ verifier (should fail)
	// The descriptor check should reject it first
	if sphincs_wallet.Verify(message, mlSig[:], &sphincsPK, mlDesc) {
		t.Error("ML-DSA signature should NOT verify with SPHINCS+ verifier")
	}

	// Cross-verify SPHINCS+ signature with ML-DSA verifier (should fail)
	if ml_dsa_wallet.Verify(message, sphincsSig[:], &mlPK, sphincsDesc) {
		t.Error("SPHINCS+ signature should NOT verify with ML-DSA verifier")
	}
}

// TestDescriptorIsolation verifies that descriptors correctly identify and
// isolate different algorithm types.
func TestDescriptorIsolation(t *testing.T) {
	mlWallet, _ := ml_dsa_wallet.NewWallet()
	sphincsWallet, _ := sphincs_wallet.NewWallet()

	mlDesc := mlWallet.GetDescriptor().ToDescriptor()
	sphincsDesc := sphincsWallet.GetDescriptor().ToDescriptor()

	// Verify descriptor type bytes differ
	if mlDesc[0] == sphincsDesc[0] {
		t.Error("descriptor type bytes should differ between algorithms")
	}

	// Verify correct wallet types
	if wallettype.WalletType(mlDesc[0]) != wallettype.ML_DSA_87 {
		t.Errorf("ML-DSA descriptor type should be %d, got %d",
			wallettype.ML_DSA_87, mlDesc[0])
	}

	if wallettype.WalletType(sphincsDesc[0]) != wallettype.SPHINCSPLUS_256S {
		t.Errorf("SPHINCS+ descriptor type should be %d, got %d",
			wallettype.SPHINCSPLUS_256S, sphincsDesc[0])
	}

	// Verify descriptor validation. SPHINCSPLUS_256S remains reserved for the
	// package-local experimental test path, but it is not a valid common wallet
	// descriptor until QRL activates a reviewed SLH-DSA wallet path.
	if !mlDesc.IsValid() {
		t.Error("ML-DSA descriptor should be valid")
	}
	if sphincsDesc.IsValid() {
		t.Error("SPHINCS+ descriptor should not be a valid common wallet descriptor")
	}

	// Verify invalid descriptor type
	invalidDesc := descriptor.Descriptor{255, 0, 0}
	if invalidDesc.IsValid() {
		t.Error("descriptor with type 255 should be invalid")
	}
}

// TestMnemonicRecoveryConsistency verifies that mnemonic recovery produces
// identical wallets for each algorithm independently.
func TestMnemonicRecoveryConsistency(t *testing.T) {
	t.Run("ML-DSA-87", func(t *testing.T) {
		original, err := ml_dsa_wallet.NewWallet()
		if err != nil {
			t.Fatalf("failed to create wallet: %v", err)
		}

		mnemonic, err := original.GetMnemonic()
		if err != nil {
			t.Fatalf("GetMnemonic() error: %v", err)
		}

		recovered, err := ml_dsa_wallet.NewWalletFromMnemonic(mnemonic)
		if err != nil {
			t.Fatalf("failed to recover from mnemonic: %v", err)
		}

		// Verify all wallet components match
		if original.GetSeed() != recovered.GetSeed() {
			t.Error("recovered seed should match original")
		}
		if original.GetPK() != recovered.GetPK() {
			t.Error("recovered public key should match original")
		}
		if original.GetSK() != recovered.GetSK() {
			t.Error("recovered secret key should match original")
		}
		if original.GetAddress() != recovered.GetAddress() {
			t.Error("recovered address should match original")
		}
		if original.GetAddressStr() != recovered.GetAddressStr() {
			t.Error("recovered address string should match original")
		}
	})

	t.Run("SPHINCS+", func(t *testing.T) {
		original, err := sphincs_wallet.NewWallet()
		if err != nil {
			t.Fatalf("failed to create wallet: %v", err)
		}

		mnemonic, err := original.GetMnemonic()
		if err != nil {
			t.Fatalf("GetMnemonic() error: %v", err)
		}

		recovered, err := sphincs_wallet.NewWalletFromMnemonic(mnemonic)
		if err != nil {
			t.Fatalf("failed to recover from mnemonic: %v", err)
		}

		if original.GetSeed() != recovered.GetSeed() {
			t.Error("recovered seed should match original")
		}
		if original.GetPK() != recovered.GetPK() {
			t.Error("recovered public key should match original")
		}
		if original.GetSK() != recovered.GetSK() {
			t.Error("recovered secret key should match original")
		}
		if original.GetAddress() != recovered.GetAddress() {
			t.Error("recovered address should match original")
		}
	})
}

// TestMnemonicCrossAlgorithmIsolation verifies that mnemonics from one algorithm
// cannot be used to create wallets of another algorithm type.
func TestMnemonicCrossAlgorithmIsolation(t *testing.T) {
	// Create ML-DSA wallet and get mnemonic
	mlWallet, err := ml_dsa_wallet.NewWallet()
	if err != nil {
		t.Fatalf("failed to create ML-DSA wallet: %v", err)
	}
	mlMnemonic, err := mlWallet.GetMnemonic()
	if err != nil {
		t.Fatalf("GetMnemonic() error: %v", err)
	}

	// Create SPHINCS+ wallet and get mnemonic
	sphincsWallet, err := sphincs_wallet.NewWallet()
	if err != nil {
		t.Fatalf("failed to create SPHINCS+ wallet: %v", err)
	}
	sphincsMnemonic, err := sphincsWallet.GetMnemonic()
	if err != nil {
		t.Fatalf("GetMnemonic() error: %v", err)
	}

	// Attempting to recover ML-DSA mnemonic as SPHINCS+ should fail
	// (descriptor type mismatch)
	_, err = sphincs_wallet.NewWalletFromMnemonic(mlMnemonic)
	if err == nil {
		t.Error("recovering ML-DSA mnemonic as SPHINCS+ should fail")
	}

	// Attempting to recover SPHINCS+ mnemonic as ML-DSA should fail
	_, err = ml_dsa_wallet.NewWalletFromMnemonic(sphincsMnemonic)
	if err == nil {
		t.Error("recovering SPHINCS+ mnemonic as ML-DSA should fail")
	}
}

// TestKeySizeInvariants verifies that key and signature sizes match expected
// constants for each algorithm.
func TestKeySizeInvariants(t *testing.T) {
	t.Run("ML-DSA-87", func(t *testing.T) {
		wallet, _ := ml_dsa_wallet.NewWallet()

		// Verify actual key sizes match constants
		if pkLen := len(wallet.GetPK()); pkLen != ml_dsa_wallet.PKSize {
			t.Errorf("PK size: got %d, want %d", pkLen, ml_dsa_wallet.PKSize)
		}
		if skLen := len(wallet.GetSK()); skLen != ml_dsa_wallet.SKSize {
			t.Errorf("SK size: got %d, want %d", skLen, ml_dsa_wallet.SKSize)
		}

		// Verify signature is produced and has correct size
		// (sig array type has fixed size, just verify signing succeeds)
		if _, err := wallet.Sign([]byte("test")); err != nil {
			t.Fatalf("Sign failed: %v", err)
		}

		// Verify expected FIPS 204 ML-DSA-87 sizes
		const (
			expectedPK  = 2592
			expectedSK  = 4896
			expectedSig = 4627
		)
		if ml_dsa_wallet.PKSize != expectedPK {
			t.Errorf("ML-DSA-87 PKSize constant: got %d, want %d",
				ml_dsa_wallet.PKSize, expectedPK)
		}
		if ml_dsa_wallet.SKSize != expectedSK {
			t.Errorf("ML-DSA-87 SKSize constant: got %d, want %d",
				ml_dsa_wallet.SKSize, expectedSK)
		}
		if ml_dsa_wallet.SigSize != expectedSig {
			t.Errorf("ML-DSA-87 SigSize constant: got %d, want %d",
				ml_dsa_wallet.SigSize, expectedSig)
		}
	})

	t.Run("SPHINCS+", func(t *testing.T) {
		wallet, _ := sphincs_wallet.NewWallet()

		// Verify actual key sizes match constants
		if pkLen := len(wallet.GetPK()); pkLen != sphincs_wallet.PKSize {
			t.Errorf("PK size: got %d, want %d", pkLen, sphincs_wallet.PKSize)
		}
		if skLen := len(wallet.GetSK()); skLen != sphincs_wallet.SKSize {
			t.Errorf("SK size: got %d, want %d", skLen, sphincs_wallet.SKSize)
		}

		// Verify signature is produced and has correct size
		// (sig array type has fixed size, just verify signing succeeds)
		if _, err := wallet.Sign([]byte("test")); err != nil {
			t.Fatalf("Sign failed: %v", err)
		}

		// Verify expected SPHINCS+-256s sizes
		const (
			expectedPK  = 64
			expectedSK  = 128
			expectedSig = 29792
		)
		if sphincs_wallet.PKSize != expectedPK {
			t.Errorf("SPHINCS+ PKSize constant: got %d, want %d",
				sphincs_wallet.PKSize, expectedPK)
		}
		if sphincs_wallet.SKSize != expectedSK {
			t.Errorf("SPHINCS+ SKSize constant: got %d, want %d",
				sphincs_wallet.SKSize, expectedSK)
		}
		if sphincs_wallet.SigSize != expectedSig {
			t.Errorf("SPHINCS+ SigSize constant: got %d, want %d",
				sphincs_wallet.SigSize, expectedSig)
		}
	})
}

// TestAddressFormatConsistency verifies that both algorithms produce addresses
// in the same format (Q + 128 hex chars).
func TestAddressFormatConsistency(t *testing.T) {
	mlWallet, _ := ml_dsa_wallet.NewWallet()
	sphincsWallet, _ := sphincs_wallet.NewWallet()

	mlAddr := mlWallet.GetAddressStr()
	sphincsAddr := sphincsWallet.GetAddressStr()

	// Both should start with 'Q'
	if mlAddr[0] != 'Q' {
		t.Error("ML-DSA address should start with 'Q'")
	}
	if sphincsAddr[0] != 'Q' {
		t.Error("SPHINCS+ address should start with 'Q'")
	}

	// Both should be same length: Q + 128 hex chars = 129
	expectedLen := 1 + common.AddressSize*2 // Q + hex-encoded address
	if len(mlAddr) != expectedLen {
		t.Errorf("ML-DSA address length: got %d, want %d", len(mlAddr), expectedLen)
	}
	if len(sphincsAddr) != expectedLen {
		t.Errorf("SPHINCS+ address length: got %d, want %d", len(sphincsAddr), expectedLen)
	}

	// Address validation should work for both
	if !common.IsValidAddress(mlAddr) {
		t.Error("ML-DSA address should be valid")
	}
	if !common.IsValidAddress(sphincsAddr) {
		t.Error("SPHINCS+ address should be valid")
	}

	// Addresses should differ (different algorithms, different PKs)
	if mlAddr == sphincsAddr {
		t.Error("addresses from different algorithms should differ")
	}
}

// TestExtendedSeedIsolation verifies that extended seeds properly encode
// algorithm type and prevent cross-algorithm usage.
func TestExtendedSeedIsolation(t *testing.T) {
	mlWallet, err := ml_dsa_wallet.NewWallet()
	if err != nil {
		t.Fatalf("failed to create ML-DSA wallet: %v", err)
	}
	sphincsWallet, err := sphincs_wallet.NewWallet()
	if err != nil {
		t.Fatalf("failed to create SPHINCS+ wallet: %v", err)
	}

	mlExtSeed, err := mlWallet.GetExtendedSeed()
	if err != nil {
		t.Fatalf("GetExtendedSeed() error: %v", err)
	}
	sphincsExtSeed, err := sphincsWallet.GetExtendedSeed()
	if err != nil {
		t.Fatalf("GetExtendedSeed() error: %v", err)
	}

	// Verify extended seed size is consistent
	if len(mlExtSeed) != common.ExtendedSeedSize {
		t.Errorf("ML-DSA extended seed size: got %d, want %d",
			len(mlExtSeed), common.ExtendedSeedSize)
	}
	if len(sphincsExtSeed) != common.ExtendedSeedSize {
		t.Errorf("SPHINCS+ extended seed size: got %d, want %d",
			len(sphincsExtSeed), common.ExtendedSeedSize)
	}

	// Verify descriptor bytes differ
	mlDescBytes := mlExtSeed.GetDescriptorBytes()
	sphincsDescBytes := sphincsExtSeed.GetDescriptorBytes()

	if mlDescBytes[0] == sphincsDescBytes[0] {
		t.Error("extended seed descriptor type bytes should differ")
	}

	// Verify cross-algorithm extended seed recovery fails
	_, err = ml_dsa_wallet.NewWalletFromExtendedSeed(sphincsExtSeed)
	if err == nil {
		t.Error("ML-DSA wallet from SPHINCS+ extended seed should fail")
	}

	_, err = sphincs_wallet.NewWalletFromExtendedSeed(mlExtSeed)
	if err == nil {
		t.Error("SPHINCS+ wallet from ML-DSA extended seed should fail")
	}
}

// TestHexSeedRoundTrip verifies hex seed encoding/decoding works for both
// algorithms. GetHexSeed emits the canonical "0x" + 102 hex form, and no
// caller should ever have to trim the prefix themselves.
//
// The acceptance claim is scoped to descriptor-valid seeds: for those, every
// hex extended-seed entry point must accept the emitted form unmodified — the
// wallet constructor and common.NewExtendedSeedFromHexString alike. SPHINCS+
// is the deliberate exception, and it fails on the descriptor rather than on
// the text form; see the note on that subtest.
func TestHexSeedRoundTrip(t *testing.T) {
	t.Run("ML-DSA-87", func(t *testing.T) {
		original, err := ml_dsa_wallet.NewWallet()
		if err != nil {
			t.Fatalf("failed to create wallet: %v", err)
		}
		hexSeed, err := original.GetHexSeed()
		if err != nil {
			t.Fatalf("GetHexSeed() error: %v", err)
		}

		recovered, err := ml_dsa_wallet.NewWalletFromHexExtendedSeed(hexSeed)
		if err != nil {
			t.Fatalf("failed to recover from hex seed: %v", err)
		}

		if original.GetAddress() != recovered.GetAddress() {
			t.Error("recovered wallet address should match original")
		}

		extSeed, err := common.NewExtendedSeedFromHexString(hexSeed)
		if err != nil {
			t.Fatalf("common.NewExtendedSeedFromHexString(GetHexSeed()) failed: %v", err)
		}
		originalExtSeed, err := original.GetExtendedSeed()
		if err != nil {
			t.Fatalf("GetExtendedSeed() error: %v", err)
		}
		if extSeed != originalExtSeed {
			t.Error("extended seed parsed from hex should match original")
		}
	})

	// SPHINCS+ exercises the wallet constructor only. common's extended-seed
	// parsers validate the descriptor, and the SPHINCSPLUS_256S descriptor is
	// deliberately not valid until SLH-DSA activation (descriptor.IsValid), so
	// a SPHINCS+ extended seed is expected to be rejected there for descriptor
	// reasons rather than accepted.
	t.Run("SPHINCS+", func(t *testing.T) {
		original, err := sphincs_wallet.NewWallet()
		if err != nil {
			t.Fatalf("failed to create wallet: %v", err)
		}
		hexSeed, err := original.GetHexSeed()
		if err != nil {
			t.Fatalf("GetHexSeed() error: %v", err)
		}

		recovered, err := sphincs_wallet.NewWalletFromHexExtendedSeed(hexSeed)
		if err != nil {
			t.Fatalf("failed to recover from hex seed: %v", err)
		}

		if original.GetAddress() != recovered.GetAddress() {
			t.Error("recovered wallet address should match original")
		}

		if _, err := common.NewExtendedSeedFromHexString(hexSeed); err == nil {
			t.Error("common.NewExtendedSeedFromHexString should reject a SPHINCS+ descriptor")
		}
	})
}

// TestSignVerifyRoundTrip performs comprehensive sign/verify round-trips
// for both algorithms with various message sizes.
func TestSignVerifyRoundTrip(t *testing.T) {
	messageSizes := []int{0, 1, 32, 256, 1024, 65536}

	t.Run("ML-DSA-87", func(t *testing.T) {
		wallet, _ := ml_dsa_wallet.NewWallet()
		pk := wallet.GetPK()
		desc := wallet.GetDescriptor().ToDescriptor()

		for _, size := range messageSizes {
			msg := make([]byte, size)
			for i := range msg {
				msg[i] = byte(i)
			}

			sig, err := wallet.Sign(msg)
			if err != nil {
				t.Fatalf("sign failed for size %d: %v", size, err)
			}

			if !ml_dsa_wallet.Verify(msg, sig[:], &pk, desc) {
				t.Errorf("verify failed for message size %d", size)
			}

			// Tampered message should fail
			if size > 0 {
				msg[0] ^= 0xFF
				if ml_dsa_wallet.Verify(msg, sig[:], &pk, desc) {
					t.Errorf("tampered message should fail verification (size %d)", size)
				}
			}
		}
	})

	t.Run("SPHINCS+", func(t *testing.T) {
		wallet, _ := sphincs_wallet.NewWallet()
		pk := wallet.GetPK()
		desc := wallet.GetDescriptor().ToDescriptor()

		// Use smaller sizes for SPHINCS+ due to slower signing
		smallSizes := []int{0, 1, 32, 256}

		for _, size := range smallSizes {
			msg := make([]byte, size)
			for i := range msg {
				msg[i] = byte(i)
			}

			sig, err := wallet.Sign(msg)
			if err != nil {
				t.Fatalf("sign failed for size %d: %v", size, err)
			}

			if !sphincs_wallet.Verify(msg, sig[:], &pk, desc) {
				t.Errorf("verify failed for message size %d", size)
			}

			// Tampered message should fail
			if size > 0 {
				msg[0] ^= 0xFF
				if sphincs_wallet.Verify(msg, sig[:], &pk, desc) {
					t.Errorf("tampered message should fail verification (size %d)", size)
				}
			}
		}
	})
}

// TestDeterministicKeyGeneration verifies that the same seed always produces
// the same keys for each algorithm.
func TestDeterministicKeyGeneration(t *testing.T) {
	var seed common.Seed
	for i := range seed {
		seed[i] = byte(i * 7) // deterministic pattern
	}

	t.Run("ML-DSA-87", func(t *testing.T) {
		wallet1, _ := ml_dsa_wallet.NewWalletFromSeed(seed)
		wallet2, _ := ml_dsa_wallet.NewWalletFromSeed(seed)

		if wallet1.GetPK() != wallet2.GetPK() {
			t.Error("same seed should produce same public key")
		}
		if wallet1.GetSK() != wallet2.GetSK() {
			t.Error("same seed should produce same secret key")
		}
		if wallet1.GetAddress() != wallet2.GetAddress() {
			t.Error("same seed should produce same address")
		}
	})

	t.Run("SPHINCS+", func(t *testing.T) {
		wallet1, _ := sphincs_wallet.NewWalletFromSeed(seed)
		wallet2, _ := sphincs_wallet.NewWalletFromSeed(seed)

		if wallet1.GetPK() != wallet2.GetPK() {
			t.Error("same seed should produce same public key")
		}
		if wallet1.GetSK() != wallet2.GetSK() {
			t.Error("same seed should produce same secret key")
		}
		if wallet1.GetAddress() != wallet2.GetAddress() {
			t.Error("same seed should produce same address")
		}
	})
}

// TestWalletTypeConstants verifies wallet type enumeration values.
func TestWalletTypeConstants(t *testing.T) {
	// SPHINCSPLUS_256S should be 0, ML_DSA_87 should be 1
	if wallettype.SPHINCSPLUS_256S != 0 {
		t.Errorf("SPHINCSPLUS_256S should be 0, got %d", wallettype.SPHINCSPLUS_256S)
	}
	if wallettype.ML_DSA_87 != 1 {
		t.Errorf("ML_DSA_87 should be 1, got %d", wallettype.ML_DSA_87)
	}

	// Verify string representations
	if wallettype.SPHINCSPLUS_256S.String() != "SPHINCSPLUS_256S" {
		t.Errorf("unexpected string: %s", wallettype.SPHINCSPLUS_256S.String())
	}
	if wallettype.ML_DSA_87.String() != "ML_DSA_87" {
		t.Errorf("unexpected string: %s", wallettype.ML_DSA_87.String())
	}

	// Verify validity
	if wallettype.SPHINCSPLUS_256S.IsValid() {
		t.Error("SPHINCSPLUS_256S should not be a valid common wallet type today")
	}
	if !wallettype.ML_DSA_87.IsValid() {
		t.Error("ML_DSA_87 should be valid")
	}
	if wallettype.InvalidWalletType.IsValid() {
		t.Error("InvalidWalletType should not be valid")
	}
}

// TestSignatureDeterminism documents the determinism properties of each algorithm.
// ML-DSA-87 uses hedged signing as per FIPS 204. The previous deterministic-by-default
// mode was retired as of TOB-QRLLIB-6. SPHINCS+ also uses randomized signing for
// additional security (hedged signatures). For both algorithms, two signatures over the
// same (key, message) should differ but both must verify.
func TestSignatureDeterminism(t *testing.T) {
	message := []byte("determinism test")

	t.Run("ML-DSA-87_hedged", func(t *testing.T) {
		var seed common.Seed
		wallet, _ := ml_dsa_wallet.NewWalletFromSeed(seed)
		pk := wallet.GetPK()
		desc := wallet.GetDescriptor().ToDescriptor()

		sig1, _ := wallet.Sign(message)
		sig2, _ := wallet.Sign(message)

		// ML-DSA-87 hedged signing (TOB-QRLLIB-6, FIPS 204 §3.4): two
		// signatures over the same (key, message) MUST differ but both
		// MUST verify correctly.
		if sig1 == sig2 {
			t.Error("ML-DSA-87 hedged signatures should differ for the same input; got identical bytes")
		}
		if !ml_dsa_wallet.Verify(message, sig1[:], &pk, desc) {
			t.Error("first ML-DSA-87 signature should verify")
		}
		if !ml_dsa_wallet.Verify(message, sig2[:], &pk, desc) {
			t.Error("second ML-DSA-87 signature should verify")
		}
	})

	t.Run("SPHINCS+_randomized", func(t *testing.T) {
		var seed common.Seed
		wallet, _ := sphincs_wallet.NewWalletFromSeed(seed)
		pk := wallet.GetPK()
		desc := wallet.GetDescriptor().ToDescriptor()

		sig1, _ := wallet.Sign(message)
		sig2, _ := wallet.Sign(message)

		// SPHINCS+ uses randomized signing (hedged signatures) for additional security
		// Signatures should differ but both should verify correctly
		if sig1 == sig2 {
			t.Log("Warning: SPHINCS+ signatures were identical (extremely unlikely)")
		}

		// Both signatures must be valid
		if !sphincs_wallet.Verify(message, sig1[:], &pk, desc) {
			t.Error("first SPHINCS+ signature should verify")
		}
		if !sphincs_wallet.Verify(message, sig2[:], &pk, desc) {
			t.Error("second SPHINCS+ signature should verify")
		}
	})
}

// TestInvalidDescriptorRejection verifies that invalid descriptors are rejected.
func TestInvalidDescriptorRejection(t *testing.T) {
	wallet, _ := ml_dsa_wallet.NewWallet()
	message := []byte("test")
	sig, _ := wallet.Sign(message)
	pk := wallet.GetPK()

	// Valid descriptor should work
	validDesc := wallet.GetDescriptor().ToDescriptor()
	if !ml_dsa_wallet.Verify(message, sig[:], &pk, validDesc) {
		t.Error("valid descriptor should verify")
	}

	// Wrong algorithm type in descriptor should fail
	wrongTypeDesc := descriptor.Descriptor{byte(wallettype.SPHINCSPLUS_256S), 0, 0}
	if ml_dsa_wallet.Verify(message, sig[:], &pk, wrongTypeDesc) {
		t.Error("wrong descriptor type should fail verification")
	}

	// Invalid descriptor type should fail
	invalidDesc := descriptor.Descriptor{255, 0, 0}
	if ml_dsa_wallet.Verify(message, sig[:], &pk, invalidDesc) {
		t.Error("invalid descriptor should fail verification")
	}
}

// TestSignatureSizeRejection verifies that signatures with wrong sizes are rejected.
func TestSignatureSizeRejection(t *testing.T) {
	t.Run("ML-DSA-87", func(t *testing.T) {
		wallet, _ := ml_dsa_wallet.NewWallet()
		pk := wallet.GetPK()
		desc := wallet.GetDescriptor().ToDescriptor()
		message := []byte("test")

		// Too short signature
		shortSig := make([]byte, ml_dsa_wallet.SigSize-1)
		if ml_dsa_wallet.Verify(message, shortSig, &pk, desc) {
			t.Error("short signature should fail")
		}

		// Too long signature
		longSig := make([]byte, ml_dsa_wallet.SigSize+1)
		if ml_dsa_wallet.Verify(message, longSig, &pk, desc) {
			t.Error("long signature should fail")
		}
	})

	t.Run("SPHINCS+", func(t *testing.T) {
		wallet, _ := sphincs_wallet.NewWallet()
		pk := wallet.GetPK()
		desc := wallet.GetDescriptor().ToDescriptor()
		message := []byte("test")

		// Too short signature
		shortSig := make([]byte, sphincs_wallet.SigSize-1)
		if sphincs_wallet.Verify(message, shortSig, &pk, desc) {
			t.Error("short signature should fail")
		}

		// Too long signature
		longSig := make([]byte, sphincs_wallet.SigSize+1)
		if sphincs_wallet.Verify(message, longSig, &pk, desc) {
			t.Error("long signature should fail")
		}
	})
}
