// Package dilithium5 implements the CRYSTALS-Dilithium5 post-quantum signature scheme.
// Dilithium5 is a lattice-based digital signature algorithm standardized by NIST as FIPS 204.
// It provides 256-bit post-quantum security (NIST Level 5), making it resistant to attacks
// from both classical and quantum computers, including Shor's algorithm.
//
// This package replaces Ed25519 in QuantumBFT, providing full quantum resistance for
// all validator signing and node authentication operations.
package dilithium5

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/cloudflare/circl/sign/dilithium/mode5"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/tmhash"
	cmtjson "github.com/cometbft/cometbft/libs/json"
)

//-------------------------------------

var _ crypto.PrivKey = PrivKey{}

const (
	// PrivKeyName is the amino/JSON registration name for Dilithium5 private keys.
	PrivKeyName = "quantum/PrivKeyDilithium5"
	// PubKeyName is the amino/JSON registration name for Dilithium5 public keys.
	PubKeyName = "quantum/PubKeyDilithium5"

	// PubKeySize is the size, in bytes, of Dilithium5 public keys.
	// Dilithium5 uses 2592-byte public keys.
	PubKeySize = mode5.PublicKeySize // 2592 bytes

	// PrivateKeySize is the size, in bytes, of Dilithium5 private keys.
	// Dilithium5 uses 4864-byte private keys.
	PrivateKeySize = mode5.PrivateKeySize // 4864 bytes

	// SignatureSize is the size, in bytes, of Dilithium5 signatures.
	// Dilithium5 produces 4595-byte signatures.
	SignatureSize = mode5.SignatureSize // 4595 bytes

	// SeedSize is the size of the random seed used to generate keys.
	SeedSize = mode5.SeedSize // 32 bytes

	// KeyType is the string identifier for this key type.
	KeyType = "dilithium5"
)

func init() {
	cmtjson.RegisterType(PubKey{}, PubKeyName)
	cmtjson.RegisterType(PrivKey{}, PrivKeyName)
}

//-------------------------------------
// PrivKey

// PrivKey implements crypto.PrivKey using CRYSTALS-Dilithium5.
// The internal representation is the raw Dilithium5 private key bytes (4864 bytes).
type PrivKey []byte

// Bytes returns the raw private key bytes.
func (privKey PrivKey) Bytes() []byte {
	return []byte(privKey)
}

// Sign creates a Dilithium5 signature over the provided message.
// The message is signed directly using NIST FIPS 204 CRYSTALS-Dilithium5.
func (privKey PrivKey) Sign(msg []byte) ([]byte, error) {
	if len(privKey) != PrivateKeySize {
		return nil, fmt.Errorf("dilithium5: invalid private key size %d, expected %d",
			len(privKey), PrivateKeySize)
	}

	var sk mode5.PrivateKey
	if err := sk.UnmarshalBinary(privKey); err != nil {
		return nil, fmt.Errorf("dilithium5: failed to unmarshal private key: %w", err)
	}

	sig := make([]byte, SignatureSize)
	mode5.SignTo(&sk, msg, sig)
	return sig, nil
}

// PubKey derives the Dilithium5 public key from the private key.
// Panics if the private key is not initialized or has incorrect size.
func (privKey PrivKey) PubKey() crypto.PubKey {
	if len(privKey) != PrivateKeySize {
		panic(fmt.Sprintf("dilithium5: invalid private key size %d, expected %d",
			len(privKey), PrivateKeySize))
	}

	var sk mode5.PrivateKey
	if err := sk.UnmarshalBinary(privKey); err != nil {
		panic(fmt.Sprintf("dilithium5: failed to unmarshal private key: %v", err))
	}

	pk := sk.Public().(*mode5.PublicKey)
	pkBytes := pk.Bytes()

	return PubKey(pkBytes)
}

// Equals performs constant-time comparison of two private keys.
func (privKey PrivKey) Equals(other crypto.PrivKey) bool {
	if otherDil, ok := other.(PrivKey); ok {
		return subtle.ConstantTimeCompare(privKey[:], otherDil[:]) == 1
	}
	return false
}

// Type returns the key type string identifier.
func (privKey PrivKey) Type() string {
	return KeyType
}

// GenPrivKey generates a new Dilithium5 private key using OS randomness.
func GenPrivKey() PrivKey {
	return genPrivKey(crypto.CReader())
}

// genPrivKey generates a new Dilithium5 private key using the provided reader.
func genPrivKey(rand io.Reader) PrivKey {
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		panic(fmt.Sprintf("dilithium5: failed to read random seed: %v", err))
	}
	return newPrivKeyFromSeed(seed)
}

// newPrivKeyFromSeed deterministically generates a Dilithium5 private key from a 32-byte seed.
func newPrivKeyFromSeed(seed []byte) PrivKey {
	if len(seed) != SeedSize {
		panic(fmt.Sprintf("dilithium5: seed must be %d bytes, got %d", SeedSize, len(seed)))
	}

	var seedArr [SeedSize]byte
	copy(seedArr[:], seed)

	_, sk := mode5.NewKeyFromSeed(&seedArr)
	skBytes := sk.Bytes()

	return PrivKey(skBytes)
}

// GenPrivKeyFromSecret generates a Dilithium5 private key deterministically from a secret.
// NOTE: secret should be the output of a KDF like bcrypt if derived from user input.
func GenPrivKeyFromSecret(secret []byte) PrivKey {
	seed := crypto.Sha256(secret) // 32-byte SHA-256 output used as seed
	return newPrivKeyFromSeed(seed)
}

//-------------------------------------
// PubKey

var _ crypto.PubKey = PubKey{}

// PubKey implements crypto.PubKey for the CRYSTALS-Dilithium5 signature scheme.
// The internal representation is the raw Dilithium5 public key bytes (2592 bytes).
type PubKey []byte

// Address computes the SHA256-truncated address of the public key bytes.
// This is the 20-byte truncated hash used as the validator address on-chain.
func (pubKey PubKey) Address() crypto.Address {
	if len(pubKey) != PubKeySize {
		panic(fmt.Sprintf("dilithium5: pubkey has incorrect size %d, expected %d",
			len(pubKey), PubKeySize))
	}
	return crypto.Address(tmhash.SumTruncated(pubKey))
}

// Bytes returns the raw public key bytes.
func (pubKey PubKey) Bytes() []byte {
	return []byte(pubKey)
}

// VerifySignature verifies a Dilithium5 signature over the given message.
// Returns true if the signature is valid for this public key and message.
func (pubKey PubKey) VerifySignature(msg []byte, sig []byte) bool {
	if len(sig) != SignatureSize {
		return false
	}
	if len(pubKey) != PubKeySize {
		return false
	}

	var pk mode5.PublicKey
	if err := pk.UnmarshalBinary(pubKey); err != nil {
		return false
	}

	return mode5.Verify(&pk, msg, sig)
}

// String returns a human-readable string representation of the public key.
func (pubKey PubKey) String() string {
	return fmt.Sprintf("PubKeyDilithium5{%X}", []byte(pubKey))
}

// Type returns the key type string identifier.
func (pubKey PubKey) Type() string {
	return KeyType
}

// Equals performs byte-level equality check of two public keys.
func (pubKey PubKey) Equals(other crypto.PubKey) bool {
	if otherDil, ok := other.(PubKey); ok {
		return bytes.Equal(pubKey[:], otherDil[:])
	}
	return false
}
