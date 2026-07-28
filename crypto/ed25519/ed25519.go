// Package ed25519 implements standard Ed25519 keys for CometBFT & Cosmos SDK genesis initialization.
package ed25519

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/tmhash"
	cmtjson "github.com/cometbft/cometbft/libs/json"
)

const (
	PubKeyName     = "tendermint/PubKeyEd25519"
	PrivKeyName    = "tendermint/PrivKeyEd25519"
	PubKeySize     = 32
	PrivateKeySize = 64
	SignatureSize  = 64
	SeedSize       = 32
	KeyType        = "ed25519"
)

func init() {
	cmtjson.RegisterType(PubKey{}, PubKeyName)
	cmtjson.RegisterType(PrivKey{}, PrivKeyName)
}

type PrivKey []byte

func (privKey PrivKey) Bytes() []byte {
	return []byte(privKey)
}

func (privKey PrivKey) Sign(msg []byte) ([]byte, error) {
	if len(privKey) != PrivateKeySize {
		return nil, fmt.Errorf("ed25519: invalid private key size %d, expected %d", len(privKey), PrivateKeySize)
	}
	return ed25519.Sign(ed25519.PrivateKey(privKey), msg), nil
}

func (privKey PrivKey) PubKey() crypto.PubKey {
	if len(privKey) != PrivateKeySize {
		panic(fmt.Sprintf("ed25519: invalid private key size %d, expected %d", len(privKey), PrivateKeySize))
	}
	initializedVector := ed25519.PrivateKey(privKey)
	return PubKey(initializedVector.Public().(ed25519.PublicKey))
}

func (privKey PrivKey) Equals(other crypto.PrivKey) bool {
	if otherEd, ok := other.(PrivKey); ok {
		return subtle.ConstantTimeCompare(privKey[:], otherEd[:]) == 1
	}
	return false
}

func (privKey PrivKey) Type() string {
	return KeyType
}

func GenPrivKey() PrivKey {
	return genPrivKey(crypto.CReader())
}

func genPrivKey(rand io.Reader) PrivKey {
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(rand, seed); err != nil {
		panic(fmt.Sprintf("ed25519: failed to read random seed: %v", err))
	}
	return newPrivKeyFromSeed(seed)
}

func newPrivKeyFromSeed(seed []byte) PrivKey {
	if len(seed) != SeedSize {
		panic(fmt.Sprintf("ed25519: seed must be %d bytes, got %d", SeedSize, len(seed)))
	}
	return PrivKey(ed25519.NewKeyFromSeed(seed))
}

func GenPrivKeyFromSecret(secret []byte) PrivKey {
	seed := crypto.Sha256(secret)
	return newPrivKeyFromSeed(seed)
}

type PubKey []byte

func (pubKey PubKey) Address() crypto.Address {
	if len(pubKey) != PubKeySize {
		panic(fmt.Sprintf("ed25519: pubkey has incorrect size %d, expected %d", len(pubKey), PubKeySize))
	}
	return crypto.Address(tmhash.SumTruncated(pubKey))
}

func (pubKey PubKey) Bytes() []byte {
	return []byte(pubKey)
}

func (pubKey PubKey) VerifySignature(msg []byte, sig []byte) bool {
	if len(sig) != SignatureSize || len(pubKey) != PubKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pubKey), msg, sig)
}

func (pubKey PubKey) String() string {
	return fmt.Sprintf("PubKeyEd25519{%X}", []byte(pubKey))
}

func (pubKey PubKey) Type() string {
	return KeyType
}

func (pubKey PubKey) Equals(other crypto.PubKey) bool {
	if otherEd, ok := other.(PubKey); ok {
		return bytes.Equal(pubKey[:], otherEd[:])
	}
	return false
}
