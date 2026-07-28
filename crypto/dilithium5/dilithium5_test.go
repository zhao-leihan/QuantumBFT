package dilithium5_test

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/dilithium5"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
)

func TestSignAndValidateDilithium5(t *testing.T) {
	privKey := dilithium5.GenPrivKey()
	pubKey := privKey.PubKey()

	require.Equal(t, dilithium5.PrivateKeySize, len(privKey.Bytes()))
	require.Equal(t, dilithium5.PubKeySize, len(pubKey.Bytes()))
	require.Equal(t, dilithium5.KeyType, privKey.Type())
	require.Equal(t, dilithium5.KeyType, pubKey.Type())

	msg := crypto.CRandBytes(128)
	sig, err := privKey.Sign(msg)
	require.NoError(t, err)
	require.Equal(t, dilithium5.SignatureSize, len(sig))

	// Test the signature verification
	assert.True(t, pubKey.VerifySignature(msg, sig))

	// Mutate signature
	sig[10] ^= byte(0x01)
	assert.False(t, pubKey.VerifySignature(msg, sig))
}

func TestDilithium5Equals(t *testing.T) {
	privKey1 := dilithium5.GenPrivKey()
	privKey2 := dilithium5.GenPrivKey()

	assert.True(t, privKey1.Equals(privKey1))
	assert.False(t, privKey1.Equals(privKey2))

	pubKey1 := privKey1.PubKey()
	pubKey2 := privKey2.PubKey()

	assert.True(t, pubKey1.Equals(pubKey1))
	assert.False(t, pubKey1.Equals(pubKey2))
}

func TestDilithium5DeterministicSecret(t *testing.T) {
	secret := []byte("quantum_bft_secret_seed_test_123")
	privKey1 := dilithium5.GenPrivKeyFromSecret(secret)
	privKey2 := dilithium5.GenPrivKeyFromSecret(secret)

	assert.True(t, privKey1.Equals(privKey2))
	assert.True(t, privKey1.PubKey().Equals(privKey2.PubKey()))
}

func TestDilithium5ProtoEncoding(t *testing.T) {
	privKey := dilithium5.GenPrivKey()
	pubKey := privKey.PubKey()

	protoPubKey, err := cryptoenc.PubKeyToProto(pubKey)
	require.NoError(t, err)

	decodedPubKey, err := cryptoenc.PubKeyFromProto(protoPubKey)
	require.NoError(t, err)

	assert.True(t, pubKey.Equals(decodedPubKey))
}

func TestDilithium5JSONMarshal(t *testing.T) {
	privKey := dilithium5.GenPrivKey()
	pubKey := privKey.PubKey()

	jsonPub, err := json.Marshal(pubKey)
	require.NoError(t, err)

	var unmarshaledPub dilithium5.PubKey
	err = json.Unmarshal(jsonPub, &unmarshaledPub)
	require.NoError(t, err)

	assert.True(t, pubKey.Equals(unmarshaledPub))
}
