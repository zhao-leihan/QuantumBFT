package types

import (
	fmt "fmt"

	"github.com/cometbft/cometbft/crypto/dilithium5"
	cryptoenc "github.com/cometbft/cometbft/crypto/encoding"
	"github.com/cometbft/cometbft/crypto/secp256k1"
)

// Dilithium5ValidatorUpdate creates a ValidatorUpdate with a Dilithium5 post-quantum public key.
// QuantumBFT: This is the primary validator update function using CRYSTALS-Dilithium5 (NIST Level 5).
func Dilithium5ValidatorUpdate(pk []byte, power int64) ValidatorUpdate {
	pke := dilithium5.PubKey(pk)

	pkp, err := cryptoenc.PubKeyToProto(pke)
	if err != nil {
		panic(err)
	}

	return ValidatorUpdate{
		PubKey: pkp,
		Power:  power,
	}
}

// UpdateValidator creates a ValidatorUpdate from raw key bytes, key type, and power.
// QuantumBFT supports dilithium5 (primary) and secp256k1.
func UpdateValidator(pk []byte, power int64, keyType string) ValidatorUpdate {
	switch keyType {
	case "", dilithium5.KeyType:
		// QuantumBFT: Dilithium5 is the default post-quantum key type.
		return Dilithium5ValidatorUpdate(pk, power)
	case secp256k1.KeyType:
		pke := secp256k1.PubKey(pk)
		pkp, err := cryptoenc.PubKeyToProto(pke)
		if err != nil {
			panic(err)
		}
		return ValidatorUpdate{
			// Address:
			PubKey: pkp,
			Power:  power,
		}
	default:
		panic(fmt.Sprintf("key type %s not supported", keyType))
	}
}
