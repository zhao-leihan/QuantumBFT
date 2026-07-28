package types

import (
	"github.com/cometbft/cometbft/crypto/dilithium5"
	cmtmath "github.com/cometbft/cometbft/libs/math"
)

var (
	// MaxSignatureSize is a maximum allowed signature size for the Proposal
	// and Vote.
	// QuantumBFT: Dilithium5 signatures are 4595 bytes.
	MaxSignatureSize = cmtmath.MaxInt(dilithium5.SignatureSize, 64)
)

// Signable is an interface for all signable things.
// It typically removes signatures before serializing.
// SignBytes returns the bytes to be signed
// NOTE: chainIDs are part of the SignBytes but not
// necessarily the object themselves.
// NOTE: Expected to panic if there is an error marshaling.
type Signable interface {
	SignBytes(chainID string) []byte
}
