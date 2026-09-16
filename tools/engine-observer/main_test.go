package main

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

// These deterministic keys are PUBLIC artificial test identities, never used by
// any node. The fixture checks that the selected native helper verifies an extra
// bad signature even after the first three valid signatures reach a quorum.
func TestNativeCommitChecksEveryPresentSignatureAndQuorum(t *testing.T) {
	const chainID = "cec-public-native-commit-test"
	keys := make(map[string]ed25519.PrivKey)
	validators := make([]*types.Validator, 4)
	for i := range validators {
		key := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("CEC PUBLIC TEST KEY %d", i)))
		keys[string(key.PubKey().Address())] = key
		validators[i] = types.NewValidator(key.PubKey(), 10)
	}
	roster := types.NewValidatorSet(validators)
	hash := sha256.Sum256([]byte("CEC PUBLIC TEST BLOCK"))
	partHash := sha256.Sum256([]byte("CEC PUBLIC TEST PARTS"))
	blockID := types.BlockID{Hash: hash[:], PartSetHeader: types.PartSetHeader{Total: 1, Hash: partHash[:]}}
	commit := &types.Commit{Height: 1, Round: 0, BlockID: blockID, Signatures: make([]types.CommitSig, 4)}
	for i, validator := range roster.Validators {
		vote := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: 0, BlockID: blockID,
			Timestamp: time.Unix(1700000000, 0).UTC(), ValidatorAddress: validator.Address, ValidatorIndex: int32(i)}
		var err error
		vote.Signature, err = keys[string(validator.Address)].Sign(types.VoteSignBytes(chainID, vote.ToProto()))
		if err != nil {
			t.Fatal(err)
		}
		commit.Signatures[i] = vote.CommitSig()
	}
	if err := roster.VerifyCommit(chainID, blockID, 1, commit); err != nil {
		t.Fatal(err)
	}
	commit.Signatures[3].Signature[0] ^= 1
	if err := roster.VerifyCommit(chainID, blockID, 1, commit); err == nil {
		t.Fatal("invalid fourth signature accepted after quorum")
	}
	commit.Signatures[3] = types.NewCommitSigAbsent()
	if err := roster.VerifyCommit(chainID, blockID, 1, commit); err != nil {
		t.Fatal("three of four should satisfy native quorum:", err)
	}
	if err := roster.VerifyCommit("cec-wrong-chain", blockID, 1, commit); err == nil {
		t.Fatal("wrong chain accepted")
	}
	commit.Signatures[2] = types.NewCommitSigAbsent()
	if err := roster.VerifyCommit(chainID, blockID, 1, commit); err == nil {
		t.Fatal("two of four signatures accepted")
	}
}
