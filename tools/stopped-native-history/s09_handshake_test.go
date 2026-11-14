package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/crypto/ed25519"
	tmproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

// Fresh test-only signing keys produce actual native signatures. No retained
// identity, native service, monetary operation or fake verification is used.
func s09SignedHandshake(t *testing.T, scenario string) (*s12CaptureStore, *types.GenesisDoc, string) {
	t.Helper()
	config := strings.Repeat("19", 32)
	gen := &types.GenesisDoc{ChainID: "cec0-" + config[:40], InitialHeight: 1,
		GenesisTime: time.Unix(1700000000, 0).UTC(), ConsensusParams: types.DefaultConsensusParams(), AppHash: bytes.Repeat([]byte{7}, 32)}
	private := map[string]ed25519.PrivKey{}
	roster := []map[string]interface{}{}
	for i := 0; i < 4; i++ {
		key := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("disposable-s09-handshake-%d", i)))
		pub := key.PubKey()
		private[string(pub.Address())] = key
		gen.Validators = append(gen.Validators, types.GenesisValidator{Address: pub.Address(), PubKey: pub, Power: 10})
		roster = append(roster, map[string]interface{}{"cec_public_key_hex": strings.Repeat(fmt.Sprintf("%02x", i+1), 32),
			"comet_public_key_hex": hex.EncodeToString(pub.Bytes()), "transport_peer_id": fmt.Sprintf("fixture-peer-%d", i)})
	}
	schema, profile := "cec-network-swaps-s09-local-v1", swapsS09Profile
	if scenario == "wrong-profile" {
		profile = swapsS07Profile
	}
	if scenario == "wrong-purpose" {
		schema = "cec-network-swaps-s07-local-v1"
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "genesis_artifact": strings.Repeat("01", 32),
		"profile_id": strings.Repeat("02", 32), "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{},
		"roster": roster, "staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1,
			"trust_seconds": 500, "evidence_seconds": 600, "unbonding_seconds": 700, "local_profile_hex": profile}})
	gen.AppState, _ = json.Marshal(map[string]interface{}{"schema_version": "cec-engine-app-state-nam-v1",
		"network_descriptor_hex": hex.EncodeToString(descriptor), "nam_genesis_hex": "00", "config_hash_hex": config})
	state, err := sm.MakeGenesisState(gen)
	if err != nil {
		t.Fatal(err)
	}
	if scenario == "applied" {
		state.LastBlockHeight = 1
	}
	if scenario == "changed-authority" {
		state.Validators = state.Validators.Copy()
		state.Validators.Validators[0].VotingPower++
	}
	stateDB, blockDB := dbm.NewMemDB(), dbm.NewMemDB()
	t.Cleanup(func() { stateDB.Close(); blockDB.Close() })
	states := sm.NewStore(stateDB, sm.StoreOptions{DiscardABCIResponses: false})
	states.Save(state)
	validators := types.NewValidatorSet(func() []*types.Validator {
		var rows []*types.Validator
		for _, v := range gen.Validators {
			rows = append(rows, types.NewValidator(v.PubKey, v.Power))
		}
		return rows
	}())
	block := types.MakeBlock(1, nil, &types.Commit{}, nil)
	block.ChainID = gen.ChainID
	block.Time = gen.GenesisTime
	block.AppHash = gen.AppHash
	block.ValidatorsHash = validators.Hash()
	block.NextValidatorsHash = validators.Hash()
	block.ConsensusHash = gen.ConsensusParams.Hash()
	block.ProposerAddress = validators.Validators[0].Address
	if scenario == "wrong-apphash" {
		block.AppHash = bytes.Repeat([]byte{8}, 32)
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		t.Fatal(err)
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	commit := &types.Commit{Height: 1, Round: 0, BlockID: id}
	for index, val := range validators.Validators {
		vote := &types.Vote{Type: tmproto.PrecommitType, Height: 1, Round: 0, BlockID: id, Timestamp: gen.GenesisTime.Add(time.Second),
			ValidatorAddress: val.Address, ValidatorIndex: int32(index)}
		proto := vote.ToProto()
		sig, err := private[string(val.Address)].Sign(types.VoteSignBytes(gen.ChainID, proto))
		if err != nil {
			t.Fatal(err)
		}
		if scenario == "invalid-signature" && index == 0 {
			sig[0] ^= 1
		}
		if scenario == "no-quorum" && index >= 2 {
			commit.Signatures = append(commit.Signatures, types.NewCommitSigAbsent())
		} else {
			commit.Signatures = append(commit.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: val.Address, Timestamp: vote.Timestamp, Signature: sig})
		}
	}
	blocks := store.NewBlockStore(blockDB)
	blocks.SaveBlock(block, parts, commit)
	if scenario == "missing-seen" {
		if err := blockDB.DeleteSync([]byte("SC:1")); err != nil {
			t.Fatal(err)
		}
	}
	return &s12CaptureStore{state: states, blocks: blocks}, gen, config
}

func TestS09InitialHandshakeSignedBlockAndRefusals(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-profile", "wrong-purpose", "applied", "changed-authority", "wrong-apphash", "invalid-signature", "no-quorum", "missing-seen"} {
		t.Run(scenario, func(t *testing.T) {
			c, gen, config := s09SignedHandshake(t, scenario)
			block, commit, err := s09HandshakePair(c, gen, config)
			if scenario == "valid" {
				if err != nil || len(block) == 0 || len(commit) == 0 {
					t.Fatal("real signed original H1 refused", err)
				}
			} else if err == nil {
				t.Fatal("changed original or unauthenticated H1 accepted")
			}
		})
	}
}
func TestS09InitialHandshakeExactDispatch(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	if got, err := s09HandshakePin([]string{"--s09-initial-handshake", "--manifest-sha256", pin}); err != nil || got != pin {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"--s09-initial-handshake"}, {"--s09-initial-handshake", "--manifest-sha256", pin, "--height", "2"},
		{"--s08-initial-handshake", "--manifest-sha256", pin}, {"--s09-initial-handshake", "--manifest-sha256", strings.Repeat("AB", 32)}} {
		if _, err := s09HandshakePin(args); err == nil {
			t.Fatal("crossed selector accepted")
		}
	}
}
