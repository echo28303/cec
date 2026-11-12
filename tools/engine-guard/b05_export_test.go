package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	dbm "github.com/cometbft/cometbft-db"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const b05OfflineExportRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b05/offline-export"

// Genuine signed public DATA; no native service, FilePV or financial writer.
// The resulting job is dispatched in a second process by the real exporter
// selector, then consumed by the controller's ordinary capture contract.
func TestB05PrepareOfflineExport(t *testing.T) {
	if os.Getenv("CEC_B05_OFFLINE_EXPORT") != "prepare" {
		t.Skip("explicit independent export preflight")
	}
	root := b05OfflineExportRoot
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal("fresh offline export root", err)
	}
	home := filepath.Join(root, "v0", "engine")
	for _, p := range []string{filepath.Join(home, "config"), filepath.Join(home, "data"), filepath.Join(root, "v0", "guard"), filepath.Join(root, "captures", "preflight")} {
		if os.MkdirAll(p, 0700) != nil {
			t.Fatal("offline export directories")
		}
	}
	if os.WriteFile(filepath.Join(root, "v0", "guard", "owner.lock"), nil, 0600) != nil {
		t.Fatal("independent owner lock")
	}
	config := fmt.Sprintf("%064x", 31)
	keys := map[string]ed25519.PrivKey{}
	originalRows := []*types.Validator{}
	var fifth []byte
	for i := 0; i < 5; i++ {
		key := ed25519.GenPrivKey()
		keys[string(key.PubKey().Address())] = key
		defer clear(key)
		if i < 4 {
			originalRows = append(originalRows, types.NewValidator(key.PubKey(), 1))
		} else {
			fifth = key.PubKey().Bytes()
		}
	}
	original := types.NewValidatorSet(originalRows)
	targetRows := append([]*types.Validator{}, originalRows...)
	targetRows = append(targetRows, types.NewValidator(ed25519.PubKey(fifth), 3))
	target := types.NewValidatorSet(targetRows)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = s12RecordLimit
	gen := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: "cec0-" + config[:40], InitialHeight: 1, ConsensusParams: params, AppHash: bytes.Repeat([]byte{1}, 32)}
	for _, v := range original.Validators {
		gen.Validators = append(gen.Validators, types.GenesisValidator{Address: v.Address, PubKey: v.PubKey, Power: v.VotingPower})
	}
	roster := []map[string]string{}
	for i, v := range gen.Validators {
		roster = append(roster, map[string]string{"cec_public_key_hex": fmt.Sprintf("%064x", i+1), "comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes()), "transport_peer_id": fmt.Sprintf("offline-export-%d", i)})
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": continuityDescriptorSchema, "genesis_artifact": config, "profile_id": config, "consensus_limits": map[string]interface{}{}, "resource_policy": map[string]interface{}{}, "roster": roster, "staking": map[string]interface{}{"initial_height": 1, "protocol_minimum": 1000000, "trust_seconds": 432000, "evidence_seconds": 518400, "unbonding_seconds": 604800, "local_profile_hex": continuityProfile}})
	gen.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor), "nam_genesis_hex": "00", "config_hash_hex": config})
	if gen.ValidateAndComplete() != nil {
		t.Fatal("DATA genesis")
	}
	stateDB, err := dbm.NewGoLevelDB("state", filepath.Join(home, "data"))
	if err != nil {
		t.Fatal(err)
	}
	blockDB, err := dbm.NewGoLevelDB("blockstore", filepath.Join(home, "data"))
	if err != nil {
		t.Fatal(err)
	}
	states := sm.NewStore(stateDB, sm.StoreOptions{DiscardABCIResponses: false})
	blocks := store.NewBlockStore(blockDB)
	st, e := sm.MakeGenesisState(gen)
	if e != nil || states.Save(st) != nil {
		t.Fatal("DATA initial native state")
	}
	currentSet := func(h int64) *types.ValidatorSet {
		if h >= 3 {
			return target
		}
		return original
	}
	last := &types.Commit{}
	var previous types.BlockID
	for h := int64(1); h <= 3; h++ {
		vals, next := currentSet(h), currentSet(h+1)
		block := types.MakeBlock(h, nil, last, nil)
		block.ChainID = gen.ChainID
		block.Time = gen.GenesisTime.Add(time.Duration(h-1) * 12 * time.Second)
		block.LastBlockID = previous
		block.ValidatorsHash = vals.Hash()
		block.NextValidatorsHash = next.Hash()
		block.ConsensusHash = params.Hash()
		block.ProposerAddress = vals.Validators[0].Address
		block.AppHash = bytes.Repeat([]byte{byte(h)}, 32)
		block.LastResultsHash = types.NewResults(nil).Hash()
		parts, e := block.MakePartSet(types.BlockPartSizeBytes)
		if e != nil {
			t.Fatal(e)
		}
		id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
		commit := &types.Commit{Height: h, Round: 0, BlockID: id}
		for i, v := range vals.Validators {
			vote := &types.Vote{Type: cmtproto.PrecommitType, Height: h, Round: 0, BlockID: id, Timestamp: block.Time, ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
			signature, e := keys[string(v.Address)].Sign(types.VoteSignBytes(gen.ChainID, vote.ToProto()))
			if e != nil {
				t.Fatal(e)
			}
			commit.Signatures = append(commit.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: vote.Timestamp, Signature: signature})
		}
		blocks.SaveBlock(block, parts, commit)
		st.LastBlockHeight = h
		st.LastBlockID = id
		st.LastBlockTime = block.Time
		st.LastValidators = vals
		st.Validators = currentSet(h + 1)
		st.NextValidators = currentSet(h + 2)
		st.LastHeightValidatorsChanged = 3
		st.AppHash = bytes.Repeat([]byte{byte(h + 1)}, 32)
		st.LastResultsHash = types.NewResults(nil).Hash()
		if states.Save(st) != nil || states.SaveFinalizeBlockResponse(h, &abci.ResponseFinalizeBlock{AppHash: st.AppHash}) != nil {
			t.Fatal("DATA state response")
		}
		previous, last = id, commit
	}

	if stateDB.Close() != nil || blockDB.Close() != nil {
		t.Fatal("stop DATA stores")
	}
	if gen.SaveAs(filepath.Join(home, "config", "genesis.json")) != nil {
		t.Fatal("save current DATA genesis")
	}
	configRaw := []byte("# independent stopped public DATA fixture\n")
	if os.WriteFile(filepath.Join(home, "config", "config.toml"), configRaw, 0600) != nil {
		t.Fatal("DATA native config")
	}
	nodes := []map[string]interface{}{}
	for i := 0; i < 5; i++ {
		nodes = append(nodes, map[string]interface{}{"index": i, "public_key_hex": fmt.Sprintf("%064x", i+101)})
	}
	runID := fmt.Sprintf("%032x", 21)
	network, _ := json.Marshal(map[string]interface{}{"run_id": runID, "nodes": nodes})
	if os.WriteFile(filepath.Join(root, "network.json"), network, 0600) != nil {
		t.Fatal("DATA network")
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	genesisRaw, err := os.ReadFile(filepath.Join(home, "config", "genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	job := b03F1CaptureJob{Schema: "cec-b05-offline-export-job-v1", Run: root, RunID: runID, ConfigHash: config, Genesis: sha(genesisRaw), Image: sha(self), ExpectedHeight: 3, Output: filepath.Join(root, "captures", "preflight"), Slots: []b03F1CaptureSlot{{Index: 0, PublicKey: nodes[0]["public_key_hex"].(string), NativeConfig: sha(configRaw), ExpectedHeight: 3, ExpectedAppHash: hex.EncodeToString(st.AppHash)}}}
	encoded, _ := json.MarshalIndent(job, "", "  ")
	if os.WriteFile(filepath.Join(root, "capture-job.json"), append(encoded, '\n'), 0600) != nil {
		t.Fatal("DATA capture job")
	}
}

func TestB05OfflineExportFromJob(t *testing.T) {
	if os.Getenv("CEC_B05_OFFLINE_EXPORT") != "capture" {
		t.Skip("explicit independent export preflight")
	}
	raw, err := readFile(filepath.Join(b05OfflineExportRoot, "capture-job.json"), true, maxPrivateFile)
	var job b03F1CaptureJob
	if err != nil || strictJSON(raw, &job) != nil || job.Run != b05OfflineExportRoot || job.Schema != "cec-b05-offline-export-job-v1" {
		t.Fatal("offline exact export job")
	}
	result, err := b03F1Capture(job)
	if err != nil {
		t.Fatal("actual stopped export preflight", err)
	}
	raw, err = json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	total := result.OutputBytes
	if _, err = captureWrite(job.Output, "capture.json", append(raw, '\n'), &total, nsrCaptureTotal, true); err != nil || syncDirectory(job.Output, osDisk{}, "b05_offline_capture") != nil {
		t.Fatal("offline export persistence", err)
	}
}
