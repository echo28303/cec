package main

// Test-only synthetic compromise for the ONE fresh H01 native fixture. Native
// guards keep their original private history; this helper never edits it.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/privval"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

func TestS07H01NativeAllOffenders(t *testing.T) {
	root := os.Getenv("CEC_S07_H01_ROOT")
	if root == "" {
		t.Skip("explicit single fresh H01 native fixture only")
	}
	if absolute, err := filepath.Abs(root); err != nil || absolute != root {
		t.Fatal("native root")
	}
	var network struct {
		Nodes []struct {
			RPC    string `json:"rpc"`
			Public string `json:"public_key_hex"`
		} `json:"nodes"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "network.json"))
	if err != nil || json.Unmarshal(raw, &network) != nil || len(network.Nodes) != 4 {
		t.Fatal("native roster")
	}
	endpoint, err := url.Parse(network.Nodes[0].RPC)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" || endpoint.User != nil || endpoint.RawQuery != "" {
		t.Fatal("loopback RPC")
	}
	raw, err = os.ReadFile(filepath.Join(root, "engine-genesis.json"))
	if err != nil {
		t.Fatal("genesis")
	}
	genesis, vals, err := loadGenesis(raw)
	if err != nil || len(vals.Validators) != 4 {
		t.Fatal("fresh full genesis")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, target interface{}) {
		t.Helper()
		response, err := client.Get(endpoint.String() + path)
		if err != nil {
			t.Fatal("RPC fetch")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 4*1024*1024+1))
		if err != nil || len(body) > 4*1024*1024 || response.StatusCode != 200 || decodeResult(body, target) != nil {
			t.Fatal("bounded RPC result")
		}
	}
	var common, comparison rpctypes.ResultBlock
	var commonSigned, trusted rpctypes.ResultCommit
	get("/block?height=1", &common)
	get("/commit?height=1", &commonSigned)
	get("/block?height=2", &comparison)
	get("/commit?height=2", &trusted)
	if !commonSigned.CanonicalCommit || !trusted.CanonicalCommit {
		t.Fatal("evidence pool requires canonical prior commits before fixture signing")
	}
	for _, pair := range []struct {
		block  *rpctypes.ResultBlock
		signed *rpctypes.ResultCommit
	}{{&common, &commonSigned}, {&comparison, &trusted}} {
		if pair.block.Block == nil || pair.signed.Header == nil || !bytes.Equal(pair.block.Block.Hash(), pair.signed.Header.Hash()) || vals.VerifyCommit(genesis.ChainID, pair.block.BlockID, pair.block.Block.Height, pair.signed.Commit) != nil {
			t.Fatal("authenticated common/comparison history")
		}
	}
	keys := map[string]ed25519.PrivKey{}
	for index, n := range network.Nodes {
		var key privval.FilePVKey
		raw, err = os.ReadFile(filepath.Join(root, fmt.Sprintf("v%d/engine/config/priv_validator_key.json", index)))
		if err != nil || cmtjson.Unmarshal(raw, &key) != nil || key.PrivKey == nil || hex.EncodeToString(key.PrivKey.PubKey().Bytes()) != n.Public {
			t.Fatal("fresh fixture credential")
		}
		clear(raw)
		native, ok := key.PrivKey.(ed25519.PrivKey)
		if !ok {
			t.Fatal("fresh Ed25519 key")
		}
		keys[string(key.PrivKey.PubKey().Address())] = native
	}
	// This one-use marker covers all four malicious fixture signatures. It is
	// completion fencing only, never evidence of a finalized terminal block.
	marker, err := os.OpenFile(filepath.Join(root, "LCA-SIGNING-CONSUMED"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil || marker.Sync() != nil || marker.Close() != nil {
		t.Fatal("one-use LCA marker")
	}
	directory, err := os.Open(root)
	if err != nil {
		t.Fatal("marker parent")
	}
	if directory.Sync() != nil || directory.Close() != nil {
		t.Fatal("durable marker parent")
	}
	header := comparison.Block.Header
	header.AppHash = bytes.Repeat([]byte{0x71}, 32)
	header.DataHash = bytes.Repeat([]byte{0x72}, 32)
	blockID := types.BlockID{Hash: header.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{0x73}, 32)}}
	commit, err := llwrCommit(genesis.ChainID, 2, blockID, vals, keys, comparison.Block.Time.Add(time.Second))
	if err != nil {
		t.Fatal("genuine malicious fixture commit")
	}
	attack := &types.LightClientAttackEvidence{ConflictingBlock: &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &header, Commit: commit}, ValidatorSet: vals}, CommonHeight: 1, TotalVotingPower: vals.TotalVotingPower(), Timestamp: common.Block.Time}
	attack.ByzantineValidators = attack.GetByzantineValidators(vals, &trusted.SignedHeader)
	if attack.ValidateBasic() != nil || len(attack.ByzantineValidators) != 4 {
		t.Fatal("one atomic all-offender LCA")
	}
	evidenceRaw, err := cmtjson.Marshal(attack)
	if err != nil {
		t.Fatal("evidence encoding")
	}
	request := append([]byte(`{"jsonrpc":"2.0","id":1,"method":"broadcast_evidence","params":{"evidence":`), evidenceRaw...)
	request = append(request, []byte(`}}`)...)
	if llwrWrite(filepath.Join(root, "evidence-request.json"), request) != nil {
		t.Fatal("retain exact original evidence request")
	}
	response, err := client.Post(endpoint.String(), "application/json", bytes.NewReader(request))
	if err != nil {
		t.Fatal("evidence submit uncertain; preserve marker")
	}
	defer response.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(response.Body, 1024*1024))
	if llwrWrite(filepath.Join(root, "evidence-response.json"), raw) != nil {
		t.Fatal("retain original evidence response")
	}
	var result rpctypes.ResultBroadcastEvidence
	if err != nil || response.StatusCode != 200 || decodeResult(raw, &result) != nil || !bytes.Equal(result.Hash, attack.Hash()) {
		t.Fatal("evidence submit uncertain; preserve marker")
	}
	offenders := make([]string, 0, 4)
	for _, v := range attack.ByzantineValidators {
		offenders = append(offenders, hex.EncodeToString(v.PubKey.Bytes()))
	}
	resultRaw, err := json.Marshal(map[string]interface{}{"status": "SUBMITTED_NOT_FINALIZED", "evidence_hash_hex": hex.EncodeToString(attack.Hash()), "canonical_evidence_sha256": digest(attack.Bytes()), "offense_height": 1, "comparison_height": 2, "offenders": offenders})
	if err != nil || llwrWrite(filepath.Join(root, "evidence-submission.json"), resultRaw) != nil {
		t.Fatal("submission evidence durability")
	}
}

func TestS07H01NativeStoppedExport(t *testing.T) {
	root := os.Getenv("CEC_S07_H01_ROOT")
	if root == "" {
		t.Skip("explicit stopped H01 native fixture only")
	}
	t.Setenv("CEC_S07_NATIVE_ROOT", root)
	TestS07NativeStoppedExport(t) // Same signed block/commit/validator exporter.
	var cut struct {
		H         int64  `json:"H"`
		BlockHash string `json:"block_hash"`
		AppHash   string `json:"app_hash"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "cut.json"))
	if err != nil || json.Unmarshal(raw, &cut) != nil || cut.H < 3 || cut.H >= 64 {
		t.Fatal("terminal selection")
	}
	blockHash, blockErr := hex.DecodeString(cut.BlockHash)
	appHash, appErr := hex.DecodeString(cut.AppHash)
	if blockErr != nil || appErr != nil || len(blockHash) != 32 || len(appHash) != 32 {
		t.Fatal("terminal hash selection")
	}
	rows := make([]map[string]interface{}, 0, 4)
	for index := 0; index < 4; index++ {
		directory := filepath.Join(root, fmt.Sprintf("v%d/engine/data", index))
		blockDB, err := dbm.NewGoLevelDBWithOpts("blockstore", directory, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			t.Fatal("stopped block database")
		}
		stateDB, err := dbm.NewGoLevelDBWithOpts("state", directory, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			blockDB.Close()
			t.Fatal("stopped state database")
		}
		blocks := store.NewBlockStore(blockDB)
		states := state.NewStore(stateDB, state.StoreOptions{})
		engine, err := states.Load()
		if err != nil || blocks.Height() != cut.H || engine.LastBlockHeight != cut.H || blocks.LoadBlock(cut.H+1) != nil || len(engine.Validators.Validators) != 4 || len(engine.NextValidators.Validators) != 4 {
			t.Fatal("committed terminal engine metadata; no post-H block")
		}
		block := blocks.LoadBlock(cut.H)
		if block == nil || !bytes.Equal(block.Hash(), blockHash) || !bytes.Equal(engine.LastBlockID.Hash, blockHash) || !bytes.Equal(engine.AppHash, appHash) {
			t.Fatal("stopped engine and signed terminal cut differ")
		}
		rows = append(rows, map[string]interface{}{"node": index, "blockstore_height": blocks.Height(), "engine_persisted_height": engine.LastBlockHeight, "terminal_block_hash_hex": hex.EncodeToString(block.Hash()), "engine_app_hash_hex": hex.EncodeToString(engine.AppHash), "frozen_current_metadata": len(engine.Validators.Validators), "frozen_next_metadata": len(engine.NextValidators.Validators), "post_H_block_present": false})
		if stateDB.Close() != nil || blockDB.Close() != nil {
			t.Fatal("stopped database close")
		}
	}
	encoded, err := json.Marshal(rows)
	if err != nil || llwrWrite(filepath.Join(root, "stopped-native-metadata.json"), encoded) != nil {
		t.Fatal("metadata evidence")
	}
	TestS07H01StoppedEvidenceIdentity(t)
}

// Comet's LCA lookup hash deliberately omits parts of the evidence. CEC binds
// the full canonical evidence bytes. Join both to the retained original request
// and signed terminal block without generating another signature or submission.
func TestS07H01StoppedEvidenceIdentity(t *testing.T) {
	root := os.Getenv("CEC_S07_H01_ROOT")
	if root == "" {
		t.Skip("explicit stopped H01 evidence only")
	}
	var stopped []struct {
		Exit *int `json:"exit_code"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "stopped.json"))
	if err != nil || json.Unmarshal(raw, &stopped) != nil || len(stopped) < 8 {
		t.Fatal("stopped original handles required")
	}
	for _, child := range stopped {
		if child.Exit == nil {
			t.Fatal("owned child still active")
		}
	}
	var cut struct {
		H         int64  `json:"H"`
		BlockHash string `json:"block_hash"`
	}
	raw, err = os.ReadFile(filepath.Join(root, "cut.json"))
	if err != nil || json.Unmarshal(raw, &cut) != nil || cut.H < 3 || cut.H >= 64 {
		t.Fatal("terminal cut")
	}
	var request struct {
		Method string `json:"method"`
		Params struct {
			Evidence types.Evidence `json:"evidence"`
		} `json:"params"`
	}
	raw, err = os.ReadFile(filepath.Join(root, "evidence-request.json"))
	if err != nil || cmtjson.Unmarshal(raw, &request) != nil || request.Method != "broadcast_evidence" || request.Params.Evidence == nil {
		t.Fatal("exact retained original request")
	}
	var submission struct {
		Status string `json:"status"`
		Hash   string `json:"evidence_hash_hex"`
	}
	raw, err = os.ReadFile(filepath.Join(root, "evidence-submission.json"))
	if err != nil || json.Unmarshal(raw, &submission) != nil || submission.Status != "SUBMITTED_NOT_FINALIZED" {
		t.Fatal("original submission record")
	}
	evidence := request.Params.Evidence
	if _, ok := evidence.(*types.LightClientAttackEvidence); !ok || evidence.ValidateBasic() != nil || hex.EncodeToString(evidence.Hash()) != submission.Hash {
		t.Fatal("original LCA lookup hash")
	}
	var block rpctypes.ResultBlock
	raw, err = os.ReadFile(filepath.Join(root, fmt.Sprintf("history/v0/block-%d.json", cut.H)))
	if err != nil || decodeResult(raw, &block) != nil || block.Block == nil || block.Block.Height != cut.H || hex.EncodeToString(block.Block.Hash()) != cut.BlockHash || !bytes.Equal(block.Block.Hash(), block.BlockID.Hash) || len(block.Block.Evidence.Evidence) != 1 {
		t.Fatal("terminal block evidence")
	}
	included := block.Block.Evidence.Evidence[0]
	if included.ValidateBasic() != nil || !bytes.Equal(included.Bytes(), evidence.Bytes()) || !bytes.Equal(block.Block.EvidenceHash, block.Block.Evidence.Evidence.Hash()) {
		t.Fatal("submitted canonical evidence differs from inclusion")
	}
	var commit rpctypes.ResultCommit
	raw, err = os.ReadFile(filepath.Join(root, fmt.Sprintf("history/v0/commit-%d.json", cut.H)))
	if err != nil || decodeResult(raw, &commit) != nil || commit.Header == nil || !bytes.Equal(commit.Header.Hash(), block.Block.Hash()) {
		t.Fatal("terminal signed header")
	}
	raw, err = os.ReadFile(filepath.Join(root, "engine-genesis.json"))
	if err != nil {
		t.Fatal(err)
	}
	genesis, validators, err := loadGenesis(raw)
	if err != nil || len(validators.Validators) != 4 || !bytes.Equal(validators.Hash(), block.Block.ValidatorsHash) || validators.VerifyCommit(genesis.ChainID, block.BlockID, cut.H, commit.Commit) != nil {
		t.Fatal("terminal commit authentication")
	}
	output, err := json.Marshal(map[string]interface{}{"status": "PASS", "H": cut.H, "terminal_block_hash_hex": cut.BlockHash, "comet_lookup_hash_hex": submission.Hash, "canonical_evidence_sha256": digest(included.Bytes()), "exact_original_request_included": true})
	if err != nil || llwrWrite(filepath.Join(root, "stopped-submission-identity.json"), output) != nil {
		t.Fatal("stopped evidence identity")
	}
}
