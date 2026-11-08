// The only intentional equivocation entry point for the fresh native S07 lane.
// This test helper never runs as the production observer and never writes a
// validator key, signing state or journal. A one-use marker precedes signing.
package main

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
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

// Read-only export after all exact owned native/app process handles exited.
// This fills the small tail beyond the selected common F/F+1 accounting cut.
func TestS07NativeStoppedExport(t *testing.T) {
	root := os.Getenv("CEC_S07_NATIVE_ROOT")
	if root == "" {
		t.Skip("explicit stopped native fixture only")
	}
	raw, err := os.ReadFile(filepath.Join(root, "stopped.json"))
	var stopped []struct {
		Exit *int `json:"exit_code"`
	}
	if err != nil || json.Unmarshal(raw, &stopped) != nil || len(stopped) < 8 {
		t.Fatal("stopped exact children")
	}
	for _, row := range stopped {
		if row.Exit == nil {
			t.Fatal("child not stopped")
		}
	}
	for index := 0; index < 4; index++ {
		directory := filepath.Join(root, fmt.Sprintf("v%d/engine/data", index))
		blocksDB, err := dbm.NewGoLevelDBWithOpts("blockstore", directory, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			t.Fatal("read-only stopped block database")
		}
		stateDB, err := dbm.NewGoLevelDBWithOpts("state", directory, &opt.Options{ReadOnly: true, ErrorIfMissing: true})
		if err != nil {
			blocksDB.Close()
			t.Fatal("read-only stopped state database")
		}
		blocks := store.NewBlockStore(blocksDB)
		states := state.NewStore(stateDB, state.StoreOptions{})
		tip := blocks.Height()
		if tip < 2 || tip > 64 {
			t.Fatal("stopped native height")
		}
		for height := int64(1); height <= tip; height++ {
			block := blocks.LoadBlock(height)
			commit := blocks.LoadBlockCommit(height)
			canonical := commit != nil
			if commit == nil {
				commit = blocks.LoadSeenCommit(height)
			}
			if block == nil || commit == nil {
				t.Fatal("stopped signed block unavailable")
			}
			parts, err := block.MakePartSet(types.BlockPartSizeBytes)
			if err != nil {
				t.Fatal("stopped block parts")
			}
			id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
			vals, err := states.LoadValidators(height)
			if err != nil || !bytes.Equal(vals.Hash(), block.ValidatorsHash) || vals.VerifyCommit(block.ChainID, id, height, commit) != nil {
				t.Fatal("stopped block authority")
			}
			rows := map[string]interface{}{
				"block":      rpctypes.ResultBlock{BlockID: id, Block: block},
				"commit":     rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: canonical},
				"validators": rpctypes.ResultValidators{BlockHeight: height, Validators: vals.Validators, Count: len(vals.Validators), Total: len(vals.Validators)},
			}
			for kind, value := range rows {
				path := filepath.Join(root, fmt.Sprintf("history/v%d/%s-%d.json", index, kind, height))
				if _, err := os.Stat(path); err == nil {
					continue
				} else if !os.IsNotExist(err) {
					t.Fatal("stopped export path")
				}
				encoded, err := cmtjson.Marshal(value)
				if err != nil {
					t.Fatal("stopped export encoding")
				}
				if err = llwrWrite(path, encoded); err != nil {
					t.Fatal("stopped export publication")
				}
			}
		}
		next, err := states.LoadValidators(tip + 1)
		if err != nil {
			t.Fatal("stopped next validators")
		}
		path := filepath.Join(root, fmt.Sprintf("history/v%d/validators-%d.json", index, tip+1))
		if _, err := os.Stat(path); os.IsNotExist(err) {
			raw, err := cmtjson.Marshal(rpctypes.ResultValidators{BlockHeight: tip + 1, Validators: next.Validators, Count: len(next.Validators), Total: len(next.Validators)})
			if err != nil || llwrWrite(path, raw) != nil {
				t.Fatal("stopped next validator export")
			}
		} else if err != nil {
			t.Fatal("stopped next validator path")
		}
		if stateDB.Close() != nil || blocksDB.Close() != nil {
			t.Fatal("stopped database close")
		}
	}
}

func TestS07NativeDuplicateVote(t *testing.T) {
	root := os.Getenv("CEC_S07_NATIVE_ROOT")
	if root == "" {
		t.Skip("explicit fresh native fixture only")
	}
	absolute, err := filepath.Abs(root)
	if err != nil || absolute != root {
		t.Fatal("native root")
	}
	var public struct {
		Schema   string `json:"schema"`
		Offender string `json:"offender_consensus_hex"`
	}
	raw, err := os.ReadFile(filepath.Join(root, "public.json"))
	if err != nil || json.Unmarshal(raw, &public) != nil || public.Schema != "cec-s07-p3-native-public-v1" {
		t.Fatal("fresh public identity")
	}
	var network struct {
		Nodes []struct {
			RPC    string `json:"rpc"`
			Public string `json:"public_key_hex"`
		}
	}
	raw, err = os.ReadFile(filepath.Join(root, "network.json"))
	if err != nil || json.Unmarshal(raw, &network) != nil || len(network.Nodes) != 4 {
		t.Fatal("native roster")
	}
	index := -1
	for i, n := range network.Nodes {
		if n.Public == public.Offender {
			index = i
		}
	}
	if index < 0 {
		t.Fatal("exact offender")
	}
	endpoint, err := url.Parse(network.Nodes[index].RPC)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" || endpoint.User != nil || endpoint.RawQuery != "" {
		t.Fatal("loopback RPC")
	}
	genesisRaw, err := os.ReadFile(filepath.Join(root, "engine-genesis.json"))
	if err != nil {
		t.Fatal("genesis")
	}
	genesis, vals, err := loadGenesis(genesisRaw)
	if err != nil || len(vals.Validators) != 4 {
		t.Fatal("native genesis")
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, target interface{}) {
		t.Helper()
		response, err := client.Get(endpoint.String() + path)
		if err != nil {
			t.Fatal("RPC fetch")
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 4*1024*1024+1))
		if err != nil || len(raw) > 4*1024*1024 || response.StatusCode != 200 || decodeResult(raw, target) != nil {
			t.Fatal("bounded RPC result")
		}
	}
	var block rpctypes.ResultBlock
	var signed rpctypes.ResultCommit
	get("/block?height=1", &block)
	get("/commit?height=1", &signed)
	if block.Block == nil || signed.Header == nil || !bytes.Equal(block.Block.Hash(), signed.Header.Hash()) || vals.VerifyCommit(genesis.ChainID, block.BlockID, 1, signed.Commit) != nil {
		t.Fatal("authenticated offense height")
	}
	var key privval.FilePVKey
	raw, err = os.ReadFile(filepath.Join(root, "v"+string(rune('0'+index)), "engine/config/priv_validator_key.json"))
	if err != nil || cmtjson.Unmarshal(raw, &key) != nil || key.PrivKey == nil || hex.EncodeToString(key.PrivKey.PubKey().Bytes()) != public.Offender {
		t.Fatal("fresh fixture credential")
	}
	for i := range raw {
		raw[i] = 0
	}
	marker, err := os.OpenFile(filepath.Join(root, "DV-SIGNING-CONSUMED"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("one-use DV marker")
	}
	if marker.Sync() != nil || marker.Close() != nil {
		t.Fatal("durable marker")
	}
	parent, err := os.Open(root)
	if err != nil {
		t.Fatal("marker parent")
	}
	if parent.Sync() != nil || parent.Close() != nil {
		t.Fatal("durable marker parent")
	}
	indexInSet, val := vals.GetByAddress(key.PrivKey.PubKey().Address())
	if val == nil {
		t.Fatal("offender duty")
	}
	a := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: 0, BlockID: block.BlockID, Timestamp: block.Block.Time.Add(time.Second), ValidatorAddress: val.Address, ValidatorIndex: indexInSet}
	b := *a
	b.BlockID = types.BlockID{Hash: bytes.Repeat([]byte{0x71}, 32), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{0x72}, 32)}}
	a.Signature, err = key.PrivKey.Sign(types.VoteSignBytes(genesis.ChainID, a.ToProto()))
	if err != nil {
		t.Fatal("test vote A")
	}
	b.Signature, err = key.PrivKey.Sign(types.VoteSignBytes(genesis.ChainID, b.ToProto()))
	if err != nil {
		t.Fatal("test vote B")
	}
	dv, err := types.NewDuplicateVoteEvidence(a, &b, block.Block.Time, vals)
	if err != nil || dv.ValidateBasic() != nil {
		t.Fatal("native duplicate vote")
	}
	evidenceRaw, err := cmtjson.Marshal(dv)
	if err != nil {
		t.Fatal("evidence encoding")
	}
	request := append([]byte(`{"jsonrpc":"2.0","id":1,"method":"broadcast_evidence","params":{"evidence":`), evidenceRaw...)
	request = append(request, []byte(`}}`)...)
	response, err := client.Post(endpoint.String(), "application/json", bytes.NewReader(request))
	if err != nil {
		t.Fatal("evidence submit uncertain; preserve marker")
	}
	defer response.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(response.Body, 1024*1024))
	var result rpctypes.ResultBroadcastEvidence
	if err != nil || response.StatusCode != 200 || decodeResult(raw, &result) != nil || !bytes.Equal(result.Hash, dv.Hash()) {
		t.Fatal("evidence submit uncertain; preserve marker")
	}
	resultRaw, err := json.Marshal(map[string]interface{}{"status": "SUBMITTED_NOT_FINALIZED", "evidence_hash_hex": hex.EncodeToString(dv.Hash()), "offender_consensus_hex": public.Offender, "offense_height": 1})
	if err != nil {
		t.Fatal("result")
	}
	file, err := os.OpenFile(filepath.Join(root, "evidence-submission.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("result file")
	}
	if _, err = file.Write(resultRaw); err != nil || file.Sync() != nil || file.Close() != nil {
		t.Fatal("result durability")
	}
}
