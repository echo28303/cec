package main

// B05's sole native adversarial entry is test-only, exact-root and one-use.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	engineevidence "github.com/cometbft/cometbft/evidence"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

const b05NativeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b05/native-01"
const b05F2Output = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b05-f2/continuation-01"

// The continuation changes execution outputs, never the signing instance.
func b05EvidencePaths(root, output, jobPath string) (string, string, string, error) {
	if root != b05NativeRoot {
		return "", "", "", errors.New("exact B05 instance required")
	}
	marker := filepath.Join(filepath.Dir(root), "native-use.json")
	if output == "" {
		output = root
	} else if output != b05F2Output {
		return "", "", "", errors.New("exact F2 output required")
	} else {
		marker = filepath.Join(filepath.Dir(output), "native-use.json")
	}
	expected := filepath.Join(output, "duplicate-vote-job.json")
	if jobPath != "" && jobPath != expected {
		return "", "", "", errors.New("exact evidence job required")
	}
	return output, expected, marker, nil
}

func b05WriteDurable(path string, raw []byte) error {
	if err := llwrWrite(path, raw); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

type b05DuplicateVoteJob struct {
	Schema         string `json:"schema"`
	Offender       string `json:"offender_consensus_hex"`
	Successor      string `json:"successor_consensus_hex"`
	OffenseHeight  int64  `json:"offense_height"`
	RotationHeight int64  `json:"observed_rotation_height"`
	RPCNode        int    `json:"rpc_node"`
	OffenderNode   int    `json:"offender_node"`
}

func TestB05NativeDuplicateVoteAfterRotation(t *testing.T) {
	root := os.Getenv("CEC_B05_NATIVE_ROOT")
	if root == "" {
		t.Skip("explicit B05 native case only")
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil || root != b05NativeRoot || resolved != root {
		t.Fatal("exact B05 root required")
	}
	output, path, authority, err := b05EvidencePaths(root, os.Getenv("CEC_B05_OUTPUT"), os.Getenv("CEC_B05_DV_JOB"))
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(output); err != nil || resolved != output {
		t.Fatal("exact evidence output directory")
	}
	raw, err := os.ReadFile(path)
	var job b05DuplicateVoteJob
	if err != nil || llwrDecode(raw, &job) != nil || job.Schema != "cec-dpos-b05-duplicate-vote-job-v1" || job.Offender == job.Successor || len(job.Offender) != 64 || len(job.Successor) != 64 || job.OffenseHeight != 1 || job.RotationHeight <= 1 || job.RotationHeight > 128 || job.RPCNode < 0 || job.RPCNode > 4 || job.OffenderNode < 0 || job.OffenderNode > 3 {
		t.Fatal("B05 exact duplicate vote job")
	}
	// The controller's already-fsynced one-use service authority must exist.
	if info, err := os.Lstat(authority); err != nil || !info.Mode().IsRegular() {
		t.Fatal("B05 native-use authority missing")
	}
	var network struct {
		RunID string `json:"run_id"`
		Nodes []struct {
			RPC    string `json:"rpc"`
			Public string `json:"public_key_hex"`
		} `json:"nodes"`
	}
	raw, err = os.ReadFile(filepath.Join(root, "network.json"))
	if err != nil || json.Unmarshal(raw, &network) != nil || len(network.Nodes) != 5 || job.RPCNode >= len(network.Nodes) || network.Nodes[job.OffenderNode].Public != job.Offender || network.Nodes[4].Public != job.Successor {
		t.Fatal("B05 fresh roster")
	}
	if output == b05F2Output {
		// Bind this test-only act to the same consumed original permit and the
		// controller's separately consumed, exact retained continuation.
		var permit struct {
			Schema         string `json:"schema"`
			Task           string `json:"task"`
			Output         string `json:"output_directory"`
			Root           string `json:"root"`
			RunID          string `json:"run_id"`
			OriginalMarker string `json:"original_marker_sha256"`
		}
		permitRaw, permitErr := os.ReadFile(authority)
		oldRaw, oldErr := os.ReadFile(filepath.Join(filepath.Dir(root), "native-use.json"))
		oldHash := sha256.Sum256(oldRaw)
		if permitErr != nil || oldErr != nil || json.Unmarshal(permitRaw, &permit) != nil || permit.Schema != "cec-dpos-b05-f2-native-use-v1" || permit.Task != "B05-F2" || permit.Output != output || permit.Root != root || permit.RunID != network.RunID || permit.OriginalMarker != hex.EncodeToString(oldHash[:]) {
			t.Fatal("B05 F2 retained service authority")
		}
	}
	endpoint, err := url.Parse(network.Nodes[job.RPCNode].RPC)
	if err != nil || endpoint.Scheme != "http" || endpoint.Hostname() != "127.0.0.1" || endpoint.Port() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" {
		t.Fatal("exact loopback RPC")
	}
	raw, err = os.ReadFile(filepath.Join(root, "engine-genesis.json"))
	if err != nil {
		t.Fatal("genesis")
	}
	genesis, original, err := loadGenesis(raw)
	if err != nil || len(original.Validators) != 4 {
		t.Fatal("four-validator genesis")
	}
	if _, err = selectNativeCapability(genesis, b03AuthorityContinuityCapability); err != nil {
		t.Fatal("B05 current capability", err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	deadline := time.Now().Add(40 * time.Second)
	get := func(path string, target interface{}) {
		t.Helper()
		if !time.Now().Before(deadline) {
			t.Fatal("bounded B05 evidence preflight")
		}
		response, err := client.Get(endpoint.String() + path)
		if err != nil {
			t.Fatal("B05 bounded RPC")
		}
		defer response.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(response.Body, 4*1024*1024+1))
		if err != nil || len(raw) > 4*1024*1024 || response.StatusCode != 200 || decodeResult(raw, target) != nil {
			t.Fatal("B05 RPC result")
		}
	}
	var offense rpctypes.ResultBlock
	var historical *types.ValidatorSet
	var prior *types.Block
	var priorID types.BlockID
	var current *types.ValidatorSet
	// Verify the whole signed ancestry. A self-selected current RPC roster is
	// insufficient authority for either the predecessor or the successor.
	for height := int64(1); height <= job.RotationHeight; height++ {
		var block rpctypes.ResultBlock
		var signed rpctypes.ResultCommit
		var roster rpctypes.ResultValidators
		get(fmt.Sprintf("/block?height=%d", height), &block)
		get(fmt.Sprintf("/commit?height=%d", height), &signed)
		get(fmt.Sprintf("/validators?height=%d&per_page=100", height), &roster)
		if block.Block == nil || signed.Header == nil || roster.BlockHeight != height || roster.Count != len(roster.Validators) || roster.Total != roster.Count || roster.Count != 4 {
			t.Fatal("B05 complete historical authority")
		}
		vals := types.NewValidatorSet(roster.Validators)
		parts, err := block.Block.MakePartSet(types.BlockPartSizeBytes)
		if err != nil || !block.BlockID.Equals(types.BlockID{Hash: block.Block.Hash(), PartSetHeader: parts.Header()}) || block.Block.ValidateBasic() != nil || block.Block.Height != height || block.Block.ChainID != genesis.ChainID || !bytes.Equal(block.Block.ConsensusHash, genesis.ConsensusParams.Hash()) || !bytes.Equal(vals.Hash(), block.Block.ValidatorsHash) || !bytes.Equal(signed.Header.Hash(), block.Block.Hash()) || vals.VerifyCommit(genesis.ChainID, block.BlockID, height, signed.Commit) != nil {
			t.Fatal("B05 authenticated historical block")
		}
		if height == 1 {
			if !bytes.Equal(vals.Hash(), original.Hash()) || !block.Block.Time.Equal(genesis.GenesisTime) || !block.Block.LastBlockID.IsZero() {
				t.Fatal("B05 genesis anchor")
			}
			offense, historical = block, vals
		} else if !bytes.Equal(prior.NextValidatorsHash, vals.Hash()) || !block.Block.LastBlockID.Equals(priorID) || !block.Block.Time.After(prior.Time) {
			t.Fatal("B05 historical linkage")
		}
		prior, current = block.Block, vals
		priorID = block.BlockID
	}
	old, err := hex.DecodeString(job.Offender)
	next, errNext := hex.DecodeString(job.Successor)
	if err != nil || errNext != nil || hex.EncodeToString(old) != job.Offender || hex.EncodeToString(next) != job.Successor {
		t.Fatal("B05 key encoding")
	}
	var offender *types.Validator
	for _, v := range historical.Validators {
		if bytes.Equal(v.PubKey.Bytes(), old) {
			offender = v
		}
	}
	if offender == nil || (historical.TotalVotingPower()-offender.VotingPower)*3 <= historical.TotalVotingPower()*2 {
		t.Fatal("B05 unaffected historical quorum")
	}
	successorPresent := false
	for _, v := range current.Validators {
		if bytes.Equal(v.PubKey.Bytes(), old) {
			t.Fatal("rotation not effective")
		}
		if bytes.Equal(v.PubKey.Bytes(), next) {
			successorPresent = true
		}
	}
	if !successorPresent {
		t.Fatal("successor absent")
	}
	keyPath := filepath.Join(root, fmt.Sprintf("v%d/engine/config/priv_validator_key.json", job.OffenderNode))
	if resolved, err := filepath.EvalSymlinks(keyPath); err != nil || resolved != keyPath {
		t.Fatal("exact fresh offender custody")
	}
	var key privval.FilePVKey
	raw, err = os.ReadFile(keyPath)
	if err != nil || cmtjson.Unmarshal(raw, &key) != nil || key.PrivKey == nil || !bytes.Equal(key.PrivKey.PubKey().Bytes(), old) {
		clear(raw)
		t.Fatal("fresh offender key")
	}
	clear(raw)
	marker, err := os.OpenFile(filepath.Join(root, "DV-SIGNING-CONSUMED"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("B05 one-use DV marker")
	}
	if marker.Sync() != nil || marker.Close() != nil {
		t.Fatal("B05 marker durability")
	}
	parent, err := os.Open(root)
	if err != nil || parent.Sync() != nil || parent.Close() != nil {
		t.Fatal("B05 marker parent durability")
	}
	index, _ := historical.GetByAddress(offender.Address)
	a := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: 0, BlockID: offense.BlockID, Timestamp: offense.Block.Time.Add(time.Second), ValidatorAddress: offender.Address, ValidatorIndex: index}
	b := *a
	b.BlockID = types.BlockID{Hash: bytes.Repeat([]byte{0x71}, 32), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{0x72}, 32)}}
	intent, err := json.Marshal(map[string]interface{}{
		"schema": "cec-dpos-b05-duplicate-vote-intent-v1", "root": root, "run_id": network.RunID,
		"job": job, "chain_id": genesis.ChainID, "offender_key_path": keyPath,
		"vote_a_sign_bytes_hex": hex.EncodeToString(types.VoteSignBytes(genesis.ChainID, a.ToProto())),
		"vote_b_sign_bytes_hex": hex.EncodeToString(types.VoteSignBytes(genesis.ChainID, b.ToProto())),
	})
	if err != nil || b05WriteDurable(filepath.Join(output, "evidence-signing-intent.json"), intent) != nil {
		t.Fatal("B05 durable exact signing intent")
	}
	a.Signature, err = key.PrivKey.Sign(types.VoteSignBytes(genesis.ChainID, a.ToProto()))
	if err != nil {
		t.Fatal("B05 vote A")
	}
	b.Signature, err = key.PrivKey.Sign(types.VoteSignBytes(genesis.ChainID, b.ToProto()))
	if err != nil {
		t.Fatal("B05 vote B")
	}
	dv, err := types.NewDuplicateVoteEvidence(a, &b, offense.Block.Time, historical)
	if err != nil || dv.ValidateBasic() != nil {
		t.Fatal("B05 duplicate vote")
	}
	encoded, err := cmtjson.Marshal(dv)
	if err != nil {
		t.Fatal(err)
	}
	request := append([]byte(`{"jsonrpc":"2.0","id":1,"method":"broadcast_evidence","params":{"evidence":`), encoded...)
	request = append(request, []byte(`}}`)...)
	if err = b05WriteDurable(filepath.Join(output, "evidence-submission-request.json"), request); err != nil {
		t.Fatal("B05 retained original request", err)
	}
	response, err := client.Post(endpoint.String(), "application/json", bytes.NewReader(request))
	if err != nil {
		t.Fatal("B05 submission uncertain; preserve original marker/request")
	}
	defer response.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(response.Body, 1024*1024+1))
	if b05WriteDurable(filepath.Join(output, "evidence-submission-response.json"), raw) != nil {
		t.Fatal("B05 raw submission result persistence; preserve request")
	}
	var result rpctypes.ResultBroadcastEvidence
	if err != nil || len(raw) > 1024*1024 || response.StatusCode != 200 || decodeResult(raw, &result) != nil || !bytes.Equal(result.Hash, dv.Hash()) {
		t.Fatal("B05 submission uncertain; preserve original marker/request")
	}
	out, _ := json.Marshal(map[string]interface{}{"schema": "cec-dpos-b05-evidence-submission-v1", "status": "SUBMITTED_NOT_FINALIZED", "evidence_hash_hex": hex.EncodeToString(dv.Hash()), "offender_consensus_hex": job.Offender, "successor_consensus_hex": job.Successor, "offense_height": 1, "observed_rotation_height": job.RotationHeight, "historical_offender_power": offender.VotingPower, "historical_total_power": historical.TotalVotingPower()})
	if b05WriteDurable(filepath.Join(output, "evidence-submission.json"), out) != nil {
		t.Fatal("B05 result persistence")
	}
}

func TestB05NativeDualAgeEdges(t *testing.T) {
	ref := time.Unix(1700000000, 123456789).UTC()
	params := types.DefaultConsensusParams().Evidence
	params.MaxAgeNumBlocks = 10
	params.MaxAgeDuration = time.Second
	for _, tc := range []struct {
		name     string
		blocks   int64
		duration time.Duration
		expired  bool
	}{
		{"duration-only", 1, time.Second + time.Nanosecond, false},
		{"block-only", 11, time.Second, false},
		{"both-equal", 10, time.Second, false},
		{"duration-edge-only", 10, time.Second + time.Nanosecond, false},
		{"both-expired", 11, time.Second + time.Nanosecond, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := engineevidence.IsEvidenceExpired(1+tc.blocks, ref.Add(tc.duration), 1, ref, params); got != tc.expired {
				t.Fatalf("native dual-age got %v want %v", got, tc.expired)
			}
		})
	}
}

// DATA only: no filesystem, key, signing or RPC operation.
func TestB05NativeEvidenceOutputRouting(t *testing.T) {
	for _, tc := range []struct {
		root, output, job string
		want              bool
	}{
		{b05NativeRoot, "", "", true},
		{b05NativeRoot, b05F2Output, filepath.Join(b05F2Output, "duplicate-vote-job.json"), true},
		{b05NativeRoot, b05F2Output + "-other", "", false},
		{b05F2Output, b05F2Output, "", false},
		{b05NativeRoot, b05F2Output, filepath.Join(b05NativeRoot, "duplicate-vote-job.json"), false},
	} {
		output, job, marker, err := b05EvidencePaths(tc.root, tc.output, tc.job)
		if (err == nil) != tc.want {
			t.Fatal("evidence path acceptance", tc)
		}
		if err == nil && (job != filepath.Join(output, "duplicate-vote-job.json") || marker != filepath.Join(filepath.Dir(output), "native-use.json")) {
			t.Fatal("evidence route", tc)
		}
	}
}
