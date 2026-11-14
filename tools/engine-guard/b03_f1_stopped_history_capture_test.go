package main

// Exact authorized F1/F2 public-native closure reader. This file is test-role only;
// it never opens an identity, FilePV, signing journal, wallet, or CEC writer.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

const b08ServiceRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b08/native-01"
const b07ServiceRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b07/service-01"
const b03F1NativeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b03-f1/native-01"
const b03F2NativeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b03-f2/native-01"
const b05CaptureNativeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b05/native-01"
const b03F1Height = int64(128)

func b03FollowupCaptureSchemas(root string) (string, string) {
	switch root {
	case b08ServiceRoot:
		return "cec-b08-stopped-public-history-job-v1", "cec-b08-stopped-public-history-capture-v1"
	case b07ServiceRoot:
		return "cec-b07-stopped-public-history-job-v1", "cec-b07-stopped-public-history-capture-v1"
	case b03F1NativeRoot:
		return "cec-b03-f1-stopped-public-history-job-v1", "cec-b03-f1-stopped-public-history-capture-v1"
	case b05OfflineExportRoot:
		return "cec-b05-offline-export-job-v1", "cec-b05-offline-export-capture-v1"
	case b05CaptureNativeRoot:
		return "cec-b05-stopped-public-history-job-v1", "cec-b05-stopped-public-history-capture-v1"
	case b03F2NativeRoot:
		return "cec-b03-f2-stopped-public-history-job-v1", "cec-b03-f2-stopped-public-history-capture-v1"
	default:
		return "", ""
	}
}

// Each historical job retains its exact descriptor domain. Sharing the replay
// implementation cannot widen any prior root/schema admission.
func b03FollowupCaptureDescriptorMatches(root, schema string) bool {
	jobSchema, _ := b03FollowupCaptureSchemas(root)
	if jobSchema == "" {
		return false
	}
	if root == b08ServiceRoot {
		return schema == b08DescriptorSchema
	}
	if root == b07ServiceRoot {
		return schema == b07DescriptorSchema
	}
	return schema == continuityDescriptorSchema
}

type b03F1CaptureSlot struct {
	Index           int    `json:"index"`
	PublicKey       string `json:"public_key_hex"`
	NativeConfig    string `json:"native_config_sha256"`
	ExpectedHeight  int64  `json:"expected_height"`
	ExpectedAppHash string `json:"expected_app_hash"`
}
type b03F1CaptureJob struct {
	Schema         string             `json:"schema"`
	Run            string             `json:"run"`
	RunID          string             `json:"run_id"`
	ConfigHash     string             `json:"config_hash"`
	Genesis        string             `json:"engine_genesis_sha256"`
	Image          string             `json:"capture_binary_sha256"`
	ExpectedHeight int64              `json:"expected_height"`
	Output         string             `json:"output_directory"`
	Slots          []b03F1CaptureSlot `json:"slots"`
}
type b03F1CapturedSlot struct {
	Index                     int               `json:"index"`
	Height                    int64             `json:"height"`
	AppHash                   string            `json:"app_hash_hex"`
	TipCanonical              bool              `json:"tip_commit_canonical"`
	TipPostStateAuthenticated bool              `json:"tip_post_state_authenticated"`
	Files                     []nsrCapturedFile `json:"files"`
}
type b03F1CaptureResult struct {
	Schema      string              `json:"schema"`
	Status      string              `json:"status"`
	RunID       string              `json:"run_id"`
	ConfigHash  string              `json:"config_hash"`
	Genesis     string              `json:"engine_genesis_sha256"`
	Image       string              `json:"capture_binary_sha256"`
	Height      int64               `json:"captured_height"`
	Slots       []b03F1CapturedSlot `json:"slots"`
	Unchanged   bool                `json:"sources_unchanged"`
	OutputBytes int64               `json:"output_bytes"`
	Scope       string              `json:"scope"`
}

func b03F1CaptureJobShape(j b03F1CaptureJob) error {
	jobSchema, _ := b03FollowupCaptureSchemas(j.Run)
	if j.Run == b08ServiceRoot && j.ExpectedHeight > 64 {
		return errors.New("B08_CAPTURE_HEIGHT_BOUND")
	}
	if jobSchema == "" || j.Schema != jobSchema || !lowerHex(j.RunID, 16) || !lowerHex(j.ConfigHash, 32) || !lowerHex(j.Genesis, 32) || !lowerHex(j.Image, 32) || j.ExpectedHeight < 1 || j.ExpectedHeight > b03F1Height || len(j.Slots) < 1 || len(j.Slots) > 5 || filepath.Dir(j.Output) != filepath.Join(j.Run, "captures") || filepath.Base(j.Output) == "." {
		return errors.New("B03_F1_CAPTURE_JOB_BINDING")
	}
	if (j.Run == b08ServiceRoot || j.Run == b07ServiceRoot) && len(j.Slots) != 4 {
		return errors.New("B07_CAPTURE_FOUR_ORIGINALS")
	}
	seen := map[int]bool{}
	for _, s := range j.Slots {
		if (j.Run == b08ServiceRoot || j.Run == b07ServiceRoot) && (s.Index < 0 || s.Index > 3) {
			return errors.New("B07_CAPTURE_ORIGINAL_SLOT")
		}
		if (j.Run == b05CaptureNativeRoot || j.Run == b05OfflineExportRoot) && s.Index > 4 {
			return errors.New("B05_CAPTURE_SLOT_BINDING")
		}
		if s.Index < 0 || s.Index > 5 || seen[s.Index] || !lowerHex(s.PublicKey, 32) || !lowerHex(s.NativeConfig, 32) || !lowerHex(s.ExpectedAppHash, 32) || s.ExpectedHeight != j.ExpectedHeight {
			return errors.New("B03_F1_CAPTURE_SLOT_BINDING")
		}
		seen[s.Index] = true
	}
	if seen[4] && seen[5] {
		return errors.New("B03_F1_CAPTURE_CROSSED_NATIVE_INCARNATIONS")
	}
	return nil
}
func b03F1Set(vals *types.ValidatorSet) error {
	if vals == nil || len(vals.Validators) < 1 || len(vals.Validators) > 32 || vals.ValidateBasic() != nil {
		return errors.New("B03_F1_CAPTURE_VALIDATORS")
	}
	var total int64
	seen := map[string]bool{}
	for _, v := range vals.Validators {
		if v == nil || v.PubKey == nil || v.PubKey.Type() != "ed25519" || len(v.PubKey.Bytes()) != 32 || !bytes.Equal(v.Address, v.PubKey.Address()) || seen[string(v.PubKey.Bytes())] || v.VotingPower < 1 || v.VotingPower > types.MaxTotalVotingPower-total {
			return errors.New("B03_F1_CAPTURE_VALIDATORS")
		}
		total += v.VotingPower
		seen[string(v.PubKey.Bytes())] = true
	}
	return nil
}

// Anchored at the original genesis set; each signed header's NextValidatorsHash
// authenticates the following set. No current set reinterprets an old commit.
func b03F1CapturePair(c *s12CaptureStore, gen *types.GenesisDoc, height int64) ([]byte, []byte, error) {
	vals, e := c.state.LoadValidators(height)
	if e != nil || b03F1Set(vals) != nil {
		return nil, nil, errors.New("B03_F1_CAPTURE_VALIDATORS")
	}
	b, commitRaw, e := capturePair(c.blocks, height, gen.ChainID, types.MaxDataBytes(gen.ConsensusParams.Block.MaxBytes, gen.ConsensusParams.Evidence.MaxBytes, len(vals.Validators)), b03F1Height, s12RecordLimit)
	if e != nil {
		return nil, nil, e
	}
	block, meta := c.blocks.LoadBlock(height), c.blocks.LoadBlockMeta(height)
	parts, e := block.MakePartSet(types.BlockPartSizeBytes)
	if e != nil || parts == nil || !parts.Header().Equals(meta.BlockID.PartSetHeader) || !bytes.Equal(block.ValidatorsHash, vals.Hash()) {
		return nil, nil, errors.New("B03_F1_CAPTURE_BLOCK_AUTHORITY")
	}
	commit := c.blocks.LoadSeenCommit(height)
	if height < c.blocks.Height() {
		commit = c.blocks.LoadBlockCommit(height)
		following := c.blocks.LoadBlock(height + 1)
		if following == nil || following.LastCommit == nil || commit == nil {
			return nil, nil, errors.New("B03_F1_CAPTURE_CANONICAL_COMMIT")
		}
		a, ae := commit.ToProto().Marshal()
		b, be := following.LastCommit.ToProto().Marshal()
		if ae != nil || be != nil || !bytes.Equal(a, b) {
			return nil, nil, errors.New("B03_F1_CAPTURE_CANONICAL_COMMIT")
		}
	}
	if operationalVerifyCommit(block, vals, meta.BlockID, commit) != nil {
		return nil, nil, errors.New("B03_F1_CAPTURE_WEIGHTED_COMMIT")
	}
	next, e := c.state.LoadValidators(height + 1)
	params, pe := c.state.LoadConsensusParams(height)
	if e != nil || b03F1Set(next) != nil || pe != nil || !reflect.DeepEqual(params, *gen.ConsensusParams) || !bytes.Equal(block.ConsensusHash, params.Hash()) || !bytes.Equal(block.NextValidatorsHash, next.Hash()) {
		return nil, nil, errors.New("B03_F1_CAPTURE_NEXT_PARAMETERS")
	}
	response, e := c.state.LoadFinalizeBlockResponse(height)
	if e != nil || response == nil {
		return nil, nil, errors.New("B03_F1_CAPTURE_RESPONSE")
	}
	if height < c.blocks.Height() {
		following := c.blocks.LoadBlock(height + 1)
		if following == nil || !bytes.Equal(following.AppHash, response.AppHash) || !bytes.Equal(following.LastResultsHash, sm.TxResultsHash(response.TxResults)) {
			return nil, nil, errors.New("B03_F1_CAPTURE_SIGNED_RESULTS")
		}
	}
	if height == 1 {
		original := make([]*types.Validator, 0, len(gen.Validators))
		for _, v := range gen.Validators {
			original = append(original, types.NewValidator(v.PubKey, v.Power))
		}
		if !operationalEqualSet(vals, types.NewValidatorSet(original)) || !block.LastBlockID.IsZero() || !bytes.Equal(block.AppHash, gen.AppHash) || !block.Time.Equal(gen.GenesisTime) || block.LastCommit == nil || len(block.LastCommit.Signatures) != 0 {
			return nil, nil, errors.New("B03_F1_CAPTURE_GENESIS_LINK")
		}
	} else {
		prior := c.blocks.LoadBlockMeta(height - 1)
		priorVals, ve := c.state.LoadValidators(height - 1)
		priorResponse, re := c.state.LoadFinalizeBlockResponse(height - 1)
		if prior == nil || ve != nil || b03F1Set(priorVals) != nil || re != nil || priorResponse == nil || !prior.BlockID.Equals(block.LastBlockID) || !bytes.Equal(prior.Header.NextValidatorsHash, vals.Hash()) || !block.Time.After(prior.Header.Time) || !bytes.Equal(block.AppHash, priorResponse.AppHash) || !bytes.Equal(block.LastResultsHash, sm.TxResultsHash(priorResponse.TxResults)) || block.LastCommit == nil || priorVals.VerifyCommit(gen.ChainID, block.LastBlockID, height-1, block.LastCommit) != nil {
			return nil, nil, errors.New("B03_F1_CAPTURE_PARENT_LINK")
		}
	}
	return b, commitRaw, nil
}
func b03F1Capture(j b03F1CaptureJob) (result *b03F1CaptureResult, err error) {
	if e := b03F1CaptureJobShape(j); e != nil {
		return nil, e
	}
	started := time.Now()
	work, final := started.Add(270*time.Second), started.Add(300*time.Second)
	for _, p := range []string{j.Run, filepath.Join(j.Run, "captures"), j.Output} {
		if privateDir(p) != nil {
			return nil, errors.New("B03_F1_CAPTURE_DIRECTORY")
		}
	}
	items, e := os.ReadDir(j.Output)
	if e != nil || len(items) != 0 {
		return nil, errors.New("B03_F1_CAPTURE_FRESH_OUTPUT")
	}
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		return nil, errors.New("B03_F1_CAPTURE_IMAGE")
	}
	h := newNSRCaptureHash()
	n, e := captureCopy(h, io.LimitReader(self, nsrCaptureDBFileBytes+1), work)
	ce := self.Close()
	if e != nil || ce != nil || n > nsrCaptureDBFileBytes || hex.EncodeToString(h.Sum(nil)) != j.Image {
		return nil, errors.New("B03_F1_CAPTURE_IMAGE_PIN")
	}
	networkRaw, e := readFile(filepath.Join(j.Run, "network.json"), false, 1024*1024)
	var network struct {
		RunID string `json:"run_id"`
		Nodes []struct {
			Index     int    `json:"index"`
			PublicKey string `json:"public_key_hex"`
		} `json:"nodes"`
	}
	nodes := 6
	if j.Run == b08ServiceRoot || j.Run == b07ServiceRoot {
		nodes = 4
	}
	if j.Run == b05CaptureNativeRoot || j.Run == b05OfflineExportRoot {
		nodes = 5
	}
	if e != nil || json.Unmarshal(networkRaw, &network) != nil || network.RunID != j.RunID || len(network.Nodes) != nodes {
		return nil, errors.New("B03_F1_CAPTURE_NETWORK_METADATA")
	}
	opened := []*s12CaptureStore{}
	var sourceTotal int64
	defer func() {
		if recover() != nil {
			result = nil
			err = errors.New("B03_F1_CAPTURE_DECODE")
		}
		for _, c := range opened {
			if e := c.Close(nil); e != nil {
				result = nil
				err = errors.Join(err, e)
			}
		}
	}()
	_, resultSchema := b03FollowupCaptureSchemas(j.Run)
	result = &b03F1CaptureResult{Schema: resultSchema, Status: "VERIFIED_PUBLIC_NATIVE_CLOSURE_NOT_CEC_REPLAY", RunID: j.RunID, ConfigHash: j.ConfigHash, Genesis: j.Genesis, Image: j.Image, Height: j.ExpectedHeight, Unchanged: true, Scope: "Stopped public native history, weighted signatures and exact local heads. Tip commit is seen, not canonical; tip post-state and CEC authority require independent replay. No signing identity or private journal inspected."}
	for _, slot := range j.Slots {
		if network.Nodes[slot.Index].Index != slot.Index || network.Nodes[slot.Index].PublicKey != slot.PublicKey {
			return nil, errors.New("B03_F1_CAPTURE_PUBLIC_SLOT_METADATA")
		}
		home, guard := filepath.Join(j.Run, fmt.Sprintf("v%d/engine", slot.Index)), filepath.Join(j.Run, fmt.Sprintf("v%d/guard", slot.Index))
		genRaw, e := readFile(filepath.Join(home, "config/genesis.json"), false, 64*1024*1024)
		configRaw, confErr := readFile(filepath.Join(home, "config/config.toml"), false, 1024*1024)
		var gen types.GenesisDoc
		if e != nil || confErr != nil || sha(genRaw) != j.Genesis || sha(configRaw) != slot.NativeConfig || cmtjson.Unmarshal(genRaw, &gen) != nil || gen.ValidateAndComplete() != nil || gen.InitialHeight != 1 || gen.ConsensusParams.Block.MaxBytes > s12RecordLimit {
			return nil, errors.New("B03_F1_CAPTURE_GENESIS_CONFIG")
		}
		descriptor, e := readDposP3Descriptor(&gen, j.ConfigHash)
		if e != nil || descriptor == nil || !b03FollowupCaptureDescriptorMatches(j.Run, descriptor.Schema) {
			return nil, errors.New("B03_F1_CAPTURE_CAPABILITY")
		}
		originalGen, originalConfig := sha(genRaw), sha(configRaw)
		snapshot := func(c *s12CaptureStore) (func() error, error) {
			return func() error {
				g, e := readFile(filepath.Join(home, "config/genesis.json"), false, 64*1024*1024)
				cfg, ce := readFile(filepath.Join(home, "config/config.toml"), false, 1024*1024)
				net, ne := readFile(filepath.Join(j.Run, "network.json"), false, 1024*1024)
				if e != nil || ce != nil || ne != nil || sha(g) != originalGen || sha(cfg) != originalConfig || !bytes.Equal(net, networkRaw) {
					return errors.New("B03_F1_CAPTURE_CONTEXT_CHANGED")
				}
				return nil
			}, nil
		}
		c, e := captureOpen(home, guard, j.ExpectedHeight, work, final, s12ReadCalls, s12ReadBytes, snapshot, &sourceTotal, false)
		if e != nil {
			return nil, e
		}
		opened = append(opened, c)
		st, e := c.state.Load()
		if e != nil || st.LastBlockHeight != j.ExpectedHeight || c.blocks.Height() != j.ExpectedHeight || c.blocks.Base() != 1 || b03F1Set(st.Validators) != nil || b03F1Set(st.NextValidators) != nil || b03F1Set(st.LastValidators) != nil || st.InitialHeight != 1 || st.ChainID != gen.ChainID || hex.EncodeToString(st.AppHash) != slot.ExpectedAppHash || !reflect.DeepEqual(st.ConsensusParams, *gen.ConsensusParams) || s12ScheduledSets(c, st) != nil {
			return nil, errors.New("B03_F1_CAPTURE_ACTUAL_HEAD")
		}
		dir := filepath.Join(j.Output, fmt.Sprintf("v%d", slot.Index))
		if os.Mkdir(dir, 0700) != nil {
			return nil, errors.New("B03_F1_CAPTURE_OUTPUT_SLOT")
		}
		row := b03F1CapturedSlot{Index: slot.Index, Height: st.LastBlockHeight, AppHash: hex.EncodeToString(st.AppHash)}
		for height := int64(1); height <= j.ExpectedHeight; height++ {
			if e := s12Deadline(work); e != nil {
				return nil, e
			}
			b, commit, e := b03F1CapturePair(c, &gen, height)
			if e != nil {
				return nil, e
			}
			for _, part := range []struct {
				name string
				raw  []byte
			}{{fmt.Sprintf("block-%d.json", height), b}, {fmt.Sprintf("commit-%d.json", height), commit}} {
				file, e := captureWrite(dir, part.name, part.raw, &result.OutputBytes, nsrCaptureTotal, false)
				if e != nil {
					return nil, e
				}
				row.Files = append(row.Files, file)
			}
		}
		usedNative := map[string]bool{}
		for height := int64(1); height <= j.ExpectedHeight+2; height++ {
			vals, e := c.state.LoadValidators(height)
			if e != nil || b03F1Set(vals) != nil {
				return nil, errors.New("B03_F1_CAPTURE_VALIDATORS")
			}
			for _, v := range vals.Validators {
				usedNative[string(v.PubKey.Bytes())] = true
			}
			if len(usedNative) > 192 {
				return nil, errors.New("B03_F1_CAPTURE_NATIVE_HISTORY_BOUND")
			}
			if height == j.ExpectedHeight+2 {
				continue
			}
			raw, e := nsrCaptureRPC(&coretypes.ResultValidators{BlockHeight: height, Validators: vals.Validators, Count: len(vals.Validators), Total: len(vals.Validators)}, s12RecordLimit)
			if e != nil {
				return nil, e
			}
			file, e := captureWrite(dir, fmt.Sprintf("validators-%d.json", height), raw, &result.OutputBytes, nsrCaptureTotal, false)
			if e != nil {
				return nil, e
			}
			row.Files = append(row.Files, file)
		}
		response, e := c.state.LoadFinalizeBlockResponse(j.ExpectedHeight)
		if e != nil || response == nil || !bytes.Equal(response.AppHash, st.AppHash) {
			return nil, errors.New("B03_F1_CAPTURE_LOCAL_POST_STATE")
		}
		if syncDirectory(dir, osDisk{}, "b03_f1_capture_slot") != nil {
			return nil, errors.New("B03_F1_CAPTURE_OUTPUT_SYNC")
		}
		result.Slots = append(result.Slots, row)
	}
	return result, nil
}
func TestB03F1StoppedPublicCaptureFromJob(t *testing.T) {
	path := os.Getenv("CEC_B03_F1_CAPTURE_JOB")
	if path == "" {
		t.Skip("no authorized F1/F2 stopped capture job")
	}
	raw, e := readFile(path, true, maxPrivateFile)
	var job b03F1CaptureJob
	if e != nil || strictJSON(raw, &job) != nil {
		t.Fatal("B03_F1_CAPTURE_JOB_ENCODING")
	}
	if job.Run == b08ServiceRoot {
		t.Fatal("B08_REQUIRES_ITS_EXACT_CAPTURE_SELECTOR")
	}
	result, e := b03F1Capture(job)
	if e != nil {
		t.Fatalf("B03_F1_CAPTURE_REFUSED: %v", e)
	}
	raw, e = json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal("B03_F1_CAPTURE_RESULT")
	}
	total := result.OutputBytes
	if _, e = captureWrite(job.Output, "capture.json", append(raw, '\n'), &total, nsrCaptureTotal, true); e != nil || syncDirectory(job.Output, osDisk{}, "b03_f1_capture_complete") != nil {
		t.Fatal("B03_F1_CAPTURE_RESULT_SYNC")
	}
}
func TestB03FollowupCaptureExactTaskBindings(t *testing.T) {
	valid := func(root string) b03F1CaptureJob {
		schema, _ := b03FollowupCaptureSchemas(root)
		return b03F1CaptureJob{Schema: schema, Run: root,
			RunID: fmt.Sprintf("%032x", 1), ConfigHash: fmt.Sprintf("%064x", 2),
			Genesis: fmt.Sprintf("%064x", 3), Image: fmt.Sprintf("%064x", 4), ExpectedHeight: 1,
			Output: filepath.Join(root, "captures", "fresh-data-only"),
			Slots: []b03F1CaptureSlot{{Index: 0, PublicKey: fmt.Sprintf("%064x", 5),
				NativeConfig: fmt.Sprintf("%064x", 6), ExpectedAppHash: fmt.Sprintf("%064x", 7), ExpectedHeight: 1}}}
	}
	for _, root := range []string{b03F1NativeRoot, b03F2NativeRoot} {
		t.Run(filepath.Base(filepath.Dir(root)), func(t *testing.T) {
			job := valid(root)
			if err := b03F1CaptureJobShape(job); err != nil {
				t.Fatal("authorized exact task refused", err)
			}
			_, resultSchema := b03FollowupCaptureSchemas(root)
			expected := "cec-b03-f1-stopped-public-history-capture-v1"
			if root == b03F2NativeRoot {
				expected = "cec-b03-f2-stopped-public-history-capture-v1"
			}
			if resultSchema != expected {
				t.Fatal("crossed result schema", resultSchema)
			}
			other := b03F1NativeRoot
			if root == other {
				other = b03F2NativeRoot
			}
			crossed := job
			crossed.Schema, _ = b03FollowupCaptureSchemas(other)
			if b03F1CaptureJobShape(crossed) == nil {
				t.Fatal("crossed task/schema accepted")
			}
			malformed := job
			malformed.Schema += "-unknown"
			if b03F1CaptureJobShape(malformed) == nil {
				t.Fatal("unknown schema accepted")
			}
			for _, candidate := range []string{"/tmp/other", filepath.Dir(root) + "/native-02",
				root + "/.", filepath.Clean(filepath.Join(root, "../../dpos-b03/native-01"))} {
				refused := job
				refused.Run = candidate
				refused.Output = filepath.Join(candidate, "captures", "fresh-data-only")
				if b03F1CaptureJobShape(refused) == nil {
					t.Fatal("unapproved root accepted", candidate)
				}
			}
		})
	}
}

// Disposable public DATA only: genuine Ed25519 commits over three in-memory
// native blocks, no CEC money, native daemon, FilePV, or private journal.
func TestB03F1CaptureDynamicSignedPublicHistory(t *testing.T) {
	keys := map[string]ed25519.PrivKey{}
	originalRows := []*types.Validator{}
	var fifth []byte
	for i := 0; i < 5; i++ {
		key := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("b03-f1-public-DATA-%d", i)))
		keys[string(key.PubKey().Address())] = key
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
	gen := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: "b03-f1-public-DATA", InitialHeight: 1, ConsensusParams: params, AppHash: bytes.Repeat([]byte{1}, 32)}
	for _, v := range original.Validators {
		gen.Validators = append(gen.Validators, types.GenesisValidator{Address: v.Address, PubKey: v.PubKey, Power: v.VotingPower})
	}
	if gen.ValidateAndComplete() != nil {
		t.Fatal("DATA genesis")
	}
	stateDB, blockDB := dbm.NewMemDB(), dbm.NewMemDB()
	defer stateDB.Close()
	defer blockDB.Close()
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
	var finalCommit *types.Commit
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
		previous, last, finalCommit = id, commit, commit
	}
	c := &s12CaptureStore{state: states, blocks: blocks}
	for h := int64(1); h <= 3; h++ {
		_, raw, e := b03F1CapturePair(c, gen, h)
		if e != nil {
			t.Fatal("dynamic signed closure refused", h, e)
		}
		var envelope struct {
			Result struct {
				Canonical bool `json:"canonical"`
			} `json:"result"`
		}
		if json.Unmarshal(raw, &envelope) != nil || envelope.Result.Canonical != (h < 3) {
			t.Fatal("seen tip relabeled canonical")
		}
	}
	// Four ordinary unit-power signatures cannot replace the fifth's power3.
	altered := *finalCommit
	altered.Signatures = append([]types.CommitSig{}, finalCommit.Signatures...)
	for i, v := range target.Validators {
		if bytes.Equal(v.PubKey.Bytes(), fifth) {
			altered.Signatures[i] = types.NewCommitSigAbsent()
		}
	}
	if blocks.SaveSeenCommit(3, &altered) != nil {
		t.Fatal("DATA commit update")
	}
	// A stopped capture constructs a fresh store; discard the fixture's earlier
	// seen-commit cache after deliberately changing the DATA database.
	c.blocks = store.NewBlockStore(blockDB)
	if _, _, e := b03F1CapturePair(c, gen, 3); e == nil {
		t.Fatal("insufficient weighted tip quorum accepted")
	}
}

func TestB07CaptureProducerConsumerExactBindings(t *testing.T) {
	if !b03FollowupCaptureDescriptorMatches(b07ServiceRoot, b07DescriptorSchema) ||
		b03FollowupCaptureDescriptorMatches(b07ServiceRoot, continuityDescriptorSchema) {
		t.Fatal("B07 root accepted historical descriptor domain")
	}
	for _, root := range []string{b03F1NativeRoot, b03F2NativeRoot, b05CaptureNativeRoot, b05OfflineExportRoot} {
		if !b03FollowupCaptureDescriptorMatches(root, continuityDescriptorSchema) ||
			b03FollowupCaptureDescriptorMatches(root, b07DescriptorSchema) {
			t.Fatal("historical root accepted B07 descriptor domain", root)
		}
	}
	if b03FollowupCaptureDescriptorMatches(b07ServiceRoot+"-other", b07DescriptorSchema) {
		t.Fatal("unknown root accepted B07 descriptor domain")
	}
	schema, result := b03FollowupCaptureSchemas(b07ServiceRoot)
	if schema != "cec-b07-stopped-public-history-job-v1" || result != "cec-b07-stopped-public-history-capture-v1" {
		t.Fatal("B07 schema join")
	}
	j := b03F1CaptureJob{Schema: schema, Run: b07ServiceRoot, RunID: fmt.Sprintf("%032x", 1), ConfigHash: fmt.Sprintf("%064x", 2), Genesis: fmt.Sprintf("%064x", 3), Image: fmt.Sprintf("%064x", 4), ExpectedHeight: 1, Output: filepath.Join(b07ServiceRoot, "captures", "fresh-data-only")}
	for i := 0; i < 4; i++ {
		j.Slots = append(j.Slots, b03F1CaptureSlot{Index: i, PublicKey: fmt.Sprintf("%064x", i+10), NativeConfig: fmt.Sprintf("%064x", i+20), ExpectedAppHash: fmt.Sprintf("%064x", 30), ExpectedHeight: 1})
	}
	if e := b03F1CaptureJobShape(j); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*b03F1CaptureJob){
		func(j *b03F1CaptureJob) { j.Schema = "cec-b03-f1-stopped-public-history-job-v1" },
		func(j *b03F1CaptureJob) { j.Run += "-other" },
		func(j *b03F1CaptureJob) { j.Slots = j.Slots[:3] },
		func(j *b03F1CaptureJob) { j.Slots[3].Index = 4 },
	} {
		wrong := j
		wrong.Slots = append([]b03F1CaptureSlot{}, j.Slots...)
		mutate(&wrong)
		if b03F1CaptureJobShape(wrong) == nil {
			t.Fatal("crossed B07 root/schema/topology accepted")
		}
	}
}

func TestB08StoppedPublicCaptureFromJob(t *testing.T) {
	path := os.Getenv("CEC_B08_CAPTURE_JOB")
	if path == "" {
		t.Skip("no exact B08 stopped capture job")
	}
	raw, e := readFile(path, true, maxPrivateFile)
	var job b03F1CaptureJob
	if e != nil || strictJSON(raw, &job) != nil {
		t.Fatal("B03_F1_CAPTURE_JOB_ENCODING")
	}
	if job.Run != b08ServiceRoot {
		t.Fatal("B08_CAPTURE_EXACT_ROOT")
	}
	result, e := b03F1Capture(job)
	if e != nil {
		t.Fatalf("B03_F1_CAPTURE_REFUSED: %v", e)
	}
	raw, e = json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal("B03_F1_CAPTURE_RESULT")
	}
	total := result.OutputBytes
	if _, e = captureWrite(job.Output, "capture.json", append(raw, '\n'), &total, nsrCaptureTotal, true); e != nil || syncDirectory(job.Output, osDisk{}, "b03_f1_capture_complete") != nil {
		t.Fatal("B03_F1_CAPTURE_RESULT_SYNC")
	}
}
func TestB08CaptureProducerConsumerExactBindings(t *testing.T) {
	if !b03FollowupCaptureDescriptorMatches(b08ServiceRoot, b08DescriptorSchema) ||
		b03FollowupCaptureDescriptorMatches(b08ServiceRoot, continuityDescriptorSchema) {
		t.Fatal("B08 root accepted historical descriptor domain")
	}
	for _, historical := range []struct{ root, schema string }{
		{b03F1NativeRoot, continuityDescriptorSchema},
		{b03F2NativeRoot, continuityDescriptorSchema},
		{b05CaptureNativeRoot, continuityDescriptorSchema},
		{b05OfflineExportRoot, continuityDescriptorSchema},
		{b07ServiceRoot, b07DescriptorSchema},
	} {
		if !b03FollowupCaptureDescriptorMatches(historical.root, historical.schema) ||
			b03FollowupCaptureDescriptorMatches(historical.root, b08DescriptorSchema) {
			t.Fatal("historical root/domain mismatch or B08 domain accepted", historical.root)
		}
	}
	if b03FollowupCaptureDescriptorMatches(b08ServiceRoot+"-other", b08DescriptorSchema) {
		t.Fatal("unknown root accepted B08 descriptor domain")
	}
	schema, result := b03FollowupCaptureSchemas(b08ServiceRoot)
	if schema != "cec-b08-stopped-public-history-job-v1" || result != "cec-b08-stopped-public-history-capture-v1" {
		t.Fatal("B08 schema join")
	}
	j := b03F1CaptureJob{Schema: schema, Run: b08ServiceRoot, RunID: fmt.Sprintf("%032x", 1), ConfigHash: fmt.Sprintf("%064x", 2), Genesis: fmt.Sprintf("%064x", 3), Image: fmt.Sprintf("%064x", 4), ExpectedHeight: 1, Output: filepath.Join(b08ServiceRoot, "captures", "fresh-data-only")}
	for i := 0; i < 4; i++ {
		j.Slots = append(j.Slots, b03F1CaptureSlot{Index: i, PublicKey: fmt.Sprintf("%064x", i+10), NativeConfig: fmt.Sprintf("%064x", i+20), ExpectedAppHash: fmt.Sprintf("%064x", 30), ExpectedHeight: 1})
	}
	if e := b03F1CaptureJobShape(j); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*b03F1CaptureJob){
		func(j *b03F1CaptureJob) { j.Schema = "cec-b03-f1-stopped-public-history-job-v1" },
		func(j *b03F1CaptureJob) { j.Run += "-other" },
		func(j *b03F1CaptureJob) { j.ExpectedHeight = 65 },
		func(j *b03F1CaptureJob) { j.Slots = j.Slots[:3] },
		func(j *b03F1CaptureJob) { j.Slots[3].Index = 4 },
	} {
		wrong := j
		wrong.Slots = append([]b03F1CaptureSlot{}, j.Slots...)
		mutate(&wrong)
		if b03F1CaptureJobShape(wrong) == nil {
			t.Fatal("crossed B08 root/schema/topology accepted")
		}
	}
}
