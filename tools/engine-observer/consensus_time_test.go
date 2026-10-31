package main

// Native-only signed fixture: establishes exact timestamp authentication and
// full/suffix agreement. CEC monetary/replay qualification is separate.
import (
	"bytes"
	stded "crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func TestS2ConsensusTimeSignedNanosFullSuffix(t *testing.T) {
	root := t.TempDir()
	validators, keys := llwrKeys()
	t.Cleanup(func() {
		for _, key := range keys {
			for i := range key {
				key[i] = 0
			}
		}
	})
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	initial := bytes.Repeat([]byte{1}, 32)
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 123456789).UTC(), ChainID: "s2-consensus-time-native-component", InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: json.RawMessage(`{}`)}
	raw, err := cmtjson.Marshal(genesis)
	if err != nil {
		t.Fatal(err)
	}
	checked, roster, err := loadGenesis(raw)
	if err != nil {
		t.Fatal(err)
	}
	genesisFile, blocks := filepath.Join(root, "genesis.json"), filepath.Join(root, "blocks")
	if llwrWrite(genesisFile, raw) != nil || os.Mkdir(blocks, 0700) != nil {
		t.Fatal("fixture storage")
	}
	rows := []llwrScheduleRow{
		{Schema: "cec-llwr-signed-schedule-row-v1", Height: 1, HeaderAppHashHex: hex.EncodeToString(initial), PostAppHashHex: strings.Repeat("02", 32), EntriesHex: []string{}},
		{Schema: "cec-llwr-signed-schedule-row-v1", Height: 2, HeaderAppHashHex: strings.Repeat("02", 32), PostAppHashHex: strings.Repeat("03", 32), EntriesHex: []string{}},
	}
	if _, err = llwrBuildBlocks(checked, roster, keys, rows, blocks); err != nil {
		t.Fatal(err)
	}
	var full bytes.Buffer
	if err = runFrom(genesisFile, digest(raw), blocks, 2, nil, &full); err != nil {
		t.Fatal(err)
	}
	first, last := llwrSuffixPrefix(t, full.Bytes(), 1), llwrSuffixPrefix(t, full.Bytes(), 2)
	if first.TimeSeconds != 1700000000 || first.TimeNanos != 123456789 || last.TimeSeconds != 1700000001 || last.TimeNanos != 123456789 {
		t.Fatal("signed nanoseconds changed or rounded")
	}
	var suffix bytes.Buffer
	if err = runFrom(genesisFile, digest(raw), blocks, 2, &first, &suffix); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(llwrSuffixPrefix(t, suffix.Bytes(), 2), last) {
		t.Fatal("full/suffix authenticated time differs")
	}
	// Even a quorum-authenticated changed timestamp cannot replace the exact
	// last-commit weighted median. Re-sign the altered header with the genuine
	// ephemeral fixture roster, leaving the last commit and its median intact.
	changed := filepath.Join(root, "changed-nanos")
	if os.Mkdir(changed, 0700) != nil {
		t.Fatal("altered fixture directory")
	}
	for _, name := range []string{"block-1.json", "commit-1.json"} {
		b, e := os.ReadFile(filepath.Join(blocks, name))
		if e != nil || llwrWrite(filepath.Join(changed, name), b) != nil {
			t.Fatal("altered fixture prefix")
		}
	}
	blockRaw, err := os.ReadFile(filepath.Join(blocks, "block-2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var result rpctypes.ResultBlock
	if cmtjson.Unmarshal(blockRaw, &result) != nil {
		t.Fatal("fixture block decode")
	}
	result.Block.Time = result.Block.Time.Add(time.Nanosecond)
	parts, err := result.Block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		t.Fatal(err)
	}
	result.BlockID = types.BlockID{Hash: result.Block.Hash(), PartSetHeader: parts.Header()}
	commit, err := llwrCommit(checked.ChainID, 2, result.BlockID, roster, keys, result.Block.Time.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if roster.VerifyCommit(checked.ChainID, result.BlockID, 2, commit) != nil {
		t.Fatal("changed timestamp fixture must be correctly signed")
	}
	alteredBlock, _ := cmtjson.Marshal(result)
	alteredCommit, _ := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &result.Block.Header, Commit: commit}, CanonicalCommit: true})
	if llwrWrite(filepath.Join(changed, "block-2.json"), alteredBlock) != nil || llwrWrite(filepath.Join(changed, "commit-2.json"), alteredCommit) != nil {
		t.Fatal("altered fixture write")
	}
	err = runFrom(genesisFile, digest(raw), changed, 2, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "invalid native median timestamp") {
		t.Fatal("quorum-signed nonmedian nanosecond accepted", err)
	}
}

// Test-only public exporter: signs the CEC evaluator's fresh three-height
// schedule and then runs the production native verification path. The CEC
// monetary meaning is independently verified by the subsequent Rust test.
func TestS2ExportSignedReleaseFixture(t *testing.T) {
	root := os.Getenv("CEC_S2_SIGNED_PUBLIC_ROOT")
	if root == "" {
		t.Skip("explicit fresh public fixture required")
	}
	if llwrCanonical(root, false) != nil {
		t.Fatal("public path")
	}
	raw, err := llwrRead(filepath.Join(root, "cec-fixture.json"), 16384)
	if err != nil {
		t.Fatal(err)
	}
	var info struct {
		ChainID string `json:"chain_id"`
		Config  string `json:"config_hash_hex"`
		Initial string `json:"genesis_app_hash_hex"`
		Final   string `json:"final_app_hash_hex"`
		Heights int64  `json:"heights"`
	}
	if llwrDecode(raw, &info) != nil || info.Heights != 3 {
		t.Fatal("public fixture metadata")
	}
	initial, err := llwrHash(info.Initial)
	if err != nil {
		t.Fatal(err)
	}
	app, err := llwrRead(filepath.Join(root, "app-state.json"), maxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	validators := make([]types.GenesisValidator, 0, 4)
	keys := make(map[string]cmted.PrivKey)
	for i := 0; i < 4; i++ {
		key := cmted.PrivKey(stded.NewKeyFromSeed(bytes.Repeat([]byte{byte(60 + i)}, 32)))
		public := key.PubKey()
		validators = append(validators, types.GenesisValidator{Address: public.Address(), PubKey: public, Power: 10})
		keys[string(public.Address())] = key
	}
	defer func() {
		for _, key := range keys {
			for i := range key {
				key[i] = 0
			}
		}
	}()
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(100, 123).UTC(), ChainID: info.ChainID, InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: app}
	encoded, err := cmtjson.Marshal(genesis)
	if err != nil {
		t.Fatal(err)
	}
	checked, roster, err := loadGenesis(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err = llwrWrite(filepath.Join(root, "engine-genesis.json"), encoded); err != nil {
		t.Fatal(err)
	}
	rows, err := llwrReadSchedule(filepath.Join(root, "schedule.jsonl"), initial, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	blocks := filepath.Join(root, "blocks")
	if err = os.Mkdir(blocks, 0700); err != nil {
		t.Fatal(err)
	}
	manifest, err := llwrBuildBlocks(checked, roster, keys, rows, blocks)
	if err != nil {
		t.Fatal(err)
	}
	var full bytes.Buffer
	if err = runFrom(filepath.Join(root, "engine-genesis.json"), digest(encoded), blocks, 3, nil, &full); err != nil {
		t.Fatal(err)
	}
	prefix := llwrSuffixPrefix(t, full.Bytes(), 2)
	var suffix bytes.Buffer
	if err = runFrom(filepath.Join(root, "engine-genesis.json"), digest(encoded), blocks, 3, &prefix, &suffix); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), 3), llwrSuffixPrefix(t, suffix.Bytes(), 3)) {
		t.Fatal("release signed suffix disagrees")
	}
	manifest["engine_genesis_sha256"] = digest(encoded)
	manifest["config_hash_hex"] = info.Config
	manifest["schedule_sha256"] = digest(mustReadS2(t, filepath.Join(root, "schedule.jsonl")))
	encoded, err = json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err = llwrWrite(filepath.Join(root, "signed-manifest.json"), encoded); err != nil {
		t.Fatal(err)
	}
}
func mustReadS2(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := llwrRead(path, llwrScheduleBytes)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
