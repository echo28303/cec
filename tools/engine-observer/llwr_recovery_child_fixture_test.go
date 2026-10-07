package main

// A three-height component fixture uses fresh keys held in memory. It starts no
// validators and independently requires production native/CEC replay afterward.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
)

func TestLLWRBuildRecoveryChildFixture(t *testing.T) {
	directory := os.Getenv("CEC_LLWR_CHILD_FIXTURE_DIRECTORY")
	driver := os.Getenv("CEC_LLWR_CHILD_FIXTURE_DRIVER")
	driverSHA := os.Getenv("CEC_LLWR_CHILD_FIXTURE_DRIVER_SHA256")
	if directory == "" && driver == "" && driverSHA == "" {
		t.Skip("explicit recovery-child offline component not selected")
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory ||
		llwrCanonical(directory, true) != nil || llwrCanonical(driver, false) != nil {
		t.Fatal("CHILD_FIXTURE_CANONICAL_PATH")
	}
	parent, err := os.Stat(filepath.Dir(directory))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		t.Fatal("CHILD_FIXTURE_PRIVATE_PARENT")
	}
	if os.Mkdir(directory, 0700) != nil {
		t.Fatal("CHILD_FIXTURE_FRESH_DIRECTORY_REQUIRED")
	}
	validators, keys := llwrKeys()
	defer func() {
		for _, key := range keys {
			for i := range key {
				key[i] = 0
			}
		}
	}()
	public := make([]string, len(validators))
	for i, v := range validators {
		public[i] = hex.EncodeToString(v.PubKey.Bytes())
	}
	ordinary := os.Getenv("CEC_LLWR_CHILD_FIXTURE_T13_ORDINARY") == "1"
	t13 := ordinary || os.Getenv("CEC_LLWR_CHILD_FIXTURE_T13") == "1"
	schema := "cec-llwr-native-roster-v1"
	if t13 {
		schema = "cec-llwr-native-roster-t13-v1"
	}
	if ordinary {
		schema = "cec-llwr-native-roster-t13-ordinary-v1"
	}
	rosterRaw, err := json.Marshal(map[string]interface{}{"schema": schema,
		"public_keys_hex": public, "equal_power": 10, "fixture_only": true})
	if err != nil || llwrWrite(filepath.Join(directory, "native-roster.json"), rosterRaw) != nil {
		t.Fatal("CHILD_FIXTURE_ROSTER")
	}
	if err := llwrRunDriver(driver, driverSHA, directory, 180); err != nil {
		t.Fatal(err)
	}
	raw, err := llwrRead(filepath.Join(directory, "cec-fixture.json"), 16384)
	if err != nil {
		t.Fatal("CHILD_FIXTURE_METADATA")
	}
	var metadata struct {
		Schema  string `json:"schema"`
		Heights int64  `json:"heights"`
		Chain   string `json:"chain_id"`
		Config  string `json:"config_hash_hex"`
		Initial string `json:"genesis_app_hash_hex"`
		Final   string `json:"final_state_hash_hex"`
		Genesis string `json:"genesis_hash_hex"`
		Network string `json:"network_id_hex"`
	}
	if llwrDecode(raw, &metadata) != nil || metadata.Schema != "cec-llwr-child-component-cec-v1" ||
		metadata.Heights != 3 || metadata.Chain == "" || len(metadata.Chain) > 50 {
		t.Fatal("CHILD_FIXTURE_CONTEXT")
	}
	initial, err := llwrHash(metadata.Initial)
	if err != nil {
		t.Fatal("CHILD_FIXTURE_CONTEXT")
	}
	app, err := llwrRead(filepath.Join(directory, "app-state.json"), maxFileBytes)
	if err != nil || !json.Valid(app) {
		t.Fatal("CHILD_FIXTURE_APP_STATE")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	g := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: metadata.Chain,
		InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: app}
	genesisRaw, err := cmtjson.Marshal(g)
	if err != nil {
		t.Fatal("CHILD_FIXTURE_GENESIS")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil || llwrWrite(filepath.Join(directory, "engine-genesis.json"), genesisRaw) != nil {
		t.Fatal("CHILD_FIXTURE_NATIVE_GENESIS")
	}
	rows, err := llwrReadSchedule(filepath.Join(directory, "schedule.jsonl"), initial, 3, false)
	if err != nil {
		t.Fatal("CHILD_FIXTURE_SCHEDULE")
	}
	for _, row := range rows {
		if len(row.EntriesHex) != 0 {
			t.Fatal("CHILD_FIXTURE_UNEXPECTED_COMMITTED_TRANSACTION")
		}
	}
	blocks := filepath.Join(directory, "blocks")
	if os.Mkdir(blocks, 0700) != nil {
		t.Fatal("CHILD_FIXTURE_BLOCK_DIRECTORY")
	}
	manifest, err := llwrBuildBlocks(genesis, roster, keys, rows, blocks)
	if err != nil {
		t.Fatal(err)
	}
	manifest["engine_genesis_sha256"] = digest(genesisRaw)
	manifest["driver_sha256"] = driverSHA
	manifest["classification"] = "fresh authenticated offline component; no validator execution"
	manifestRaw, err := json.Marshal(manifest)
	if err != nil || llwrWrite(filepath.Join(directory, "manifest.json"), manifestRaw) != nil {
		t.Fatal("CHILD_FIXTURE_MANIFEST")
	}
	if t13 {
		if llwrWrite(filepath.Join(directory, "t13-initial-ready"), []byte("T13_INITIAL_AUTHENTICATED_FIXTURE_READY")) != nil {
			t.Fatal("T13_READY")
		}
		limit := time.Now().Add(900 * time.Second)
		lastHeight := int64(9)
		if ordinary {
			lastHeight = 6
		}
		for height := int64(4); height <= lastHeight; height++ {
			request := filepath.Join(directory, fmt.Sprintf("t13-schedule-%d.jsonl", height))
			for {
				if _, err := os.Stat(request); err == nil {
					break
				}
				if time.Now().After(limit) {
					t.Fatal("T13_SIGNING_DEADLINE")
				}
				time.Sleep(100 * time.Millisecond)
			}
			extension, err := llwrReadSchedule(request, initial, height, false)
			if err != nil {
				t.Fatal("T13_SIGNING_SCHEDULE")
			}
			for i := range rows {
				a, _ := json.Marshal(rows[i])
				b, _ := json.Marshal(extension[i])
				if !bytes.Equal(a, b) {
					t.Fatal("T13_CHANGED_SIGNED_PREFIX")
				}
			}
			stage := filepath.Join(directory, fmt.Sprintf("t13-signed-%d", height))
			if os.Mkdir(stage, 0700) != nil {
				t.Fatal("T13_FRESH_SIGNED_STAGE")
			}
			if _, err := llwrBuildBlocks(genesis, roster, keys, extension, stage); err != nil {
				t.Fatal(err)
			}
			files, err := os.ReadDir(stage)
			if err != nil {
				t.Fatal("T13_SIGNED_STAGE")
			}
			for _, file := range files {
				raw, err := llwrRead(filepath.Join(stage, file.Name()), maxFileBytes)
				if err != nil {
					t.Fatal("T13_SIGNED_BLOCK")
				}
				target := filepath.Join(blocks, file.Name())
				old, err := os.ReadFile(target)
				if err == nil {
					if !bytes.Equal(old, raw) {
						t.Fatal("T13_SIGNED_PREFIX_BYTES_CHANGED")
					}
					continue
				}
				if !os.IsNotExist(err) || llwrWrite(target, raw) != nil {
					t.Fatal("T13_SIGNED_SUFFIX")
				}
			}
			rows = extension
			if llwrWrite(filepath.Join(directory, fmt.Sprintf("t13-ready-%d", height)), []byte("T13_AUTHENTICATED_OFFLINE_SUFFIX_READY")) != nil {
				t.Fatal("T13_SUFFIX_READY")
			}
		}
	}

}
