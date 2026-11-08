package main

// A bounded synthetic fixture for the disclosure integration test. The driver
// computes CEC transitions with each actual native block ID; this wrapper only
// constructs signed native evidence. No monetary-validity claim is made here.
import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
)

type viewReceiptFixtureMetadata struct {
	ChainID           string `json:"chain_id"`
	GenesisAppHashHex string `json:"genesis_app_hash_hex"`
}

// Completed handoffs appear atomically, so the Rust driver never observes a
// partly written roster, genesis or stage result. Every path has one writer.
func viewReceiptWrite(path string, raw []byte) error {
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		return errors.New("VIEW_FIXTURE_OUTPUT_EXISTS")
	}
	pending := path + ".pending"
	if err := llwrWrite(pending, raw); err != nil {
		return err
	}
	if err := os.Rename(pending, path); err != nil {
		return errors.New("VIEW_FIXTURE_OUTPUT_PUBLISH")
	}
	return nil
}

func viewReceiptWait(path string, maximum int64, deadline time.Time) ([]byte, error) {
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(path); err == nil {
			return llwrRead(path, maximum)
		} else if !os.IsNotExist(err) {
			return nil, errors.New("VIEW_FIXTURE_INPUT_METADATA")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil, errors.New("VIEW_FIXTURE_HANDOFF_TIMEOUT")
}

func viewReceiptBuild(directory string) error {
	if llwrCanonical(directory, false) != nil {
		return errors.New("VIEW_FIXTURE_CANONICAL_DIRECTORY")
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("VIEW_FIXTURE_PRIVATE_DIRECTORY")
	}
	deadline := time.Now().Add(600 * time.Second)
	validators, keys := llwrKeys()
	defer func() {
		for _, key := range keys {
			for index := range key {
				key[index] = 0
			}
		}
	}()
	public := make([]string, len(validators))
	for index, validator := range validators {
		public[index] = hex.EncodeToString(validator.PubKey.Bytes())
	}
	rosterRaw, err := json.Marshal(map[string]interface{}{
		"schema": "cec-view-native-roster-v1", "public_keys_hex": public,
		"equal_power": 10, "fixture_only": true,
	})
	if err != nil {
		return errors.New("VIEW_FIXTURE_ROSTER_ENCODING")
	}
	if err := viewReceiptWrite(filepath.Join(directory, "native-roster.json"), rosterRaw); err != nil {
		return err
	}
	metadataRaw, err := viewReceiptWait(filepath.Join(directory, "fixture.json"), 16384, deadline)
	if err != nil {
		return err
	}
	var metadata viewReceiptFixtureMetadata
	if llwrDecode(metadataRaw, &metadata) != nil || metadata.ChainID == "" || len(metadata.ChainID) > 50 {
		return errors.New("VIEW_FIXTURE_METADATA")
	}
	initial, err := llwrHash(metadata.GenesisAppHashHex)
	if err != nil {
		return err
	}
	appState, err := viewReceiptWait(filepath.Join(directory, "app-state.json"), maxFileBytes, deadline)
	if err != nil || !json.Valid(appState) {
		return errors.New("VIEW_FIXTURE_APP_STATE")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{
		GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: metadata.ChainID,
		InitialHeight: 1, ConsensusParams: params, Validators: validators,
		AppHash: initial, AppState: appState,
	}
	genesisRaw, err := cmtjson.Marshal(genesis)
	if err != nil {
		return errors.New("VIEW_FIXTURE_GENESIS_ENCODING")
	}
	checked, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("VIEW_FIXTURE_GENESIS_REJECTED")
	}
	if err := viewReceiptWrite(filepath.Join(directory, "engine-genesis.json"), genesisRaw); err != nil {
		return err
	}
	for height := int64(1); height <= 3; height++ {
		schedule := filepath.Join(directory, fmt.Sprintf("schedule-%d.jsonl", height))
		if _, err := viewReceiptWait(schedule, llwrScheduleBytes, deadline); err != nil {
			return err
		}
		rows, err := llwrReadSchedule(schedule, initial, height, false)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if (row.Height == 1 || row.Height == 3) && len(row.EntriesHex) != 0 || row.Height == 2 && len(row.EntriesHex) == 0 {
				return errors.New("VIEW_FIXTURE_THREE_BLOCK_SHAPE")
			}
		}
		blocks := filepath.Join(directory, fmt.Sprintf("blocks-%d", height))
		if err := os.Mkdir(blocks, 0700); err != nil {
			return errors.New("VIEW_FIXTURE_FRESH_BLOCK_DIRECTORY")
		}
		manifest, err := llwrBuildBlocks(checked, roster, keys, rows, blocks)
		if err != nil {
			return err
		}
		manifest["schema"] = "cec-view-signed-fixture-stage-v1"
		manifest["engine_genesis_sha256"] = digest(genesisRaw)
		manifestRaw, err := json.Marshal(manifest)
		if err != nil {
			return errors.New("VIEW_FIXTURE_STAGE_ENCODING")
		}
		if err := viewReceiptWrite(filepath.Join(directory, fmt.Sprintf("stage-%d.json", height)), manifestRaw); err != nil {
			return err
		}
	}
	return nil
}

// The compiled test executable is launched only by the Rust integration driver.
// Its keys stay in this process while the driver supplies three bounded prefixes.
// Rebuilding each prefix with the same keys and fixed native times preserves the
// exact prior block IDs while resolving the fee-accounting block-hash dependency.
func TestViewReceiptSignedFixture(t *testing.T) {
	directory := os.Getenv("CEC_VIEW_FIXTURE_DIRECTORY")
	if directory == "" {
		t.Skip("explicit three-block receipt fixture not selected")
	}
	if err := viewReceiptBuild(directory); err != nil {
		t.Fatal(err)
	}
}
