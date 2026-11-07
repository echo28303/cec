package main

// S04's bounded native-format fixture. Keys are fresh, process-local and cleared;
// the Rust driver owns monetary transitions and independently runs real replay.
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
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

type viewControlMetadata struct {
	ChainID           string  `json:"chain_id"`
	GenesisAppHashHex string  `json:"genesis_app_hash_hex"`
	Powers            []int64 `json:"powers"`
}

func viewControlBuild(directory string) error {
	if llwrCanonical(directory, false) != nil {
		return errors.New("CONTROL_FIXTURE_DIRECTORY")
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("CONTROL_FIXTURE_PRIVATE_DIRECTORY")
	}
	deadline := time.Now().Add(900 * time.Second)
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
	rosterRaw, err := json.Marshal(map[string]interface{}{"public_keys_hex": public, "fixture_only": true})
	if err != nil {
		return err
	}
	if err = viewReceiptWrite(filepath.Join(directory, "native-roster.json"), rosterRaw); err != nil {
		return err
	}
	raw, err := viewReceiptWait(filepath.Join(directory, "native-pop-messages.json"), 16384, deadline)
	if err != nil {
		return err
	}
	var messages struct {
		Messages []string `json:"messages_hex"`
	}
	if llwrDecode(raw, &messages) != nil || len(messages.Messages) != len(validators) {
		return errors.New("CONTROL_FIXTURE_POP_MESSAGES")
	}
	signatures := make([]string, len(validators))
	for i, v := range validators {
		message, err := llwrHash(messages.Messages[i])
		if err != nil {
			return err
		}
		signature, err := keys[string(v.PubKey.Address())].Sign(message)
		if err != nil {
			return err
		}
		signatures[i] = hex.EncodeToString(signature)
	}
	raw, err = json.Marshal(map[string]interface{}{"signatures_hex": signatures})
	if err != nil {
		return err
	}
	if err = viewReceiptWrite(filepath.Join(directory, "native-pops.json"), raw); err != nil {
		return err
	}
	raw, err = viewReceiptWait(filepath.Join(directory, "fixture.json"), 16384, deadline)
	if err != nil {
		return err
	}
	var metadata viewControlMetadata
	if llwrDecode(raw, &metadata) != nil || metadata.ChainID == "" || len(metadata.ChainID) > 50 || len(metadata.Powers) != 4 {
		return errors.New("CONTROL_FIXTURE_METADATA")
	}
	for i, power := range metadata.Powers {
		if power <= 0 {
			return errors.New("CONTROL_FIXTURE_POWER")
		}
		validators[i].Power = power
	}
	initial, err := llwrHash(metadata.GenesisAppHashHex)
	if err != nil {
		return err
	}
	app, err := viewReceiptWait(filepath.Join(directory, "app-state.json"), maxFileBytes, deadline)
	if err != nil || !json.Valid(app) {
		return errors.New("CONTROL_FIXTURE_APP_STATE")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: metadata.ChainID, InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: app}
	raw, err = cmtjson.Marshal(genesis)
	if err != nil {
		return err
	}
	checked, roster, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	if checkKnownSubsetGenesis(checked) != nil {
		return errors.New("CONTROL_FIXTURE_S06_PROFILE")
	}
	if err = viewReceiptWrite(filepath.Join(directory, "engine-genesis.json"), raw); err != nil {
		return err
	}
	for height := int64(1); height <= 3; height++ {
		schedule := filepath.Join(directory, fmt.Sprintf("schedule-%d.jsonl", height))
		if _, err = viewReceiptWait(schedule, llwrScheduleBytes, deadline); err != nil {
			return err
		}
		rows, err := llwrReadSchedule(schedule, initial, height, false)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if (row.Height == 1 || row.Height == 2) && len(row.EntriesHex) != 1 || row.Height == 3 && len(row.EntriesHex) != 0 {
				return errors.New("CONTROL_FIXTURE_THREE_BLOCK_SHAPE")
			}
		}
		blocks := filepath.Join(directory, fmt.Sprintf("blocks-%d", height))
		if os.Mkdir(blocks, 0700) != nil {
			return errors.New("CONTROL_FIXTURE_FRESH_BLOCKS")
		}
		manifest, err := llwrBuildBlocks(checked, roster, keys, rows, blocks)
		if err != nil {
			return err
		}
		finalRaw, err := llwrRead(filepath.Join(blocks, fmt.Sprintf("block-%d.json", height)), maxFileBytes)
		if err != nil {
			return err
		}
		var final rpctypes.ResultBlock
		if cmtjson.Unmarshal(finalRaw, &final) != nil || final.Block == nil {
			return errors.New("CONTROL_FIXTURE_FINAL_BLOCK")
		}
		manifest["native_evidence_hash_hex"] = digest(final.Block.EvidenceHash)
		manifest["native_time_seconds"] = final.Block.Time.Unix()
		manifest["native_time_nanos"] = final.Block.Time.Nanosecond()
		manifest["engine_genesis_sha256"] = digest(raw)
		manifest["schema"] = "cec-view-control-signed-stage-v1"
		encoded, err := json.Marshal(manifest)
		if err != nil {
			return err
		}
		if err = viewReceiptWrite(filepath.Join(directory, fmt.Sprintf("stage-%d.json", height)), encoded); err != nil {
			return err
		}
	}
	return nil
}
func TestViewControlSignedFixture(t *testing.T) {
	directory := os.Getenv("CEC_VIEW_FIXTURE_DIRECTORY")
	if directory == "" {
		t.Skip("explicit S04 signed fixture not selected")
	}
	if err := viewControlBuild(directory); err != nil {
		t.Fatal(err)
	}
}
