package main

// An explicit OFFLINE S16 fixture entry point. This file is excluded from the
// production verifier's explicit source list. The child supplies actual CEC
// transitions; only independent production-native and common-ledger replay can
// qualify them. No key, identifier, hash or association is written to test output.
import (
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
)

const pndrS16Heights = 4

//go:embed pndr_s16_history_fixture_test.go
var pndrS16BuilderSource []byte

// Keep the S16 handshake distinct from the historical LLWR campaign metadata.
// Strict decoding below rejects additions rather than silently ignoring them.
type pndrS16CECFixture struct {
	Schema                    string  `json:"schema"`
	ChainID                   string  `json:"chain_id"`
	ConfigHashHex             string  `json:"config_hash_hex"`
	GenesisAppHashHex         string  `json:"genesis_app_hash_hex"`
	Heights                   int64   `json:"heights"`
	MonetaryHeights           []int64 `json:"monetary_heights"`
	ExpectedFinalStateHashHex string  `json:"expected_final_state_hash_hex"`
	ExpectedFinalRootHex      string  `json:"expected_final_root_hex"`
	OfflineCandidateProofs    uint64  `json:"offline_candidate_proofs"`
	OfflineGenesisProofs      uint64  `json:"offline_genesis_proofs"`
	RunningFinancialNetworks  *uint64 `json:"running_financial_networks"`
}

func pndrS16DecodeCECFixture(raw []byte) (pndrS16CECFixture, error) {
	var metadata pndrS16CECFixture
	if llwrDecode(raw, &metadata) != nil || metadata.Schema != "cec-pndr-s16-signed-fixture-cec-v1" ||
		metadata.Heights != pndrS16Heights || metadata.ChainID == "" || len(metadata.ChainID) > 50 ||
		len(metadata.MonetaryHeights) != 2 || metadata.MonetaryHeights[0] != 1 || metadata.MonetaryHeights[1] != 2 ||
		metadata.OfflineCandidateProofs != 2 || metadata.OfflineGenesisProofs != 1 ||
		metadata.RunningFinancialNetworks == nil || *metadata.RunningFinancialNetworks != 0 {
		return metadata, errors.New("PNDR_S16_CEC_CONTEXT")
	}
	for _, encoded := range []string{metadata.ConfigHashHex, metadata.GenesisAppHashHex,
		metadata.ExpectedFinalStateHashHex, metadata.ExpectedFinalRootHex} {
		if _, err := llwrHash(encoded); err != nil {
			return metadata, errors.New("PNDR_S16_CEC_CONTEXT")
		}
	}
	return metadata, nil
}

func pndrS16Schedule(path string, initial []byte) ([]llwrScheduleRow, error) {
	rows, err := llwrReadSchedule(path, initial, pndrS16Heights, false)
	if err != nil {
		return nil, err
	}
	for index, row := range rows {
		count := 0
		if index < 2 {
			count = 1
		}
		if len(row.EntriesHex) != count {
			return nil, errors.New("PNDR_S16_MONETARY_SCHEDULE")
		}
	}
	return rows, nil
}

func pndrS16BuildExternalFixture(directory, driver, driverSHA string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory ||
		!filepath.IsAbs(driver) || filepath.Clean(driver) != driver ||
		llwrCanonical(directory, true) != nil || llwrCanonical(driver, false) != nil {
		return errors.New("PNDR_S16_CANONICAL_PATH")
	}
	parent, err := os.Stat(filepath.Dir(directory))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return errors.New("PNDR_S16_PRIVATE_PARENT")
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("PNDR_S16_PARENT_OWNER")
	}
	if os.Mkdir(directory, 0700) != nil {
		return errors.New("PNDR_S16_FRESH_DIRECTORY_REQUIRED")
	}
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
	roster, _ := json.Marshal(map[string]interface{}{
		"schema": "cec-llwr-native-roster-v1", "public_keys_hex": public,
		"equal_power": 10, "fixture_only": true,
	})
	if err = llwrWrite(filepath.Join(directory, "native-roster.json"), roster); err != nil {
		return err
	}
	// Reuse the reviewed bounded child ownership, private logs and allowlisted
	// environment contract, with a finite S16-sized execution allowance.
	if err = llwrRunDriverObserved(driver, driverSHA, directory, 1200, filepath.Join(directory, "driver-command.json")); err != nil {
		return err
	}
	metadataRaw, err := llwrRead(filepath.Join(directory, "cec-fixture.json"), 16384)
	if err != nil {
		return err
	}
	metadata, err := pndrS16DecodeCECFixture(metadataRaw)
	if err != nil {
		return err
	}
	initial, err := llwrHash(metadata.GenesisAppHashHex)
	if err != nil {
		return err
	}
	appState, err := llwrRead(filepath.Join(directory, "app-state.json"), maxFileBytes)
	if err != nil {
		return err
	}
	if !json.Valid(appState) {
		return errors.New("PNDR_S16_APP_STATE_JSON")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(),
		ChainID: metadata.ChainID, InitialHeight: 1, ConsensusParams: params,
		Validators: validators, AppHash: initial, AppState: appState}
	genesisRaw, err := cmtjson.Marshal(genesis)
	if err != nil {
		return errors.New("PNDR_S16_GENESIS_JSON")
	}
	checked, nativeRoster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("PNDR_S16_NATIVE_GENESIS_REJECTED")
	}
	if err = llwrWrite(filepath.Join(directory, "engine-genesis.json"), genesisRaw); err != nil {
		return err
	}
	rows, err := pndrS16Schedule(filepath.Join(directory, "schedule.jsonl"), initial)
	if err != nil {
		return err
	}
	if rows[len(rows)-1].PostAppHashHex != metadata.ExpectedFinalStateHashHex {
		return errors.New("PNDR_S16_TERMINAL_STATE")
	}
	blocks := filepath.Join(directory, "blocks")
	if os.Mkdir(blocks, 0700) != nil {
		return errors.New("PNDR_S16_BLOCK_DIRECTORY")
	}
	manifest, err := llwrBuildBlocks(checked, nativeRoster, keys, rows, blocks)
	if err != nil {
		return err
	}
	manifest["schema"] = "cec-pndr-s16-signed-history-fixture-v1"
	manifest["s16_builder_source_sha256"] = digest(pndrS16BuilderSource)
	manifest["engine_genesis_sha256"] = digest(genesisRaw)
	manifest["driver_sha256"] = driverSHA
	manifest["monetary_heights"] = []int{1, 2}
	manifest["checkpoint_3_app_hash_authenticated_by_header_4"] = true
	manifest["checkpoint_4_reason"] = "MINIMAL_FOLLOWING_HEADER_AUTHENTICATES_CHECKPOINT_3_APP_HASH"
	manifest["cec_context_sha256"] = digest(metadataRaw)
	manifest["app_state_sha256"] = digest(appState)
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return errors.New("PNDR_S16_MANIFEST_ENCODING")
	}
	return llwrWrite(filepath.Join(directory, "manifest.json"), manifestRaw)
}

func TestPNDRS16BuildSignedHistoryFixture(t *testing.T) {
	directory := os.Getenv("CEC_PNDR_S16_FIXTURE_DIRECTORY")
	driver := os.Getenv("CEC_PNDR_S16_FIXTURE_DRIVER")
	driverSHA := os.Getenv("CEC_PNDR_S16_FIXTURE_DRIVER_SHA256")
	if directory == "" && driver == "" && driverSHA == "" {
		t.Skip("explicit offline S16 fixture job not selected")
	}
	if err := pndrS16BuildExternalFixture(directory, driver, driverSHA); err != nil {
		t.Fatal("PNDR_S16_SIGNED_FIXTURE_FAILED")
	}
}

func TestPNDRS16MetadataHandshake(t *testing.T) {
	// Literal driver contract, independent of this Go struct's encoding fields.
	const raw = `{"schema":"cec-pndr-s16-signed-fixture-cec-v1","chain_id":"synthetic-offline","config_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","genesis_app_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","heights":4,"monetary_heights":[1,2],"expected_final_state_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","expected_final_root_hex":"0000000000000000000000000000000000000000000000000000000000000000","offline_candidate_proofs":2,"offline_genesis_proofs":1,"running_financial_networks":0}`
	if _, err := pndrS16DecodeCECFixture([]byte(raw)); err != nil {
		t.Fatal("PNDR_S16_METADATA_POSITIVE")
	}
	unknown := raw[:len(raw)-1] + `,"unexpected":true}`
	if _, err := pndrS16DecodeCECFixture([]byte(unknown)); err == nil {
		t.Fatal("PNDR_S16_METADATA_UNKNOWN_FIELD_ACCEPTED")
	}
	duplicate := raw[:len(raw)-1] + `,"running_financial_networks":0}`
	if _, err := pndrS16DecodeCECFixture([]byte(duplicate)); err == nil {
		t.Fatal("PNDR_S16_METADATA_DUPLICATE_FIELD_ACCEPTED")
	}
}

func TestPNDRS16ChildWaitOutcome(t *testing.T) {
	for _, test := range []struct {
		status syscall.WaitStatus
		exit   int
		signal int
		class  string
	}{
		{syscall.WaitStatus(0), 0, 0, "CHILD_EXIT_ZERO"},
		{syscall.WaitStatus(7 << 8), 7, 0, "CHILD_EXIT_NONZERO"},
		{syscall.WaitStatus(syscall.SIGKILL), -1, int(syscall.SIGKILL), "CHILD_SIGNALED"},
	} {
		exit, signal, class := llwrDriverWaitOutcome(test.status)
		if class != test.class || (test.exit >= 0 && (exit == nil || *exit != test.exit)) ||
			(test.exit < 0 && exit != nil) || (test.signal == 0 && signal != nil) ||
			(test.signal != 0 && (signal == nil || *signal != test.signal)) {
			t.Fatal("PNDR_S16_CHILD_WAIT_RECEIPT_CLASSIFICATION")
		}
	}
}
