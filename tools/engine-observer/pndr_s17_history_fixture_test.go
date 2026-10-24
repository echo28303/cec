package main

// An explicit OFFLINE S17 fixture entry point. This file is excluded from the
// production verifier's explicit source list. The child supplies actual CEC
// transitions; only independent production-native and common-ledger replay can
// qualify them. No key, identifier, hash or association is written to test output.
import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
)

const pndrS17Heights = 3

//go:embed pndr_s17_history_fixture_test.go
var pndrS17BuilderSource []byte

// Keep the S17 handshake distinct from the historical LLWR campaign metadata.
// Strict decoding below rejects additions rather than silently ignoring them.
type pndrS17CECFixture struct {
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

func pndrS17DecodeCECFixture(raw []byte) (pndrS17CECFixture, error) {
	var metadata pndrS17CECFixture
	if llwrDecode(raw, &metadata) != nil || metadata.Schema != "cec-pndr-s17-signed-fixture-cec-v1" ||
		metadata.Heights != pndrS17Heights || metadata.ChainID == "" || len(metadata.ChainID) > 50 ||
		len(metadata.MonetaryHeights) != 1 || metadata.MonetaryHeights[0] != 1 ||
		metadata.OfflineCandidateProofs != 1 || metadata.OfflineGenesisProofs != 1 ||
		metadata.RunningFinancialNetworks == nil || *metadata.RunningFinancialNetworks != 0 {
		return metadata, errors.New("PNDR_S17_CEC_CONTEXT")
	}
	for _, encoded := range []string{metadata.ConfigHashHex, metadata.GenesisAppHashHex,
		metadata.ExpectedFinalStateHashHex, metadata.ExpectedFinalRootHex} {
		if _, err := llwrHash(encoded); err != nil {
			return metadata, errors.New("PNDR_S17_CEC_CONTEXT")
		}
	}
	return metadata, nil
}

func pndrS17Schedule(path string, initial []byte) ([]llwrScheduleRow, error) {
	rows, err := llwrReadSchedule(path, initial, pndrS17Heights, false)
	if err != nil {
		return nil, err
	}
	for index, row := range rows {
		count := 0
		if index < 1 {
			count = 1
		}
		if len(row.EntriesHex) != count {
			return nil, errors.New("PNDR_S17_MONETARY_SCHEDULE")
		}
	}
	return rows, nil
}

func pndrS17BuildExternalFixture(directory, driver, driverSHA string) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory ||
		!filepath.IsAbs(driver) || filepath.Clean(driver) != driver ||
		llwrCanonical(directory, true) != nil || llwrCanonical(driver, false) != nil {
		return errors.New("PNDR_S17_CANONICAL_PATH")
	}
	parent, err := os.Stat(filepath.Dir(directory))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return errors.New("PNDR_S17_PRIVATE_PARENT")
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("PNDR_S17_PARENT_OWNER")
	}
	if os.Mkdir(directory, 0700) != nil {
		return errors.New("PNDR_S17_FRESH_DIRECTORY_REQUIRED")
	}
	validators, keys := llwrKeys()
	secretKeys := make(map[string]string, len(keys))
	for address, key := range keys {
		secretKeys[hex.EncodeToString([]byte(address))] = hex.EncodeToString(key)
	}
	secretRaw, err := json.Marshal(secretKeys)
	if err != nil || llwrWrite(filepath.Join(directory, "native-terminal-keys.json"), secretRaw) != nil {
		return errors.New("PNDR_S17_KEY_RETENTION")
	}
	for index := range secretRaw {
		secretRaw[index] = 0
	}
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
	// environment contract, with a finite S17-sized execution allowance.
	if err = llwrRunDriverObserved(driver, driverSHA, directory, 1200, filepath.Join(directory, "driver-command.json")); err != nil {
		return err
	}
	metadataRaw, err := llwrRead(filepath.Join(directory, "cec-fixture.json"), 16384)
	if err != nil {
		return err
	}
	metadata, err := pndrS17DecodeCECFixture(metadataRaw)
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
		return errors.New("PNDR_S17_APP_STATE_JSON")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(),
		ChainID: metadata.ChainID, InitialHeight: 1, ConsensusParams: params,
		Validators: validators, AppHash: initial, AppState: appState}
	genesisRaw, err := cmtjson.Marshal(genesis)
	if err != nil {
		return errors.New("PNDR_S17_GENESIS_JSON")
	}
	checked, nativeRoster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("PNDR_S17_NATIVE_GENESIS_REJECTED")
	}
	if err = llwrWrite(filepath.Join(directory, "engine-genesis.json"), genesisRaw); err != nil {
		return err
	}
	rows, err := pndrS17Schedule(filepath.Join(directory, "schedule.jsonl"), initial)
	if err != nil {
		return err
	}
	if rows[len(rows)-1].PostAppHashHex != metadata.ExpectedFinalStateHashHex {
		return errors.New("PNDR_S17_TERMINAL_STATE")
	}
	blocks := filepath.Join(directory, "blocks")
	if os.Mkdir(blocks, 0700) != nil {
		return errors.New("PNDR_S17_BLOCK_DIRECTORY")
	}
	manifest, err := llwrBuildBlocks(checked, nativeRoster, keys, rows, blocks)
	if err != nil {
		return err
	}
	manifest["schema"] = "cec-pndr-s17-signed-history-fixture-v1"
	manifest["s17_builder_source_sha256"] = digest(pndrS17BuilderSource)
	manifest["engine_genesis_sha256"] = digest(genesisRaw)
	manifest["driver_sha256"] = driverSHA
	manifest["monetary_heights"] = []int{1}
	manifest["checkpoint_2_app_hash_authenticated_by_header_3"] = true
	manifest["checkpoint_3_reason"] = "MINIMAL_FOLLOWING_HEADER_AUTHENTICATES_CHECKPOINT_2_APP_HASH"
	manifest["cec_context_sha256"] = digest(metadataRaw)
	manifest["app_state_sha256"] = digest(appState)
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return errors.New("PNDR_S17_MANIFEST_ENCODING")
	}
	return llwrWrite(filepath.Join(directory, "manifest.json"), manifestRaw)
}

func TestPNDRS17BuildSignedHistoryFixture(t *testing.T) {
	directory := os.Getenv("CEC_PNDR_S17_FIXTURE_DIRECTORY")
	driver := os.Getenv("CEC_PNDR_S17_FIXTURE_DRIVER")
	driverSHA := os.Getenv("CEC_PNDR_S17_FIXTURE_DRIVER_SHA256")
	if directory == "" && driver == "" && driverSHA == "" {
		t.Skip("explicit offline S17 fixture job not selected")
	}
	if err := pndrS17BuildExternalFixture(directory, driver, driverSHA); err != nil {
		t.Fatal("PNDR_S17_SIGNED_FIXTURE_FAILED")
	}
}

func TestPNDRS17MetadataHandshake(t *testing.T) {
	// Literal driver contract, independent of this Go struct's encoding fields.
	const raw = `{"schema":"cec-pndr-s17-signed-fixture-cec-v1","chain_id":"synthetic-offline","config_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","genesis_app_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","heights":3,"monetary_heights":[1],"expected_final_state_hash_hex":"0000000000000000000000000000000000000000000000000000000000000000","expected_final_root_hex":"0000000000000000000000000000000000000000000000000000000000000000","offline_candidate_proofs":1,"offline_genesis_proofs":1,"running_financial_networks":0}`
	if _, err := pndrS17DecodeCECFixture([]byte(raw)); err != nil {
		t.Fatal("PNDR_S17_METADATA_POSITIVE")
	}
	unknown := raw[:len(raw)-1] + `,"unexpected":true}`
	if _, err := pndrS17DecodeCECFixture([]byte(unknown)); err == nil {
		t.Fatal("PNDR_S17_METADATA_UNKNOWN_FIELD_ACCEPTED")
	}
	duplicate := raw[:len(raw)-1] + `,"running_financial_networks":0}`
	if _, err := pndrS17DecodeCECFixture([]byte(duplicate)); err == nil {
		t.Fatal("PNDR_S17_METADATA_DUPLICATE_FIELD_ACCEPTED")
	}
}

func TestPNDRS17ChildWaitOutcome(t *testing.T) {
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
			t.Fatal("PNDR_S17_CHILD_WAIT_RECEIPT_CLASSIFICATION")
		}
	}
}

// Only the fresh offline keys retained by this same S17 fixture are accepted.
// This does not run a consensus daemon or manufacture a verifier result.
func TestPNDRS17BuildTerminalHistory(t *testing.T) {
	directory := os.Getenv("CEC_PNDR_S17_FIXTURE_DIRECTORY")
	if directory == "" {
		t.Skip("explicit offline S17 terminal job not selected")
	}
	if err := pndrS17BuildTerminal(directory); err != nil {
		t.Fatal("PNDR_S17_TERMINAL_FIXTURE_FAILED")
	}
}

func pndrS17BuildTerminal(directory string) error {
	return pndrBuildBoundedTerminal(directory, "terminal-schedule.jsonl", "terminal-blocks", "terminal-manifest.json", 6, "blocks", 3, []int{1, 4})
}

// Two explicit offline suffixes exercise S18 capacity without starting validators.
func TestPNDRS18BuildCapacityTerminal(t *testing.T) {
	directory := os.Getenv("CEC_PNDR_S18_OFFLINE_FIXTURE")
	hop := os.Getenv("CEC_PNDR_S18_OFFLINE_HOP")
	if directory == "" && hop == "" {
		t.Skip("explicit offline S18 capacity job not selected")
	}
	s18 := directory == "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S18/attempt-02/offline-07/source" && (hop == "0" || hop == "1")
	relative, err := filepath.Rel("/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S19/attempt-01", directory)
	s19 := err == nil && filepath.IsLocal(relative) && filepath.IsAbs(directory) &&
		filepath.Clean(directory) == directory && filepath.Base(directory) == "source" && hop == "0"
	s28 := directory == "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S28/capacity-recovery-01/offline/source" && (hop == "0" || hop == "1")
	// One approved retained-reentry component suffix, using this fixture's
	// existing genuine signer history. No new genesis or network is created.
	reentry := directory == "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S27b/s28-signed-reentry-01/source" && hop == "0" && llwrCanonical(directory, false) == nil
	if !s18 && !s19 && !s28 && !reentry {
		t.Fatal("PNDR_S18_CAPACITY_SCOPE")
	}
	height, prefix, prefixHeight, monetary := int64(6), "blocks", 3, []int{1, 4}
	if hop == "1" {
		height, prefix, prefixHeight, monetary = 9, "offline-hop-0-blocks", 6, []int{1, 4, 7}
	}
	stem := "offline-hop-" + hop
	if err := pndrBuildBoundedTerminal(directory, stem+"-schedule.jsonl", stem+"-blocks", stem+"-manifest.json", height, prefix, prefixHeight, monetary); err != nil {
		t.Fatal("PNDR_S18_CAPACITY_TERMINAL_FAILED")
	}
}

// S25 consumes one exact released request-approved payment. This is an offline
// history suffix signed with the fresh fixture's own keys, not a running network
// or a trusted verifier token. S18/S19 selection and their bounds remain intact.
func TestPNDRS25BuildRequestPaymentTerminal(t *testing.T) {
	directory := os.Getenv("CEC_PNDR_S25_OFFLINE_FIXTURE")
	if directory == "" {
		t.Skip("explicit offline S25 request payment job not selected")
	}
	if directory != "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S25/attempt-01/offline/source" {
		t.Fatal("PNDR_S25_REQUEST_PAYMENT_SCOPE")
	}
	if err := pndrBuildBoundedTerminal(directory, "offline-hop-0-schedule.jsonl", "offline-hop-0-blocks", "offline-hop-0-manifest.json", 6, "blocks", 3, []int{1, 4}); err != nil {
		t.Fatal("PNDR_S25_REQUEST_PAYMENT_TERMINAL_FAILED")
	}
}

func pndrBuildBoundedTerminal(directory, scheduleName, blocksName, manifestName string, heights int64, prefixBlocks string, prefixHeights int, monetary []int) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || llwrCanonical(directory, false) != nil {
		return errors.New("PNDR_S17_TERMINAL_PATH")
	}
	genesisRaw, err := llwrRead(filepath.Join(directory, "engine-genesis.json"), maxFileBytes)
	if err != nil {
		return err
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("PNDR_S17_TERMINAL_GENESIS")
	}
	secretRaw, err := llwrRead(filepath.Join(directory, "native-terminal-keys.json"), 16384)
	if err != nil {
		return err
	}
	defer func() {
		for index := range secretRaw {
			secretRaw[index] = 0
		}
	}()
	var encoded map[string]string
	if llwrDecode(secretRaw, &encoded) != nil || len(encoded) != 4 {
		return errors.New("PNDR_S17_TERMINAL_KEYS")
	}
	keys := make(map[string]ed25519.PrivKey, 4)
	defer func() {
		for _, key := range keys {
			for index := range key {
				key[index] = 0
			}
		}
	}()
	for _, validator := range roster.Validators {
		raw, err := hex.DecodeString(encoded[hex.EncodeToString(validator.Address)])
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			return errors.New("PNDR_S17_TERMINAL_KEY_BOUND")
		}
		key := ed25519.PrivKey(raw)
		if !key.PubKey().Equals(validator.PubKey) {
			return errors.New("PNDR_S17_TERMINAL_KEY_BINDING")
		}
		keys[string(validator.Address)] = key
	}
	rows, err := llwrReadSchedule(filepath.Join(directory, scheduleName), genesis.AppHash, heights, false)
	if err != nil {
		return err
	}
	for index, row := range rows {
		count := 0
		for _, height := range monetary {
			if index+1 == height {
				count = 1
			}
		}
		if len(row.EntriesHex) != count {
			return errors.New("PNDR_S17_TERMINAL_MONETARY_SCHEDULE")
		}
	}
	blocks := filepath.Join(directory, blocksName)
	if os.Mkdir(blocks, 0700) != nil {
		return errors.New("PNDR_S17_TERMINAL_FRESH_DIRECTORY")
	}
	manifest, err := llwrBuildBlocks(genesis, roster, keys, rows, blocks)
	if err != nil {
		return err
	}
	// The pre-release prefix is immutable and must remain byte-identical.
	for height := 1; height <= prefixHeights; height++ {
		for _, stem := range []string{"block", "commit"} {
			name := fmt.Sprintf("%s-%d.json", stem, height)
			before, err := llwrRead(filepath.Join(directory, prefixBlocks, name), maxFileBytes)
			if err != nil {
				return err
			}
			after, err := llwrRead(filepath.Join(blocks, name), maxFileBytes)
			if err != nil || !bytes.Equal(before, after) {
				return errors.New("PNDR_S17_TERMINAL_PREFIX_CHANGED")
			}
		}
	}
	manifest["schema"] = "cec-pndr-s17-terminal-signed-history-fixture-v1"
	manifest["monetary_heights"] = monetary
	raw, err := json.Marshal(manifest)
	if err != nil {
		return errors.New("PNDR_S17_TERMINAL_MANIFEST")
	}
	return llwrWrite(filepath.Join(directory, manifestName), raw)
}
