package main

// This exact owned fixture uses the maintained Comet config and NodeKey
// producers. It starts no daemon and exports public selection metadata only.
import (
	"bytes"
	stded "crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/p2p"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

const w16w20s03Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s03/fixture-work/run-12"

const w16w20s05Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-01"

const w16w20s05SplitRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-02"

const w16w20s05AtomicRepairRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-03"

const w16w20s05SplitRepairRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/w16-w20/cec/.local/w16-w20/s05/fixture-work/run-04"

const w21w27s04ProtectionRoot = "/dev/shm/cec-w21-s04-r1"

func w16w20FinancialRun(nativeRoot string) string {
	for _, root := range []string{w16w20s03Root, w16w20s05Root, w16w20s05SplitRoot, w16w20s05AtomicRepairRoot, w16w20s05SplitRepairRoot, w21w27s04ProtectionRoot} {
		if nativeRoot == filepath.Join(root, "native") {
			return root
		}
	}
	return ""
}

var w16w20s03Resumed bool
var w16w20s03Fresh bool
var w16w20s03FreshInit string
var w16w20s03SigningLock *os.File
var w16w20s03ResumeIntent string

type w16w20s03ResumeRequest struct {
	Op      string `json:"op"`
	Purpose string `json:"purpose"`
	Genesis string `json:"genesis_sha256"`
	Tip     string `json:"tip_block_hash_hex"`
	Init    string `json:"initialization_request_sha256"`
}

func w16w20s03CheckFreshInit(f *s03Fixture, raw []byte) error {
	root := w16w20FinancialRun(f.root)
	if root == "" {
		return nil
	}
	if f.genesis != nil || f.keys != nil || w16w20s03Fresh || w16w20s03Resumed {
		return errors.New("S03_FRESH_INIT_STATE")
	}
	for _, path := range []string{root, f.root, filepath.Join(root, "signing-duties")} {
		if err := w16w20s03Directory(path); err != nil {
			return err
		}
	}
	if err := w16w20s03Inventory(root, 0); err != nil {
		return err
	}
	retained, err := w16w20s03Read(w16w20s03Duty(root, 0, "request"))
	if err != nil {
		return err
	}
	defer clear(retained)
	initRaw, err := w16w20s03Read(filepath.Join(root, "initialization-request.json"))
	if err != nil {
		return err
	}
	defer clear(initRaw)
	if !bytes.Equal(raw, retained) || !bytes.Equal(raw, initRaw) {
		return errors.New("S03_FRESH_INIT_INTENT")
	}
	var init s03InitRequest
	if llwrDecode(raw, &init) != nil || init.Op != "init" || init.InitialSeconds == nil || init.InitialNanos < 0 || init.InitialNanos >= 1000000000 || len(init.Validators) != 4 {
		return errors.New("S03_FRESH_INIT_SHAPE")
	}
	defer func() {
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	if time.Unix(*init.InitialSeconds, int64(init.InitialNanos)).Add(12 * time.Second).After(time.Now()) {
		return errors.New("S03_INITIAL_COMMIT_FUTURE")
	}
	if err := w16w20s03AcquireSigner(f.root); err != nil {
		return err
	}
	w16w20s03FreshInit = digest(raw)
	w16w20s03Fresh = true
	return nil
}

func w16w20s03AcquireSigner(root string) error {
	lockPath := filepath.Join(root, "s03-continuation.lock")
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	lock := os.NewFile(uintptr(fd), lockPath)
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return errors.New("S03_SIGNER_ALREADY_ACTIVE")
	}
	w16w20s03SigningLock = lock
	return nil
}

// Retained initialization is private key custody, not public replay data. Read
// it only in this owning signer, without logging its bytes or reconstructing a
// new genesis. Every historical duty must already have its actual signed reply.
func w16w20s03Read(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("S03_RETAINED_FILE")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) || owner.Nlink != 1 {
		return nil, errors.New("S03_RETAINED_OWNER")
	}
	return llwrRead(path, maxFileBytes)
}
func w16w20s03Directory(path string) error {
	if llwrCanonical(path, false) != nil {
		return errors.New("S03_RETAINED_DIRECTORY")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("S03_RETAINED_DIRECTORY")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("S03_RETAINED_DIRECTORY_OWNER")
	}
	return nil
}
func w16w20s03Duty(root string, sequence int, kind string) string {
	return filepath.Join(root, "signing-duties", fmt.Sprintf("%03d-%s.json", sequence, kind))
}
func w16w20s03Inventory(root string, sequence int) error {
	names, err := os.ReadDir(filepath.Join(root, "signing-duties"))
	if err != nil {
		return err
	}
	want := map[string]bool{fmt.Sprintf("%03d-request.json", sequence): true}
	for i := 0; i < sequence; i++ {
		want[fmt.Sprintf("%03d-request.json", i)] = true
		want[fmt.Sprintf("%03d-response.json", i)] = true
	}
	for _, name := range names {
		if strings.HasPrefix(name.Name(), "driver-") {
			continue
		}
		if !want[name.Name()] {
			return errors.New("S03_UNRECONCILED_SIGNING_DUTY")
		}
		delete(want, name.Name())
	}
	if len(want) != 0 {
		return errors.New("S03_MISSING_SIGNING_DUTY")
	}
	return nil
}
func w16w20s03BlockPair(f *s03Fixture, height int64, sequence int) error {
	raw, err := w16w20s03Read(w16w20s03Duty(w16w20FinancialRun(f.root), sequence, "request"))
	if err != nil {
		return err
	}
	var request s07BlockRequest
	if llwrDecode(raw, &request) != nil || request.Op != "block" || request.Height != height || request.Seconds == nil || request.Nanos < 0 || request.Nanos >= 1000000000 || request.Evidence != "none" || request.RetainedEvidence != "" || request.Reference != 0 || request.Conflicting != 0 || request.DuplicateConsensus != "" || request.Current != nil || request.Next != nil || request.CurrentKeyed != nil || request.NextKeyed != nil || request.PreviousKeyed != nil || len(request.Entries) > 16 {
		return errors.New("S03_RETAINED_BLOCK_REQUEST")
	}
	block, signed, err := s07ReadBlock(f, height)
	if err != nil || block.Block == nil || signed.Commit == nil {
		return errors.New("S03_RETAINED_BLOCK")
	}
	b := block.Block
	header, err := llwrHash(request.Header)
	if err != nil || b.Height != height || b.ChainID != f.genesis.ChainID || !bytes.Equal(header, b.AppHash) || *request.Seconds != b.Time.Unix() || request.Nanos != b.Time.Nanosecond() || len(request.Entries) != len(b.Txs) || len(b.Evidence.Evidence) != 0 || !bytes.Equal(b.ValidatorsHash, f.genesis.ValidatorHash()) || !bytes.Equal(b.NextValidatorsHash, f.genesis.ValidatorHash()) {
		return errors.New("S03_RETAINED_BLOCK_BINDING")
	}
	for i, encoded := range request.Entries {
		entry, err := llwrHex(encoded, 512*1024)
		if err != nil || len(entry) == 0 || !bytes.Equal(entry, b.Txs[i]) {
			return errors.New("S03_RETAINED_BLOCK_ENTRIES")
		}
	}
	signedAt := f.genesis.GenesisTime.Add(12 * time.Second)
	if height > 1 {
		if len(signed.Commit.Signatures) != 4 {
			return errors.New("S03_NEW_SIGNING_HISTORY")
		}
		signedAt = signed.Commit.Signatures[0].Timestamp
		if signedAt.Before(b.Time) {
			return errors.New("S03_NEW_SIGNING_TIME")
		}
	}
	if b04EverySignature(f.genesis.ChainID, f.roster, signed.Commit, signedAt) != nil {
		return errors.New("S03_RETAINED_SIGNING_HISTORY")
	}
	if height > 1 && b04EverySignature(f.genesis.ChainID, f.roster, b.LastCommit, b.Time) != nil {
		return errors.New("S03_RETAINED_PREVIOUS_SIGNATURES")
	}
	responseRaw, err := w16w20s03Read(w16w20s03Duty(w16w20FinancialRun(f.root), sequence, "response"))
	if err != nil {
		return err
	}
	var response struct {
		Op          string          `json:"op"`
		Height      int64           `json:"height"`
		Hash        string          `json:"block_hash_hex"`
		Seconds     int64           `json:"time_seconds"`
		Nanos       int             `json:"time_nanos"`
		Evidence    string          `json:"evidence_hash_hex"`
		Native      json.RawMessage `json:"native_evidence"`
		Age         json.RawMessage `json:"native_age_context"`
		NextSeconds int64           `json:"next_header_time_seconds,omitempty"`
		NextNanos   int             `json:"next_header_time_nanos,omitempty"`
	}
	var native, age []json.RawMessage
	if llwrDecode(responseRaw, &response) != nil || response.Op != "block" || response.Height != height || response.Hash != hex.EncodeToString(b.Hash()) || response.Seconds != b.Time.Unix() || response.Nanos != b.Time.Nanosecond() || response.Evidence != digest(b.EvidenceHash) || json.Unmarshal(response.Native, &native) != nil || len(native) != 0 || json.Unmarshal(response.Age, &age) != nil || len(age) != 0 {
		return errors.New("S03_RETAINED_BLOCK_RESPONSE")
	}
	{
		nextTime, err := state.MedianTime(signed.Commit, f.roster)
		if err != nil || response.NextSeconds != nextTime.Unix() || response.NextNanos != nextTime.Nanosecond() {
			return errors.New("S03_NEXT_HEADER_TIME_RECEIPT")
		}
	}
	return nil
}

// The exact fresh/current fixture never re-signs a predecessor. H1 preserves
// genesis and its twelve-second initial certificate cadence; every later header
// uses the retained certificate median and its new commit uses actual wall time.
func w16w20s03ContinueBlock(f *s03Fixture, raw []byte) (interface{}, error) {
	if err := w16w20s03CheckNext(f, raw, false); err != nil {
		return nil, err
	}
	var request s07BlockRequest
	if llwrDecode(raw, &request) != nil {
		return nil, errors.New("S03_NEW_BLOCK_REQUEST")
	}
	timestamp := f.genesis.GenesisTime
	var err error
	if f.height > 0 {
		timestamp, err = state.MedianTime(f.previousCommit, f.roster)
	}
	if err != nil || request.Seconds == nil || *request.Seconds != timestamp.Unix() || request.Nanos != timestamp.Nanosecond() {
		return nil, errors.New("S03_RETAINED_COMMIT_MEDIAN_REQUIRED")
	}
	appHash, err := llwrHash(request.Header)
	if err != nil {
		return nil, err
	}
	txs := make([]types.Tx, len(request.Entries))
	for i, encoded := range request.Entries {
		txs[i], err = llwrHex(encoded, 512*1024)
		if err != nil || len(txs[i]) == 0 {
			return nil, errors.New("S03_NEW_ENTRY")
		}
	}
	block := types.MakeBlock(request.Height, txs, f.previousCommit, nil)
	block.ChainID, block.Version.App = f.genesis.ChainID, f.genesis.ConsensusParams.Version.App
	block.Time, block.LastBlockID, block.AppHash = timestamp, f.previousID, appHash
	block.ValidatorsHash, block.NextValidatorsHash = f.roster.Hash(), f.roster.Hash()
	block.ConsensusHash, block.LastResultsHash = f.genesis.ConsensusParams.Hash(), f.previousResults
	block.ProposerAddress = f.roster.Validators[0].Address
	if block.ValidateBasic() != nil || int64(block.Size()) > f.genesis.ConsensusParams.Block.MaxBytes {
		return nil, errors.New("S03_NEW_BLOCK_BASIC")
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		return nil, err
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	now := time.Now().UTC()
	signedAt := now
	if request.Height == 1 {
		signedAt = f.genesis.GenesisTime.Add(12 * time.Second)
	}
	if signedAt.After(now) || signedAt.Before(timestamp) {
		return nil, errors.New("S03_WALL_CLOCK_BEFORE_MEDIAN")
	}
	commit, err := llwrCommit(f.genesis.ChainID, request.Height, id, f.roster, f.keys, signedAt)
	if err != nil {
		return nil, err
	}
	if s07WriteValidators(f, request.Height, f.roster) != nil || s07WriteValidators(f, request.Height+1, f.roster) != nil {
		return nil, errors.New("S03_NEW_VALIDATOR_EXPORT")
	}
	for _, object := range []struct {
		name  string
		value interface{}
	}{
		{fmt.Sprintf("block-%d.json", request.Height), rpctypes.ResultBlock{BlockID: id, Block: block}},
		{fmt.Sprintf("commit-%d.json", request.Height), rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: true}},
	} {
		encoded, err := cmtjson.Marshal(object.value)
		if err != nil || llwrWrite(filepath.Join(f.root, "blocks", object.name), encoded) != nil {
			return nil, errors.New("S03_NEW_BLOCK_STORAGE")
		}
	}
	f.height, f.previousID, f.previousCommit, f.previousResults = request.Height, id, commit, cecResultsHash(txs)
	if err := runFrom(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), f.height, nil, io.Discard); err != nil {
		return nil, errors.New("S03_NEW_SIGNED_REPLAY")
	}
	nextTime, err := state.MedianTime(commit, f.roster)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"next_header_time_seconds": nextTime.Unix(), "next_header_time_nanos": nextTime.Nanosecond(), "op": "block", "height": f.height, "block_hash_hex": hex.EncodeToString(id.Hash), "time_seconds": block.Time.Unix(), "time_nanos": block.Time.Nanosecond(), "evidence_hash_hex": digest(block.EvidenceHash), "native_evidence": []observedEvidence{}, "native_age_context": []map[string]interface{}{}}, nil
}

func w16w20s03ResumeH3(f *s03Fixture, raw []byte) (interface{}, error) {
	var request w16w20s03ResumeRequest
	if f.root != filepath.Join(w16w20s03Root, "native") || f.genesis != nil || f.keys != nil || f.height != 0 || w16w20s03Resumed || llwrDecode(raw, &request) != nil || request.Op != "resume_w16_w20_s03_h3" || request.Purpose != "same-approved-original-run12" {
		return nil, errors.New("S03_EXACT_RESUME")
	}
	for _, path := range []string{w16w20s03Root, f.root, filepath.Join(f.root, "blocks"), filepath.Join(w16w20s03Root, "signing-duties")} {
		if err := w16w20s03Directory(path); err != nil {
			return nil, err
		}
	}
	if err := w16w20s03Inventory(w16w20s03Root, 4); err != nil {
		return nil, err
	}
	pending, err := w16w20s03Read(w16w20s03Duty(w16w20s03Root, 4, "request"))
	if err != nil || !bytes.Equal(pending, raw) {
		return nil, errors.New("S03_RESUME_INTENT")
	}
	initRaw, err := w16w20s03Read(filepath.Join(w16w20s03Root, "initialization-request.json"))
	if err != nil {
		return nil, err
	}
	defer clear(initRaw)
	retainedInit, err := w16w20s03Read(w16w20s03Duty(w16w20s03Root, 0, "request"))
	if err != nil {
		return nil, err
	}
	defer clear(retainedInit)
	if digest(initRaw) != request.Init || !bytes.Equal(initRaw, retainedInit) {
		return nil, errors.New("S03_ORIGINAL_INIT_PIN")
	}
	genesisRaw, err := w16w20s03Read(filepath.Join(f.root, "engine-genesis.json"))
	if err != nil || digest(genesisRaw) != request.Genesis {
		return nil, errors.New("S03_ORIGINAL_GENESIS_PIN")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil || len(genesis.Validators) != 4 {
		return nil, errors.New("S03_ORIGINAL_GENESIS")
	}
	selected, err := readNativeDescriptorSelection(genesis)
	if err != nil || selected.Schema != "cec-network-nam-v1" {
		return nil, errors.New("S03_ORIGINAL_NAM")
	}
	var init s03InitRequest
	if llwrDecode(initRaw, &init) != nil || init.Op != "init" || init.ChainID != genesis.ChainID || len(init.Validators) != 4 || init.InitialSeconds == nil || init.InitialNanos < 0 || init.InitialNanos >= 1000000000 {
		return nil, errors.New("S03_ORIGINAL_INIT")
	}
	defer func() {
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	app, appErr := hex.DecodeString(init.AppStateHex)
	appHash, hashErr := llwrHash(init.AppHashHex)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if appErr != nil || hashErr != nil || !bytes.Equal(app, genesis.AppState) || !bytes.Equal(appHash, genesis.AppHash) || !genesis.GenesisTime.Equal(time.Unix(*init.InitialSeconds, int64(init.InitialNanos)).UTC()) || !reflect.DeepEqual(params, genesis.ConsensusParams) || genesis.InitialHeight != 1 {
		return nil, errors.New("S03_ORIGINAL_INIT_GENESIS")
	}
	var public struct {
		Schema  string   `json:"schema"`
		Public  []string `json:"public_keys_hex"`
		Powers  []int64  `json:"powers"`
		Fixture bool     `json:"fixture_only"`
	}
	rosterRaw, err := w16w20s03Read(filepath.Join(f.root, "native-roster.json"))
	if err != nil || llwrDecode(rosterRaw, &public) != nil || public.Schema != "cec-swaps-s03-native-roster-v1" || !public.Fixture || len(public.Public) != 4 || len(public.Powers) != 4 {
		return nil, errors.New("S03_ORIGINAL_ROSTER")
	}
	resumed := s03Fixture{root: f.root, genesis: genesis, genesisSHA: request.Genesis, roster: roster, previousRoster: roster, keys: make(map[string]cmted.PrivKey, 4)}
	accepted := false
	defer func() {
		if !accepted {
			resumed.clearKeys()
		}
	}()
	for i, validator := range init.Validators {
		seed, err := llwrHex(validator.SeedHex, 32)
		if err != nil || len(seed) != 32 {
			clear(seed)
			return nil, errors.New("S03_ORIGINAL_KEY")
		}
		key := cmted.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		bound := false
		for _, v := range genesis.Validators {
			if bytes.Equal(v.PubKey.Bytes(), key.PubKey().Bytes()) && v.Power == validator.Power {
				bound = true
			}
		}
		address := string(key.PubKey().Address())
		if !bound || validator.Power != 10 || public.Public[i] != hex.EncodeToString(key.PubKey().Bytes()) || public.Powers[i] != validator.Power || resumed.keys[address] != nil {
			clear(key)
			return nil, errors.New("S03_ORIGINAL_KEY_BINDING")
		}
		resumed.keys[address] = key
	}
	initResponse, err := w16w20s03Read(w16w20s03Duty(w16w20s03Root, 0, "response"))
	var initialized struct {
		Op      string          `json:"op"`
		Genesis string          `json:"genesis_sha256"`
		Params  json.RawMessage `json:"native_evidence_params"`
	}
	var evidenceParams s07EvidenceParams
	if err != nil || llwrDecode(initResponse, &initialized) != nil || initialized.Op != "init" || initialized.Genesis != request.Genesis || json.Unmarshal(initialized.Params, &evidenceParams) != nil || !reflect.DeepEqual(evidenceParams, s07NativeEvidenceParams(&resumed)) {
		return nil, errors.New("S03_ORIGINAL_INIT_RESPONSE")
	}
	expected := map[string]bool{"validators-4.json": true}
	for h := int64(1); h <= 3; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expected[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
	}
	names, err := os.ReadDir(filepath.Join(f.root, "blocks"))
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if !expected[name.Name()] {
			return nil, errors.New("S03_UNKNOWN_SIGNED_DUTY")
		}
		delete(expected, name.Name())
		if _, err := w16w20s03Read(filepath.Join(f.root, "blocks", name.Name())); err != nil {
			return nil, err
		}
	}
	if len(expected) != 0 {
		return nil, errors.New("S03_MISSING_SIGNED_DUTY")
	}
	if err := runFrom(filepath.Join(f.root, "engine-genesis.json"), request.Genesis, filepath.Join(f.root, "blocks"), 3, nil, io.Discard); err != nil {
		return nil, errors.New("S03_ORIGINAL_SIGNED_REPLAY")
	}
	for h := int64(1); h <= 3; h++ {
		if err := w16w20s03BlockPair(&resumed, h, int(h)); err != nil {
			return nil, err
		}
	}
	tip, signed, err := s07ReadBlock(&resumed, 3)
	if err != nil || hex.EncodeToString(tip.Block.Hash()) != request.Tip {
		return nil, errors.New("S03_ORIGINAL_TIP")
	}
	// The exclusive process lease outlives this handler. Existing retained
	// headers and duty records are read-only; only new H4/H5 requests may sign.
	if err := w16w20s03AcquireSigner(f.root); err != nil {
		return nil, err
	}
	resumed.height, resumed.previousID, resumed.previousCommit, resumed.previousResults = 3, tip.BlockID, signed.Commit, cecResultsHash(tip.Block.Txs)
	*f = resumed
	w16w20s03Resumed = true
	w16w20s03ResumeIntent = digest(raw)
	accepted = true
	nextTime, err := state.MedianTime(signed.Commit, roster)
	if err != nil {
		return nil, err
	}
	return map[string]interface{}{"next_header_time_seconds": nextTime.Unix(), "next_header_time_nanos": nextTime.Nanosecond(), "op": request.Op, "height": 3, "genesis_sha256": request.Genesis, "tip_block_hash_hex": request.Tip}, nil
}

func w16w20s03CheckNext(f *s03Fixture, raw []byte, finish bool) error {
	root := w16w20FinancialRun(f.root)
	if root == "" {
		return nil
	}
	if !w16w20s03Resumed && !w16w20s03Fresh {
		return errors.New("S03_SELECTED_SIGNER_REQUIRED")
	}
	sequence := int(f.height) + 1
	if w16w20s03Resumed {
		sequence++
	}
	limit := int64(5)
	if root == w21w27s04ProtectionRoot {
		limit = 3
	}
	if root == w16w20s05SplitRoot || root == w16w20s05SplitRepairRoot {
		// H1/H2 readiness, H3 initial pin, two children and their successors.
		limit = 7
	}
	if finish {
		if f.height != limit {
			return errors.New("S03_FINISH_HEIGHT")
		}
	} else if f.height < 0 || f.height >= limit {
		return errors.New("S03_CONTINUATION_HEIGHT")
	}
	if err := w16w20s03Inventory(root, sequence); err != nil {
		return err
	}
	if w16w20s03Resumed {
		resumeIntent, err := w16w20s03Read(w16w20s03Duty(root, 4, "request"))
		if err != nil || digest(resumeIntent) != w16w20s03ResumeIntent {
			return errors.New("S03_CHANGED_RESUME_INTENT")
		}
		resumeReply, err := w16w20s03Read(w16w20s03Duty(root, 4, "response"))
		var resumed struct {
			Op          string `json:"op"`
			Height      int64  `json:"height"`
			Genesis     string `json:"genesis_sha256"`
			Tip         string `json:"tip_block_hash_hex"`
			NextSeconds int64  `json:"next_header_time_seconds"`
			NextNanos   int    `json:"next_header_time_nanos"`
		}
		tip, certificate, tipErr := s07ReadBlock(f, 3)
		if err != nil || tipErr != nil || llwrDecode(resumeReply, &resumed) != nil || resumed.Op != "resume_w16_w20_s03_h3" || resumed.Height != 3 || resumed.Genesis != f.genesisSHA || resumed.Tip != hex.EncodeToString(tip.Block.Hash()) {
			return errors.New("S03_RESUME_REPLY")
		}
		nextTime, err := state.MedianTime(certificate.Commit, f.roster)
		if err != nil || resumed.NextSeconds != nextTime.Unix() || resumed.NextNanos != nextTime.Nanosecond() {
			return errors.New("S03_RESUME_NEXT_TIME")
		}
	} else {
		initRaw, err := w16w20s03Read(w16w20s03Duty(root, 0, "request"))
		if err != nil {
			return err
		}
		defer clear(initRaw)
		if digest(initRaw) != w16w20s03FreshInit {
			return errors.New("S03_CHANGED_FRESH_INIT")
		}
		responseRaw, err := w16w20s03Read(w16w20s03Duty(root, 0, "response"))
		var response struct {
			Op      string          `json:"op"`
			Genesis string          `json:"genesis_sha256"`
			Params  json.RawMessage `json:"native_evidence_params"`
		}
		var params s07EvidenceParams
		if err != nil || llwrDecode(responseRaw, &response) != nil || response.Op != "init" || response.Genesis != f.genesisSHA || json.Unmarshal(response.Params, &params) != nil || !reflect.DeepEqual(params, s07NativeEvidenceParams(f)) {
			return errors.New("S03_FRESH_INIT_RESPONSE")
		}
	}
	pending, err := w16w20s03Read(w16w20s03Duty(root, sequence, "request"))
	if err != nil || !bytes.Equal(pending, raw) {
		return errors.New("S03_NEXT_SIGNING_INTENT")
	}
	if f.height > 0 {
		previousSequence := int(f.height)
		if w16w20s03Resumed && f.height > 3 {
			previousSequence++
		}
		if err := w16w20s03BlockPair(f, f.height, previousSequence); err != nil {
			return err
		}
	}
	if !finish {
		var request s07BlockRequest
		if llwrDecode(raw, &request) != nil || request.Op != "block" || request.Height != f.height+1 || request.Seconds == nil || request.Nanos < 0 || request.Nanos >= 1000000000 || request.Evidence != "none" || request.RetainedEvidence != "" || request.Reference != 0 || request.Conflicting != 0 || request.DuplicateConsensus != "" || request.Current != nil || request.Next != nil || request.CurrentKeyed != nil || request.NextKeyed != nil || request.PreviousKeyed != nil {
			return errors.New("S03_NEW_DUTY_SHAPE")
		}
		if root == w21w27s04ProtectionRoot && len(request.Entries) != 0 {
			return errors.New("W21_S04_EMPTY_HISTORY_ONLY")
		}
		now := time.Now()
		selected := time.Unix(*request.Seconds, int64(request.Nanos))
		if selected.After(now) {
			return errors.New("S03_NEW_DUTY_WALL_TIME")
		}
		for _, kind := range []string{"block", "commit"} {
			if _, err := os.Lstat(filepath.Join(f.root, "blocks", fmt.Sprintf("%s-%d.json", kind, request.Height))); !os.IsNotExist(err) {
				return errors.New("S03_NEW_DUTY_ALREADY_SIGNED")
			}
		}
	}
	return nil
}

func TestW16W20S03NativeConfigs(t *testing.T) {
	root := os.Getenv("CEC_W16_W20_S03_CONFIG_ROOT")
	if root == "" {
		t.Skip("explicit owned S03 root required")
	}
	if w16w20FinancialRun(filepath.Join(root, "native")) != root {
		t.Fatal("S03_CONFIG_EXACT_ROOT")
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("S03_CONFIG_ROOT")
	}
	type public struct {
		NodeID     string `json:"node_id"`
		ConfigPath string `json:"config_path"`
		ConfigSHA  string `json:"config_sha256"`
	}
	rows := make([]public, 4)
	for index := range rows {
		home := filepath.Join(root, "native-configs", string(rune('0'+index)))
		if err := os.MkdirAll(filepath.Join(home, "config"), 0700); err != nil {
			t.Fatal(err)
		}
		cfg := cmtcfg.DefaultConfig().SetRoot(home)
		cfg.Moniker = "cec-s03-signed-component"
		if root != w16w20s03Root {
			cfg.Moniker = "cec-s05-signed-component"
		}
		cfg.ProxyApp = "tcp://127.0.0.1:" + w16w20s03Port(index, 1)
		cfg.RPC.ListenAddress = "tcp://127.0.0.1:" + w16w20s03Port(index, 2)
		cfg.RPC.GRPCListenAddress = ""
		cfg.RPC.PprofListenAddress = ""
		cfg.RPC.Unsafe = false
		cfg.RPC.CORSAllowedOrigins = []string{}
		cfg.P2P.ListenAddress = "tcp://127.0.0.1:" + w16w20s03Port(index, 3)
		cfg.P2P.ExternalAddress = ""
		cfg.P2P.Seeds = ""
		cfg.P2P.PersistentPeers = ""
		cfg.P2P.PexReactor = false
		cfg.P2P.AddrBookStrict = false
		cfg.P2P.AllowDuplicateIP = true
		cfg.Consensus.CreateEmptyBlocks = true
		cfg.Consensus.CreateEmptyBlocksInterval = 12 * time.Second
		cfg.Consensus.TimeoutCommit = 12 * time.Second
		cfg.Instrumentation.Prometheus = false
		if err := cfg.ValidateBasic(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(home, "config", "config.toml")
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("S03_CONFIG_EXISTS")
		}
		cmtcfg.WriteConfigFile(path, cfg)
		if err := os.Chmod(path, 0600); err != nil {
			t.Fatal(err)
		}
		key, err := p2p.LoadOrGenNodeKey(filepath.Join(home, "config", "node_key.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(home, "config", "node_key.json"), 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		rows[index] = public{string(key.ID()), path, hex.EncodeToString(digest[:])}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(root, "native-configs.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err = f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}
func w16w20s03Port(index, offset int) string {
	// Match the independently selected manifest's loopback component endpoints.
	return fmt.Sprintf("%d", 39400+index*5+offset)
}
