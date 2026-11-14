package main

// The B04 test producer resumes one complete retained prefix. Reconciliation
// reads original custody and every original decision; it never signs or writes.
import (
	"bytes"
	stded "crypto/ed25519"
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

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

const b04ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b04/financial-01/native"
const b04ResumePurpose = "same-b04-financial-01-complete-prefix"
const b04SurvivingPurpose = "same-b04-financial-01-surviving-prefix"

type b04ResumeRequest struct {
	Op         string `json:"op"`
	Purpose    string `json:"purpose"`
	Height     int64  `json:"height"`
	GenesisSHA string `json:"genesis_sha256"`
	TipHash    string `json:"tip_block_hash_hex"`
}

func b04ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b04ResumeRoot, "public") {
		return nil, errors.New("B04_EXACT_ROOT")
	}
	return b04ReconcilePrefix(f, raw)
}

// Kept separate so focused tests can exercise authentic histories in temporary
// directories without touching the sole financial case. Only the exact-root
// wrapper above is dispatched by the worker.
func b04ResumeSurvivingPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b04ResumeRoot, "public") {
		return nil, errors.New("B04_EXACT_ROOT")
	}
	return b04ReconcilePrefixMode(f, raw, true)
}

func b04ReconcilePrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	return b04ReconcilePrefixMode(f, raw, false)
}
func b04ReconcilePrefixMode(f *s03Fixture, raw []byte, surviving bool) (interface{}, error) {
	operation, purpose, minimumHeight := "resume_b04_exact_prefix", b04ResumePurpose, int64(1)
	if surviving {
		operation, purpose, minimumHeight = "resume_b04_surviving_prefix", b04SurvivingPurpose, 38
	}
	var request b04ResumeRequest
	if f.genesis != nil || f.keys != nil || f.height != 0 || llwrDecode(raw, &request) != nil || request.Op != operation || request.Purpose != purpose || request.Height < minimumHeight || request.Height > 64 {
		return nil, errors.New("B04_RESUME_SHAPE")
	}
	component := filepath.Dir(f.root)
	decisions, blocks := filepath.Join(component, "driver-decisions"), filepath.Join(f.root, "blocks")
	custody := filepath.Join(component, "producer-custody")
	if surviving {
		decisions, custody = filepath.Join(component, "surviving-driver-decisions"), filepath.Join(component, "surviving-producer-custody")
	}
	for _, directory := range []string{component, f.root, decisions, blocks, custody} {
		if b05F1Private(directory, true) != nil {
			return nil, errors.New("B04_PRIVATE_DIRECTORY")
		}
	}
	genesisPath := filepath.Join(f.root, "engine-genesis.json")
	genesisRaw, err := b04ReadPublic(genesisPath)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return nil, errors.New("B04_GENESIS_HASH")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return nil, errors.New("B04_GENESIS")
	}
	descriptor, err := readNativeDescriptorSelection(genesis)
	if err != nil || descriptor.Schema != b04LocalSchema || descriptor.Staking.Profile != b03AuthorityContinuityProfile || s07FixtureKeyedCapability(genesis) != b03AuthorityContinuityCapability {
		return nil, errors.New("B04_MATCHED_PROFILE")
	}
	// Every entry is one complete request/response pair, except this one durable
	// resume intent. Missing responses, extra duties and unrecognized ops refuse.
	names, err := os.ReadDir(decisions)
	if err != nil || len(names) < 5 || len(names)%2 != 1 || len(names) > 1025 {
		return nil, errors.New("B04_DECISION_COUNT")
	}
	sequence := len(names) / 2
	expected := map[string]bool{fmt.Sprintf("%04d-request.json", sequence): true}
	for i := 0; i < sequence; i++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", i, kind)] = true
		}
	}
	for _, name := range names {
		if !expected[name.Name()] || b05F1Private(filepath.Join(decisions, name.Name()), false) != nil {
			return nil, errors.New("B04_DECISION_FILE")
		}
	}
	intent, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence)))
	var selected b04ResumeRequest
	if err != nil || llwrDecode(intent, &selected) != nil || selected != request {
		return nil, errors.New("B04_RESUME_INTENT")
	}
	resumed := s03Fixture{root: f.root, genesis: genesis, genesisSHA: request.GenesisSHA, roster: roster, keys: make(map[string]ed25519.PrivKey, 4)}
	accepted := false
	defer func() {
		if !accepted {
			resumed.clearKeys()
		}
	}()
	initRaw, err := b05F1Read(filepath.Join(decisions, "0000-request.json"))
	if err != nil {
		return nil, err
	}
	defer clear(initRaw)
	if surviving {
		if err := b04SurvivingInit(&resumed, component, decisions, initRaw, sequence); err != nil {
			return nil, err
		}
	} else if err := b04OriginalInit(&resumed, component, initRaw); err != nil {
		return nil, err
	}
	initResponse, err := b05F1Read(filepath.Join(decisions, "0000-response.json"))
	var initialized struct {
		Op      string          `json:"op"`
		Genesis string          `json:"genesis_sha256"`
		Params  json.RawMessage `json:"native_evidence_params"`
	}
	if err != nil || llwrDecode(initResponse, &initialized) != nil || initialized.Op != "init" || initialized.Genesis != request.GenesisSHA {
		return nil, errors.New("B04_INIT_RESPONSE")
	}
	for seq := 1; seq < sequence; seq++ {
		original, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", seq)))
		if err != nil {
			return nil, err
		}
		response, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", seq)))
		if err != nil {
			return nil, err
		}
		var operation struct {
			Op string `json:"op"`
		}
		if json.Unmarshal(original, &operation) != nil {
			return nil, errors.New("B04_PRIOR_REQUEST")
		}
		switch operation.Op {
		case "block":
			if err := b04OriginalBlockSelected(&resumed, original, response, !surviving); err != nil {
				return nil, err
			}
		case "resume_b04_exact_prefix", "resume_b04_surviving_prefix":
			var prior b04ResumeRequest
			var result struct {
				Op         string `json:"op"`
				Height     int64  `json:"height"`
				Genesis    string `json:"genesis_sha256"`
				Tip        string `json:"block_hash_hex"`
				Signatures *int   `json:"new_signatures"`
			}
			if llwrDecode(original, &prior) != nil || (prior.Op != "resume_b04_exact_prefix" || prior.Purpose != b04ResumePurpose) && (!surviving || prior.Op != "resume_b04_surviving_prefix" || prior.Purpose != b04SurvivingPurpose || prior.Height < 38) || prior.Height != resumed.height || prior.GenesisSHA != request.GenesisSHA || prior.TipHash != hex.EncodeToString(resumed.previousID.Hash) || llwrDecode(response, &result) != nil || result.Op != prior.Op || result.Height != prior.Height || result.Genesis != prior.GenesisSHA || result.Tip != prior.TipHash || result.Signatures == nil || *result.Signatures != 0 {
				return nil, errors.New("B04_PRIOR_RESUME")
			}
		default:
			return nil, errors.New("B04_UNRECONCILED_DUTY")
		}
	}
	if resumed.height != request.Height || hex.EncodeToString(resumed.previousID.Hash) != request.TipHash {
		return nil, errors.New("B04_SIGNED_TIP")
	}
	if err := b04HistoryInventory(f.root, request.Height); err != nil {
		return nil, err
	}
	history := newEvidenceHistory(true)
	if err := runFromSelectedHistory(genesisPath, request.GenesisSHA, blocks, request.Height, nil, io.Discard, false, b03AuthorityContinuityCapability, history); err != nil {
		return nil, fmt.Errorf("B04_SIGNED_PREFIX: %w", err)
	}
	if surviving {
		// A successor re-signs the selected tip's LastCommit. Both the tip
		// authority and its promised next set must therefore use only survivors.
		if history.lastCurrent == nil || history.lastNext == nil {
			return nil, errors.New("B04_SURVIVING_TIP")
		}
		for _, set := range []*types.ValidatorSet{history.lastCurrent, history.lastNext} {
			for _, v := range set.Validators {
				if resumed.keys[string(v.Address)] == nil {
					return nil, errors.New("B04_DEPARTED_SIGNER_REQUIRED")
				}
			}
		}
	}
	*f = resumed
	accepted = true
	return map[string]interface{}{"op": request.Op, "height": request.Height, "genesis_sha256": request.GenesisSHA, "block_hash_hex": request.TipHash, "new_signatures": 0}, nil
}

func b04ReadPublic(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 && info.Mode().Perm() != 0600 || llwrCanonical(path, false) != nil {
		return nil, errors.New("B04_PUBLIC_FILE")
	}
	return readBounded(path)
}

// The projection is frozen while all old histories remain available at H38.
// It retains complete signing decisions with a public-only init. This reader
// deliberately has no path to original driver decisions or original custody.
func b04SurvivingInit(f *s03Fixture, component, decisions string, raw []byte, sequence int) error {
	var selected struct {
		Schema    string   `json:"schema"`
		Purpose   string   `json:"purpose"`
		Height    int64    `json:"height"`
		Genesis   string   `json:"genesis_sha256"`
		Tip       string   `json:"tip_block_hash_hex"`
		Original  []string `json:"original_public_keys_hex"`
		Surviving []int    `json:"surviving_native_indices"`
		Decisions []struct {
			Name  string `json:"name"`
			SHA   string `json:"sha256"`
			Bytes int    `json:"bytes"`
		} `json:"decisions"`
	}
	selectionPath := filepath.Join(component, "surviving-prefix-selection.json")
	info, err := os.Lstat(selectionPath)
	if err != nil || info.Mode().Perm() != 0400 {
		return errors.New("B04_SURVIVING_SELECTION_MODE")
	}
	selectionRaw, err := b04ReadPublic(selectionPath)
	if err != nil || llwrDecode(selectionRaw, &selected) != nil || selected.Schema != "cec-dpos-b04-surviving-prefix-v1" || selected.Purpose != b04SurvivingPurpose || selected.Height != 38 || selected.Genesis != f.genesisSHA || len(selected.Original) != 4 || len(selected.Surviving) != 3 || selected.Surviving[0] < 0 || selected.Surviving[2] > 3 || selected.Surviving[0] >= selected.Surviving[1] || selected.Surviving[1] >= selected.Surviving[2] || len(selected.Decisions) < 78 || len(selected.Decisions)%2 != 0 || len(selected.Decisions) > sequence*2 {
		return errors.New("B04_SURVIVING_SELECTION")
	}
	cut, _, err := s07ReadBlock(f, 38)
	if err != nil || cut.Block == nil || hex.EncodeToString(cut.Block.Hash()) != selected.Tip {
		return errors.New("B04_SURVIVING_CUT")
	}
	lastHeight := int64(0)
	for i, row := range selected.Decisions {
		kind := "request"
		if i%2 == 1 {
			kind = "response"
		}
		if row.Name != fmt.Sprintf("%04d-%s.json", i/2, kind) {
			return errors.New("B04_SURVIVING_PROJECTION_ORDER")
		}
		projected, err := b05F1Read(filepath.Join(decisions, row.Name))
		if err != nil || len(projected) != row.Bytes || digest(projected) != row.SHA {
			return errors.New("B04_SURVIVING_PROJECTION_BYTES")
		}
		if kind == "request" {
			var duty struct {
				Op     string `json:"op"`
				Height int64  `json:"height"`
			}
			if json.Unmarshal(projected, &duty) != nil {
				return errors.New("B04_SURVIVING_PROJECTION")
			}
			if duty.Op == "block" {
				lastHeight = duty.Height
			}
		}
	}
	if lastHeight != 38 {
		return errors.New("B04_SURVIVING_PROJECTION_CUT")
	}
	var init struct {
		Op         string `json:"op"`
		ChainID    string `json:"chain_id"`
		App        string `json:"app_state_hex"`
		Hash       string `json:"app_hash_hex"`
		Seconds    *int64 `json:"initial_seconds"`
		Nanos      int32  `json:"initial_nanos,omitempty"`
		Validators []struct {
			Public string `json:"public_key_hex"`
			Power  int64  `json:"power"`
		} `json:"validators"`
	}
	if llwrDecode(raw, &init) != nil || init.Op != "init_public" || init.ChainID != f.genesis.ChainID || init.Seconds == nil || *init.Seconds < 0 || *init.Seconds > 253402300799 || init.Nanos < 0 || init.Nanos >= 1000000000 || len(init.Validators) != 4 {
		return errors.New("B04_SURVIVING_PUBLIC_INIT")
	}
	app, err := llwrHex(init.App, s03InputLimit/2)
	hash, hashErr := llwrHash(init.Hash)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if err != nil || hashErr != nil || !bytes.Equal(app, f.genesis.AppState) || !bytes.Equal(hash, f.genesis.AppHash) || !f.genesis.GenesisTime.Equal(time.Unix(*init.Seconds, int64(init.Nanos))) || !reflect.DeepEqual(params, f.genesis.ConsensusParams) || f.genesis.InitialHeight != 1 {
		return errors.New("B04_SURVIVING_GENESIS")
	}
	seen := map[string]bool{}
	for i, v := range init.Validators {
		public, err := llwrHex(v.Public, 32)
		if err != nil || len(public) != 32 || selected.Original[i] != v.Public || seen[v.Public] {
			return errors.New("B04_SURVIVING_PUBLIC_KEY")
		}
		seen[v.Public] = true
		bound := false
		for _, member := range f.genesis.Validators {
			if bytes.Equal(member.PubKey.Bytes(), public) && member.Power == v.Power {
				bound = true
			}
		}
		if !bound {
			return errors.New("B04_SURVIVING_PUBLIC_KEY")
		}
	}
	custody := filepath.Join(component, "surviving-producer-custody")
	files, err := os.ReadDir(custody)
	if err != nil || len(files) != 3 {
		return errors.New("B04_SURVIVING_CUSTODY")
	}
	// Pool/node order is independent of original key generation order. The
	// H38 public authority selects the generation indices, never a fixed pair.
	wanted := map[string]bool{}
	for _, i := range selected.Surviving {
		wanted[selected.Original[i]] = true
	}
	for offset, hash := range [][]byte{cut.Block.ValidatorsHash, cut.Block.NextValidatorsHash} {
		set, _, err := loadRotationValidatorsSelected(filepath.Join(f.root, "blocks"), int64(38+offset), hash, nil, b03AuthorityContinuityCapability)
		if err != nil || len(set.Validators) != 3 {
			return errors.New("B04_SURVIVING_CUT_ROSTER")
		}
		for _, v := range set.Validators {
			if !wanted[hex.EncodeToString(v.PubKey.Bytes())] {
				return errors.New("B04_SURVIVING_CUT_MAPPING")
			}
		}
	}
	for _, i := range selected.Surviving {
		seed, err := b05F1Read(filepath.Join(custody, fmt.Sprintf("native-%d", i)))
		if err != nil || len(seed) != 32 {
			clear(seed)
			return errors.New("B04_SURVIVING_SEED")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		if hex.EncodeToString(key.PubKey().Bytes()) != selected.Original[i] {
			clear(key)
			return errors.New("B04_SURVIVING_SEED_BINDING")
		}
		f.keys[string(key.PubKey().Address())] = key
	}
	return nil
}

func b04OriginalInit(f *s03Fixture, component string, raw []byte) error {
	var init s03InitRequest
	if llwrDecode(raw, &init) != nil || init.Op != "init" || len(init.Validators) != 4 || init.InitialSeconds == nil || *init.InitialSeconds < 0 || *init.InitialSeconds > 253402300799 || init.InitialNanos < 0 || init.InitialNanos >= 1000000000 || init.ChainID != f.genesis.ChainID {
		return errors.New("B04_ORIGINAL_INIT")
	}
	defer func() {
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	app, err := hex.DecodeString(init.AppStateHex)
	initial, hashErr := llwrHash(init.AppHashHex)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if err != nil || hashErr != nil || !bytes.Equal(app, f.genesis.AppState) || !bytes.Equal(initial, f.genesis.AppHash) || !f.genesis.GenesisTime.Equal(time.Unix(*init.InitialSeconds, int64(init.InitialNanos)).UTC()) || !reflect.DeepEqual(params, f.genesis.ConsensusParams) || f.genesis.InitialHeight != 1 {
		return errors.New("B04_ORIGINAL_GENESIS")
	}
	if err := b04CustodyInventory(filepath.Join(component, "producer-custody")); err != nil {
		return err
	}
	for i, v := range init.Validators {
		seed, err := llwrHex(v.SeedHex, 32)
		if err != nil || len(seed) != 32 {
			clear(seed)
			return errors.New("B04_INIT_KEY")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		saved, err := b05F1Read(filepath.Join(component, "producer-custody", fmt.Sprintf("native-%d", i)))
		matches := err == nil && bytes.Equal(seed, saved)
		clear(seed)
		clear(saved)
		bound := false
		for _, member := range f.genesis.Validators {
			if bytes.Equal(member.PubKey.Bytes(), key.PubKey().Bytes()) && member.Power == v.Power {
				bound = true
			}
		}
		address := string(key.PubKey().Address())
		if !matches || !bound || f.keys[address] != nil {
			clear(key)
			return errors.New("B04_RETAINED_CUSTODY")
		}
		f.keys[address] = key
	}
	return nil
}

// This directory also retains the other original genesis duties. They are not
// new producer keys or authority: require the actual fresh_fixture namespace,
// keep every retained record private, and never discard it to obtain a rejoin.
// The matched application genesis loader owns their proof/partition validation;
// the native seed/init/signature joins below own this producer's signing keys.
func b04CustodyInventory(directory string) error {
	expected := map[string]bool{"purpose": true, "network": true, "finalizer": true,
		"descriptor": true, "nam-genesis": true, "genesis-partition-plan": true}
	for i := 0; i < 4; i++ {
		for _, prefix := range []string{"native", "operator", "metrics"} {
			expected[fmt.Sprintf("%s-%d", prefix, i)] = true
		}
		for _, prefix := range []string{"operator-admin", "consensus-pop"} {
			for _, phase := range []string{"request", "response"} {
				expected[fmt.Sprintf("genesis-%s-%d-%s.json", prefix, i, phase)] = true
			}
		}
		// Transport-key generation has a retained private encoding, but no
		// signature response. Do not invent a completed signing duty for it.
		expected[fmt.Sprintf("genesis-transport-key-%d-request.json", i)] = true
	}
	for _, purpose := range []string{"owner-proof-2", "genesis-finalizer"} {
		for _, phase := range []string{"request", "response"} {
			expected[fmt.Sprintf("genesis-%s-%s.json", purpose, phase)] = true
		}
	}
	names, err := os.ReadDir(directory)
	if err != nil || len(names) != len(expected) {
		return errors.New("B04_CUSTODY_COUNT")
	}
	for _, name := range names {
		if !expected[name.Name()] {
			return errors.New("B04_CUSTODY_DUTY")
		}
		raw, err := b05F1Read(filepath.Join(directory, name.Name()))
		present := len(raw) > 0
		clear(raw)
		if err != nil || !present {
			return errors.New("B04_CUSTODY_RECORD")
		}
	}
	return nil
}

func b04OriginalBlock(f *s03Fixture, raw, responseRaw []byte) error {
	return b04OriginalBlockSelected(f, raw, responseRaw, true)
}
func b04OriginalBlockSelected(f *s03Fixture, raw, responseRaw []byte, requireKeys bool) error {
	var request s07BlockRequest
	if llwrDecode(raw, &request) != nil || request.Op != "block" || request.Height != f.height+1 || request.Height > 64 || request.Seconds == nil || request.Nanos < 0 || request.Nanos >= 1000000000 || request.Evidence != "none" || request.RetainedEvidence != "" || request.Reference != 0 || request.Conflicting != 0 || request.DuplicateConsensus != "" || request.Current != nil || request.Next != nil || len(request.Entries) > 16 {
		return errors.New("B04_ORIGINAL_BLOCK")
	}
	for _, kind := range []string{"block", "commit"} {
		if _, err := b04ReadPublic(filepath.Join(f.root, "blocks", fmt.Sprintf("%s-%d.json", kind, request.Height))); err != nil {
			return err
		}
	}
	block, signed, err := s07ReadBlock(f, request.Height)
	if err != nil || block.Block == nil || signed.Header == nil || signed.Commit == nil || len(block.Block.Evidence.Evidence) != 0 {
		return errors.New("B04_BLOCK_READ")
	}
	b := block.Block
	header, err := llwrHash(request.Header)
	if err != nil || !bytes.Equal(header, b.AppHash) || *request.Seconds != b.Time.Unix() || request.Nanos != b.Time.Nanosecond() || len(request.Entries) != len(b.Txs) {
		return errors.New("B04_BLOCK_INTENT")
	}
	for i, entry := range request.Entries {
		tx, err := llwrHex(entry, 512*1024)
		if err != nil || len(tx) == 0 || !bytes.Equal(tx, b.Txs[i]) {
			return errors.New("B04_ORIGINAL_TX")
		}
	}
	current, err := setForKeyedSelected(request.CurrentKeyed, b03AuthorityContinuityCapability)
	if err != nil || !bytes.Equal(current.Hash(), f.roster.Hash()) || !bytes.Equal(current.Hash(), b.ValidatorsHash) {
		return errors.New("B04_CURRENT_ROSTER")
	}
	next, err := setForKeyedSelected(request.NextKeyed, b03AuthorityContinuityCapability)
	if err != nil || !bytes.Equal(next.Hash(), b.NextValidatorsHash) {
		return errors.New("B04_NEXT_ROSTER")
	}
	prior, err := setForKeyedSelected(request.PreviousKeyed, b03AuthorityContinuityCapability)
	want := f.genesis.ValidatorHash()
	if f.height > 0 {
		previous, _, err := s07ReadBlock(f, f.height)
		if err != nil {
			return err
		}
		want = previous.Block.ValidatorsHash
	}
	if err != nil || !bytes.Equal(prior.Hash(), want) {
		return errors.New("B04_PREVIOUS_ROSTER")
	}
	for _, set := range []*types.ValidatorSet{current, next} {
		for _, v := range set.Validators {
			if (requireKeys || request.Height >= 39) && f.keys[string(v.Address)] == nil {
				return errors.New("B04_SIGNER_HISTORY_MISSING")
			}
		}
	}
	// Check every producer signature, including the timestamp-specific prior
	// certificate embedded in the successor. Public replay separately owns all
	// native header, part-set, median-time and key-history continuity checks.
	if err := b04EverySignature(f.genesis.ChainID, current, signed.Commit, b.Time.Add(time.Second)); err != nil {
		return err
	}
	if f.height > 0 {
		if err := b04EverySignature(f.genesis.ChainID, prior, b.LastCommit, b.Time); err != nil {
			return err
		}
	}
	var response struct {
		Op             string          `json:"op"`
		Height         int64           `json:"height"`
		Hash           string          `json:"block_hash_hex"`
		Seconds        int64           `json:"time_seconds"`
		Nanos          int             `json:"time_nanos"`
		EvidenceHash   string          `json:"evidence_hash_hex"`
		NativeEvidence json.RawMessage `json:"native_evidence"`
		NativeAge      json.RawMessage `json:"native_age_context"`
	}
	if llwrDecode(responseRaw, &response) != nil || response.EvidenceHash != digest(b.EvidenceHash) || response.Op != "block" || response.Height != request.Height || response.Hash != hex.EncodeToString(b.Hash()) || response.Seconds != b.Time.Unix() || response.Nanos != b.Time.Nanosecond() {
		return errors.New("B04_BLOCK_RESPONSE")
	}
	f.height, f.previousID, f.previousCommit, f.roster, f.previousResults = request.Height, block.BlockID, signed.Commit, next, cecResultsHash(b.Txs)
	return nil
}

func b04EverySignature(chain string, set *types.ValidatorSet, commit *types.Commit, timestamp time.Time) error {
	if commit == nil || commit.Round != 0 || len(commit.Signatures) != len(set.Validators) {
		return errors.New("B04_SIGNING_HISTORY")
	}
	for i, v := range set.Validators {
		sig := commit.Signatures[i]
		if sig.BlockIDFlag != types.BlockIDFlagCommit || !bytes.Equal(sig.ValidatorAddress, v.Address) || !sig.Timestamp.Equal(timestamp) || !v.PubKey.VerifySignature(commit.VoteSignBytes(chain, int32(i)), sig.Signature) {
			return errors.New("B04_SIGNING_HISTORY")
		}
	}
	return nil
}

func b04HistoryInventory(root string, height int64) error {
	public, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, name := range public {
		if name.Name() != "engine-genesis.json" && name.Name() != "native-roster.json" && name.Name() != "blocks" {
			return errors.New("B04_UNRECONCILED_PUBLIC_DUTY")
		}
	}
	expected := map[string]bool{fmt.Sprintf("validators-%d.json", height+1): true, "manifest.json": true}
	for h := int64(1); h <= height; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expected[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
		expected[fmt.Sprintf("manifest-%d.json", h)] = true
	}
	names, err := os.ReadDir(filepath.Join(root, "blocks"))
	if err != nil {
		return err
	}
	for _, name := range names {
		if !expected[name.Name()] {
			return errors.New("B04_EXTRA_SIGNING_HISTORY")
		}
		if _, err := b04ReadPublic(filepath.Join(root, "blocks", name.Name())); err != nil {
			return err
		}
	}
	// Roster files are written at every original height, even without a change.
	for h := int64(1); h <= height+1; h++ {
		if _, err := b04ReadPublic(filepath.Join(root, "blocks", fmt.Sprintf("validators-%d.json", h))); err != nil {
			return err
		}
	}
	return nil
}

func TestB04ResumeRefusesForeignRoot(t *testing.T) {
	f := s03Fixture{root: t.TempDir()}
	if _, err := b04ResumeExactPrefix(&f, []byte(`{"op":"resume_b04_exact_prefix"}`)); err == nil || f.genesis != nil || f.keys != nil {
		t.Fatal("foreign root admitted or refusal mutated driver")
	}
}

// Genuine signatures belong only to fresh test keys. The resume operation is
// exercised twice and both times must leave every retained byte unchanged.
func TestB04ResumeCompletePrefixAndRefusals(t *testing.T) {
	component := t.TempDir()
	public, decisions, custody := filepath.Join(component, "public"), filepath.Join(component, "driver-decisions"), filepath.Join(component, "producer-custody")
	for _, directory := range []string{public, decisions, custody} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, value interface{}) []byte {
		t.Helper()
		raw, err := json.Marshal(value)
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("test write", err)
		}
		return raw
	}
	seconds := int64(100)
	init := s03InitRequest{Op: "init", ChainID: "cec-b04-resume-focused", InitialSeconds: &seconds, AppHashHex: hex.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	roster := make([]map[string]string, 4)
	for i := 0; i < 4; i++ {
		seed := bytes.Repeat([]byte{byte(i + 1)}, 32)
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		init.Validators = append(init.Validators, struct {
			SeedHex string `json:"seed_hex"`
			Power   int64  `json:"power"`
		}{hex.EncodeToString(seed), 10})
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(key.PubKey().Bytes())}
		if err := os.WriteFile(filepath.Join(custody, fmt.Sprintf("native-%d", i)), seed, 0600); err != nil {
			t.Fatal(err)
		}
		clear(seed)
		clear(key)
	}
	// Match dpos_b04_native::fresh_fixture's complete mixed custody namespace,
	// not merely the four producer seeds. These additional bytes are inventory
	// inputs here; their financial/genesis cryptography belongs to Rust tests.
	otherCustody := []string{"purpose", "network", "finalizer", "descriptor", "nam-genesis", "genesis-partition-plan",
		"genesis-owner-proof-2-request.json", "genesis-owner-proof-2-response.json",
		"genesis-genesis-finalizer-request.json", "genesis-genesis-finalizer-response.json"}
	for i := 0; i < 4; i++ {
		otherCustody = append(otherCustody, fmt.Sprintf("operator-%d", i), fmt.Sprintf("metrics-%d", i), fmt.Sprintf("genesis-transport-key-%d-request.json", i))
		for _, purpose := range []string{"operator-admin", "consensus-pop"} {
			otherCustody = append(otherCustody, fmt.Sprintf("genesis-%s-%d-request.json", purpose, i), fmt.Sprintf("genesis-%s-%d-response.json", purpose, i))
		}
	}
	if len(otherCustody)+4 != 42 {
		t.Fatal("actual B04 custody namespace changed")
	}
	for _, name := range otherCustody {
		if err := os.WriteFile(filepath.Join(custody, name), []byte("retained other genesis duty\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b04LocalSchema, "roster": roster, "staking": map[string]string{"local_profile_hex": b03AuthorityContinuityProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	init.AppStateHex = hex.EncodeToString(app)
	fresh := s03Fixture{root: public}
	t.Cleanup(fresh.clearKeys)
	initRaw := write(filepath.Join(decisions, "0000-request.json"), init)
	initialized, err := s08FixtureInit(&fresh, initRaw)
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(decisions, "0000-response.json"), initialized)
	for h := int64(1); h <= 2; h++ {
		at := seconds + (h-1)*12
		rows := evidenceSetWire(fresh.roster)
		raw := write(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", h)), s07BlockRequest{Op: "block", Height: h, Header: init.AppHashHex, Evidence: "none", Seconds: &at, PreviousKeyed: rows, CurrentKeyed: rows, NextKeyed: rows})
		response, err := s07Block(&fresh, raw)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", h)), response)
	}
	request := b04ResumeRequest{Op: "resume_b04_exact_prefix", Purpose: b04ResumePurpose, Height: 2, GenesisSHA: fresh.genesisSHA, TipHash: hex.EncodeToString(fresh.previousID.Hash)}
	raw := write(filepath.Join(decisions, "0003-request.json"), request)
	snapshot := func() map[string]string {
		out := map[string]string{}
		if err := filepath.WalkDir(component, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() {
				contents, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				out[path] = digest(contents)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := snapshot()
	resumed := s03Fixture{root: public}
	response, err := b04ReconcilePrefix(&resumed, raw)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.clearKeys()
	if resumed.height != fresh.height || !resumed.previousID.Equals(fresh.previousID) || !bytes.Equal(resumed.previousResults, fresh.previousResults) || !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("resume changed retained bytes or context")
	}
	write(filepath.Join(decisions, "0003-response.json"), response)
	raw = write(filepath.Join(decisions, "0004-request.json"), request)
	before = snapshot()
	again := s03Fixture{root: public}
	secondResume, err := b04ReconcilePrefix(&again, raw)
	if err != nil {
		t.Fatal("second complete zero-sign rejoin", err)
	}
	defer again.clearKeys()
	if !reflect.DeepEqual(before, snapshot()) {
		t.Fatal("second rejoin changed retained bytes")
	}
	for _, test := range []struct {
		name, path string
		change     func([]byte) []byte
	}{
		{"missing_response", filepath.Join(decisions, "0002-response.json"), func([]byte) []byte { return nil }},
		{"missing_custody", filepath.Join(custody, "native-1"), func([]byte) []byte { return nil }},
		{"missing_original_genesis_duty", filepath.Join(custody, "genesis-consensus-pop-0-response.json"), func([]byte) []byte { return nil }},
		{"empty_original_genesis_duty", filepath.Join(custody, "genesis-genesis-finalizer-response.json"), func([]byte) []byte { return []byte{} }},
		{"altered_original", filepath.Join(decisions, "0002-request.json"), func(raw []byte) []byte {
			var r s07BlockRequest
			if json.Unmarshal(raw, &r) != nil {
				t.Fatal("request")
			}
			r.Nanos++
			out, _ := json.Marshal(r)
			return out
		}},
		{"corrupt_signature", filepath.Join(public, "blocks", "commit-2.json"), func(raw []byte) []byte {
			var value map[string]interface{}
			if json.Unmarshal(raw, &value) != nil {
				t.Fatal("commit")
			}
			signed := value["signed_header"].(map[string]interface{})
			commit := signed["commit"].(map[string]interface{})
			sig := commit["signatures"].([]interface{})[0].(map[string]interface{})
			sig["signature"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
			out, _ := json.Marshal(value)
			return out
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			saved, err := os.ReadFile(test.path)
			if err != nil {
				t.Fatal(err)
			}
			changed := test.change(saved)
			if changed == nil {
				err = os.Remove(test.path)
			} else {
				err = os.WriteFile(test.path, changed, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(test.path, saved, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			refused := s03Fixture{root: public}
			before := snapshot()
			if _, err := b04ReconcilePrefix(&refused, raw); err == nil || refused.genesis != nil || refused.keys != nil || refused.height != 0 || !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("incomplete/altered history admitted or refusal mutated state")
			}
		})
	}
	t.Run("unknown_extra_custody_duty", func(t *testing.T) {
		path := filepath.Join(custody, "native-4")
		if err := os.WriteFile(path, bytes.Repeat([]byte{9}, 32), 0600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(path)
		refused := s03Fixture{root: public}
		before := snapshot()
		if _, err := b04ReconcilePrefix(&refused, raw); err == nil || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("unknown custody duty admitted or mutated")
		}
	})
	t.Run("survivors_independent_of_departed_custody", func(t *testing.T) {
		write(filepath.Join(decisions, "0004-response.json"), secondResume)
		// The surviving pool/node slots deliberately map to original generation
		// keys 0/2/3, rather than the unrelated pool/node positions 1/2/3.
		// Exactly generation key 1 departs; the native authority keeps three.
		survivorIndices := []int{0, 2, 3}
		sequence := 5
		for h := int64(3); h <= 38; h++ {
			current := evidenceSetWire(fresh.roster)
			previousSet, err := s07RosterAt(&fresh, h-1)
			if err != nil {
				t.Fatal(err)
			}
			next := current
			if h == 37 {
				next = nil
				for _, row := range current {
					if row.ConsensusKey == roster[survivorIndices[0]]["comet_public_key_hex"] || row.ConsensusKey == roster[survivorIndices[1]]["comet_public_key_hex"] || row.ConsensusKey == roster[survivorIndices[2]]["comet_public_key_hex"] {
						next = append(next, row)
					}
				}
			}
			at := seconds + (h-1)*12
			blockRequest := s07BlockRequest{Op: "block", Height: h, Header: init.AppHashHex, Evidence: "none", Seconds: &at, PreviousKeyed: evidenceSetWire(previousSet), CurrentKeyed: current, NextKeyed: next}
			blockRaw := write(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence)), blockRequest)
			response, err := s07Block(&fresh, blockRaw)
			if err != nil {
				t.Fatal(err)
			}
			write(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", sequence)), response)
			sequence++
		}
		survivorDecisions := filepath.Join(component, "surviving-driver-decisions")
		survivorCustody := filepath.Join(component, "surviving-producer-custody")
		for _, directory := range []string{survivorDecisions, survivorCustody} {
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
		}
		originalPublic := make([]string, 4)
		publicValidators := make([]map[string]interface{}, 4)
		for i, row := range roster {
			originalPublic[i] = row["comet_public_key_hex"]
			publicValidators[i] = map[string]interface{}{"public_key_hex": originalPublic[i], "power": int64(10)}
			if i == survivorIndices[0] || i == survivorIndices[1] || i == survivorIndices[2] {
				seed, err := os.ReadFile(filepath.Join(custody, fmt.Sprintf("native-%d", i)))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(survivorCustody, fmt.Sprintf("native-%d", i)), seed, 0600); err != nil {
					t.Fatal(err)
				}
				clear(seed)
			}
		}
		projectedInit := map[string]interface{}{"op": "init_public", "chain_id": init.ChainID, "app_state_hex": init.AppStateHex, "app_hash_hex": init.AppHashHex, "initial_seconds": seconds, "validators": publicValidators}
		projection := make([]map[string]interface{}, 0, sequence*2)
		for seq := 0; seq < sequence; seq++ {
			for _, kind := range []string{"request", "response"} {
				name := fmt.Sprintf("%04d-%s.json", seq, kind)
				projected, err := os.ReadFile(filepath.Join(decisions, name))
				if err != nil {
					t.Fatal(err)
				}
				if seq == 0 && kind == "request" {
					clear(projected)
					projected, _ = json.Marshal(projectedInit)
				}
				if err := os.WriteFile(filepath.Join(survivorDecisions, name), projected, 0600); err != nil {
					t.Fatal(err)
				}
				projection = append(projection, map[string]interface{}{"name": name, "sha256": digest(projected), "bytes": len(projected)})
			}
		}
		selectionPath := filepath.Join(component, "surviving-prefix-selection.json")
		write(selectionPath, map[string]interface{}{"schema": "cec-dpos-b04-surviving-prefix-v1", "purpose": b04SurvivingPurpose, "height": 38, "genesis_sha256": fresh.genesisSHA, "tip_block_hash_hex": hex.EncodeToString(fresh.previousID.Hash), "original_public_keys_hex": originalPublic, "surviving_native_indices": survivorIndices, "decisions": projection})
		if err := os.Chmod(selectionPath, 0400); err != nil {
			t.Fatal(err)
		}
		// Preserve original evidence at another path. Neither original namespace
		// is available to the resumed producer, including the secret init.
		if err := os.Rename(decisions, filepath.Join(component, "retained-original-driver")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(custody, filepath.Join(component, "retained-original-custody")); err != nil {
			t.Fatal(err)
		}
		fresh.clearKeys()
		resume := b04ResumeRequest{Op: "resume_b04_surviving_prefix", Purpose: b04SurvivingPurpose, Height: 38, GenesisSHA: fresh.genesisSHA, TipHash: hex.EncodeToString(fresh.previousID.Hash)}
		resumeRaw := write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-request.json", sequence)), resume)
		before := snapshot()
		survivor := s03Fixture{root: public}
		response, err := b04ReconcilePrefixMode(&survivor, resumeRaw, true)
		if err != nil {
			t.Fatal(err)
		}
		defer survivor.clearKeys()
		if len(survivor.keys) != 3 || !reflect.DeepEqual(before, snapshot()) {
			t.Fatal("survivor resume loaded departed keys or changed evidence")
		}
		t.Run("pool_slots_are_not_generation_indices", func(t *testing.T) {
			original, err := os.ReadFile(selectionPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.Chmod(selectionPath, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(selectionPath, original, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(selectionPath, 0400); err != nil {
					t.Fatal(err)
				}
			}()
			var crossed map[string]interface{}
			if err := json.Unmarshal(original, &crossed); err != nil {
				t.Fatal(err)
			}
			crossed["surviving_native_indices"] = []int{1, 2, 3}
			if err := os.Chmod(selectionPath, 0600); err != nil {
				t.Fatal(err)
			}
			write(selectionPath, crossed)
			if err := os.Chmod(selectionPath, 0400); err != nil {
				t.Fatal(err)
			}
			refused := s03Fixture{root: public}
			before := snapshot()
			if _, err := b04ReconcilePrefixMode(&refused, resumeRaw, true); err == nil || err.Error() != "B04_SURVIVING_CUT_MAPPING" || refused.keys != nil || !reflect.DeepEqual(before, snapshot()) {
				t.Fatal("generation-position guess bypassed authenticated H38 roster", err)
			}
		})
		write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-response.json", sequence)), response)
		sequence++
		at := seconds + 38*12
		rows := evidenceSetWire(survivor.roster)
		blockRaw := write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-request.json", sequence)), s07BlockRequest{Op: "block", Height: 39, Header: init.AppHashHex, Evidence: "none", Seconds: &at, PreviousKeyed: rows, CurrentKeyed: rows, NextKeyed: rows})
		blockResponse, err := s07Block(&survivor, blockRaw)
		if err != nil {
			t.Fatal("survivor-only genuine successor", err)
		}
		write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-response.json", sequence)), blockResponse)
		sequence++
		resume.Height, resume.TipHash = 39, hex.EncodeToString(survivor.previousID.Hash)
		resumeRaw = write(filepath.Join(survivorDecisions, fmt.Sprintf("%04d-request.json", sequence)), resume)
		rejoined := s03Fixture{root: public}
		if _, err := b04ReconcilePrefixMode(&rejoined, resumeRaw, true); err != nil {
			t.Fatal("retained survivor duty rejoin", err)
		}
		rejoined.clearKeys()
		seedPath := filepath.Join(survivorCustody, "native-0")
		if err := os.Rename(seedPath, filepath.Join(component, "retained-survivor-seed")); err != nil {
			t.Fatal(err)
		}
		missing := s03Fixture{root: public}
		if _, err := b04ReconcilePrefixMode(&missing, resumeRaw, true); err == nil || missing.keys != nil {
			t.Fatal("missing surviving private history admitted")
		}
	})

}
