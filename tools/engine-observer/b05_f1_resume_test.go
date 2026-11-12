package main

// Exact retained F1 H2 or diagnosed timing H6 boundaries only. This restores the exact offline driver
// context, never initializes or re-signs a used height and never accepts new keys.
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
	"strings"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	engineevidence "github.com/cometbft/cometbft/evidence"
	"github.com/cometbft/cometbft/types"
)

func b05F1Private(path string, directory bool) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() != directory || !directory && !info.Mode().IsRegular() {
		return errors.New("B05_F1_PRIVATE_PATH")
	}
	expected := os.FileMode(0600)
	if directory {
		expected = 0700
	}
	if info.Mode().Perm() != expected || llwrCanonical(path, false) != nil {
		return errors.New("B05_F1_PRIVATE_MODE")
	}
	return nil
}
func b05F1Read(path string) ([]byte, error) {
	if err := b05F1Private(path, false); err != nil {
		return nil, err
	}
	return readBounded(path)
}

func b05F1ResumeH2(f *s03Fixture, raw []byte) (interface{}, error) {
	var request struct {
		Op         string `json:"op"`
		Purpose    string `json:"purpose"`
		GenesisSHA string `json:"genesis_sha256"`
		TipHash    string `json:"tip_block_hash_hex"`
	}
	if f.genesis != nil || llwrDecode(raw, &request) != nil || (request.Op != "resume_b05_f1_h2" && request.Op != "resume_b05_f1_timing_h6") || (request.Purpose != "timing" && request.Purpose != "timely-owner") {
		return nil, errors.New("B05_F1_RESUME_SHAPE")
	}
	tipHeight, resumeSequence := int64(2), 3
	if request.Op == "resume_b05_f1_timing_h6" {
		if request.Purpose != "timing" {
			return nil, errors.New("B05_F1_H6_PURPOSE")
		}
		tipHeight, resumeSequence = 6, 9
	}
	component := filepath.Dir(f.root)
	if b05F1Private(component, true) != nil || b05F1Private(f.root, true) != nil {
		return nil, errors.New("B05_F1_RESUME_ROOT")
	}
	var selectionPath string
	if request.Purpose == "timing" {
		if filepath.Base(f.root) != "signed-public" || !strings.HasPrefix(filepath.Base(component), "joined-") || filepath.Base(filepath.Dir(component)) != "offline-timing" {
			return nil, errors.New("B05_F1_TIMING_ROOT")
		}
		local := filepath.Dir(filepath.Dir(filepath.Dir(component)))
		selectionPath = filepath.Join(local, "dpos-b05-f1", "timing-selection.json")
	} else {
		if filepath.Base(component) != "offline-timely-owner" || filepath.Base(filepath.Dir(component)) != "dpos-b05-f1" || filepath.Base(f.root) != "public" {
			return nil, errors.New("B05_F1_OWNER_ROOT")
		}
		selectionPath = filepath.Join(filepath.Dir(component), "timely-owner-selection.json")
	}
	selectionRaw, err := b05F1Read(selectionPath)
	if err != nil {
		return nil, err
	}
	var selection struct {
		Root    string `json:"root"`
		Purpose string `json:"purpose"`
		Schema  string `json:"schema"`
	}
	if json.Unmarshal(selectionRaw, &selection) != nil || selection.Root != component || request.Purpose == "timing" && (selection.Purpose != "timing" || selection.Schema != "cec-b05-f1-component-selection-v1") || request.Purpose == "timely-owner" && (selection.Schema != "cec-dpos-b05-f1-offline-selection-v1" || selection.Purpose != "same-block timely evidence before otherwise-valid original-owner RealizeExit") {
		return nil, errors.New("B05_F1_SELECTION")
	}
	// The sole new resume request is durable before dispatch. No incomplete,
	// undispatched or additional original worker duty can be ignored.
	decisions := filepath.Join(component, "driver-decisions")
	if b05F1Private(decisions, true) != nil {
		return nil, errors.New("B05_F1_DECISIONS")
	}
	names, err := os.ReadDir(decisions)
	if err != nil || len(names) != resumeSequence*2+1 {
		return nil, errors.New("B05_F1_DECISION_COUNT")
	}
	expected := map[string]bool{fmt.Sprintf("%04d-request.json", resumeSequence): true}
	for seq := 0; seq < resumeSequence; seq++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", seq, kind)] = true
		}
	}
	for _, name := range names {
		if !expected[name.Name()] || b05F1Private(filepath.Join(decisions, name.Name()), false) != nil {
			return nil, errors.New("B05_F1_DECISION_FILE")
		}
	}
	selectedResume, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", resumeSequence)))
	if err != nil {
		return nil, err
	}
	var selectedRequest struct {
		Op         string `json:"op"`
		Purpose    string `json:"purpose"`
		GenesisSHA string `json:"genesis_sha256"`
		TipHash    string `json:"tip_block_hash_hex"`
	}
	if llwrDecode(selectedResume, &selectedRequest) != nil || selectedRequest != request {
		return nil, errors.New("B05_F1_RESUME_INTENT")
	}
	genesisPath, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	genesisRaw, err := b05F1Read(genesisPath)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return nil, errors.New("B05_F1_GENESIS_HASH")
	}
	genesis, _, err := loadGenesis(genesisRaw)
	if err != nil || s07FixtureKeyedCapability(genesis) != b03AuthorityContinuityCapability {
		return nil, errors.New("B05_F1_PROFILE")
	}
	if b05F1Private(blocks, true) != nil {
		return nil, errors.New("B05_F1_BLOCKS")
	}
	files, err := os.ReadDir(blocks)
	if err != nil || len(files) != int(tipHeight)*3+1 {
		return nil, errors.New("B05_F1_HISTORY_COUNT")
	}
	expected = map[string]bool{fmt.Sprintf("validators-%d.json", tipHeight+1): true}
	for h := int64(1); h <= tipHeight; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expected[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
	}
	for _, name := range files {
		if !expected[name.Name()] || b05F1Private(filepath.Join(blocks, name.Name()), false) != nil {
			return nil, errors.New("B05_F1_HISTORY_FILE")
		}
	}
	publicFiles, err := os.ReadDir(f.root)
	if err != nil {
		return nil, err
	}
	for _, file := range publicFiles {
		if file.Name() != "engine-genesis.json" && file.Name() != "native-roster.json" && file.Name() != "blocks" && !(tipHeight == 6 && strings.HasPrefix(file.Name(), "retained-evidence-") && strings.HasSuffix(file.Name(), ".json")) {
			return nil, errors.New("B05_F1_UNRECONCILED_PUBLIC_DUTY")
		}
	}
	initRaw, err := b05F1Read(filepath.Join(decisions, "0000-request.json"))
	if err != nil {
		return nil, err
	}
	defer clear(initRaw)
	var init s03InitRequest
	if llwrDecode(initRaw, &init) != nil || init.Op != "init" || len(init.Validators) != 4 || init.ChainID != genesis.ChainID {
		return nil, errors.New("B05_F1_ORIGINAL_INIT")
	}
	defer func() {
		for i := range init.Validators {
			init.Validators[i].SeedHex = ""
		}
	}()
	app, err := hex.DecodeString(init.AppStateHex)
	if err != nil || !bytes.Equal(app, genesis.AppState) {
		return nil, errors.New("B05_F1_APP_BINDING")
	}
	appHash, err := llwrHash(init.AppHashHex)
	if err != nil || !bytes.Equal(appHash, genesis.AppHash) {
		return nil, errors.New("B05_F1_INITIAL_HASH")
	}
	initResponse, err := b05F1Read(filepath.Join(decisions, "0000-response.json"))
	if err != nil {
		return nil, err
	}
	var initialized struct {
		Op      string `json:"op"`
		Genesis string `json:"genesis_sha256"`
	}
	if json.Unmarshal(initResponse, &initialized) != nil || initialized.Op != "init" || initialized.Genesis != request.GenesisSHA {
		return nil, errors.New("B05_F1_INIT_DECISION")
	}
	resumed := s03Fixture{root: f.root, genesis: genesis, genesisSHA: request.GenesisSHA, height: tipHeight, keys: make(map[string]ed25519.PrivKey, 4)}
	accepted := false
	defer func() {
		if !accepted {
			resumed.clearKeys()
		}
	}()
	for i, validator := range init.Validators {
		seed, err := llwrHex(validator.SeedHex, 32)
		if err != nil || len(seed) != 32 {
			return nil, errors.New("B05_F1_INIT_KEY")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		bound := false
		for _, member := range genesis.Validators {
			if bytes.Equal(key.PubKey().Bytes(), member.PubKey.Bytes()) && validator.Power == member.Power {
				bound = true
			}
		}
		savedPath := filepath.Join(component, "custody", fmt.Sprintf("native-%d.seed", i))
		if request.Purpose == "timing" {
			savedPath = filepath.Join(component, fmt.Sprintf("native-consensus-%s.key", hex.EncodeToString(key.PubKey().Bytes())))
		}
		saved, saveErr := b05F1Read(savedPath)
		if saveErr != nil || !bytes.Equal(saved, seed) {
			clear(saved)
			clear(seed)
			clear(key)
			return nil, errors.New("B05_F1_RETAINED_KEY_BINDING")
		}
		clear(saved)
		clear(seed)
		address := string(key.PubKey().Address())
		if !bound || resumed.keys[address] != nil {
			clear(key)
			return nil, errors.New("B05_F1_GENESIS_KEY_BINDING")
		}
		resumed.keys[address] = key
	}
	history := newEvidenceHistory(true)
	if err := runFromSelectedHistory(genesisPath, request.GenesisSHA, blocks, tipHeight, nil, io.Discard, false, b03AuthorityContinuityCapability, history); err != nil {
		return nil, errors.New("B05_F1_SIGNED_PREFIX")
	}
	for h := int64(1); h <= tipHeight; h++ {
		block, _, err := s07ReadBlock(&resumed, h)
		if err != nil {
			return nil, errors.New("B05_F1_BLOCK_READ")
		}
		sequence := h
		if tipHeight == 6 {
			sequence = map[int64]int64{1: 1, 2: 2, 3: 4, 4: 5, 5: 7, 6: 8}[h]
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", sequence)))
		if err != nil {
			return nil, err
		}
		var original s07BlockRequest
		if llwrDecode(requestRaw, &original) != nil || original.Op != "block" || original.Height != h || original.Seconds == nil || original.Evidence != "none" || original.RetainedEvidence != "" || original.Reference != 0 || original.Conflicting != 0 || original.DuplicateConsensus != "" || len(block.Block.Evidence.Evidence) != 0 {
			return nil, errors.New("B05_F1_ORIGINAL_BLOCK")
		}
		header, err := llwrHash(original.Header)
		if err != nil || !bytes.Equal(header, block.Block.AppHash) || *original.Seconds != block.Block.Time.Unix() || original.Nanos != block.Block.Time.Nanosecond() || len(original.Entries) != len(block.Block.Txs) {
			return nil, errors.New("B05_F1_BLOCK_INTENT")
		}
		for i, entry := range original.Entries {
			tx, err := hex.DecodeString(entry)
			if err != nil || !bytes.Equal(tx, block.Block.Txs[i]) {
				return nil, errors.New("B05_F1_ORIGINAL_TX")
			}
		}
		for _, pair := range []struct {
			rows []evidenceValidator
			hash []byte
		}{{original.CurrentKeyed, block.Block.ValidatorsHash}, {original.NextKeyed, block.Block.NextValidatorsHash}} {
			set, err := setForKeyed(pair.rows)
			if err != nil || !bytes.Equal(set.Hash(), pair.hash) {
				return nil, errors.New("B05_F1_ORIGINAL_POWER")
			}
		}
		prior, err := setForKeyed(original.PreviousKeyed)
		if err != nil {
			return nil, errors.New("B05_F1_PREVIOUS_POWER")
		}
		want := genesis.ValidatorHash()
		if h > 1 {
			previous, _, err := s07ReadBlock(&resumed, h-1)
			if err != nil {
				return nil, err
			}
			want = previous.Block.ValidatorsHash
		}
		if !bytes.Equal(prior.Hash(), want) {
			return nil, errors.New("B05_F1_PREVIOUS_POWER")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", sequence)))
		if err != nil {
			return nil, err
		}
		var response struct {
			Op      string `json:"op"`
			Height  int64  `json:"height"`
			Hash    string `json:"block_hash_hex"`
			Seconds int64  `json:"time_seconds"`
			Nanos   int    `json:"time_nanos"`
		}
		if json.Unmarshal(responseRaw, &response) != nil || response.Op != "block" || response.Height != h || response.Hash != hex.EncodeToString(block.Block.Hash()) || response.Seconds != block.Block.Time.Unix() || response.Nanos != block.Block.Time.Nanosecond() {
			return nil, errors.New("B05_F1_BLOCK_DECISION")
		}
	}
	if tipHeight == 6 {
		// Reconcile the original no-sign H2 restore and the ONE genuine early
		// evidence materialization; neither is executed again.
		oldResume, err := b05F1Read(filepath.Join(decisions, "0003-request.json"))
		if err != nil {
			return nil, err
		}
		var oldRequest struct {
			Op         string `json:"op"`
			Purpose    string `json:"purpose"`
			GenesisSHA string `json:"genesis_sha256"`
			TipHash    string `json:"tip_block_hash_hex"`
		}
		block2, _, err := s07ReadBlock(&resumed, 2)
		if err != nil {
			return nil, err
		}
		if llwrDecode(oldResume, &oldRequest) != nil || oldRequest.Op != "resume_b05_f1_h2" || oldRequest.Purpose != "timing" || oldRequest.GenesisSHA != request.GenesisSHA || oldRequest.TipHash != hex.EncodeToString(block2.Block.Hash()) {
			return nil, errors.New("B05_F1_OLD_RESUME_INTENT")
		}
		oldResponse, err := b05F1Read(filepath.Join(decisions, "0003-response.json"))
		if err != nil {
			return nil, err
		}
		var oldDecision struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			GenesisSHA string `json:"genesis_sha256"`
			TipHash    string `json:"block_hash_hex"`
			Signatures int    `json:"new_signatures"`
		}
		if llwrDecode(oldResponse, &oldDecision) != nil || oldDecision.Op != "resume_b05_f1_h2" || oldDecision.Height != 2 || oldDecision.GenesisSHA != request.GenesisSHA || oldDecision.TipHash != oldRequest.TipHash || oldDecision.Signatures != 0 {
			return nil, errors.New("B05_F1_OLD_RESUME_DECISION")
		}
		evidenceRequest, err := b05F1Read(filepath.Join(decisions, "0006-request.json"))
		if err != nil {
			return nil, err
		}
		var materialization struct {
			Op        string `json:"op"`
			Evidence  string `json:"evidence_case"`
			Reference int64  `json:"reference_height"`
			Consensus string `json:"duplicate_consensus_hex"`
		}
		if llwrDecode(evidenceRequest, &materialization) != nil || materialization.Op != "materialize_evidence" || materialization.Evidence != "duplicate_vote" || materialization.Reference != 3 {
			return nil, errors.New("B05_F1_EVIDENCE_INTENT")
		}
		evidenceResponse, err := b05F1Read(filepath.Join(decisions, "0006-response.json"))
		if err != nil {
			return nil, err
		}
		var retained s07RetainedEvidence
		if llwrDecode(evidenceResponse, &retained) != nil || retained.MaterializedHeight != 4 || retained.ReferenceHeight != 3 || retained.SignatureCount != 2 {
			return nil, errors.New("B05_F1_EVIDENCE_DECISION")
		}
		evidenceName := "retained-evidence-" + retained.NativeHash + ".json"
		count := 0
		for _, file := range publicFiles {
			if strings.HasPrefix(file.Name(), "retained-evidence-") {
				count++
				if file.Name() != evidenceName {
					return nil, errors.New("B05_F1_EXTRA_EVIDENCE_DUTY")
				}
			}
		}
		if count != 1 {
			return nil, errors.New("B05_F1_EVIDENCE_COUNT")
		}
		savedRaw, err := b05F1Read(filepath.Join(f.root, evidenceName))
		if err != nil {
			return nil, err
		}
		var saved s07RetainedEvidence
		if llwrDecode(savedRaw, &saved) != nil || saved != retained {
			return nil, errors.New("B05_F1_EVIDENCE_BYTES_CHANGED")
		}
		proofs, err := s07LoadRetainedEvidence(&resumed, retained.NativeHash)
		if err != nil || len(proofs) != 1 {
			return nil, errors.New("B05_F1_RETAINED_EVIDENCE")
		}
		duplicate, ok := proofs[0].(*types.DuplicateVoteEvidence)
		if !ok {
			return nil, errors.New("B05_F1_EVIDENCE_KIND")
		}
		validators, err := s07RosterAt(&resumed, 3)
		if err != nil || engineevidence.VerifyDuplicateVote(duplicate, genesis.ChainID, validators) != nil {
			return nil, errors.New("B05_F1_EVIDENCE_SIGNATURES")
		}
		offender, err := llwrHash(materialization.Consensus)
		if err != nil || !bytes.Equal(ed25519.PubKey(offender).Address(), duplicate.VoteA.ValidatorAddress) {
			return nil, errors.New("B05_F1_EVIDENCE_OFFENDER")
		}
	}
	block, signed, err := s07ReadBlock(&resumed, tipHeight)
	if err != nil || hex.EncodeToString(block.Block.Hash()) != request.TipHash {
		return nil, errors.New("B05_F1_TIP")
	}
	resumed.previousID, resumed.previousCommit, resumed.roster = block.BlockID, signed.Commit, history.lastNext
	results := make([]*abci.ExecTxResult, len(block.Block.Txs))
	for i := range results {
		results[i] = &abci.ExecTxResult{}
	}
	resumed.previousResults = types.NewResults(results).Hash()
	*f = resumed
	accepted = true
	return map[string]interface{}{"op": request.Op, "height": tipHeight, "genesis_sha256": request.GenesisSHA, "block_hash_hex": request.TipHash, "new_signatures": 0}, nil
}

func TestB05F1ResumeRefusesUnboundContext(t *testing.T) {
	for _, operation := range []string{"resume_b05_f1_h2", "resume_b05_f1_timing_h6"} {
		f := s03Fixture{root: t.TempDir()}
		raw, _ := json.Marshal(map[string]string{"op": operation, "purpose": "timing", "genesis_sha256": "00", "tip_block_hash_hex": "00"})
		if _, err := b05F1ResumeH2(&f, raw); err == nil {
			t.Fatal("unbound context admitted")
		}
		if f.genesis != nil || f.keys != nil || f.height != 0 {
			t.Fatal("refusal mutated driver")
		}
	}
}
