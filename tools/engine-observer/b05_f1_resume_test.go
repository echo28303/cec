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
	"syscall"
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
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, err
	}
	a, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || before.Mode().Perm() != 0600 || a.Uid != uint32(os.Geteuid()) || a.Nlink != 1 || before.Size() <= 0 || before.Size() > maxFileBytes {
		return nil, errors.New("PRIVATE_BOUNDED_FILE")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	after, statErr := f.Stat()
	if err != nil || statErr != nil {
		clear(raw)
		return nil, errors.New("PRIVATE_EOF_READ")
	}
	b, ok := after.Sys().(*syscall.Stat_t)
	if !ok || int64(len(raw)) != before.Size() || int64(len(raw)) > maxFileBytes || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size || a.Mtim != b.Mtim || a.Ctim != b.Ctim || a.Nlink != b.Nlink || a.Mode != b.Mode || a.Uid != b.Uid {
		clear(raw)
		return nil, errors.New("PRIVATE_EOF_CHANGED")
	}
	named, err := os.Lstat(path)
	if err != nil || !named.Mode().IsRegular() || !os.SameFile(before, named) {
		clear(raw)
		return nil, errors.New("PRIVATE_EOF_REPLACED")
	}
	n, ok := named.Sys().(*syscall.Stat_t)
	if !ok || a.Dev != n.Dev || a.Ino != n.Ino || a.Size != n.Size || a.Mtim != n.Mtim || a.Ctim != n.Ctim || a.Nlink != n.Nlink || a.Mode != n.Mode || a.Uid != n.Uid {
		clear(raw)
		return nil, errors.New("PRIVATE_EOF_REPLACED")
	}
	return raw, nil
}

const b06F1ResumeRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b06-f1/financial-01/native"

func b06F1ReadSigned(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0400 || llwrCanonical(path, false) != nil {
		return nil, errors.New("B06_F1_SIGNED_PRIVATE_FILE")
	}
	return readBounded(path)
}
func b06F1Manifest(blocks string) error { return b06F1ManifestAt(blocks, 2) }
func b06F1ManifestAt(blocks string, height int64) error {
	name := "manifest.json"
	if height >= 3 && height <= 13 {
		name = fmt.Sprintf("manifest-%d.json", height)
	} else if height != 2 {
		return errors.New("B06_F1_MANIFEST_SELECTION")
	}
	raw, err := b06F1ReadSigned(filepath.Join(blocks, name))
	if err != nil {
		return err
	}
	var manifest struct {
		Schema      string `json:"schema"`
		Format      string `json:"checkpoint_format"`
		Height      int64  `json:"archived_height"`
		Checkpoints []struct {
			Height      int64  `json:"height"`
			BlockHash   string `json:"block_sha256"`
			BlockBytes  int    `json:"block_bytes"`
			CommitHash  string `json:"commit_sha256"`
			CommitBytes int    `json:"commit_bytes"`
			Replay      struct {
				Engine string `json:"engine_block_hash_hex"`
			} `json:"replay"`
		} `json:"checkpoints"`
	}
	if json.Unmarshal(raw, &manifest) != nil || manifest.Schema != "cec-retained-checkpoint-history-v3" || manifest.Format != "cometbft_result_v1" || manifest.Height != height || len(manifest.Checkpoints) != int(height) {
		return errors.New("B06_F1_MANIFEST")
	}
	for i, row := range manifest.Checkpoints {
		h := int64(i + 1)
		if row.Height != h {
			return errors.New("B06_F1_MANIFEST_HEIGHT")
		}
		for _, item := range []struct {
			name string
			hash string
			size int
		}{{"block", row.BlockHash, row.BlockBytes}, {"commit", row.CommitHash, row.CommitBytes}} {
			bytes, err := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("%s-%d.json", item.name, h)))
			if err != nil || digest(bytes) != item.hash || len(bytes) != item.size {
				return errors.New("B06_F1_MANIFEST_BYTES")
			}
		}
		var block struct {
			BlockID struct {
				Hash string `json:"hash"`
			} `json:"block_id"`
		}
		bytes, _ := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("block-%d.json", h)))
		if json.Unmarshal(bytes, &block) != nil || strings.ToLower(block.BlockID.Hash) != row.Replay.Engine {
			return errors.New("B06_F1_MANIFEST_TIP")
		}
	}
	return nil
}

func b06F1RosterCoverage(blocks string, raw []byte, height int64) error {
	var manifest struct {
		Rows []struct {
			Height int64  `json:"height"`
			SHA    string `json:"sha256"`
			Bytes  int    `json:"bytes"`
		} `json:"native_validators"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return errors.New("B06_F1_ROSTER_MANIFEST")
	}
	next := 0
	for h := int64(1); h <= height; h++ {
		blockRaw, err := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("block-%d.json", h)))
		if err != nil {
			return err
		}
		var block struct {
			Block struct {
				Header struct {
					Current string `json:"validators_hash"`
					Next    string `json:"next_validators_hash"`
				} `json:"header"`
			} `json:"block"`
		}
		if json.Unmarshal(blockRaw, &block) != nil {
			return errors.New("B06_F1_ROSTER_HEADER")
		}
		if strings.EqualFold(block.Block.Header.Current, block.Block.Header.Next) {
			continue
		}
		if next >= len(manifest.Rows) || manifest.Rows[next].Height != h+1 {
			return errors.New("B06_F1_ROSTER_COVERAGE")
		}
		row := manifest.Rows[next]
		roster, err := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("validators-%d.json", h+1)))
		if err != nil || digest(roster) != row.SHA || len(roster) != row.Bytes {
			return errors.New("B06_F1_ROSTER_BYTES")
		}
		expected, err := hex.DecodeString(block.Block.Header.Next)
		if err != nil || len(expected) != 32 {
			return errors.New("B06_F1_ROSTER_HASH")
		}
		if _, _, err := loadRotationValidatorsSelected(blocks, h+1, expected, nil, b03AuthorityContinuityCapability); err != nil {
			return err
		}
		next++
	}
	if next != len(manifest.Rows) {
		return errors.New("B06_F1_ROSTER_EXTRA")
	}
	return nil
}

// Reconcile a DATA-only manifest amendment without changing any signed byte.
func b06F1CollectorAmendment(blocks string, selectionRaw []byte) error {
	oldRaw, err := b06F1ReadSigned(filepath.Join(blocks, "manifest-6.json"))
	if err != nil {
		return err
	}
	amendedRaw, err := b06F1ReadSigned(filepath.Join(blocks, "manifest-6-continuation09.json"))
	if err != nil {
		return err
	}
	var selected struct {
		Original  string `json:"original_manifest_sha256"`
		Corrected string `json:"corrected_manifest_sha256"`
		Roster    string `json:"validators7_sha256"`
	}
	if json.Unmarshal(selectionRaw, &selected) != nil || selected.Original != digest(oldRaw) || selected.Corrected != digest(amendedRaw) {
		return errors.New("B06_F1_COLLECTOR_BINDING")
	}
	var old, amended map[string]json.RawMessage
	if json.Unmarshal(oldRaw, &old) != nil || json.Unmarshal(amendedRaw, &amended) != nil {
		return errors.New("B06_F1_COLLECTOR_SHAPE")
	}
	var rows []struct {
		Height int64  `json:"height"`
		SHA    string `json:"sha256"`
		Bytes  int    `json:"bytes"`
	}
	if json.Unmarshal(amended["native_validators"], &rows) != nil {
		return errors.New("B06_F1_COLLECTOR_ROSTERS")
	}
	delete(old, "native_validators")
	delete(amended, "native_validators")
	oldCanonical, _ := json.Marshal(old)
	amendedCanonical, _ := json.Marshal(amended)
	if !bytes.Equal(oldCanonical, amendedCanonical) {
		return errors.New("B06_F1_COLLECTOR_CHANGED_CHECKPOINT")
	}
	next := 0
	for h := int64(1); h <= 6; h++ {
		raw, err := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("block-%d.json", h)))
		if err != nil {
			return err
		}
		var block struct {
			Block struct {
				Header struct {
					Current string `json:"validators_hash"`
					Next    string `json:"next_validators_hash"`
				} `json:"header"`
			} `json:"block"`
		}
		if json.Unmarshal(raw, &block) != nil {
			return errors.New("B06_F1_COLLECTOR_HEADER")
		}
		if strings.EqualFold(block.Block.Header.Current, block.Block.Header.Next) {
			continue
		}
		if next >= len(rows) || rows[next].Height != h+1 {
			return errors.New("B06_F1_COLLECTOR_COVERAGE")
		}
		row := rows[next]
		roster, err := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("validators-%d.json", h+1)))
		if err != nil || digest(roster) != row.SHA || len(roster) != row.Bytes || h+1 == 7 && row.SHA != selected.Roster {
			return errors.New("B06_F1_COLLECTOR_BYTES")
		}
		expected, err := hex.DecodeString(block.Block.Header.Next)
		if err != nil || len(expected) != 32 {
			return errors.New("B06_F1_COLLECTOR_HASH")
		}
		if _, _, err := loadRotationValidatorsSelected(blocks, h+1, expected, nil, b03AuthorityContinuityCapability); err != nil {
			return err
		}
		next++
	}
	if next != len(rows) {
		return errors.New("B06_F1_COLLECTOR_EXTRA_ROSTER")
	}
	return nil
}

func b05F1ResumeH2(f *s03Fixture, raw []byte) (interface{}, error) {
	var request struct {
		Op         string `json:"op"`
		Purpose    string `json:"purpose"`
		GenesisSHA string `json:"genesis_sha256"`
		TipHash    string `json:"tip_block_hash_hex"`
	}
	if f.genesis != nil || llwrDecode(raw, &request) != nil {
		return nil, errors.New("B05_F1_RESUME_SHAPE")
	}
	b06H13 := request.Op == "resume_b06_f1_completed_restore_h13"
	b06H11 := request.Op == "resume_b06_f1_effectful_tail_h11" || b06H13
	b06Tail13 := b06H11 && request.Purpose == "same-accepted-original09-after-tail12-height-fix"
	b06H9 := request.Op == "resume_b06_f1_before_submit_continuation_h9"
	b06H8 := request.Op == "resume_b06_f1_before_submit_continuation_h8" || b06H9 || b06H11
	b06H6 := request.Op == "resume_b06_f1_after_history_collector_h6"
	b06Worker := request.Op == "resume_b06_f1_before_worker_completion_h5"
	b06Saved := request.Op == "resume_b06_f1_before_prepare_h3"
	b06Guarded := request.Op == "resume_b06_f1_guarded_bootstrap_h2"
	b06First := request.Op == "resume_b06_f1_first_protection_h2"
	b06Protection := request.Op == "resume_b06_f1_pre_protection_h2"
	b06Enrollment := request.Op == "resume_b06_f1_pre_enrollment_h2"
	b06 := request.Op == "resume_b06_f1_h2" || b06Enrollment || b06Protection || b06First || b06Guarded || b06Saved || b06Worker || b06H6 || b06H8
	if b06 && ((!b06Enrollment && !b06Protection && !b06First && !b06Guarded && !b06Saved && !b06Worker && !b06H6 && !b06H8 && request.Purpose != "same-original-pre-initialization") || (b06Enrollment && request.Purpose != "same-original-pre-enrollment") || (b06Protection && request.Purpose != "same-original-pre-protection") || (b06First && request.Purpose != "same-retained-first-protection") || (b06Guarded && request.Purpose != "same-retained-guarded-bootstrap") || (b06Saved && request.Purpose != "same-protected-original-before-prepare") || (b06Worker && request.Purpose != "same-prepared-original-before-worker-completion") || (b06H6 && request.Purpose != "same-original-after-history-collector") || (b06H8 && !b06H9 && !b06H11 && request.Purpose != "same-original09-submit-continuation") || (b06H9 && request.Purpose != "same-original09-after-unconsumed10") || (b06H11 && !b06H13 && !b06Tail13 && request.Purpose != "same-accepted-original09-inclusion-recovery-only") || (b06H13 && request.Purpose != "same-completed-original09-recovered-start-h14")) || !b06 && ((request.Op != "resume_b05_f1_h2" && request.Op != "resume_b05_f1_timing_h6") || (request.Purpose != "timing" && request.Purpose != "timely-owner")) {
		return nil, errors.New("B05_F1_RESUME_SHAPE")
	}
	tipHeight, resumeSequence := int64(2), 3
	if b06Enrollment {
		resumeSequence = 4
	}
	if b06Protection {
		resumeSequence = 5
	}
	if b06First {
		resumeSequence = 6
	}
	if b06Guarded {
		resumeSequence = 7
	}
	if b06Saved {
		tipHeight, resumeSequence = 3, 9
	}
	if b06Worker {
		tipHeight, resumeSequence = 5, 12
	}
	if b06H6 {
		tipHeight, resumeSequence = 6, 14
	}
	if b06H8 {
		tipHeight, resumeSequence = 8, 17
	}
	if b06H9 {
		tipHeight, resumeSequence = 9, 19
	}
	if b06H11 {
		tipHeight, resumeSequence = 11, 22
	}
	if b06H13 {
		tipHeight, resumeSequence = 13, 25
	}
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
	if b06 {
		if component != b06F1ResumeRoot || f.root != filepath.Join(component, "public") {
			return nil, errors.New("B06_F1_EXACT_ROOT")
		}
		selectionPath = filepath.Join(component, "pre-init-continuation.json")
		if b06Enrollment {
			selectionPath = filepath.Join(component, "pre-enrollment-continuation.json")
		}
		if b06Protection {
			selectionPath = filepath.Join(component, "pre-protection-continuation.json")
		}
		if b06First {
			selectionPath = filepath.Join(component, "first-protection-continuation.json")
		}
		if b06Guarded {
			selectionPath = filepath.Join(component, "guarded-bootstrap-continuation.json")
		}
		if b06Saved {
			selectionPath = filepath.Join(component, "before-prepare-continuation.json")
		}
		if b06Worker {
			selectionPath = filepath.Join(component, "before-worker-completion-continuation.json")
		}
		if b06H6 {
			selectionPath = filepath.Join(component, "after-history-collector-continuation09.json")
		}
		if b06H8 {
			selectionPath = filepath.Join(component, "before-submit-continuation10.json")
		}
		if b06H9 {
			selectionPath = filepath.Join(component, "before-submit-continuation11.json")
		}
		if b06H11 {
			selectionPath = filepath.Join(component, "before-effectful-tail12.json")
			if b06Tail13 {
				selectionPath = filepath.Join(component, "before-effectful-tail13.json")
			}
		}
		if b06H13 {
			selectionPath = filepath.Join(component, "completed-restore-h13-continuation23.json")
		}
	} else if request.Purpose == "timing" {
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
	if json.Unmarshal(selectionRaw, &selection) != nil || selection.Root != component || b06 && ((!b06Enrollment && !b06Protection && !b06First && !b06Guarded && !b06Saved && !b06Worker && !b06H6 && !b06H8 && (selection.Schema != "cec-dpos-b06-f1-pre-init-continuation-v1" || selection.Purpose != "same-original-pre-initialization")) || (b06Enrollment && (selection.Schema != "cec-dpos-b06-f1-pre-enrollment-continuation-v1" || selection.Purpose != "same-original-pre-enrollment")) || (b06Protection && (selection.Schema != "cec-dpos-b06-f1-pre-protection-continuation-v1" || selection.Purpose != "same-original-pre-protection")) || (b06First && (selection.Schema != "cec-dpos-b06-f1-first-protection-continuation-v1" || selection.Purpose != "same-retained-first-protection")) || (b06Guarded && (selection.Schema != "cec-dpos-b06-f1-guarded-bootstrap-continuation-v1" || selection.Purpose != "same-retained-guarded-bootstrap")) || (b06Saved && (selection.Schema != "cec-dpos-b06-f1-before-prepare-continuation-v1" || selection.Purpose != "same-protected-original-before-prepare")) || (b06Worker && (selection.Schema != "cec-dpos-b06-f1-before-worker-completion-continuation-v1" || selection.Purpose != "same-prepared-original-before-worker-completion")) || (b06H6 && (selection.Schema != "cec-dpos-b06-f1-after-history-collector-continuation-v1" || selection.Purpose != "same-original-after-history-collector")) || (b06H8 && ((!b06H13 && selection.Schema != "cec-dpos-b06-f1-before-submit-continuation-v1") || (b06H13 && selection.Schema != "cec-dpos-b06-f1-completed-restore-h13-v1") || (!b06H9 && !b06H11 && selection.Purpose != "same-original09-submit-continuation") || (b06H9 && selection.Purpose != "same-original09-after-unconsumed10") || (b06H11 && !b06H13 && !b06Tail13 && selection.Purpose != "same-accepted-original09-inclusion-recovery-only") || (b06H13 && selection.Purpose != "same-completed-original09-recovered-start-h14") || (b06Tail13 && selection.Purpose != "same-accepted-original09-after-tail12-height-fix")))) || !b06 && (request.Purpose == "timing" && (selection.Purpose != "timing" || selection.Schema != "cec-b05-f1-component-selection-v1") || request.Purpose == "timely-owner" && (selection.Schema != "cec-dpos-b05-f1-offline-selection-v1" || selection.Purpose != "same-block timely evidence before otherwise-valid original-owner RealizeExit")) {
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
	if b06Worker {
		rejoinPath := filepath.Join(component, "before-worker-rejoin-continuation.json")
		if _, err := os.Lstat(rejoinPath); err == nil {
			rejoinRaw, err := b05F1Read(rejoinPath)
			if err != nil {
				return nil, err
			}
			var rejoin struct {
				Schema    string `json:"schema"`
				Purpose   string `json:"purpose"`
				Root      string `json:"root"`
				Selection string `json:"original_selection_sha256"`
				Request   string `json:"original_request_sha256"`
			}
			pendingRaw, err := b05F1Read(filepath.Join(decisions, "0012-request.json"))
			if err != nil {
				return nil, err
			}
			if json.Unmarshal(rejoinRaw, &rejoin) != nil || rejoin.Schema != "cec-dpos-b06-f1-before-worker-rejoin-continuation-v1" || rejoin.Purpose != "same-original-zero-sign-h5-rejoin" || rejoin.Root != component || rejoin.Selection != digest(selectionRaw) || rejoin.Request != digest(pendingRaw) {
				return nil, errors.New("B06_F1_REJOIN_SELECTION")
			}
		} else if !os.IsNotExist(err) {
			return nil, err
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
	if b06 {
		descriptor, err := readNativeDescriptorSelection(genesis)
		if err != nil || descriptor.Schema != b06LocalSchema || descriptor.Staking.Profile != b03AuthorityContinuityProfile {
			return nil, errors.New("B06_F1_MATCHED_PROFILE")
		}
	}
	if b05F1Private(blocks, true) != nil {
		return nil, errors.New("B05_F1_BLOCKS")
	}
	files, err := os.ReadDir(blocks)
	expectedHistoryFiles := int(tipHeight)*3 + 1
	if b06 {
		expectedHistoryFiles++
	}
	if b06Saved {
		expectedHistoryFiles++
	}
	if b06Worker {
		expectedHistoryFiles += 3
	}
	if b06H6 {
		expectedHistoryFiles += 5
	}
	if b06H8 {
		expectedHistoryFiles += 7
	}
	if b06H8 {
		expectedHistoryFiles += int(tipHeight - 8)
	}
	if err != nil || len(files) != expectedHistoryFiles {
		return nil, errors.New("B05_F1_HISTORY_COUNT")
	}
	expected = map[string]bool{fmt.Sprintf("validators-%d.json", tipHeight+1): true}
	if b06 {
		expected["manifest.json"] = true
	}
	if b06Saved {
		expected["manifest-3.json"] = true
	}
	if b06Worker {
		for h := 3; h <= 5; h++ {
			expected[fmt.Sprintf("manifest-%d.json", h)] = true
		}
	}
	if b06H6 || b06H8 {
		for h := int64(3); h <= tipHeight; h++ {
			expected[fmt.Sprintf("manifest-%d.json", h)] = true
		}
		expected["manifest-6-continuation09.json"] = true
	}
	for h := int64(1); h <= tipHeight; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expected[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
	}
	for _, name := range files {
		path := filepath.Join(blocks, name.Name())
		var fileErr error
		if b06 && (!strings.HasPrefix(name.Name(), "validators-") || (b06H6 || b06H8) && name.Name() == "validators-7.json" || b06H11 && name.Name() == "validators-12.json") {
			_, fileErr = b06F1ReadSigned(path)
		} else {
			fileErr = b05F1Private(path, false)
		}
		if !expected[name.Name()] || fileErr != nil {
			return nil, errors.New("B05_F1_HISTORY_FILE")
		}
	}
	if b06 {
		if err := b06F1Manifest(blocks); err != nil {
			return nil, err
		}
	}
	if b06Saved {
		if err := b06F1ManifestAt(blocks, 3); err != nil {
			return nil, err
		}
	}
	if b06Worker {
		for h := int64(3); h <= 5; h++ {
			if err := b06F1ManifestAt(blocks, h); err != nil {
				return nil, err
			}
		}
	}
	if b06H6 || b06H8 {
		for h := int64(3); h <= tipHeight; h++ {
			if err := b06F1ManifestAt(blocks, h); err != nil {
				return nil, err
			}
		}
		collectorSelection := selectionRaw
		if b06H8 {
			collectorSelection, err = b05F1Read(filepath.Join(component, "after-history-collector-continuation09.json"))
			if err != nil {
				return nil, err
			}
			latest, err := b06F1ReadSigned(filepath.Join(blocks, fmt.Sprintf("manifest-%d.json", tipHeight)))
			if err != nil {
				return nil, err
			}
			if err := b06F1RosterCoverage(blocks, latest, tipHeight); err != nil {
				return nil, err
			}
		}
		if err := b06F1CollectorAmendment(blocks, collectorSelection); err != nil {
			return nil, err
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
		if b06 {
			savedPath = filepath.Join(component, "producer-custody", fmt.Sprintf("native-%d", i))
		}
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
		if (b06Saved || b06Worker || b06H6 || b06H8) && h == 3 {
			sequence = 8
		}
		if (b06Worker || b06H6 || b06H8) && h >= 4 {
			sequence = h + 6
		}
		if (b06H6 || b06H8) && h == 6 {
			sequence = 13
		}
		if b06H8 && h >= 7 {
			sequence = h + 8
		}
		if (b06H9 || b06H11) && h == 9 {
			sequence = 18
		}
		if b06H11 && h >= 10 {
			sequence = h + 10
		}
		if b06H13 && h >= 12 {
			sequence = h + 11
		}
		if tipHeight == 6 && !b06H6 {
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
	if b06Enrollment || b06Protection || b06First || b06Guarded || b06Saved || b06Worker || b06H6 || b06H8 {
		// The first continuation completed and signed nothing. Authenticate its
		// original exact intent and result before admitting this new join.
		end := 3
		if b06Protection {
			end = 4
		}
		if b06First {
			end = 5
		}
		if b06Guarded {
			end = 6
		}
		if b06Saved || b06Worker || b06H6 || b06H8 {
			end = 7
		}
		oldTip := request.TipHash
		if b06Saved || b06Worker || b06H6 || b06H8 {
			block2, _, err := s07ReadBlock(&resumed, 2)
			if err != nil {
				return nil, err
			}
			oldTip = hex.EncodeToString(block2.Block.Hash())
		}
		for seq := 3; seq <= end; seq++ {
			op, purpose := "resume_b06_f1_h2", "same-original-pre-initialization"
			if seq == 4 {
				op, purpose = "resume_b06_f1_pre_enrollment_h2", "same-original-pre-enrollment"
			}
			if seq == 5 {
				op, purpose = "resume_b06_f1_pre_protection_h2", "same-original-pre-protection"
			}
			if seq == 6 {
				op, purpose = "resume_b06_f1_first_protection_h2", "same-retained-first-protection"
			}
			if seq == 7 {
				op, purpose = "resume_b06_f1_guarded_bootstrap_h2", "same-retained-guarded-bootstrap"
			}

			oldRaw, err := b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-request.json", seq)))
			if err != nil {
				return nil, err
			}
			var old struct {
				Op      string `json:"op"`
				Purpose string `json:"purpose"`
				Genesis string `json:"genesis_sha256"`
				Tip     string `json:"tip_block_hash_hex"`
			}
			if llwrDecode(oldRaw, &old) != nil || old.Op != op || old.Purpose != purpose || old.Genesis != request.GenesisSHA || old.Tip != oldTip {
				return nil, errors.New("B06_F1_PRIOR_RESUME_INTENT")
			}
			oldRaw, err = b05F1Read(filepath.Join(decisions, fmt.Sprintf("%04d-response.json", seq)))
			if err != nil {
				return nil, err
			}
			var result struct {
				Op         string `json:"op"`
				Height     int64  `json:"height"`
				Genesis    string `json:"genesis_sha256"`
				Tip        string `json:"block_hash_hex"`
				Signatures *int   `json:"new_signatures"`
			}
			if llwrDecode(oldRaw, &result) != nil || result.Op != old.Op || result.Height != 2 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
				return nil, errors.New("B06_F1_PRIOR_RESUME_RESULT")
			}

		}
	}
	if b06Worker || b06H6 || b06H8 {
		// Authenticate the completed zero-sign H3 rejoin separately from H4/H5.
		block3, _, err := s07ReadBlock(&resumed, 3)
		if err != nil {
			return nil, err
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, "0009-request.json"))
		if err != nil {
			return nil, err
		}
		var old struct {
			Op      string `json:"op"`
			Purpose string `json:"purpose"`
			Genesis string `json:"genesis_sha256"`
			Tip     string `json:"tip_block_hash_hex"`
		}
		if llwrDecode(requestRaw, &old) != nil || old.Op != "resume_b06_f1_before_prepare_h3" || old.Purpose != "same-protected-original-before-prepare" || old.Genesis != request.GenesisSHA || old.Tip != hex.EncodeToString(block3.Block.Hash()) {
			return nil, errors.New("B06_F1_H3_RESUME_INTENT")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, "0009-response.json"))
		if err != nil {
			return nil, err
		}
		var result struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			Genesis    string `json:"genesis_sha256"`
			Tip        string `json:"block_hash_hex"`
			Signatures *int   `json:"new_signatures"`
		}
		if llwrDecode(responseRaw, &result) != nil || result.Op != old.Op || result.Height != 3 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
			return nil, errors.New("B06_F1_H3_RESUME_RESULT")
		}
	}
	if b06H6 || b06H8 {
		block5, _, err := s07ReadBlock(&resumed, 5)
		if err != nil {
			return nil, err
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, "0012-request.json"))
		if err != nil {
			return nil, err
		}
		var old struct {
			Op      string `json:"op"`
			Purpose string `json:"purpose"`
			Genesis string `json:"genesis_sha256"`
			Tip     string `json:"tip_block_hash_hex"`
		}
		if llwrDecode(requestRaw, &old) != nil || old.Op != "resume_b06_f1_before_worker_completion_h5" || old.Purpose != "same-prepared-original-before-worker-completion" || old.Genesis != request.GenesisSHA || old.Tip != hex.EncodeToString(block5.Block.Hash()) {
			return nil, errors.New("B06_F1_PRIOR_H5_INTENT")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, "0012-response.json"))
		if err != nil {
			return nil, err
		}
		var result struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			Genesis    string `json:"genesis_sha256"`
			Tip        string `json:"block_hash_hex"`
			Signatures *int   `json:"new_signatures"`
		}
		if llwrDecode(responseRaw, &result) != nil || result.Op != old.Op || result.Height != 5 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
			return nil, errors.New("B06_F1_PRIOR_H5_RESULT")
		}
	}
	if b06H8 {
		block6, _, err := s07ReadBlock(&resumed, 6)
		if err != nil {
			return nil, err
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, "0014-request.json"))
		if err != nil {
			return nil, err
		}
		var old struct {
			Op      string `json:"op"`
			Purpose string `json:"purpose"`
			Genesis string `json:"genesis_sha256"`
			Tip     string `json:"tip_block_hash_hex"`
		}
		if llwrDecode(requestRaw, &old) != nil || old.Op != "resume_b06_f1_after_history_collector_h6" || old.Purpose != "same-original-after-history-collector" || old.Genesis != request.GenesisSHA || old.Tip != hex.EncodeToString(block6.Block.Hash()) {
			return nil, errors.New("B06_F1_PRIOR_H6_INTENT")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, "0014-response.json"))
		if err != nil {
			return nil, err
		}
		var result struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			Genesis    string `json:"genesis_sha256"`
			Tip        string `json:"block_hash_hex"`
			Signatures *int   `json:"new_signatures"`
		}
		if llwrDecode(responseRaw, &result) != nil || result.Op != old.Op || result.Height != 6 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
			return nil, errors.New("B06_F1_PRIOR_H6_RESULT")
		}
	}
	if b06H9 || b06H11 {
		block8, _, err := s07ReadBlock(&resumed, 8)
		if err != nil {
			return nil, err
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, "0017-request.json"))
		if err != nil {
			return nil, err
		}
		var old struct {
			Op      string `json:"op"`
			Purpose string `json:"purpose"`
			Genesis string `json:"genesis_sha256"`
			Tip     string `json:"tip_block_hash_hex"`
		}
		if llwrDecode(requestRaw, &old) != nil || old.Op != "resume_b06_f1_before_submit_continuation_h8" || old.Purpose != "same-original09-submit-continuation" || old.Genesis != request.GenesisSHA || old.Tip != hex.EncodeToString(block8.Block.Hash()) {
			return nil, errors.New("B06_F1_PRIOR_H8_INTENT")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, "0017-response.json"))
		if err != nil {
			return nil, err
		}
		var result struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			Genesis    string `json:"genesis_sha256"`
			Tip        string `json:"block_hash_hex"`
			Signatures *int   `json:"new_signatures"`
		}
		if llwrDecode(responseRaw, &result) != nil || result.Op != old.Op || result.Height != 8 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
			return nil, errors.New("B06_F1_PRIOR_H8_RESULT")
		}
	}

	if b06H11 {
		block9, _, err := s07ReadBlock(&resumed, 9)
		if err != nil {
			return nil, err
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, "0019-request.json"))
		if err != nil {
			return nil, err
		}
		var old struct {
			Op      string `json:"op"`
			Purpose string `json:"purpose"`
			Genesis string `json:"genesis_sha256"`
			Tip     string `json:"tip_block_hash_hex"`
		}
		if llwrDecode(requestRaw, &old) != nil || old.Op != "resume_b06_f1_before_submit_continuation_h9" || old.Purpose != "same-original09-after-unconsumed10" || old.Genesis != request.GenesisSHA || old.Tip != hex.EncodeToString(block9.Block.Hash()) {
			return nil, errors.New("B06_F1_PRIOR_H9_INTENT")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, "0019-response.json"))
		if err != nil {
			return nil, err
		}
		var result struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			Genesis    string `json:"genesis_sha256"`
			Tip        string `json:"block_hash_hex"`
			Signatures *int   `json:"new_signatures"`
		}
		if llwrDecode(responseRaw, &result) != nil || result.Op != old.Op || result.Height != 9 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
			return nil, errors.New("B06_F1_PRIOR_H9_RESULT")
		}
	}

	if b06H13 {
		block11, _, err := s07ReadBlock(&resumed, 11)
		if err != nil {
			return nil, err
		}
		requestRaw, err := b05F1Read(filepath.Join(decisions, "0022-request.json"))
		if err != nil {
			return nil, err
		}
		var old struct {
			Op      string `json:"op"`
			Purpose string `json:"purpose"`
			Genesis string `json:"genesis_sha256"`
			Tip     string `json:"tip_block_hash_hex"`
		}
		if llwrDecode(requestRaw, &old) != nil || old.Op != "resume_b06_f1_effectful_tail_h11" || old.Purpose != "same-accepted-original09-after-tail12-height-fix" || old.Genesis != request.GenesisSHA || old.Tip != hex.EncodeToString(block11.Block.Hash()) {
			return nil, errors.New("B06_F1_PRIOR_H11_INTENT")
		}
		responseRaw, err := b05F1Read(filepath.Join(decisions, "0022-response.json"))
		if err != nil {
			return nil, err
		}
		var result struct {
			Op         string `json:"op"`
			Height     int64  `json:"height"`
			Genesis    string `json:"genesis_sha256"`
			Tip        string `json:"block_hash_hex"`
			Signatures *int   `json:"new_signatures"`
		}
		if llwrDecode(responseRaw, &result) != nil || result.Op != old.Op || result.Height != 11 || result.Genesis != old.Genesis || result.Tip != old.Tip || result.Signatures == nil || *result.Signatures != 0 {
			return nil, errors.New("B06_F1_PRIOR_H11_RESULT")
		}
	}

	if tipHeight == 6 && !b06H6 {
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
	for _, operation := range []string{"resume_b05_f1_h2", "resume_b05_f1_timing_h6", "resume_b06_f1_h2", "resume_b06_f1_pre_enrollment_h2", "resume_b06_f1_pre_protection_h2", "resume_b06_f1_first_protection_h2", "resume_b06_f1_guarded_bootstrap_h2", "resume_b06_f1_before_prepare_h3", "resume_b06_f1_before_worker_completion_h5", "resume_b06_f1_after_history_collector_h6", "resume_b06_f1_before_submit_continuation_h8", "resume_b06_f1_before_submit_continuation_h9", "resume_b06_f1_effectful_tail_h11", "resume_b06_f1_completed_restore_h13"} {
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
