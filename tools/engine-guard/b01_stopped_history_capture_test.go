package main

// Finite B01-only adapter over the maintained stopped reader. It inspects the
// four ORIGINAL homes, never constructs a node/signer or copies private custody.
// Historical S11's three-home, pre-E7 selector remains unchanged.
import (
	"bytes"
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

	coretypes "github.com/cometbft/cometbft/rpc/core/types"
)

const b01CaptureMaxHeight = int64(64)

// Diagnose the original failed classification without constructing a FilePV,
// provider, node or signing capability. The complete journal is decoded through
// the same verifier into a scratch guard whose private signer remains nil.
func TestB01StoppedExcludedStartupDiagnosis(t *testing.T) {
	path := os.Getenv("CEC_B01_EXCLUSION_DIAGNOSIS_JOB")
	if path == "" {
		t.Skip("B01 original stopped diagnosis not supplied")
	}
	raw, err := readFile(path, true, maxPrivateFile)
	var job s11CaptureJob
	if err != nil || strictJSON(raw, &job) != nil || job.Schema != "cec-b01-stopped-history-job-v1" || len(job.Slots) != 4 {
		t.Fatal("B01_DIAGNOSIS_JOB")
	}
	home, directory := filepath.Join(job.Run, "v3/engine"), filepath.Join(job.Run, "v3/guard")
	var total int64
	c, err := captureOpen(home, directory, b01CaptureMaxHeight, time.Now().Add(240*time.Second), time.Now().Add(270*time.Second), 8192, s11CaptureReadBudget, nil, &total, true)
	if err != nil {
		t.Fatal("B01_DIAGNOSIS_ORIGINAL_STORES")
	}
	defer func() {
		if err := s11CaptureClose(c); err != nil {
			t.Error("B01_DIAGNOSIS_SOURCES_CHANGED")
		}
	}()
	c.protected, err = s11CaptureProtected(home, directory)
	if err != nil {
		t.Fatal("B01_DIAGNOSIS_PROTECTED_FILES")
	}
	beforeRaw, err := readFile(filepath.Join(job.Run, "removed-cut-before.json"), true, maxPrivateFile)
	var before map[string]json.RawMessage
	if err != nil || strictJSON(beforeRaw, &before) != nil {
		t.Fatal("B01_DIAGNOSIS_ORIGINAL_CUT")
	}
	for field, name := range map[string]string{
		"floor_sha256":        filepath.Join(home, "config/cec-native-authority.json"),
		"journal_sha256":      filepath.Join(directory, "journal.bin"),
		"native_state_sha256": filepath.Join(home, "data/priv_validator_state.json"),
		"custody_sha256":      filepath.Join(home, "config/priv_validator_key.json"),
		"config_sha256":       filepath.Join(home, "config/config.toml"),
	} {
		var expected string
		actual, e := readFile(name, true, maxJournal)
		if json.Unmarshal(before[field], &expected) != nil || e != nil || sha(actual) != expected {
			clear(actual)
			t.Fatal("B01_DIAGNOSIS_PRE_RESTART_BYTES_CHANGED")
		}
		clear(actual)
	}
	f, err := openRegular(filepath.Join(directory, "journal.bin"), syscall.O_RDONLY, true, maxJournal)
	if err != nil {
		t.Fatal("B01_DIAGNOSIS_JOURNAL")
	}
	defer f.Close()
	g := &guard{disk: osDisk{}, directoryLock: c.owner}
	j := newJournal(f, osDisk{})
	if j.read(g.acceptRecord) != nil || g.pending != nil || g.terminalFence != nil || g.bound == nil || g.successor != nil ||
		g.id.Home != home || g.id.GuardDirectory != directory || g.id.PublicKey != job.Slots[3].PublicKeyHex || g.pv != nil {
		t.Fatal("B01_DIAGNOSIS_COMPLETE_PRIVATE_HISTORY")
	}
	stateRaw, err := readFile(filepath.Join(home, "data/priv_validator_state.json"), true, maxPrivateFile)
	if err != nil || !bytes.Equal(stateRaw, g.expectedState) {
		t.Fatal("B01_DIAGNOSIS_FILEPV_JOIN")
	}
	gen, actual, err := validatedGenesis(home, g.id, launchOptions{RunID: job.RunID, CECConfigHash: job.ConfigHash, GenesisSHA256: job.EngineGenesisSHA256})
	if err != nil {
		t.Fatal("B01_DIAGNOSIS_GENESIS")
	}
	actual.LeaseDevice, actual.LeaseInode, err = lockIdentity(c.owner)
	if err != nil || actual != *g.bound {
		t.Fatal("B01_DIAGNOSIS_ORIGINAL_LEASE_CONTEXT")
	}
	descriptor, err := readDposP3Descriptor(gen, actual.CECConfigHash)
	if err != nil || descriptor == nil || descriptor.Schema != lifecycleDescriptorSchema {
		t.Fatal("B01_DIAGNOSIS_PROFILE")
	}
	g.operational = &operationalAuthority{home: home, genesis: gen, descriptor: descriptor, state: c.state, blocks: c.blocks}
	view, err := g.readOperationalView()
	if err != nil {
		t.Fatal("B01_DIAGNOSIS_AUTHENTICATED_JOIN")
	}
	if err = g.refuseExcludedLifecycleStartup(view); !errors.Is(err, errLifecycleExcluded) || g.pv != nil {
		t.Fatal("B01_DIAGNOSIS_WRONG_REFUSAL")
	}
	encoded, err := json.Marshal(map[string]any{"status": "PASS_STOPPED_EXCLUSION_DIAGNOSIS", "scope": "Original immutable bytes, full private replay and the shared authenticated startup join; no provider/node/start/signing execution", "floor_height": view.floor.Height, "journal_sequence": j.sequence, "journal_bytes": j.size, "reason": errLifecycleExcluded.Error(), "original_pre_restart_bytes_unchanged": true})
	if err != nil {
		t.Fatal("B01_DIAGNOSIS_RESULT")
	}
	var written int64
	if _, err = nsrCaptureWrite(job.OutputDirectory, "exclusion-diagnosis.json", append(encoded, '\n'), &written); err != nil {
		t.Fatal("B01_DIAGNOSIS_WRITE")
	}
}

type b01CaptureResult struct {
	Schema                string            `json:"schema"`
	Status                string            `json:"status"`
	Scope                 string            `json:"scope"`
	RunID                 string            `json:"run_id"`
	ConfigHash            string            `json:"config_hash"`
	EngineGenesisSHA256   string            `json:"engine_genesis_sha256"`
	CaptureBinarySHA256   string            `json:"capture_binary_sha256"`
	SelectionSHA256       string            `json:"selection_sha256"`
	MaximumCapturedHeight int64             `json:"maximum_captured_height"`
	SourcesUnchanged      bool              `json:"sources_unchanged"`
	OutputBytes           int64             `json:"output_bytes"`
	Slots                 []b01CapturedSlot `json:"slots"`
}

// Retain the exact projection JSON, including explicit null lifecycle fields.
// The other public capture fields reuse the historical row without changing it.
type b01CapturedSlot struct {
	s11CapturedSlot
	Projection json.RawMessage `json:"projection"`
}

func b01Capture(job s11CaptureJob) (result *b01CaptureResult, err error) {
	if job.Schema != "cec-b01-stopped-history-job-v1" || !lowerHex(job.RunID, 16) || !lowerHex(job.ConfigHash, 32) || !lowerHex(job.EngineGenesisSHA256, 32) ||
		!lowerHex(job.CaptureBinarySHA256, 32) || !lowerHex(job.SelectionSHA256, 32) || job.ExpectedHeight != 0 || len(job.Slots) != 4 || privateDir(job.Run) != nil {
		return nil, errors.New("B01_CAPTURE_JOB_BINDING")
	}
	if privateDir(job.OutputDirectory) != nil || job.OutputDirectory == job.Run || strings.HasPrefix(job.Run, job.OutputDirectory+string(os.PathSeparator)) {
		return nil, errors.New("B01_CAPTURE_OUTPUT_DIRECTORY")
	}
	entries, e := os.ReadDir(job.OutputDirectory)
	if e != nil || len(entries) != 0 {
		return nil, errors.New("B01_CAPTURE_OUTPUT_NOT_EMPTY")
	}
	for i, slot := range job.Slots {
		if slot.Index != i || !lowerHex(slot.PublicKeyHex, 32) || !lowerHex(slot.ProvisionReceiptSHA256, 32) || !lowerHex(slot.NativeConfigSHA256, 32) {
			return nil, errors.New("B01_CAPTURE_SLOT_JOB")
		}
	}
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		return nil, errors.New("B01_CAPTURE_IMAGE")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(self, nsrCaptureDBFileBytes+1))
	ce := self.Close()
	if e != nil || ce != nil || n > nsrCaptureDBFileBytes || hex.EncodeToString(h.Sum(nil)) != job.CaptureBinarySHA256 {
		return nil, errors.New("B01_CAPTURE_IMAGE_PIN")
	}
	selection, e := readFile(filepath.Join(job.Run, "selection.json"), true, maxPrivateFile)
	var selected struct {
		R                  int64  `json:"R"`
		E                  int64  `json:"E"`
		SignedFollow       int64  `json:"signed_follow"`
		CanonicalOperation uint32 `json:"canonical_operation"`
		ControlSHA256      string `json:"control_sha256"`
	}
	if e != nil || sha(selection) != job.SelectionSHA256 || strictJSON(selection, &selected) != nil ||
		selected.R < 1 || selected.R%5 == 0 || selected.E != selected.R+2 || selected.SignedFollow != selected.E+1 ||
		selected.SignedFollow > b01CaptureMaxHeight || selected.CanonicalOperation != 0 || !lowerHex(selected.ControlSHA256, 32) {
		return nil, errors.New("B01_CAPTURE_ORIGINAL_SELECTION")
	}
	stores := make([]*s11CaptureStore, 0, 4)
	defer func() {
		if recover() != nil {
			result = nil
			err = errors.New("B01_CAPTURE_DECODE")
		}
		for _, c := range stores {
			if e := s11CaptureClose(c); e != nil {
				result = nil
				err = e
			}
		}
	}()
	var sourceTotal int64
	// Retain every original owner lease until all four joins and exports close.
	workDeadline, finalDeadline := time.Now().Add(270*time.Second), time.Now().Add(285*time.Second)
	for i := 0; i < 4; i++ {
		c, e := captureOpen(filepath.Join(job.Run, fmt.Sprintf("v%d/engine", i)), filepath.Join(job.Run, fmt.Sprintf("v%d/guard", i)), b01CaptureMaxHeight, workDeadline, finalDeadline, 8192, s11CaptureReadBudget, nil, &sourceTotal, true)
		if e != nil {
			return nil, e
		}
		stores = append(stores, c)
		c.protected, e = s11CaptureProtected(c.home, c.guard)
		if e != nil {
			return nil, e
		}
	}
	result = &b01CaptureResult{Schema: "cec-b01-stopped-history-capture-v1", Status: "DATA", Scope: "Complete stopped original-four stores with independent per-slot floors; no shared tip assumed. Every native block/commit and height-specific authority set is verified. A tip certificate authenticates its native block; the following signed block authenticates its post-state. Independent Stage replay and observer verification remain separate.", RunID: job.RunID, ConfigHash: job.ConfigHash, EngineGenesisSHA256: job.EngineGenesisSHA256, CaptureBinarySHA256: job.CaptureBinarySHA256, SelectionSHA256: job.SelectionSHA256}
	for i, c := range stores {
		slot := job.Slots[i]
		id, b, _, e := readRotationOriginalBinding(c.home, c.guard)
		if e != nil || id.PublicKey != slot.PublicKeyHex || b.RunID != job.RunID || b.CECConfigHash != job.ConfigHash || b.GenesisSHA256 != job.EngineGenesisSHA256 || b.NativeConfigSHA256 != slot.NativeConfigSHA256 {
			return nil, errors.New("B01_CAPTURE_ORIGINAL_BINDING")
		}
		device, inode, e := lockIdentity(c.owner)
		if e != nil || device != b.LeaseDevice || inode != b.LeaseInode {
			return nil, errors.New("B01_CAPTURE_ORIGINAL_LEASE")
		}
		// Independent public receipt pins join each original guard identity.
		receiptRaw, e := s11ReadPublicReceipt(filepath.Join(job.Run, fmt.Sprintf("provision-%d.stdout", i)))
		var receipt map[string]json.RawMessage
		if e != nil || sha(receiptRaw) != slot.ProvisionReceiptSHA256 || strictJSON(receiptRaw, &receipt) != nil {
			return nil, errors.New("B01_CAPTURE_ORIGINAL_RECEIPT")
		}
		var receiptKey, receiptNode, receiptSchema string
		if json.Unmarshal(receipt["public_key_hex"], &receiptKey) != nil || receiptKey != id.PublicKey ||
			json.Unmarshal(receipt["node_id"], &receiptNode) != nil || receiptNode != id.NodeID ||
			json.Unmarshal(receipt["schema"], &receiptSchema) != nil || receiptSchema != "cec-native-guard-provision-v0" {
			return nil, errors.New("B01_CAPTURE_RECEIPT_IDENTITY")
		}
		gen, actual, e := validatedGenesis(c.home, id, launchOptions{RunID: job.RunID, CECConfigHash: job.ConfigHash, GenesisSHA256: job.EngineGenesisSHA256})
		if e != nil || actual.ChainID != b.ChainID || actual.NativeConfigSHA256 != b.NativeConfigSHA256 || !actual.Operational || len(gen.Validators) != 4 || gen.ConsensusParams.Block.MaxBytes != s11CaptureNativeBlock {
			return nil, errors.New("B01_CAPTURE_GENESIS_CONFIG")
		}
		d, e := readDposP3Descriptor(gen, job.ConfigHash)
		p, pe := readOperationalProjection(c.home)
		if e != nil || pe != nil || p.matchContext(gen, d, b) != nil || d.Schema != lifecycleDescriptorSchema || p.Schema != lifecycleProjectionSchema || p.ProfileHex != lifecycleProfile ||
			p.Height < selected.E || p.Height > b01CaptureMaxHeight || p.Terminal || p.Rotation != nil || p.Retirement != nil || p.RemovalAfterRotation != nil ||
			p.EmergencyRemoval == nil || p.EmergencyRemoval.AcceptedHeight != selected.R || p.EmergencyRemoval.AcceptedOperation != selected.CanonicalOperation ||
			p.EmergencyRemoval.EmittedHeight == nil || *p.EmergencyRemoval.EmittedHeight != selected.R ||
			p.EmergencyRemoval.EffectiveHeight == nil || *p.EmergencyRemoval.EffectiveHeight != selected.E {
			return nil, errors.New("B01_CAPTURE_PROJECTION")
		}
		st, e := c.state.Load()
		if e != nil || st.LastBlockHeight != p.Height || st.ChainID != p.ChainID || st.InitialHeight != 1 || !reflect.DeepEqual(st.ConsensusParams, *gen.ConsensusParams) || p.AppHashHex != hex.EncodeToString(st.AppHash) || c.blocks.Height() != p.Height || c.blocks.Base() != 1 {
			return nil, errors.New("B01_CAPTURE_SAME_TIP")
		}
		a := &operationalAuthority{home: c.home, genesis: gen, descriptor: d, state: c.state, blocks: c.blocks}
		view, e := a.verifyView(p, st)
		if e != nil {
			return nil, errors.New("B01_CAPTURE_OPERATIONAL_JOIN")
		}
		if p.Height > result.MaximumCapturedHeight {
			result.MaximumCapturedHeight = p.Height
		}
		keys, e := p.keys()
		if e != nil || s12AuthoritySets(c, keys, p.Height) != nil || s12ScheduledSets(c, st) != nil {
			return nil, errors.New("B01_CAPTURE_COMPLETE_AUTHORITY_SETS")
		}
		directory := filepath.Join(job.OutputDirectory, fmt.Sprintf("slot-%d", i))
		if os.Mkdir(directory, 0700) != nil {
			return nil, errors.New("B01_CAPTURE_OUTPUT_CREATE")
		}
		projectionRaw, e := readFile(filepath.Join(c.home, "config", "cec-native-authority.json"), true, maxPrivateFile)
		var exported operationalProjection
		if e != nil || strictJSON(projectionRaw, &exported) != nil || !reflect.DeepEqual(exported, p) {
			return nil, errors.New("B01_CAPTURE_PROJECTION_CHANGED")
		}
		row := b01CapturedSlot{s11CapturedSlot: s11CapturedSlot{Index: i, Floor: view.floor, NativeState: st, StateStoreFiles: c.before[0], BlockStoreFiles: c.before[1], ProtectedFiles: c.protected}, Projection: projectionRaw}
		for height := int64(1); height <= p.Height; height++ {
			block, commit, e := captureVerifiedPair(c, gen, height, b01CaptureMaxHeight)
			if e != nil {
				return nil, e
			}
			for _, file := range []struct {
				name string
				raw  []byte
			}{{fmt.Sprintf("block-%d.json", height), block}, {fmt.Sprintf("commit-%d.json", height), commit}} {
				f, e := nsrCaptureWrite(directory, file.name, file.raw, &result.OutputBytes)
				if e != nil {
					return nil, errors.New("B01_CAPTURE_OUTPUT_WRITE")
				}
				row.Files = append(row.Files, f)
			}
		}
		for height := int64(1); height <= p.Height+2; height++ {
			vals, e := c.state.LoadValidators(height)
			if e != nil || vals == nil || len(vals.Validators) < 1 || len(vals.Validators) > 4 {
				return nil, errors.New("B01_CAPTURE_VALIDATORS_EXPORT")
			}
			raw, e := nsrCaptureRPC(coretypes.ResultValidators{BlockHeight: height, Validators: vals.Validators, Count: len(vals.Validators), Total: len(vals.Validators)}, 1024*1024)
			if e != nil {
				return nil, errors.New("B01_CAPTURE_VALIDATORS_ENCODING")
			}
			f, e := nsrCaptureWrite(directory, fmt.Sprintf("validators-%d.json", height), raw, &result.OutputBytes)
			if e != nil {
				return nil, errors.New("B01_CAPTURE_OUTPUT_WRITE")
			}
			row.Files = append(row.Files, f)
		}
		f, e := nsrCaptureWrite(directory, "projection.json", append(projectionRaw, '\n'), &result.OutputBytes)
		if e != nil || syncDirectory(directory, osDisk{}, "b01_capture_slot") != nil {
			return nil, errors.New("B01_CAPTURE_OUTPUT_SYNC")
		}
		row.Files = append(row.Files, f)
		result.Slots = append(result.Slots, row)
	}
	// Set only provisionally here: deferred close/fingerprint failures erase result.
	result.SourcesUnchanged = true
	return result, nil
}

func TestB01StoppedHistoryCaptureFromJob(t *testing.T) {
	path := os.Getenv("CEC_B01_STOPPED_CAPTURE_JOB")
	if path == "" {
		t.Skip("B01 stopped capture job not supplied")
	}
	if _, e := absolute(path); e != nil {
		t.Fatal("B01_CAPTURE_JOB_PATH")
	}
	raw, e := readFile(path, true, maxPrivateFile)
	var job s11CaptureJob
	if e != nil || strictJSON(raw, &job) != nil {
		t.Fatal("B01_CAPTURE_JOB_INVALID")
	}
	result, e := b01Capture(job)
	if e != nil {
		t.Fatal(e.Error())
	} // Only bounded public error vocabulary reaches stdout.
	encoded, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal("B01_CAPTURE_RESULT_ENCODING")
	}
	total := result.OutputBytes
	if _, e = nsrCaptureWrite(job.OutputDirectory, "capture.json", append(encoded, '\n'), &total); e != nil {
		t.Fatal("B01_CAPTURE_RESULT_WRITE")
	}
	if syncDirectory(job.OutputDirectory, osDisk{}, "b01_capture_complete") != nil {
		t.Fatal("B01_CAPTURE_RESULT_SYNC")
	}
}
