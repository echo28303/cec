package main

// Finite S11 component inspector. This test-only file is excluded from the
// production guard's explicit source list. It never constructs a node or signer.
// The NSR reference supplies only bounded fingerprint/RPC/file primitives; its
// operator manifest, height domain, policy and command are deliberately unused.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtstate "github.com/cometbft/cometbft/proto/tendermint/state"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const s11CaptureMaxHeight = int64(6) // Stop strictly before E7.
const s11CaptureNativeBlock = 2 * 1024 * 1024
const s11CaptureReadBudget = 64 * 1024 * 1024

type s11CaptureSlotJob struct {
	Index                  int    `json:"index"`
	PublicKeyHex           string `json:"public_key_hex"`
	ProvisionReceiptSHA256 string `json:"provision_receipt_sha256"`
	NativeConfigSHA256     string `json:"native_config_sha256"`
}
type s11CaptureJob struct {
	Schema              string              `json:"schema"`
	Run                 string              `json:"run"`
	RunID               string              `json:"run_id"`
	ConfigHash          string              `json:"config_hash"`
	EngineGenesisSHA256 string              `json:"engine_genesis_sha256"`
	CaptureBinarySHA256 string              `json:"capture_binary_sha256"`
	SelectionSHA256     string              `json:"selection_sha256"`
	ExpectedHeight      int64               `json:"expected_height"`
	OutputDirectory     string              `json:"output_directory"`
	Slots               []s11CaptureSlotJob `json:"slots"`
}
type s11CapturedSlot struct {
	Index           int                       `json:"index"`
	Floor           operationalFloor          `json:"floor"`
	Projection      operationalProjection     `json:"projection"`
	NativeState     sm.State                  `json:"native_state"`
	StateStoreFiles map[string]nsrCaptureFile `json:"state_store_files"`
	BlockStoreFiles map[string]nsrCaptureFile `json:"block_store_files"`
	ProtectedFiles  map[string]nsrCaptureFile `json:"protected_files"`
	Files           []nsrCapturedFile         `json:"files"`
}
type s11CaptureResult struct {
	Schema              string            `json:"schema"`
	Status              string            `json:"status"`
	Scope               string            `json:"scope"`
	RunID               string            `json:"run_id"`
	ConfigHash          string            `json:"config_hash"`
	EngineGenesisSHA256 string            `json:"engine_genesis_sha256"`
	CaptureBinarySHA256 string            `json:"capture_binary_sha256"`
	SelectionSHA256     string            `json:"selection_sha256"`
	CapturedHeight      int64             `json:"captured_height"`
	SourcesUnchanged    bool              `json:"sources_unchanged"`
	OutputBytes         int64             `json:"output_bytes"`
	Slots               []s11CapturedSlot `json:"slots"`
}

// Native state loaders can call os.Exit on malformed protobufs. Validate their
// finite read set first in Get, returning errors to the existing readers so the
// enclosing close/fingerprint bracket also executes on malformed source bytes.
// The embedded DB remains read-only, error-if-missing; this is no store adapter
// for production and never writes, migrates or repairs a record.
type s11CaptureReadDB struct {
	dbm.DB
	state bool
	reads int
	bytes int
}

func (d *s11CaptureReadDB) Get(key []byte) ([]byte, error) {
	d.reads++
	if d.reads > 512 {
		return nil, errors.New("S11_CAPTURE_READ_COUNT")
	}
	raw, err := d.DB.Get(key)
	if err != nil {
		return nil, errors.New("S11_CAPTURE_DB_READ")
	}
	d.bytes += len(raw)
	if len(raw) > s11CaptureNativeBlock || d.bytes > s11CaptureReadBudget {
		return nil, errors.New("S11_CAPTURE_READ_BOUND")
	}
	if d.state && len(raw) != 0 {
		switch {
		case string(key) == "stateKey":
			var p cmtstate.State
			err = p.Unmarshal(raw)
		case strings.HasPrefix(string(key), "validatorsKey:"):
			var p cmtstate.ValidatorsInfo
			err = p.Unmarshal(raw)
			if err == nil && (p.LastHeightChanged < 1 || p.LastHeightChanged > s11CaptureMaxHeight+2) {
				err = errors.New("height")
			}
		case strings.HasPrefix(string(key), "consensusParamsKey:"):
			var p cmtstate.ConsensusParamsInfo
			err = p.Unmarshal(raw)
			if err == nil && (p.LastHeightChanged < 1 || p.LastHeightChanged > s11CaptureMaxHeight+2) {
				err = errors.New("height")
			}
		}
		if err != nil {
			return nil, errors.New("S11_CAPTURE_STATE_DECODE")
		}
	}
	return raw, nil
}

type s11CaptureStore struct {
	home        string
	guard       string
	owner       *os.File
	dbs         []dbm.DB
	directories []string
	before      []map[string]nsrCaptureFile
	protected   map[string]nsrCaptureFile
	state       sm.Store
	blocks      *store.BlockStore
}

func s11CaptureProtected(home, guard string) (map[string]nsrCaptureFile, error) {
	paths := []string{filepath.Join(home, "config", "genesis.json"), filepath.Join(home, "config", "config.toml"),
		filepath.Join(home, "config", "cec-native-authority.json"), filepath.Join(home, "config", "priv_validator_key.json"),
		filepath.Join(home, "config", "node_key.json"), filepath.Join(home, "data", "priv_validator_state.json"),
		filepath.Join(guard, "journal.bin"), filepath.Join(guard, "owner.lock")}
	out := make(map[string]nsrCaptureFile, len(paths))
	for i, path := range paths {
		f, err := openRegular(path, syscall.O_RDONLY, false, maxJournal)
		if err != nil {
			return nil, errors.New("S11_CAPTURE_PROTECTED_FILE")
		}
		before, e := f.Stat()
		h := sha256.New()
		n, re := io.Copy(h, io.LimitReader(f, maxJournal+1))
		after, se := f.Stat()
		ce := f.Close()
		named, ne := os.Lstat(path)
		if e != nil || re != nil || se != nil || ce != nil || ne != nil || n > maxJournal || !os.SameFile(before, after) || !os.SameFile(after, named) ||
			n != before.Size() || after.Size() != before.Size() || after.ModTime() != before.ModTime() || after.Mode() != before.Mode() {
			return nil, errors.New("S11_CAPTURE_PROTECTED_CHANGED")
		}
		b, bok := before.Sys().(*syscall.Stat_t)
		a, aok := after.Sys().(*syscall.Stat_t)
		nn, nok := named.Sys().(*syscall.Stat_t)
		if !bok || !aok || !nok || b.Ctim != a.Ctim || a.Ctim != nn.Ctim || a.Nlink != 1 || a.Uid != uint32(os.Geteuid()) || nn.Nlink != 1 || named.Size() != after.Size() || named.Mode() != after.Mode() {
			return nil, errors.New("S11_CAPTURE_PROTECTED_CHANGED")
		}
		name := fmt.Sprintf("protected-%d", i) // No private path or bytes in the report.
		out[name] = nsrCaptureFile{SHA256: hex.EncodeToString(h.Sum(nil)), Bytes: n, Mode: uint32(after.Mode()), UID: a.Uid, Device: uint64(a.Dev), Inode: a.Ino, MTimeNS: after.ModTime().UnixNano(), CTimeNS: a.Ctim.Sec*1e9 + a.Ctim.Nsec, Links: uint64(a.Nlink)}
	}
	return out, nil
}

func s11CaptureClose(c *s11CaptureStore) error {
	var err error
	for _, db := range c.dbs {
		if db.Close() != nil {
			err = errors.New("S11_CAPTURE_DB_CLOSE")
		}
	}
	var total int64
	for i, directory := range c.directories {
		after, e := nsrCaptureFingerprint(directory, &total)
		if e != nil || !reflect.DeepEqual(c.before[i], after) {
			err = errors.New("S11_CAPTURE_SOURCE_CHANGED")
		}
	}
	if c.protected != nil {
		after, e := s11CaptureProtected(c.home, c.guard)
		if e != nil || !reflect.DeepEqual(c.protected, after) {
			err = errors.New("S11_CAPTURE_PROTECTED_CHANGED")
		}
	}
	if c.owner != nil && c.owner.Close() != nil {
		err = errors.New("S11_CAPTURE_OWNER_CLOSE")
	}
	return err
}

func s11CaptureOpen(home, guard string, total *int64) (opened *s11CaptureStore, err error) {
	for _, path := range []string{home, filepath.Join(home, "data"), guard} {
		if privateDir(path) != nil {
			return nil, errors.New("S11_CAPTURE_HOME_DIRECTORY")
		}
	}
	owner, e := openRegular(filepath.Join(guard, "owner.lock"), syscall.O_RDONLY, true, 1)
	if e != nil {
		return nil, errors.New("S11_CAPTURE_EXISTING_OWNER_LOCK")
	}
	if syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		owner.Close()
		return nil, errors.New("S11_CAPTURE_OWNER_ACTIVE")
	}
	c := &s11CaptureStore{home: home, guard: guard, owner: owner}
	defer func() {
		if recover() != nil {
			opened = nil
			err = errors.New("S11_CAPTURE_DECODE")
		}
		if opened == nil {
			if e := s11CaptureClose(c); e != nil {
				err = e
			}
		}
	}()
	// Both complete inventories and existing zero-byte LOCK files precede ANY DB open.
	for _, name := range []string{"state", "blockstore"} {
		directory := filepath.Join(home, "data", name+".db")
		before, e := nsrCaptureFingerprint(directory, total)
		if e != nil {
			return nil, errors.New("S11_CAPTURE_EXISTING_DB_LAYOUT")
		}
		c.directories = append(c.directories, directory)
		c.before = append(c.before, before)
	}
	for i, name := range []string{"state", "blockstore"} {
		db, e := dbm.NewGoLevelDBWithOpts(name, filepath.Join(home, "data"), &opt.Options{ReadOnly: true, ErrorIfMissing: true, OpenFilesCacheCapacity: 8, BlockCacheCapacity: 1024 * 1024})
		if e != nil || db == nil {
			return nil, errors.New("S11_CAPTURE_STOPPED_READONLY_DB_REQUIRED")
		}
		c.dbs = append(c.dbs, db)
		bounded := &s11CaptureReadDB{DB: db, state: i == 0}
		if i == 0 {
			c.state = sm.NewStore(bounded, sm.StoreOptions{DiscardABCIResponses: false})
		} else {
			c.blocks = store.NewBlockStore(bounded)
		}
	}
	return c, nil
}

func s11CapturePair(c *s11CaptureStore, gen *types.GenesisDoc, height int64) ([]byte, []byte, error) {
	if height < 1 || height > c.blocks.Height() || height > s11CaptureMaxHeight {
		return nil, nil, errors.New("S11_CAPTURE_HEIGHT")
	}
	blockJSON, commitJSON, err := nsrCapturePair(c.blocks, height, gen.ChainID, types.MaxDataBytes(gen.ConsensusParams.Block.MaxBytes, gen.ConsensusParams.Evidence.MaxBytes, len(gen.Validators)))
	if err != nil {
		return nil, nil, errors.New("S11_CAPTURE_BLOCK_COMMIT")
	}
	block, meta := c.blocks.LoadBlock(height), c.blocks.LoadBlockMeta(height)
	vals, e := c.state.LoadValidators(height)
	if e != nil || vals == nil {
		return nil, nil, errors.New("S11_CAPTURE_VALIDATORS")
	}
	parts, e := block.MakePartSet(types.BlockPartSizeBytes)
	if e != nil || parts == nil || !parts.Header().Equals(meta.BlockID.PartSetHeader) || !bytes.Equal(block.ValidatorsHash, vals.Hash()) || block.Size() > s11CaptureNativeBlock {
		return nil, nil, errors.New("S11_CAPTURE_PARTS_AUTHORITY")
	}
	var commit *types.Commit
	if height == c.blocks.Height() {
		commit = c.blocks.LoadSeenCommit(height)
	} else {
		commit = c.blocks.LoadBlockCommit(height)
	}
	if operationalVerifyCommit(block, vals, meta.BlockID, commit) != nil {
		return nil, nil, errors.New("S11_CAPTURE_REAL_QUORUM")
	}
	next, e := c.state.LoadValidators(height + 1)
	params, pe := c.state.LoadConsensusParams(height)
	if e != nil || pe != nil || !reflect.DeepEqual(params, *gen.ConsensusParams) || !bytes.Equal(block.ConsensusHash, params.Hash()) || !bytes.Equal(block.NextValidatorsHash, next.Hash()) {
		return nil, nil, errors.New("S11_CAPTURE_PARAMS_NEXT")
	}
	response, e := c.state.LoadFinalizeBlockResponse(height)
	if e != nil || response == nil {
		return nil, nil, errors.New("S11_CAPTURE_RETAINED_RESPONSE")
	}
	if height == 1 {
		initial := make([]*types.Validator, 0, len(gen.Validators))
		for _, v := range gen.Validators {
			initial = append(initial, types.NewValidator(v.PubKey, v.Power))
		}
		if !operationalEqualSet(vals, types.NewValidatorSet(initial)) || !block.LastBlockID.IsZero() || !bytes.Equal(block.AppHash, gen.AppHash) || !block.Time.Equal(gen.GenesisTime) || block.LastCommit == nil || len(block.LastCommit.Signatures) != 0 {
			return nil, nil, errors.New("S11_CAPTURE_GENESIS_LINK")
		}
	} else {
		previous := c.blocks.LoadBlockMeta(height - 1)
		previousResult, re := c.state.LoadFinalizeBlockResponse(height - 1)
		if previous == nil || re != nil || previousResult == nil || !previous.BlockID.Equals(block.LastBlockID) || !block.Time.After(previous.Header.Time) ||
			!bytes.Equal(block.AppHash, previousResult.AppHash) || !bytes.Equal(block.LastResultsHash, sm.TxResultsHash(previousResult.TxResults)) {
			return nil, nil, errors.New("S11_CAPTURE_PARENT_RESULTS")
		}
		previousVals, e := c.state.LoadValidators(height - 1)
		if e != nil || previousVals.VerifyCommit(gen.ChainID, block.LastBlockID, height-1, block.LastCommit) != nil {
			return nil, nil, errors.New("S11_CAPTURE_PARENT_QUORUM")
		}
	}
	// All evidence histories lie within the complete, unpruned 1..tip closure.
	for _, evidence := range block.Evidence.Evidence {
		if evidence.Height() < 1 || evidence.Height() > height {
			return nil, nil, errors.New("S11_CAPTURE_EVIDENCE_CLOSURE")
		}
	}
	return blockJSON, commitJSON, nil
}

// This historically group-writable public receipt is inside the locked private
// run; its independently retained hash and guard identity are checked below.
func s11ReadPublicReceipt(path string) ([]byte, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || sys.Uid != uint32(os.Geteuid()) || sys.Nlink != 1 || st.Size() > maxPrivateFile {
		return nil, errors.New("S11_PUBLIC_RECEIPT_BOUND")
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxPrivateFile+1))
	after, se := f.Stat()
	named, ne := os.Lstat(path)
	if e != nil || se != nil || ne != nil || len(raw) > maxPrivateFile || !os.SameFile(st, after) || !os.SameFile(after, named) || st.Size() != after.Size() || st.ModTime() != after.ModTime() || st.Mode() != after.Mode() {
		return nil, errors.New("S11_PUBLIC_RECEIPT_CHANGED")
	}
	a, aok := after.Sys().(*syscall.Stat_t)
	n, nok := named.Sys().(*syscall.Stat_t)
	if !aok || !nok || sys.Ctim != a.Ctim || a.Ctim != n.Ctim {
		return nil, errors.New("S11_PUBLIC_RECEIPT_CHANGED")
	}
	return raw, nil
}

func s11Capture(job s11CaptureJob) (result *s11CaptureResult, err error) {
	if job.Schema != "cec-s11-stopped-history-job-v1" || !lowerHex(job.RunID, 16) || !lowerHex(job.ConfigHash, 32) || !lowerHex(job.EngineGenesisSHA256, 32) ||
		!lowerHex(job.CaptureBinarySHA256, 32) || !lowerHex(job.SelectionSHA256, 32) || job.ExpectedHeight < 2 || job.ExpectedHeight > s11CaptureMaxHeight || len(job.Slots) != 3 || privateDir(job.Run) != nil {
		return nil, errors.New("S11_CAPTURE_JOB_BINDING")
	}
	if privateDir(job.OutputDirectory) != nil || job.OutputDirectory == job.Run || strings.HasPrefix(job.Run, job.OutputDirectory+string(os.PathSeparator)) {
		return nil, errors.New("S11_CAPTURE_OUTPUT_DIRECTORY")
	}
	entries, e := os.ReadDir(job.OutputDirectory)
	if e != nil || len(entries) != 0 {
		return nil, errors.New("S11_CAPTURE_OUTPUT_NOT_EMPTY")
	}
	for i, slot := range job.Slots {
		if slot.Index != i || !lowerHex(slot.PublicKeyHex, 32) || !lowerHex(slot.ProvisionReceiptSHA256, 32) || !lowerHex(slot.NativeConfigSHA256, 32) {
			return nil, errors.New("S11_CAPTURE_SLOT_JOB")
		}
	}
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		return nil, errors.New("S11_CAPTURE_IMAGE")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(self, nsrCaptureDBFileBytes+1))
	ce := self.Close()
	if e != nil || ce != nil || n > nsrCaptureDBFileBytes || hex.EncodeToString(h.Sum(nil)) != job.CaptureBinarySHA256 {
		return nil, errors.New("S11_CAPTURE_IMAGE_PIN")
	}
	selection, e := readFile(filepath.Join(job.Run, "selection.json"), true, maxPrivateFile)
	var selected struct {
		F    int64           `json:"F"`
		L    int64           `json:"L"`
		C    int64           `json:"C"`
		H    int64           `json:"H"`
		Cuts json.RawMessage `json:"cuts"`
	}
	if e != nil || sha(selection) != job.SelectionSHA256 || strictJSON(selection, &selected) != nil || selected.F != 2 || selected.L != 2 || selected.C != 3 || selected.H != 4 {
		return nil, errors.New("S11_CAPTURE_ORIGINAL_SELECTION")
	}
	stores := make([]*s11CaptureStore, 0, 3)
	defer func() {
		if recover() != nil {
			result = nil
			err = errors.New("S11_CAPTURE_DECODE")
		}
		for _, c := range stores {
			if e := s11CaptureClose(c); e != nil {
				result = nil
				err = e
			}
		}
	}()
	var sourceTotal int64
	// Retain every owner lease until all three stores, joins and exports complete.
	for i := 0; i < 3; i++ {
		c, e := s11CaptureOpen(filepath.Join(job.Run, fmt.Sprintf("v%d/engine", i)), filepath.Join(job.Run, fmt.Sprintf("v%d/guard", i)), &sourceTotal)
		if e != nil {
			return nil, e
		}
		stores = append(stores, c)
		c.protected, e = s11CaptureProtected(c.home, c.guard)
		if e != nil {
			return nil, e
		}
	}
	result = &s11CaptureResult{Schema: "cec-s11-stopped-history-capture-v1", Status: "DATA", Scope: "Stopped-store join and public closure; pinned observer authentication is separate. Tip commit authenticates the native block, not independently its post-state. Private Stage replay derives that state; the subsequent signed block authenticates it.", RunID: job.RunID, ConfigHash: job.ConfigHash, EngineGenesisSHA256: job.EngineGenesisSHA256, CaptureBinarySHA256: job.CaptureBinarySHA256, SelectionSHA256: job.SelectionSHA256, CapturedHeight: job.ExpectedHeight}
	var commonState *sm.State
	var commonProjection *operationalProjection
	for i, c := range stores {
		slot := job.Slots[i]
		id, b, _, e := readRotationOriginalBinding(c.home, c.guard)
		if e != nil || id.PublicKey != slot.PublicKeyHex || b.RunID != job.RunID || b.CECConfigHash != job.ConfigHash || b.GenesisSHA256 != job.EngineGenesisSHA256 || b.NativeConfigSHA256 != slot.NativeConfigSHA256 {
			return nil, errors.New("S11_CAPTURE_ORIGINAL_BINDING")
		}
		device, inode, e := lockIdentity(c.owner)
		if e != nil || device != b.LeaseDevice || inode != b.LeaseInode {
			return nil, errors.New("S11_CAPTURE_ORIGINAL_LEASE")
		}
		// Provision receipts contain public data and predate the P4 umask fix.
		// Their independent pin and original guard identity own authentication.
		receiptRaw, e := s11ReadPublicReceipt(filepath.Join(job.Run, fmt.Sprintf("provision-%d.stdout", i)))
		var receipt map[string]json.RawMessage
		if e != nil || sha(receiptRaw) != slot.ProvisionReceiptSHA256 || strictJSON(receiptRaw, &receipt) != nil {
			return nil, errors.New("S11_CAPTURE_ORIGINAL_RECEIPT")
		}
		var receiptKey, receiptNode, receiptSchema string
		if json.Unmarshal(receipt["public_key_hex"], &receiptKey) != nil || receiptKey != id.PublicKey ||
			json.Unmarshal(receipt["node_id"], &receiptNode) != nil || receiptNode != id.NodeID ||
			json.Unmarshal(receipt["schema"], &receiptSchema) != nil || receiptSchema != "cec-native-guard-provision-v0" {
			return nil, errors.New("S11_CAPTURE_RECEIPT_IDENTITY")
		}
		gen, actual, e := validatedGenesis(c.home, id, launchOptions{RunID: job.RunID, CECConfigHash: job.ConfigHash, GenesisSHA256: job.EngineGenesisSHA256})
		if e != nil || actual.ChainID != b.ChainID || actual.NativeConfigSHA256 != b.NativeConfigSHA256 || !actual.Operational || len(gen.Validators) != 4 || gen.ConsensusParams.Block.MaxBytes != s11CaptureNativeBlock {
			return nil, errors.New("S11_CAPTURE_GENESIS_CONFIG")
		}
		d, e := readDposP3Descriptor(gen, job.ConfigHash)
		p, pe := readOperationalProjection(c.home)
		if e != nil || pe != nil || p.matchContext(gen, d, b) != nil || p.Height != job.ExpectedHeight || p.Terminal || p.Rotation != nil {
			return nil, errors.New("S11_CAPTURE_PROJECTION")
		}
		st, e := c.state.Load()
		if e != nil || st.LastBlockHeight != p.Height || st.ChainID != p.ChainID || st.InitialHeight != 1 || !reflect.DeepEqual(st.ConsensusParams, *gen.ConsensusParams) || p.AppHashHex != hex.EncodeToString(st.AppHash) || c.blocks.Height() != p.Height || c.blocks.Base() != 1 {
			return nil, errors.New("S11_CAPTURE_SAME_TIP")
		}
		a := &operationalAuthority{home: c.home, genesis: gen, descriptor: d, state: c.state, blocks: c.blocks}
		view, e := a.verifyView(p, st)
		if e != nil {
			return nil, errors.New("S11_CAPTURE_OPERATIONAL_JOIN")
		}
		if i == 0 {
			commonState = &st
			commonProjection = &p
		} else if !commonState.Equals(st) || !reflect.DeepEqual(*commonProjection, p) {
			return nil, errors.New("S11_CAPTURE_THREE_HOME_DIVERGENCE")
		}
		directory := filepath.Join(job.OutputDirectory, fmt.Sprintf("slot-%d", i))
		if os.Mkdir(directory, 0700) != nil {
			return nil, errors.New("S11_CAPTURE_OUTPUT_CREATE")
		}
		row := s11CapturedSlot{Index: i, Floor: view.floor, Projection: p, NativeState: st, StateStoreFiles: c.before[0], BlockStoreFiles: c.before[1], ProtectedFiles: c.protected}
		for height := int64(1); height <= job.ExpectedHeight; height++ {
			block, commit, e := s11CapturePair(c, gen, height)
			if e != nil {
				return nil, e
			}
			for _, file := range []struct {
				name string
				raw  []byte
			}{{fmt.Sprintf("block-%d.json", height), block}, {fmt.Sprintf("commit-%d.json", height), commit}} {
				f, e := nsrCaptureWrite(directory, file.name, file.raw, &result.OutputBytes)
				if e != nil {
					return nil, errors.New("S11_CAPTURE_OUTPUT_WRITE")
				}
				row.Files = append(row.Files, f)
			}
		}
		for height := int64(1); height <= job.ExpectedHeight+1; height++ {
			vals, e := c.state.LoadValidators(height)
			if e != nil || vals == nil || len(vals.Validators) != 4 {
				return nil, errors.New("S11_CAPTURE_VALIDATORS_EXPORT")
			}
			raw, e := nsrCaptureRPC(coretypes.ResultValidators{BlockHeight: height, Validators: vals.Validators, Count: len(vals.Validators), Total: len(vals.Validators)}, 1024*1024)
			if e != nil {
				return nil, errors.New("S11_CAPTURE_VALIDATORS_ENCODING")
			}
			f, e := nsrCaptureWrite(directory, fmt.Sprintf("validators-%d.json", height), raw, &result.OutputBytes)
			if e != nil {
				return nil, errors.New("S11_CAPTURE_OUTPUT_WRITE")
			}
			row.Files = append(row.Files, f)
		}
		projectionRaw, _ := json.MarshalIndent(p, "", "  ")
		f, e := nsrCaptureWrite(directory, "projection.json", append(projectionRaw, '\n'), &result.OutputBytes)
		if e != nil || syncDirectory(directory, osDisk{}, "s11_capture_slot") != nil {
			return nil, errors.New("S11_CAPTURE_OUTPUT_SYNC")
		}
		row.Files = append(row.Files, f)
		result.Slots = append(result.Slots, row)
	}
	// Set only provisionally here: deferred close/fingerprint failures erase result.
	result.SourcesUnchanged = true
	return result, nil
}

func TestS11StoppedHistoryCaptureFromJob(t *testing.T) {
	path := os.Getenv("CEC_S11_STOPPED_CAPTURE_JOB")
	if path == "" {
		t.Skip("S11 stopped capture job not supplied")
	}
	if _, e := absolute(path); e != nil {
		t.Fatal("S11_CAPTURE_JOB_PATH")
	}
	raw, e := readFile(path, true, maxPrivateFile)
	var job s11CaptureJob
	if e != nil || strictJSON(raw, &job) != nil {
		t.Fatal("S11_CAPTURE_JOB_INVALID")
	}
	result, e := s11Capture(job)
	if e != nil {
		t.Fatal(e.Error())
	} // Only fixed S11 error vocabulary reaches stdout.
	encoded, e := json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal("S11_CAPTURE_RESULT_ENCODING")
	}
	total := result.OutputBytes
	if _, e = nsrCaptureWrite(job.OutputDirectory, "capture.json", append(encoded, '\n'), &total); e != nil {
		t.Fatal("S11_CAPTURE_RESULT_WRITE")
	}
	if syncDirectory(job.OutputDirectory, osDisk{}, "s11_capture_complete") != nil {
		t.Fatal("S11_CAPTURE_RESULT_SYNC")
	}
}

// Disposable DATA fixtures: native signing custody is never opened or copied.
func s11SyntheticStore(t *testing.T) (string, string) {
	t.Helper()
	base := t.TempDir()
	if os.Chmod(base, 0700) != nil {
		t.Fatal("synthetic private mode")
	}
	home, guard := filepath.Join(base, "engine"), filepath.Join(base, "guard")
	for _, p := range []string{home, filepath.Join(home, "data"), guard} {
		if os.Mkdir(p, 0700) != nil {
			t.Fatal("synthetic directory")
		}
	}
	if os.WriteFile(filepath.Join(guard, "owner.lock"), nil, 0600) != nil {
		t.Fatal("synthetic owner")
	}
	for _, name := range []string{"state", "blockstore"} {
		db, e := dbm.NewGoLevelDB(name, filepath.Join(home, "data"))
		if e != nil {
			t.Fatal("synthetic db")
		}
		if name == "state" {
			if db.SetSync([]byte("stateKey"), []byte{0xff}) != nil {
				t.Fatal("synthetic malformed state")
			}
		}
		if db.Close() != nil {
			t.Fatal("synthetic close")
		}
		directory := filepath.Join(home, "data", name+".db")
		if os.Chmod(directory, 0700) != nil {
			t.Fatal("synthetic mode")
		}
		files, e := os.ReadDir(directory)
		if e != nil {
			t.Fatal("synthetic files")
		}
		for _, file := range files {
			if os.Chmod(filepath.Join(directory, file.Name()), 0600) != nil {
				t.Fatal("synthetic file mode")
			}
		}
	}
	return home, guard
}

// This subprocess opens only the new synthetic test database. It is never a
// native service or signer and has no inherited retained-capture selector.
func TestS11StoppedSyntheticWriterHolderDATA(t *testing.T) {
	home := os.Getenv("CEC_S11_SYNTHETIC_WRITER_HOME")
	if home == "" {
		t.Skip("synthetic writer child not selected")
	}
	db, err := dbm.NewGoLevelDBWithOpts("state", filepath.Join(home, "data"), &opt.Options{ErrorIfMissing: true})
	if err != nil {
		t.Fatal("synthetic child writer open")
	}
	if _, err = io.WriteString(os.Stdout, "S11_SYNTHETIC_WRITER_READY\n"); err != nil {
		db.Close()
		t.Fatal("synthetic child ready")
	}
	_, err = io.Copy(io.Discard, os.Stdin)
	closeErr := db.Close()
	if err != nil || closeErr != nil {
		t.Fatal("synthetic child writer close")
	}
}

func s11SyntheticWriterHold(t *testing.T, home string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestS11StoppedSyntheticWriterHolderDATA$")
	// Supply only the dedicated component selector; never forward a live job.
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "CEC_S11_STOPPED_CAPTURE_JOB=") && !strings.HasPrefix(value, "CEC_S11_SYNTHETIC_WRITER_HOME=") {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "CEC_S11_SYNTHETIC_WRITER_HOME="+home)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal("synthetic child stdin")
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		cancel()
		t.Fatal("synthetic child stdout")
	}
	cmd.Stderr = io.Discard
	if err = cmd.Start(); err != nil {
		stdin.Close()
		stdout.Close()
		cancel()
		t.Fatal("synthetic child start")
	}
	t.Cleanup(func() {
		stdin.Close()
		err := cmd.Wait()
		cancel()
		if err != nil {
			t.Error("synthetic child writer failed or timed out")
		}
	})
	const ready = "S11_SYNTHETIC_WRITER_READY\n"
	raw := make([]byte, len(ready))
	if _, err = io.ReadFull(stdout, raw); err != nil || string(raw) != ready {
		t.Fatal("synthetic child writer not ready")
	}
}

func TestS11StoppedReaderSyntheticDATA(t *testing.T) {
	for _, name := range []string{"success-close", "active-owner", "active-state-db", "missing-db", "missing-db-lock", "malformed-state", "malformed-blockstore"} {
		t.Run(name, func(t *testing.T) {
			home, guard := s11SyntheticStore(t)
			var held *os.File
			switch name {
			case "active-owner":
				var e error
				held, e = os.Open(filepath.Join(guard, "owner.lock"))
				if e != nil || syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
					t.Fatal("synthetic owner hold")
				}
				defer held.Close()
			case "active-state-db":
				// The pinned library uses shared LOCK_SH for readonly opens,
				// so a second readonly handle is intentionally compatible. A
				// separate synthetic writer holds the actual exclusive lock.
				s11SyntheticWriterHold(t, home)
			case "missing-db":
				if os.RemoveAll(filepath.Join(home, "data", "state.db")) != nil {
					t.Fatal("synthetic db remove")
				}
			case "missing-db-lock":
				if os.Remove(filepath.Join(home, "data", "state.db", "LOCK")) != nil {
					t.Fatal("synthetic lock remove")
				}
			case "malformed-blockstore":
				db, e := dbm.NewGoLevelDB("blockstore", filepath.Join(home, "data"))
				if e != nil {
					t.Fatal("synthetic malformed open")
				}
				if db.SetSync([]byte("blockStore"), []byte{0xff}) != nil || db.Close() != nil {
					t.Fatal("synthetic malformed write")
				}
			}
			var total int64
			c, e := s11CaptureOpen(home, guard, &total)
			if name == "success-close" || name == "malformed-state" {
				if e != nil {
					t.Fatal("synthetic read-only open refused")
				}
				if name == "malformed-state" {
					if _, e = c.state.Load(); e == nil {
						t.Fatal("malformed state accepted")
					}
				}
				if s11CaptureClose(c) != nil {
					t.Fatal("source changed on close")
				}
			} else if e == nil {
				s11CaptureClose(c)
				t.Fatal("unsafe stopped reader accepted")
			}
			// Every failure releases the existing owner lease; no required lock is made.
			if name != "active-owner" {
				owner, e := os.Open(filepath.Join(guard, "owner.lock"))
				if e != nil {
					t.Fatal("owner missing")
				}
				if syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
					owner.Close()
					t.Fatal("owner lease leaked")
				}
				owner.Close()
			}
			if name == "missing-db" {
				if _, e := os.Stat(filepath.Join(home, "data", "state.db")); !os.IsNotExist(e) {
					t.Fatal("missing db created")
				}
			}
			if name == "missing-db-lock" {
				if _, e := os.Stat(filepath.Join(home, "data", "state.db", "LOCK")); !os.IsNotExist(e) {
					t.Fatal("missing lock created")
				}
			}
		})
	}
}

func TestS11StoppedRealQuorumSyntheticDATA(t *testing.T) {
	// Four disposable native keys create genuine signatures without a node,
	// FilePV, owner PoP or a live voting process.
	keys := map[string]ed25519.PrivKey{}
	vals := make([]*types.Validator, 0, 4)
	for i := 0; i < 4; i++ {
		k := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("S11 nonvoting DATA %d", i)))
		keys[string(k.PubKey().Address())] = k
		vals = append(vals, types.NewValidator(k.PubKey(), 10))
	}
	set := types.NewValidatorSet(vals)
	block := types.MakeBlock(2, nil, &types.Commit{}, nil)
	block.ChainID = "s11-component-data"
	block.Time = time.Unix(1700000000, 0).UTC()
	block.ValidatorsHash = set.Hash()
	block.NextValidatorsHash = set.Hash()
	block.ProposerAddress = set.Validators[0].Address
	parts, e := block.MakePartSet(types.BlockPartSizeBytes)
	if e != nil {
		t.Fatal("synthetic parts")
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	commit := &types.Commit{Height: 2, BlockID: id}
	for i, v := range set.Validators {
		vote := &types.Vote{Type: cmtproto.PrecommitType, Height: 2, BlockID: id, Timestamp: block.Time, ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
		signature, e := keys[string(v.Address)].Sign(types.VoteSignBytes(block.ChainID, vote.ToProto()))
		if e != nil {
			t.Fatal("synthetic signature")
		}
		commit.Signatures = append(commit.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: vote.Timestamp, Signature: signature})
	}
	if operationalVerifyCommit(block, set, id, commit) != nil {
		t.Fatal("real synthetic quorum refused")
	}
	commit.Signatures[3] = types.NewCommitSigAbsent()
	if operationalVerifyCommit(block, set, id, commit) != nil {
		t.Fatal("real 30/40 quorum refused")
	}
	commit.Signatures[2] = types.NewCommitSigAbsent()
	if operationalVerifyCommit(block, set, id, commit) == nil {
		t.Fatal("nonquorum accepted")
	}
	if operationalVerifyCommit(block, set, id, nil) == nil {
		t.Fatal("missing tip certificate accepted")
	}
}
