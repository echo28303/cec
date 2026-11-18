package main

// Bounded stopped-store primitives shared by the separate exporter and the
// historical campaign tests. No key, signing journal tail, writer or service opens.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cmtstate "github.com/cometbft/cometbft/proto/tendermint/state"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const (
	nsrCaptureHeight      = 4096
	nsrCaptureTotal       = int64(1024 * 1024 * 1024)
	nsrCaptureBlockJSON   = 48 * 1024 * 1024
	nsrCaptureCommitJSON  = 4 * 1024 * 1024
	nsrCaptureNativeBlock = 32 * 1024 * 1024
	nsrCaptureDBFiles     = 128
	nsrCaptureDBFileBytes = 256 * 1024 * 1024
)

func newNSRCaptureHash() hash.Hash { return sha256.New() }

type nsrCaptureFile struct {
	SHA256  string `json:"sha256"`
	Bytes   int64  `json:"bytes"`
	Mode    uint32 `json:"mode"`
	UID     uint32 `json:"uid"`
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	MTimeNS int64  `json:"mtime_ns"`
	CTimeNS int64  `json:"ctime_ns"`
	Links   uint64 `json:"links"`
}
type nsrCapturedFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

func nsrCaptureFingerprint(directory string, total *int64) (map[string]nsrCaptureFile, error) {
	return captureFingerprint(directory, total, time.Time{})
}

func captureFingerprint(directory string, total *int64, deadline time.Time) (map[string]nsrCaptureFile, error) {
	if privateDir(directory) != nil {
		return nil, errors.New("CAPTURE_DB_DIRECTORY")
	}
	items, err := os.ReadDir(directory)
	if err != nil || len(items) == 0 || len(items) > nsrCaptureDBFiles {
		return nil, errors.New("CAPTURE_DB_FILE_COUNT")
	}
	files := make(map[string]nsrCaptureFile, len(items)+1)
	dirStat, err := os.Lstat(directory)
	if err != nil {
		return nil, errors.New("CAPTURE_DB_DIRECTORY_STAT")
	}
	dirNative, ok := dirStat.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("CAPTURE_DB_DIRECTORY_STAT")
	}
	files["."] = nsrCaptureFile{SHA256: sha(nil), Mode: uint32(dirStat.Mode()), UID: dirNative.Uid, Device: uint64(dirNative.Dev), Inode: dirNative.Ino, MTimeNS: dirStat.ModTime().UnixNano(), CTimeNS: dirNative.Ctim.Sec*1_000_000_000 + dirNative.Ctim.Nsec, Links: uint64(dirNative.Nlink)}
	for _, item := range items {
		if e := s12Deadline(deadline); e != nil {
			return nil, e
		}
		path := filepath.Join(directory, item.Name())
		f, e := openRegular(path, syscall.O_RDONLY, false, nsrCaptureDBFileBytes)
		if e != nil {
			return nil, errors.New("CAPTURE_DB_FILE_METADATA")
		}
		before, e := f.Stat()
		if e != nil {
			f.Close()
			return nil, errors.New("CAPTURE_DB_FILE_STAT")
		}
		beforeNative, ok := before.Sys().(*syscall.Stat_t)
		if !ok {
			f.Close()
			return nil, errors.New("CAPTURE_DB_FILE_STAT")
		}
		if before.Size() > nsrCaptureTotal-*total {
			f.Close()
			return nil, errors.New("CAPTURE_DB_AGGREGATE_BOUND")
		}
		// Read in bounded chunks, avoiding retention of private/raw DB content.
		h := newNSRCaptureHash()
		n, readErr := captureCopy(h, io.LimitReader(f, before.Size()+1), deadline)
		after, statErr := f.Stat()
		closeErr := f.Close()
		named, nameErr := os.Lstat(path)
		if readErr != nil || statErr != nil || closeErr != nil || nameErr != nil || n != before.Size() ||
			!os.SameFile(before, after) || !os.SameFile(after, named) ||
			after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) || named.Mode()&os.ModeSymlink != 0 {
			return nil, errors.Join(readErr, errors.New("CAPTURE_DB_CHANGED_DURING_READ"))
		}
		st, ok := after.Sys().(*syscall.Stat_t)
		namedNative, namedOK := named.Sys().(*syscall.Stat_t)
		if !ok || !namedOK || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Uid != beforeNative.Uid || st.Nlink != beforeNative.Nlink || st.Ctim != beforeNative.Ctim ||
			namedNative.Uid != st.Uid || namedNative.Nlink != st.Nlink || namedNative.Ctim != st.Ctim || named.Size() != after.Size() || named.Mode() != after.Mode() || !named.ModTime().Equal(after.ModTime()) {
			return nil, errors.New("CAPTURE_DB_FILE_OWNER")
		}
		*total += n
		files[item.Name()] = nsrCaptureFile{hex.EncodeToString(h.Sum(nil)), n, uint32(after.Mode()), st.Uid, uint64(st.Dev), st.Ino, after.ModTime().UnixNano(), st.Ctim.Sec*1_000_000_000 + st.Ctim.Nsec, uint64(st.Nlink)}
	}
	lock, ok := files["LOCK"]
	if !ok || lock.Bytes != 0 {
		return nil, errors.New("CAPTURE_EXISTING_LOCK_REQUIRED")
	}
	return files, nil
}

func nsrCapturePair(bs *store.BlockStore, height int64, chain string, maxData int64) ([]byte, []byte, error) {
	return capturePair(bs, height, chain, maxData, nsrCaptureHeight, nsrCaptureNativeBlock)
}

func capturePair(bs *store.BlockStore, height int64, chain string, maxData int64, maxHeight int64, nativeLimit int) (blockJSON, commitJSON []byte, err error) {
	defer func() {
		if recover() != nil {
			blockJSON = nil
			commitJSON = nil
			err = errors.New("CAPTURE_NATIVE_BLOCK_OR_COMMIT_DECODE")
		}
	}()
	if height < 1 || height > bs.Height() || height > maxHeight {
		return nil, nil, errors.New("CAPTURE_HEIGHT_BOUND")
	}
	meta := bs.LoadBlockMeta(height)
	if meta == nil || meta.ValidateBasic() != nil || meta.BlockSize < 1 || meta.BlockSize > nativeLimit ||
		meta.Header.Height != height || meta.Header.ChainID != chain || meta.BlockID.PartSetHeader.Total < 1 ||
		uint64(meta.BlockID.PartSetHeader.Total) > uint64(nativeLimit)/uint64(types.BlockPartSizeBytes) {
		return nil, nil, errors.New("CAPTURE_BLOCK_META_MISSING_OR_BOUND_OR_BINDING")
	}
	block := bs.LoadBlock(height)
	if block == nil || meta == nil || block.ValidateBasic() != nil || block.Height != height || block.ChainID != chain ||
		block.Size() > nativeLimit || block.Size() != meta.BlockSize || len(block.Txs) != meta.NumTxs || block.Data.Txs.Validate(maxData) != nil || !bytes.Equal(block.Hash(), meta.BlockID.Hash) || !bytes.Equal(block.Hash(), meta.Header.Hash()) {
		return nil, nil, errors.New("CAPTURE_BLOCK_MISSING_OR_BOUND_OR_BINDING")
	}
	canonical := height < bs.Height()
	var commit *types.Commit
	if canonical {
		commit = bs.LoadBlockCommit(height)
	} else {
		commit = bs.LoadSeenCommit(height)
	}
	if commit == nil || commit.ValidateBasic() != nil || commit.Height != height || !commit.BlockID.Equals(meta.BlockID) {
		return nil, nil, errors.New("CAPTURE_COMMIT_MISSING_OR_BINDING")
	}
	blockJSON, err = nsrCaptureRPC(coretypes.ResultBlock{BlockID: meta.BlockID, Block: block}, nsrCaptureBlockJSON)
	if err != nil {
		return nil, nil, err
	}
	commitJSON, err = nsrCaptureRPC(coretypes.NewResultCommit(&meta.Header, commit, canonical), nsrCaptureCommitJSON)
	return
}

var s12ErrTimeout = errors.New("S12_DEADLINE")

const s12MaxHeight = int64(2048)
const s12RecordLimit = 2 * 1024 * 1024
const s12ReadCalls = 262144
const s12ReadBytes = 256 * 1024 * 1024

func s12Deadline(deadline time.Time) error {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return s12ErrTimeout
	}
	return nil
}
func captureCopy(dst io.Writer, src io.Reader, deadline time.Time) (int64, error) {
	var total int64
	buf := make([]byte, 64*1024)
	for {
		if err := s12Deadline(deadline); err != nil {
			return total, err
		}
		n, e := src.Read(buf)
		if n > 0 {
			written, we := dst.Write(buf[:n])
			total += int64(written)
			if we != nil {
				return total, we
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if e == io.EOF {
			return total, nil
		}
		if e != nil {
			return total, e
		}
	}
}

type captureReadBudget struct {
	reads, bytes       int
	maxReads, maxBytes int
	deadline           time.Time
}
type s12CaptureReadDB struct {
	dbm.DB
	state  bool
	height int64
	budget *captureReadBudget
}

func (d *s12CaptureReadDB) Get(key []byte) ([]byte, error) {
	if err := s12Deadline(d.budget.deadline); err != nil {
		return nil, err
	}
	d.budget.reads++
	if d.budget.reads > d.budget.maxReads {
		return nil, errors.New("S12_CAPTURE_READ_COUNT")
	}
	raw, err := d.DB.Get(key)
	if err != nil {
		return nil, errors.New("S12_CAPTURE_DB_READ")
	}
	if len(raw) > s12RecordLimit || len(raw) > d.budget.maxBytes-d.budget.bytes {
		return nil, errors.New("S12_CAPTURE_READ_BOUND")
	}
	d.budget.bytes += len(raw)
	if err := s12Deadline(d.budget.deadline); err != nil {
		return nil, err
	}
	if d.state && len(raw) != 0 {
		switch {
		case string(key) == "stateKey":
			var p cmtstate.State
			err = p.Unmarshal(raw)
		case strings.HasPrefix(string(key), "validatorsKey:"):
			if !captureDependencyKey(key, "validatorsKey:", d.height+2) {
				return nil, errors.New("S12_CAPTURE_STATE_HEIGHT")
			}
			var p cmtstate.ValidatorsInfo
			err = p.Unmarshal(raw)
			if err == nil && (p.LastHeightChanged < 1 || p.LastHeightChanged > d.height+2) {
				err = errors.New("height")
			}
		case strings.HasPrefix(string(key), "consensusParamsKey:"):
			if !captureDependencyKey(key, "consensusParamsKey:", d.height+2) {
				return nil, errors.New("S12_CAPTURE_STATE_HEIGHT")
			}
			var p cmtstate.ConsensusParamsInfo
			err = p.Unmarshal(raw)
			if err == nil && (p.LastHeightChanged < 1 || p.LastHeightChanged > d.height+2) {
				err = errors.New("height")
			}
		}
		if err != nil {
			return nil, errors.New("S12_CAPTURE_STATE_DECODE")
		}
	}
	return raw, nil
}
func captureDependencyKey(key []byte, prefix string, max int64) bool {
	h, e := strconv.ParseInt(strings.TrimPrefix(string(key), prefix), 10, 64)
	return e == nil && h >= 1 && h <= max
}

type s12CaptureStore struct {
	home, guard                 string
	owner                       *os.File
	ownerBefore                 os.FileInfo
	dbs                         []dbm.DB
	directories                 []string
	before                      []map[string]nsrCaptureFile
	protected                   map[string]nsrCaptureFile // Historical campaign-only wrapper state.
	state                       sm.Store
	blocks                      *store.BlockStore
	height                      int64
	budget                      *captureReadBudget
	workDeadline, finalDeadline time.Time
	snapshotCheck               func() error
	closed                      bool
}

func s12CaptureOpen(home, guard string, height int64, workDeadline, finalDeadline time.Time, snapshot func(*s12CaptureStore) (func() error, error)) (*s12CaptureStore, error) {
	if height < 1 || height > s12MaxHeight {
		return nil, errors.New("S12_CAPTURE_HEIGHT")
	}
	return captureOpen(home, guard, height, workDeadline, finalDeadline, s12ReadCalls, s12ReadBytes, snapshot, nil, false)
}

// sourceTotal permits the historical multi-home campaign's aggregate source
// accounting; the operational command always has one home and one local total.
func captureOpen(home, guard string, height int64, workDeadline, finalDeadline time.Time, maxReads, maxBytes int, snapshot func(*s12CaptureStore) (func() error, error), sourceTotal *int64, perDBBudget bool) (opened *s12CaptureStore, err error) {
	if e := s12Deadline(workDeadline); e != nil {
		return nil, e
	}
	for _, path := range []string{home, filepath.Join(home, "data"), guard} {
		if privateDir(path) != nil {
			return nil, errors.New("S12_CAPTURE_HOME_DIRECTORY")
		}
	}
	owner, e := openRegular(filepath.Join(guard, "owner.lock"), syscall.O_RDONLY, true, 1)
	if e != nil {
		return nil, errors.New("S12_CAPTURE_EXISTING_OWNER_LOCK")
	}
	if syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		owner.Close()
		return nil, errors.New("S12_CAPTURE_OWNER_ACTIVE")
	}
	c := &s12CaptureStore{home: home, guard: guard, owner: owner, height: height, workDeadline: workDeadline, finalDeadline: finalDeadline,
		budget: &captureReadBudget{maxReads: maxReads, maxBytes: maxBytes, deadline: workDeadline}}
	defer func() {
		if recover() != nil {
			opened = nil
			err = errors.Join(err, errors.New("S12_CAPTURE_DECODE"))
		}
		if opened == nil {
			err = errors.Join(err, s12Deadline(workDeadline), c.Close(nil))
		}
	}()
	c.ownerBefore, e = owner.Stat()
	if e != nil {
		return nil, errors.New("S12_CAPTURE_OWNER_STAT")
	}
	if snapshot != nil {
		c.snapshotCheck, e = snapshot(c)
		if e != nil {
			return nil, e
		}
	}
	var localTotal int64
	if sourceTotal == nil {
		sourceTotal = &localTotal
	}
	// Inventory both sources completely before either database constructor runs.
	for _, name := range []string{"state", "blockstore"} {
		directory := filepath.Join(home, "data", name+".db")
		c.directories = append(c.directories, directory)
		c.before = append(c.before, nil)
		before, e := captureFingerprint(directory, sourceTotal, workDeadline)
		if e != nil {
			return nil, e
		}
		c.before[len(c.before)-1] = before
	}
	for i, name := range []string{"state", "blockstore"} {
		if e := s12Deadline(workDeadline); e != nil {
			return nil, e
		}
		db, e := dbm.NewGoLevelDBWithOpts(name, filepath.Join(home, "data"), &opt.Options{ReadOnly: true, ErrorIfMissing: true, OpenFilesCacheCapacity: 8, BlockCacheCapacity: 1024 * 1024})
		if e != nil || db == nil {
			return nil, errors.New("S12_CAPTURE_STOPPED_READONLY_DB_REQUIRED")
		}
		c.dbs = append(c.dbs, db)
		budget := c.budget
		if perDBBudget {
			budget = &captureReadBudget{maxReads: maxReads, maxBytes: maxBytes, deadline: workDeadline}
		}
		bounded := &s12CaptureReadDB{DB: db, state: i == 0, height: height, budget: budget}
		if i == 0 {
			c.state = sm.NewStore(bounded, sm.StoreOptions{DiscardABCIResponses: false})
		} else {
			c.blocks = store.NewBlockStore(bounded)
		}
	}
	if e := s12Deadline(workDeadline); e != nil {
		return nil, e
	}
	return c, nil
}

// Close preserves the lease until ALL handles are closed and every possible
// source/context/identity check has been attempted, including partial opens.
func (c *s12CaptureStore) Close(extraCheck func() error) (err error) {
	if c == nil {
		return nil
	}
	if c.closed {
		return errors.New("S12_CAPTURE_ALREADY_CLOSED")
	}
	c.closed = true
	add := func(e error) {
		if e != nil {
			err = errors.Join(err, e)
		}
	}
	add(s12Deadline(c.finalDeadline))
	for _, db := range c.dbs {
		add(captureCheck(func() error {
			if db.Close() != nil {
				return errors.New("S12_CAPTURE_DB_CLOSE")
			}
			return nil
		}))
	}
	var total int64
	for i, directory := range c.directories {
		after, e := captureFingerprint(directory, &total, c.finalDeadline)
		add(e)
		if e != nil || !reflect.DeepEqual(c.before[i], after) {
			add(errors.New("S12_CAPTURE_SOURCE_CHANGED"))
		}
	}
	if c.snapshotCheck != nil {
		add(captureCheck(c.snapshotCheck))
	}
	if extraCheck != nil {
		add(captureCheck(extraCheck))
	}
	if c.owner != nil {
		after, e := c.owner.Stat()
		named, ne := os.Lstat(filepath.Join(c.guard, "owner.lock"))
		if e != nil || ne != nil || !captureSameIdentity(c.ownerBefore, after) || !captureSameIdentity(after, named) {
			add(errors.New("S12_CAPTURE_OWNER_CHANGED"))
		}
		add(s12Deadline(c.finalDeadline))
		if c.owner.Close() != nil {
			add(errors.New("S12_CAPTURE_OWNER_CLOSE"))
		}
	}
	return err
}
func captureCheck(check func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("S12_CAPTURE_CHECK_PANIC")
		}
	}()
	return check()
}
func captureSameIdentity(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || !a.Mode().IsRegular() || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return ok && yok && x.Uid == uint32(os.Geteuid()) && x.Nlink == 1 && x.Uid == y.Uid && x.Nlink == y.Nlink && x.Ctim == y.Ctim
}

// Reuse the maintained original-cohort/power validator for every dependency,
// including scheduled F+2. Public keys alone do not grant membership.
func s12OriginalSets(c *s12CaptureStore, p *operationalProjection, height int64) error {
	if p == nil || p.Rotation != nil || height < 1 || height > s12MaxHeight {
		return errors.New("S12_CAPTURE_ORIGINAL_COHORT")
	}
	keys, e := p.keys()
	if e != nil {
		return e
	}
	return s12AuthoritySets(c, keys, height)
}

func s13EffectiveSets(c *s12CaptureStore, keys operationalKeys, height int64) error {
	if keys.effective < 1 || keys.effective > height || height > s12MaxHeight {
		return errors.New("S13_EFFECTIVE_AUTHORITY")
	}
	return s12AuthoritySets(c, keys, height)
}

func s12AuthoritySets(c *s12CaptureStore, keys operationalKeys, height int64) error {
	for h := int64(1); h <= height+2; h++ {
		vals, e := c.state.LoadValidators(h)
		if e != nil {
			return errors.New("S12_CAPTURE_VALIDATORS")
		}
		if e = captureOriginalSet(keys, vals, h); e != nil {
			return e
		}
		// Eligibility alone allows subsets. The selected effective transition must
		// actually contain its successor, at positive power, in native V(E).
		if h == keys.effective {
			present := false
			for _, v := range vals.Validators {
				if hex.EncodeToString(v.PubKey.Bytes()) == keys.next {
					present = true
				}
			}
			if !present {
				return errors.New("S13_EFFECTIVE_SUCCESSOR_ABSENT")
			}
		}
	}
	return nil
}
func captureOriginalSet(keys operationalKeys, vals *types.ValidatorSet, height int64) error {
	if vals == nil || vals.ValidateBasic() != nil {
		return errors.New("S12_CAPTURE_AUTHORITY")
	}
	rows := make([]operationalPower, 0, len(vals.Validators))
	for _, v := range vals.Validators {
		if v == nil || v.PubKey == nil || v.PubKey.Type() != "ed25519" || !bytes.Equal(v.Address, v.PubKey.Address()) {
			return errors.New("S12_CAPTURE_AUTHORITY")
		}
		rows = append(rows, operationalPower{KeyHex: hex.EncodeToString(v.PubKey.Bytes()), Power: v.VotingPower})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].KeyHex < rows[j].KeyHex })
	checked, e := keys.set(rows, height)
	if e != nil || !operationalEqualSet(checked, vals) {
		return errors.New("S12_CAPTURE_ORIGINAL_COHORT")
	}
	return nil
}

func s12CapturePair(c *s12CaptureStore, gen *types.GenesisDoc, height int64) (block, commit []byte, err error) {
	defer func() {
		if recover() != nil {
			block = nil
			commit = nil
			err = errors.New("S12_CAPTURE_DECODE")
		}
	}()
	if err = s12Deadline(c.workDeadline); err != nil {
		return nil, nil, err
	}
	block, commit, err = captureVerifiedPair(c, gen, height, c.height)
	err = errors.Join(err, s12Deadline(c.workDeadline))
	return
}
func captureVerifiedPair(c *s12CaptureStore, gen *types.GenesisDoc, height int64, maxHeight int64) ([]byte, []byte, error) {
	return captureVerifiedPairWithSets(c, gen, height, maxHeight, nil)
}

func captureVerifiedPairWithSets(c *s12CaptureStore, gen *types.GenesisDoc, height int64, maxHeight int64, sets []*types.ValidatorSet) ([]byte, []byte, error) {
	if height < 1 || height > c.blocks.Height() || height > maxHeight {
		return nil, nil, errors.New("S11_CAPTURE_HEIGHT")
	}
	maximum := 4
	loadSet := c.state.LoadValidators
	if sets != nil {
		maximum = 32
		loadSet = func(at int64) (*types.ValidatorSet, error) {
			if at < 1 || at >= int64(len(sets)) || sets[at] == nil {
				return nil, errors.New("A7_CAPTURE_VALIDATORS")
			}
			return sets[at], nil
		}
	}
	vals, e := loadSet(height)
	if e != nil || vals == nil || len(vals.Validators) < 1 || len(vals.Validators) > maximum {
		return nil, nil, errors.New("S11_CAPTURE_VALIDATORS")
	}
	blockJSON, commitJSON, err := capturePair(c.blocks, height, gen.ChainID, types.MaxDataBytes(gen.ConsensusParams.Block.MaxBytes, gen.ConsensusParams.Evidence.MaxBytes, len(vals.Validators)), maxHeight, s12RecordLimit)
	if err != nil {
		return nil, nil, errors.New("S11_CAPTURE_BLOCK_COMMIT")
	}
	block, meta := c.blocks.LoadBlock(height), c.blocks.LoadBlockMeta(height)
	parts, e := block.MakePartSet(types.BlockPartSizeBytes)
	if e != nil || parts == nil || !parts.Header().Equals(meta.BlockID.PartSetHeader) || !bytes.Equal(block.ValidatorsHash, vals.Hash()) || block.Size() > s12RecordLimit {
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
	next, e := loadSet(height + 1)
	params, pe := c.state.LoadConsensusParams(height)
	if e != nil || next == nil || pe != nil || !reflect.DeepEqual(params, *gen.ConsensusParams) || !bytes.Equal(block.ConsensusHash, params.Hash()) || !bytes.Equal(block.NextValidatorsHash, next.Hash()) {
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
		previousVals, e := loadSet(height - 1)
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

// The schedule records are separate persisted dependencies from stateKey. The
// F+2 record has no exported header, so explicitly join both scheduled records
// to the native state used by the maintained same-tip projection verifier.
func s12ScheduledSets(c *s12CaptureStore, st sm.State) error {
	next, e := c.state.LoadValidators(st.LastBlockHeight + 1)
	later, le := c.state.LoadValidators(st.LastBlockHeight + 2)
	if e != nil || le != nil || !operationalEqualSet(next, st.Validators) || !operationalEqualSet(later, st.NextValidators) {
		return errors.New("S12_CAPTURE_SCHEDULE_JOIN")
	}
	return nil
}
