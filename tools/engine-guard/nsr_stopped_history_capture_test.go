package main

// Test-only stopped public-history exporter. Production explicit source lists
// exclude this file. It opens no key, private signing journal, node or signer.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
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

type nsrCaptureJob struct {
	Schema              string `json:"schema"`
	Run                 string `json:"run"`
	RunID               string `json:"run_id"`
	ManifestSHA256      string `json:"manifest_sha256"`
	CaptureBinarySHA256 string `json:"capture_binary_sha256"`
	EngineGenesisSHA256 string `json:"engine_genesis_sha256"`
	MinimumHead         int64  `json:"minimum_head"`
	OutputDirectory     string `json:"output_directory"`
}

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
type nsrCapturedOperator struct {
	OperatorID      string                    `json:"operator_id"`
	NativeHeight    int64                     `json:"native_height"`
	BlockstoreFiles map[string]nsrCaptureFile `json:"blockstore_files"`
	Files           []nsrCapturedFile         `json:"files"`
}
type nsrCaptureResult struct {
	Schema                      string                `json:"schema"`
	Status                      string                `json:"status"`
	RunID                       string                `json:"run_id"`
	ManifestSHA256              string                `json:"manifest_sha256"`
	CaptureBinarySHA256         string                `json:"capture_binary_sha256"`
	EngineGenesisSHA256         string                `json:"engine_genesis_sha256"`
	MinimumHead                 int64                 `json:"minimum_head"`
	CapturedHeight              int64                 `json:"captured_height"`
	Operators                   []nsrCapturedOperator `json:"operators"`
	OutputBytes                 int64                 `json:"output_bytes"`
	BlockstoreReadOnlyUnchanged bool                  `json:"blockstore_read_only_unchanged"`
	Scope                       string                `json:"scope"`
}

func nsrCaptureFingerprint(directory string, total *int64) (map[string]nsrCaptureFile, error) {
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
		n, readErr := io.Copy(h, io.LimitReader(f, before.Size()+1))
		after, statErr := f.Stat()
		closeErr := f.Close()
		named, nameErr := os.Lstat(path)
		if readErr != nil || statErr != nil || closeErr != nil || nameErr != nil || n != before.Size() ||
			!os.SameFile(before, after) || !os.SameFile(after, named) ||
			after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) || named.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("CAPTURE_DB_CHANGED_DURING_READ")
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

type nsrCaptureStore struct {
	directory string
	db        dbm.DB
	blocks    *store.BlockStore
	before    map[string]nsrCaptureFile
	owner     *os.File
}

func nsrCaptureOpen(home, guardDirectory string, total *int64) (opened *nsrCaptureStore, err error) {
	for _, dir := range []string{home, filepath.Join(home, "data"), guardDirectory} {
		if privateDir(dir) != nil {
			return nil, errors.New("CAPTURE_HOME_DIRECTORY")
		}
	}
	owner, err := openRegular(filepath.Join(guardDirectory, "owner.lock"), syscall.O_RDONLY, true, maxPrivateFile)
	if err != nil {
		return nil, errors.New("CAPTURE_EXISTING_OWNER_LOCK")
	}
	if syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		owner.Close()
		return nil, errors.New("CAPTURE_NATIVE_OWNER_ACTIVE")
	}
	c := &nsrCaptureStore{directory: filepath.Join(home, "data", "blockstore.db"), owner: owner}
	c.before, err = nsrCaptureFingerprint(c.directory, total)
	if err != nil {
		owner.Close()
		return nil, err
	}
	defer func() {
		if recover() != nil {
			opened = nil
			err = errors.New("CAPTURE_DB_DECODE")
		}
		if opened == nil {
			if e := nsrCaptureClose([]*nsrCaptureStore{c}); e != nil {
				err = e
			}
		}
	}()
	// Keep a constructor failure as a concrete nil, never a typed-nil DB interface.
	db, openErr := dbm.NewGoLevelDBWithOpts("blockstore", filepath.Join(home, "data"), &opt.Options{ReadOnly: true, ErrorIfMissing: true, OpenFilesCacheCapacity: 8, BlockCacheCapacity: 1024 * 1024})
	if openErr != nil || db == nil {
		return nil, errors.New("CAPTURE_STOPPED_READONLY_DB_REQUIRED")
	}
	c.db = db
	c.blocks = store.NewBlockStore(c.db)
	return c, nil
}

func nsrCaptureClose(stores []*nsrCaptureStore) error {
	var refusal error
	for _, c := range stores {
		if c.db != nil && c.db.Close() != nil {
			refusal = errors.New("CAPTURE_DB_CLOSE")
		}
	}
	var total int64
	for _, c := range stores {
		after, e := nsrCaptureFingerprint(c.directory, &total)
		if e != nil || !reflect.DeepEqual(c.before, after) {
			refusal = errors.New("CAPTURE_READONLY_SOURCE_CHANGED")
		}
		if c.owner.Close() != nil {
			refusal = errors.New("CAPTURE_OWNER_CLOSE")
		}
	}
	return refusal
}

func nsrCaptureCommonHead(stores []*nsrCaptureStore, minimum int64) (int64, error) {
	if minimum < 1 || minimum > nsrCaptureHeight || len(stores) != 9 {
		return 0, errors.New("CAPTURE_HEAD_ARGUMENT_BOUND")
	}
	var head int64
	for i, c := range stores {
		h := c.blocks.Height()
		if h < minimum || h > nsrCaptureHeight || c.blocks.Base() != 1 {
			return 0, errors.New("CAPTURE_HEAD_FLOOR_BOUND_OR_PRUNED")
		}
		if i == 0 {
			head = h
		} else if h != head {
			return 0, errors.New("CAPTURE_NINE_HEAD_DIVERGENCE")
		}
	}
	return head, nil
}

// Exactly pinned rpc/core/blocks.go semantics: latest uses seen commit and
// canonical=false; earlier heights use the subsequent block's canonical commit.
func nsrCapturePair(bs *store.BlockStore, height int64, chain string, maxData int64) (blockJSON, commitJSON []byte, err error) {
	defer func() {
		if recover() != nil {
			blockJSON = nil
			commitJSON = nil
			err = errors.New("CAPTURE_NATIVE_BLOCK_OR_COMMIT_DECODE")
		}
	}()
	if height < 1 || height > bs.Height() || height > nsrCaptureHeight {
		return nil, nil, errors.New("CAPTURE_HEIGHT_BOUND")
	}
	meta := bs.LoadBlockMeta(height)
	if meta == nil || meta.ValidateBasic() != nil || meta.BlockSize < 1 || meta.BlockSize > nsrCaptureNativeBlock ||
		meta.Header.Height != height || meta.Header.ChainID != chain || meta.BlockID.PartSetHeader.Total < 1 ||
		uint64(meta.BlockID.PartSetHeader.Total) > uint64(nsrCaptureNativeBlock/types.BlockPartSizeBytes) {
		return nil, nil, errors.New("CAPTURE_BLOCK_META_MISSING_OR_BOUND_OR_BINDING")
	}
	block := bs.LoadBlock(height)
	if block == nil || meta == nil || block.ValidateBasic() != nil || block.Height != height || block.ChainID != chain ||
		block.Size() > nsrCaptureNativeBlock || block.Size() != meta.BlockSize || len(block.Txs) != meta.NumTxs || block.Data.Txs.Validate(maxData) != nil || !bytes.Equal(block.Hash(), meta.BlockID.Hash) || !bytes.Equal(block.Hash(), meta.Header.Hash()) {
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

func nsrCaptureRPC(value interface{}, limit int) ([]byte, error) {
	result, e := cmtjson.Marshal(value)
	if e != nil {
		return nil, errors.New("CAPTURE_RPC_ENCODING")
	}
	raw, e := json.Marshal(map[string]interface{}{"jsonrpc": "2.0", "id": -1, "result": json.RawMessage(result)})
	if e != nil || len(raw)+1 > limit {
		return nil, errors.New("CAPTURE_RPC_BYTE_BOUND")
	}
	return append(raw, '\n'), nil
}

func nsrCaptureWrite(directory, name string, raw []byte, total *int64) (nsrCapturedFile, error) {
	if int64(len(raw)) > nsrCaptureTotal-*total {
		return nsrCapturedFile{}, errors.New("CAPTURE_HISTORY_AGGREGATE_BOUND")
	}
	f, err := createPrivate(filepath.Join(directory, name))
	if err != nil {
		return nsrCapturedFile{}, errors.New("CAPTURE_OUTPUT_EXISTS_OR_INVALID")
	}
	n, e := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if e != nil || n != len(raw) || syncErr != nil || closeErr != nil {
		return nsrCapturedFile{}, errors.New("CAPTURE_OUTPUT_WRITE")
	}
	*total += int64(n)
	return nsrCapturedFile{Path: filepath.Join(filepath.Base(directory), name), SHA256: sha(raw), Bytes: n}, nil
}

func nsrCapture(job nsrCaptureJob) (result *nsrCaptureResult, err error) {
	if job.Schema != "cec-nsr-stopped-history-job-v1" || !lowerHex(job.RunID, 16) || !lowerHex(job.ManifestSHA256, 32) ||
		!lowerHex(job.CaptureBinarySHA256, 32) || !lowerHex(job.EngineGenesisSHA256, 32) || job.MinimumHead < 1 || job.MinimumHead > nsrCaptureHeight || privateDir(job.Run) != nil {
		return nil, errors.New("CAPTURE_JOB_BINDING")
	}
	if privateDir(filepath.Join(job.Run, "evidence")) != nil || filepath.Dir(job.OutputDirectory) != filepath.Join(job.Run, "evidence") || privateDir(job.OutputDirectory) != nil {
		return nil, errors.New("CAPTURE_OUTPUT_DIRECTORY")
	}
	items, e := os.ReadDir(job.OutputDirectory)
	if e != nil || len(items) != 0 {
		return nil, errors.New("CAPTURE_OUTPUT_NOT_EMPTY")
	}
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		return nil, errors.New("CAPTURE_SELF_IMAGE")
	}
	h := newNSRCaptureHash()
	n, e := io.Copy(h, io.LimitReader(self, nsrCaptureDBFileBytes+1))
	ce := self.Close()
	if e != nil || ce != nil || n > nsrCaptureDBFileBytes || hex.EncodeToString(h.Sum(nil)) != job.CaptureBinarySHA256 {
		return nil, errors.New("CAPTURE_SELF_IMAGE_PIN")
	}
	manifest, e := readFile(filepath.Join(job.Run, "manifest.json"), false, 4*1024*1024)
	if e != nil || sha(manifest) != job.ManifestSHA256 {
		return nil, errors.New("CAPTURE_MANIFEST_PIN")
	}
	var m map[string]json.RawMessage
	if strictJSON(manifest, &m) != nil {
		return nil, errors.New("CAPTURE_MANIFEST_ENCODING")
	}
	for key, want := range map[string]string{"schema": "cec-lab-manifest-v0", "canonical_path": job.Run, "run_id": job.RunID, "mode": "cec", "engine_genesis_sha256": job.EngineGenesisSHA256} {
		var got string
		if strictJSON(m[key], &got) != nil || got != want {
			return nil, errors.New("CAPTURE_MANIFEST_CONTEXT")
		}
	}
	// Manifest operators carry additional public fields; parse those as maps,
	// then require the exact fixed path fields, without relaxing job parsing.
	var operatorMaps []map[string]json.RawMessage
	if strictJSON(m["validators"], &operatorMaps) != nil || len(operatorMaps) != 9 {
		return nil, errors.New("CAPTURE_NINE_OPERATORS")
	}
	for i, op := range operatorMaps {
		name := fmt.Sprintf("v%03d", i)
		for key, want := range map[string]string{"operator_id": name, "engine_home": "validators/" + name + "/comet-home", "native_guard_directory": "validators/" + name + "/native-guard"} {
			var got string
			if strictJSON(op[key], &got) != nil || got != want {
				return nil, errors.New("CAPTURE_OPERATOR_PATH_BINDING")
			}
		}
	}
	genesisRaw, e := readFile(filepath.Join(job.Run, "engine-genesis.json"), false, 64*1024*1024)
	var gen types.GenesisDoc
	if e != nil || sha(genesisRaw) != job.EngineGenesisSHA256 || cmtjson.Unmarshal(genesisRaw, &gen) != nil || gen.ValidateAndComplete() != nil || len(gen.Validators) != 9 || gen.InitialHeight != 1 || gen.ConsensusParams.Block.MaxBytes != nsrCaptureNativeBlock {
		return nil, errors.New("CAPTURE_FROZEN_GENESIS_CONTRACT")
	}
	maxData := types.MaxDataBytes(gen.ConsensusParams.Block.MaxBytes, gen.ConsensusParams.Evidence.MaxBytes, len(gen.Validators))
	stores := make([]*nsrCaptureStore, 0, 9)
	baselines := make([]map[string]nsrCaptureFile, 0, 9)
	directories := make([]string, 0, 9)
	// All handles close and all source fingerprints are checked on failures too.
	defer func() {
		if closeErr := nsrCaptureClose(stores); closeErr != nil {
			result = nil
			err = closeErr
		}
		var afterTotal int64
		for i, directory := range directories {
			after, e := nsrCaptureFingerprint(directory, &afterTotal)
			if e != nil || !reflect.DeepEqual(baselines[i], after) {
				result = nil
				err = errors.New("CAPTURE_ALL_NINE_SOURCE_CHANGED")
			}
		}
	}()
	var sourceTotal int64
	// Finish all nine bounded baselines before opening ANY native database.
	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("v%03d", i)
		directory := filepath.Join(job.Run, "validators", name, "comet-home", "data", "blockstore.db")
		before, e := nsrCaptureFingerprint(directory, &sourceTotal)
		if e != nil {
			return nil, e
		}
		directories = append(directories, directory)
		baselines = append(baselines, before)
	}
	// The second bounded inventory inside open must match that all-nine bracket.
	sourceTotal = 0
	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("v%03d", i)
		for _, dir := range []string{filepath.Join(job.Run, "validators"), filepath.Join(job.Run, "validators", name)} {
			if privateDir(dir) != nil {
				return nil, errors.New("CAPTURE_OPERATOR_DIRECTORY")
			}
		}
		c, e := nsrCaptureOpen(filepath.Join(job.Run, "validators", name, "comet-home"), filepath.Join(job.Run, "validators", name, "native-guard"), &sourceTotal)
		if e != nil {
			return nil, e
		}
		stores = append(stores, c)
		if !reflect.DeepEqual(baselines[i], c.before) {
			return nil, errors.New("CAPTURE_SOURCE_CHANGED_BEFORE_OPEN")
		}
	}
	head, e := nsrCaptureCommonHead(stores, job.MinimumHead)
	if e != nil {
		return nil, e
	}
	result = &nsrCaptureResult{Schema: "cec-nsr-stopped-history-capture-v1", Status: "CAPTURED_PUBLIC_HISTORY_NOT_REPLAY_VERIFIED", RunID: job.RunID, ManifestSHA256: job.ManifestSHA256, CaptureBinarySHA256: job.CaptureBinarySHA256, EngineGenesisSHA256: job.EngineGenesisSHA256, MinimumHead: job.MinimumHead, CapturedHeight: head, BlockstoreReadOnlyUnchanged: true, Scope: "Stopped public native history only; strict native observer and genuine CEC replay/census remain required"}
	for i, c := range stores {
		name := fmt.Sprintf("v%03d", i)
		dir := filepath.Join(job.OutputDirectory, name)
		if os.Mkdir(dir, 0700) != nil {
			return nil, errors.New("CAPTURE_OUTPUT_OPERATOR_DIRECTORY")
		}
		op := nsrCapturedOperator{OperatorID: name, NativeHeight: c.blocks.Height(), BlockstoreFiles: c.before, Files: make([]nsrCapturedFile, 0, head*2)}
		for height := int64(1); height <= head; height++ {
			block, commit, e := nsrCapturePair(c.blocks, height, gen.ChainID, maxData)
			if e != nil {
				return nil, e
			}
			for _, part := range []struct {
				name string
				raw  []byte
			}{{fmt.Sprintf("block-%d.json", height), block}, {fmt.Sprintf("commit-%d.json", height), commit}} {
				file, e := nsrCaptureWrite(dir, part.name, part.raw, &result.OutputBytes)
				if e != nil {
					return nil, e
				}
				op.Files = append(op.Files, file)
			}
		}
		if syncDirectory(dir, osDisk{}, "capture_operator") != nil {
			return nil, errors.New("CAPTURE_OUTPUT_SYNC")
		}
		result.Operators = append(result.Operators, op)
	}
	return result, nil
}

func TestNSRStoppedHistoryCapture(t *testing.T) {
	path := os.Getenv("CEC_NSR_STOPPED_HISTORY_JOB")
	if path == "" {
		t.Skip("stopped private capture job not supplied")
	}
	defer func() {
		if recover() != nil {
			t.Fatal("CAPTURE_NATIVE_DECODER_PANIC_REDACTED")
		}
	}()
	raw, err := readFile(path, true, maxPrivateFile)
	var job nsrCaptureJob
	if err != nil || strictJSON(raw, &job) != nil {
		t.Fatal("CAPTURE_JOB_INVALID")
	}
	result, err := nsrCapture(job)
	if err != nil {
		t.Fatal("CAPTURE_STOPPED_HISTORY_REFUSED")
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal("CAPTURE_RESULT_ENCODING")
	}
	// Capture result is published only after all stores closed and checked.
	total := result.OutputBytes
	if _, err = nsrCaptureWrite(job.OutputDirectory, "capture.json", append(encoded, '\n'), &total); err != nil {
		t.Fatal("CAPTURE_RESULT_WRITE")
	}
	if syncDirectory(job.OutputDirectory, osDisk{}, "capture_complete") != nil {
		t.Fatal("CAPTURE_RESULT_SYNC")
	}
}

// Every synthetic database is newly created in a private temporary directory.
// These fixtures never use native signing state or any retained run path.
type nsrSyntheticHistory struct {
	genesis *types.GenesisDoc
	set     *types.ValidatorSet
	blocks  []*types.Block
	commits []*types.Commit
}

func nsrSyntheticSignedHistory(t *testing.T, count int) nsrSyntheticHistory {
	t.Helper()
	keys := map[string]ed25519.PrivKey{}
	vals := make([]*types.Validator, 0, 9)
	for i := 0; i < 9; i++ {
		key := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("disposable-nsr-capture-fixture-%d", i)))
		keys[string(key.PubKey().Address())] = key
		vals = append(vals, types.NewValidator(key.PubKey(), 1))
	}
	set := types.NewValidatorSet(vals)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = nsrCaptureNativeBlock
	gen := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: "cec-nsr-stopped-history-synthetic", InitialHeight: 1, ConsensusParams: params}
	for _, v := range set.Validators {
		gen.Validators = append(gen.Validators, types.GenesisValidator{Address: v.Address, PubKey: v.PubKey, Power: v.VotingPower})
	}
	if gen.ValidateAndComplete() != nil {
		t.Fatal("synthetic genesis invalid")
	}
	out := nsrSyntheticHistory{genesis: gen, set: set}
	last := &types.Commit{}
	var previous types.BlockID
	for h := int64(1); h <= int64(count); h++ {
		txs := []types.Tx{types.Tx("public-disposable-capture-fixture")}
		if h == int64(count) {
			txs = nil
		} // Genuine signed empty tail, as in NSR17.
		block := types.MakeBlock(h, txs, last, nil)
		block.ChainID = gen.ChainID
		block.Time = gen.GenesisTime.Add(time.Duration(h-1) * time.Second)
		block.LastBlockID = previous
		block.ValidatorsHash = set.Hash()
		block.NextValidatorsHash = set.Hash()
		block.ConsensusHash = params.Hash()
		block.ProposerAddress = set.Validators[0].Address
		block.AppHash = bytes.Repeat([]byte{1}, 32)
		block.LastResultsHash = types.NewResults(nil).Hash()
		if block.ValidateBasic() != nil {
			t.Fatal("synthetic block invalid")
		}
		parts, e := block.MakePartSet(types.BlockPartSizeBytes)
		if e != nil {
			t.Fatal("synthetic parts invalid")
		}
		id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
		commit := &types.Commit{Height: h, Round: 0, BlockID: id}
		for i, v := range set.Validators {
			vote := &types.Vote{Type: cmtproto.PrecommitType, Height: h, Round: 0, BlockID: id, Timestamp: block.Time, ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
			sig, e := keys[string(v.Address)].Sign(types.VoteSignBytes(gen.ChainID, vote.ToProto()))
			if e != nil {
				t.Fatal("synthetic signature failed")
			}
			commit.Signatures = append(commit.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: vote.Timestamp, Signature: sig})
		}
		if set.VerifyCommit(gen.ChainID, id, h, commit) != nil {
			t.Fatal("synthetic genuine commit invalid")
		}
		out.blocks = append(out.blocks, block)
		out.commits = append(out.commits, commit)
		last = commit
		previous = id
	}
	return out
}

func nsrSyntheticStore(t *testing.T, base string, history nsrSyntheticHistory) (string, string) {
	t.Helper()
	home := filepath.Join(base, "comet-home")
	guard := filepath.Join(base, "native-guard")
	for _, dir := range []string{home, filepath.Join(home, "data"), guard} {
		if os.Mkdir(dir, 0700) != nil {
			t.Fatal("synthetic directory")
		}
	}
	if os.WriteFile(filepath.Join(guard, "owner.lock"), nil, 0600) != nil {
		t.Fatal("synthetic owner lock")
	}
	db, e := dbm.NewGoLevelDB("blockstore", filepath.Join(home, "data"))
	if e != nil {
		t.Fatal("synthetic database")
	}
	bs := store.NewBlockStore(db)
	for i, block := range history.blocks {
		parts, e := block.MakePartSet(types.BlockPartSizeBytes)
		if e != nil {
			t.Fatal("synthetic parts")
		}
		bs.SaveBlock(block, parts, history.commits[i])
	}
	if db.Close() != nil {
		t.Fatal("synthetic close")
	}
	directory := filepath.Join(home, "data", "blockstore.db")
	if os.Chmod(directory, 0700) != nil {
		t.Fatal("synthetic db mode")
	}
	items, e := os.ReadDir(directory)
	if e != nil {
		t.Fatal("synthetic roster")
	}
	for _, item := range items {
		if os.Chmod(filepath.Join(directory, item.Name()), 0600) != nil {
			t.Fatal("synthetic db file mode")
		}
	}
	return home, guard
}

func nsrSyntheticCaptureJob(t *testing.T, history nsrSyntheticHistory) nsrCaptureJob {
	t.Helper()
	run := t.TempDir()
	// Pinned testing.TempDir creates its child with0777, filtered by umask.
	// Only this newly owned synthetic run is tightened; host umask is unchanged.
	if os.Chmod(run, 0700) != nil {
		t.Fatal("synthetic private run mode")
	}
	for _, name := range []string{"validators", "evidence"} {
		if os.Mkdir(filepath.Join(run, name), 0700) != nil {
			t.Fatal("synthetic run directory")
		}
	}
	ops := make([]map[string]interface{}, 0, 9)
	for i := 0; i < 9; i++ {
		name := fmt.Sprintf("v%03d", i)
		base := filepath.Join(run, "validators", name)
		if os.Mkdir(base, 0700) != nil {
			t.Fatal("synthetic operator directory")
		}
		nsrSyntheticStore(t, base, history)
		ops = append(ops, map[string]interface{}{"operator_id": name, "engine_home": "validators/" + name + "/comet-home", "native_guard_directory": "validators/" + name + "/native-guard", "extra_public_field": "retained"})
	}
	genesis, e := cmtjson.Marshal(history.genesis)
	if e != nil {
		t.Fatal("synthetic genesis encoding")
	}
	if os.WriteFile(filepath.Join(run, "engine-genesis.json"), genesis, 0600) != nil {
		t.Fatal("synthetic genesis write")
	}
	id := "00112233445566778899aabbccddeeff"
	manifest, e := json.Marshal(map[string]interface{}{"schema": "cec-lab-manifest-v0", "canonical_path": run, "mode": "cec", "run_id": id, "engine_genesis_sha256": sha(genesis), "validators": ops})
	if e != nil || os.WriteFile(filepath.Join(run, "manifest.json"), manifest, 0600) != nil {
		t.Fatal("synthetic manifest")
	}
	output := filepath.Join(run, "evidence", "stopped-capture")
	if os.Mkdir(output, 0700) != nil {
		t.Fatal("synthetic output")
	}
	image, e := os.Open("/proc/self/exe")
	if e != nil {
		t.Fatal("synthetic self image")
	}
	h := newNSRCaptureHash()
	_, e = io.Copy(h, image)
	ce := image.Close()
	if e != nil || ce != nil {
		t.Fatal("synthetic self digest")
	}
	return nsrCaptureJob{Schema: "cec-nsr-stopped-history-job-v1", Run: run, RunID: id, ManifestSHA256: sha(manifest), CaptureBinarySHA256: hex.EncodeToString(h.Sum(nil)), EngineGenesisSHA256: sha(genesis), MinimumHead: 1, OutputDirectory: output}
}

func TestNSRStoppedHistorySyntheticSignedCapture(t *testing.T) {
	history := nsrSyntheticSignedHistory(t, 3)
	job := nsrSyntheticCaptureJob(t, history)
	job.MinimumHead = 2 // A final empty block after live floor is captured, not lost.
	result, err := nsrCapture(job)
	if err != nil {
		// Print only this finite vocabulary of fixed helper classes. Never dump
		// the job, result, underlying decoder error, paths or DB content.
		switch err.Error() {
		case "CAPTURE_ALL_NINE_SOURCE_CHANGED",
			"CAPTURE_BLOCK_META_MISSING_OR_BOUND_OR_BINDING",
			"CAPTURE_BLOCK_MISSING_OR_BOUND_OR_BINDING",
			"CAPTURE_COMMIT_MISSING_OR_BINDING",
			"CAPTURE_DB_AGGREGATE_BOUND",
			"CAPTURE_DB_CHANGED_DURING_READ",
			"CAPTURE_DB_CLOSE",
			"CAPTURE_DB_DECODE",
			"CAPTURE_DB_DIRECTORY",
			"CAPTURE_DB_DIRECTORY_STAT",
			"CAPTURE_DB_FILE_COUNT",
			"CAPTURE_DB_FILE_METADATA",
			"CAPTURE_DB_FILE_OWNER",
			"CAPTURE_DB_FILE_STAT",
			"CAPTURE_EXISTING_LOCK_REQUIRED",
			"CAPTURE_EXISTING_OWNER_LOCK",
			"CAPTURE_FROZEN_GENESIS_CONTRACT",
			"CAPTURE_HEAD_ARGUMENT_BOUND",
			"CAPTURE_HEAD_FLOOR_BOUND_OR_PRUNED",
			"CAPTURE_HEIGHT_BOUND",
			"CAPTURE_HISTORY_AGGREGATE_BOUND",
			"CAPTURE_HOME_DIRECTORY",
			"CAPTURE_JOB_BINDING",
			"CAPTURE_MANIFEST_CONTEXT",
			"CAPTURE_MANIFEST_ENCODING",
			"CAPTURE_MANIFEST_PIN",
			"CAPTURE_NATIVE_BLOCK_OR_COMMIT_DECODE",
			"CAPTURE_NATIVE_OWNER_ACTIVE",
			"CAPTURE_NINE_HEAD_DIVERGENCE",
			"CAPTURE_NINE_OPERATORS",
			"CAPTURE_OPERATOR_DIRECTORY",
			"CAPTURE_OPERATOR_PATH_BINDING",
			"CAPTURE_OUTPUT_DIRECTORY",
			"CAPTURE_OUTPUT_EXISTS_OR_INVALID",
			"CAPTURE_OUTPUT_NOT_EMPTY",
			"CAPTURE_OUTPUT_OPERATOR_DIRECTORY",
			"CAPTURE_OUTPUT_SYNC",
			"CAPTURE_OUTPUT_WRITE",
			"CAPTURE_OWNER_CLOSE",
			"CAPTURE_READONLY_SOURCE_CHANGED",
			"CAPTURE_RPC_BYTE_BOUND",
			"CAPTURE_RPC_ENCODING",
			"CAPTURE_SELF_IMAGE",
			"CAPTURE_SELF_IMAGE_PIN",
			"CAPTURE_SOURCE_CHANGED_BEFORE_OPEN",
			"CAPTURE_STOPPED_READONLY_DB_REQUIRED":
			t.Fatal(err.Error())
		default:
			t.Fatal("SYNTHETIC_CAPTURE_ERROR_CLASS_UNRECOGNIZED")
		}
	}
	if result == nil {
		t.Fatal("SYNTHETIC_CAPTURE_RESULT_MISSING")
	}
	if result.CapturedHeight != 3 {
		t.Fatal("SYNTHETIC_CAPTURE_HEAD_MISMATCH")
	}
	if len(result.Operators) != 9 {
		t.Fatal("SYNTHETIC_CAPTURE_OPERATOR_COUNT_MISMATCH")
	}
	if !result.BlockstoreReadOnlyUnchanged {
		t.Fatal("SYNTHETIC_CAPTURE_PRESERVATION_MISMATCH")
	}
	for _, op := range result.Operators {
		if op.NativeHeight != 3 || len(op.Files) != 6 {
			t.Fatal("synthetic complete inventory")
		}
		for h := int64(1); h <= 3; h++ {
			path := filepath.Join(job.OutputDirectory, op.OperatorID, fmt.Sprintf("commit-%d.json", h))
			raw, e := os.ReadFile(path)
			var envelope map[string]json.RawMessage
			var signed coretypes.ResultCommit
			if e != nil || json.Unmarshal(raw, &envelope) != nil || cmtjson.Unmarshal(envelope["result"], &signed) != nil || signed.CanonicalCommit != (h < 3) || history.set.VerifyCommit(history.genesis.ChainID, history.commits[h-1].BlockID, h, signed.Commit) != nil {
				t.Fatal("synthetic RPC exact signed commit")
			}
		}
	}
	// Existing exported files can never be silently overwritten/reused.
	if _, e := nsrCapture(job); e == nil {
		t.Fatal("nonempty output accepted")
	}
}

func TestNSRStoppedHistorySyntheticReadOnlyAndLocks(t *testing.T) {
	history := nsrSyntheticSignedHistory(t, 2)
	for _, scenario := range []string{"read_only", "live_leveldb", "owner_active", "missing_lock", "symlink_lock", "wrong_owner_mode"} {
		t.Run(scenario, func(t *testing.T) {
			home, guard := nsrSyntheticStore(t, t.TempDir(), history)
			dir := filepath.Join(home, "data", "blockstore.db")
			var beforeTotal int64
			before, e := nsrCaptureFingerprint(dir, &beforeTotal)
			if e != nil {
				t.Fatal("synthetic fingerprint")
			}
			var competing dbm.DB
			var owner *os.File
			switch scenario {
			case "live_leveldb":
				competing, e = dbm.NewGoLevelDB("blockstore", filepath.Join(home, "data"))
				if e != nil {
					t.Fatal("synthetic live db")
				}
				defer competing.Close()
			case "owner_active":
				owner, e = os.Open(filepath.Join(guard, "owner.lock"))
				if e != nil || syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
					t.Fatal("synthetic live owner")
				}
				defer owner.Close()
			case "missing_lock":
				if os.Remove(filepath.Join(dir, "LOCK")) != nil {
					t.Fatal("synthetic remove lock")
				}
			case "symlink_lock":
				if os.Remove(filepath.Join(dir, "LOCK")) != nil || os.Symlink(filepath.Join(guard, "owner.lock"), filepath.Join(dir, "LOCK")) != nil {
					t.Fatal("synthetic symlink")
				}
			case "wrong_owner_mode":
				if os.Chmod(filepath.Join(guard, "owner.lock"), 0644) != nil {
					t.Fatal("synthetic permission")
				}
			}
			if scenario == "live_leveldb" {
				// The competing writable fixture opened before this baseline;
				// assert only the refused read-only attempt leaves it unchanged.
				var attemptTotal int64
				before, e = nsrCaptureFingerprint(dir, &attemptTotal)
				if e != nil {
					t.Fatal("synthetic live attempt baseline")
				}
			}
			var total int64
			c, e := nsrCaptureOpen(home, guard, &total)
			if scenario != "read_only" {
				if e == nil {
					nsrCaptureClose([]*nsrCaptureStore{c})
					t.Fatal("unsafe capture open accepted")
				}
				if scenario == "missing_lock" {
					if _, e := os.Lstat(filepath.Join(dir, "LOCK")); !os.IsNotExist(e) {
						t.Fatal("missing lock created")
					}
				}
				if scenario == "live_leveldb" {
					if e.Error() != "CAPTURE_STOPPED_READONLY_DB_REQUIRED" {
						t.Fatal("live DB failure classification")
					}
					released, ownerErr := os.Open(filepath.Join(guard, "owner.lock"))
					if ownerErr != nil {
						t.Fatal("synthetic owner reopen")
					}
					lockErr := syscall.Flock(int(released.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
					closeErr := released.Close()
					if lockErr != nil || closeErr != nil {
						t.Fatal("failed DB open retained owner lock")
					}
					var afterTotal int64
					after, fingerprintErr := nsrCaptureFingerprint(dir, &afterTotal)
					if fingerprintErr != nil || !reflect.DeepEqual(before, after) {
						t.Fatal("failed DB open changed source")
					}
				}
				return
			}
			if e != nil {
				t.Fatal("readonly open rejected")
			}
			if e = c.db.Set([]byte("forbidden-write"), []byte("no")); e == nil {
				t.Fatal("readonly db write accepted")
			}
			if _, _, e = nsrCapturePair(c.blocks, 2, history.genesis.ChainID, 1<<20); e != nil {
				t.Fatal("readonly signed pair rejected")
			}
			if nsrCaptureClose([]*nsrCaptureStore{c}) != nil {
				t.Fatal("source mutated during readonly capture")
			}
			var afterTotal int64
			after, e := nsrCaptureFingerprint(dir, &afterTotal)
			if e != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("source changed")
			}
		})
	}
}

func TestNSRStoppedHistorySyntheticMissingCorruptCommitAndBounds(t *testing.T) {
	for _, scenario := range []string{"missing_canonical", "missing_seen", "truncated_seen", "wrong_commit_height", "oversized_meta", "wrong_chain", "data_bound", "height_bound"} {
		t.Run(scenario, func(t *testing.T) {
			history := nsrSyntheticSignedHistory(t, 2)
			home, guard := nsrSyntheticStore(t, t.TempDir(), history)
			height := int64(2)
			chain := history.genesis.ChainID
			maxData := int64(1 << 20)
			if scenario == "missing_canonical" || scenario == "missing_seen" || scenario == "truncated_seen" || scenario == "wrong_commit_height" || scenario == "oversized_meta" {
				db, e := dbm.NewGoLevelDB("blockstore", filepath.Join(home, "data"))
				if e != nil {
					t.Fatal("synthetic mutation db")
				}
				switch scenario {
				case "missing_canonical":
					height = 1
					e = db.DeleteSync([]byte("C:1"))
				case "missing_seen":
					e = db.DeleteSync([]byte("SC:2"))
				case "truncated_seen":
					e = db.SetSync([]byte("SC:2"), []byte{0xff})
				case "wrong_commit_height":
					e = store.NewBlockStore(db).SaveSeenCommit(2, history.commits[0])
				case "oversized_meta":
					meta := store.NewBlockStore(db).LoadBlockMeta(2).ToProto()
					meta.BlockSize = nsrCaptureNativeBlock + 1
					raw, marshalErr := meta.Marshal()
					if marshalErr != nil {
						t.Fatal("synthetic oversized meta")
					}
					e = db.SetSync([]byte("H:2"), raw)
				}
				if e != nil || db.Close() != nil {
					t.Fatal("synthetic mutation failed")
				}
			}
			if scenario == "wrong_chain" {
				chain = "wrong-public-chain"
			}
			if scenario == "data_bound" {
				height = 1
				maxData = 1
			}
			if scenario == "height_bound" {
				height = nsrCaptureHeight + 1
			}
			var total int64
			c, e := nsrCaptureOpen(home, guard, &total)
			if e != nil {
				t.Fatal("synthetic open")
			}
			if _, _, e = nsrCapturePair(c.blocks, height, chain, maxData); e == nil {
				t.Fatal("incomplete/mismatched history accepted")
			}
			if nsrCaptureClose([]*nsrCaptureStore{c}) != nil {
				t.Fatal("refused capture changed source")
			}
		})
	}
	// Arithmetic/output boundary coverage uses tiny bytes, not GiB allocations.
	dir := t.TempDir()
	total := nsrCaptureTotal
	if _, e := nsrCaptureWrite(dir, "too-large.json", []byte{1}, &total); e == nil {
		t.Fatal("aggregate overflow accepted")
	}
	if _, e := os.Lstat(filepath.Join(dir, "too-large.json")); !os.IsNotExist(e) {
		t.Fatal("overflow created output")
	}
	var job nsrCaptureJob
	encoded, e := nsrCaptureRPC(coretypes.ResultBlock{}, nsrCaptureBlockJSON)
	if e != nil {
		t.Fatal("synthetic RPC encoding")
	}
	if _, e := nsrCaptureRPC(coretypes.ResultBlock{}, len(encoded)); e != nil {
		t.Fatal("exact RPC byte boundary rejected")
	}
	if _, e := nsrCaptureRPC(coretypes.ResultBlock{}, len(encoded)-1); e == nil {
		t.Fatal("RPC byte overflow accepted")
	}
	for _, raw := range []string{`{"schema":"x","schema":"y"}`, `{"unknown":1}`, `{"minimum_head":1.5}`} {
		if strictJSON([]byte(raw), &job) == nil {
			t.Fatal("malformed bounded job accepted")
		}
	}
}

func TestNSRStoppedHistorySyntheticHeadConvergence(t *testing.T) {
	history := nsrSyntheticSignedHistory(t, 2)
	stores := make([]*nsrCaptureStore, 0, 9)
	var total int64
	for i := 0; i < 9; i++ {
		fixture := history
		if i == 8 {
			fixture.blocks = fixture.blocks[:1]
			fixture.commits = fixture.commits[:1]
		}
		home, guard := nsrSyntheticStore(t, t.TempDir(), fixture)
		c, e := nsrCaptureOpen(home, guard, &total)
		if e != nil {
			t.Fatal("synthetic head store")
		}
		stores = append(stores, c)
	}
	defer func() {
		if nsrCaptureClose(stores) != nil {
			t.Fatal("head mismatch changed source")
		}
	}()
	for _, minimum := range []int64{0, 1, 2, nsrCaptureHeight + 1} {
		if _, e := nsrCaptureCommonHead(stores, minimum); e == nil {
			t.Fatal("divergent/out-of-bound head accepted")
		}
	}
}

func TestNSRStoppedHistorySyntheticMetadataRestoreRefused(t *testing.T) {
	home, guard := nsrSyntheticStore(t, t.TempDir(), nsrSyntheticSignedHistory(t, 1))
	var total int64
	c, e := nsrCaptureOpen(home, guard, &total)
	if e != nil {
		t.Fatal("synthetic metadata open")
	}
	lock := filepath.Join(home, "data", "blockstore.db", "LOCK")
	// Restore the exact old mode/content/mtime: ctime must still detect it.
	if os.Chmod(lock, 0400) != nil || os.Chmod(lock, 0600) != nil {
		t.Fatal("synthetic metadata restoration")
	}
	if nsrCaptureClose([]*nsrCaptureStore{c}) == nil {
		t.Fatal("ctime-only metadata change accepted")
	}
}

func TestNSRStoppedHistorySyntheticCanonicalRunBinding(t *testing.T) {
	job := nsrSyntheticCaptureJob(t, nsrSyntheticSignedHistory(t, 1))
	raw, e := os.ReadFile(filepath.Join(job.Run, "manifest.json"))
	var manifest map[string]interface{}
	if e != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatal("synthetic manifest load")
	}
	manifest["canonical_path"] = filepath.Join(job.Run, "copied-run")
	raw, e = json.Marshal(manifest)
	if e != nil || os.WriteFile(filepath.Join(job.Run, "manifest.json"), raw, 0600) != nil {
		t.Fatal("synthetic canonical path mutation")
	}
	job.ManifestSHA256 = sha(raw)
	if _, e := nsrCapture(job); e == nil {
		t.Fatal("copied canonical manifest accepted")
	}
	items, e := os.ReadDir(job.OutputDirectory)
	if e != nil || len(items) != 0 {
		t.Fatal("context refusal created output")
	}
}
