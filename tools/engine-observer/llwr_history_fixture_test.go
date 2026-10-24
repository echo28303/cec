package main

// Offline fixture construction, excluded from production explicit source lists.
// Native keys are fresh, fixture-only, held in memory, and never serialized.
// The Rust driver supplies CEC bytes and state transitions; this builder does
// not establish their monetary validity. Qualification must independently run
// the production native verifier and the genuine common CEC replay evaluator.
import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

const llwrFixtureHeights = 8192
const llwrScheduleLineBytes = 1024 * 1024
const llwrScheduleBytes = 32 * 1024 * 1024
const llwrFixtureBytes = 512 * 1024 * 1024

//go:embed llwr_history_fixture_test.go
var llwrBuilderSource []byte

//go:embed main.go
var llwrObserverSource []byte

func llwrCanonical(path string, allowMissingLeaf bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("LLWR_CANONICAL_PATH")
	}
	current := path
	for {
		info, err := os.Lstat(current)
		if err != nil && !(allowMissingLeaf && current == path && os.IsNotExist(err)) {
			return errors.New("LLWR_PATH_METADATA")
		}
		if err == nil && info.Mode()&os.ModeSymlink != 0 {
			return errors.New("LLWR_PATH_SYMLINK")
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return nil
}

type llwrScheduleRow struct {
	Schema           string   `json:"schema"`
	Height           int64    `json:"height"`
	HeaderAppHashHex string   `json:"header_app_hash_hex"`
	PostAppHashHex   string   `json:"post_app_hash_hex"`
	EntriesHex       []string `json:"entries_hex"`
}

type llwrCECFixture struct {
	Schema            string  `json:"schema"`
	ChainID           string  `json:"chain_id"`
	ConfigHashHex     string  `json:"config_hash_hex"`
	GenesisAppHashHex string  `json:"genesis_app_hash_hex"`
	Heights           int64   `json:"heights"`
	MonetaryHeights   []int64 `json:"monetary_heights"`
}

func llwrHex(raw string, bytesLimit int) ([]byte, error) {
	if len(raw) > 2*bytesLimit || len(raw)%2 != 0 {
		return nil, errors.New("LLWR_HEX_BOUND")
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || hex.EncodeToString(decoded) != raw {
		return nil, errors.New("LLWR_CANONICAL_HEX")
	}
	return decoded, nil
}

func llwrHash(raw string) ([]byte, error) {
	decoded, err := llwrHex(raw, 32)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("LLWR_HASH_SHAPE")
	}
	return decoded, nil
}

func llwrRead(path string, maximum int64) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("LLWR_INPUT_OPEN")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximum || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("LLWR_INPUT_BOUND")
	}
	native, ok := info.Sys().(*syscall.Stat_t)
	if !ok || native.Uid != uint32(os.Getuid()) {
		return nil, errors.New("LLWR_INPUT_OWNER")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) > maximum {
		return nil, errors.New("LLWR_INPUT_BOUND")
	}
	return raw, nil
}

func llwrDecode(raw []byte, target interface{}) error {
	shape := json.NewDecoder(bytes.NewReader(raw))
	shape.UseNumber()
	if llwrUniqueJSON(shape, 0) != nil {
		return errors.New("LLWR_JSON_SHAPE")
	}
	if _, err := shape.Token(); err != io.EOF {
		return errors.New("LLWR_JSON_TRAILING")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return errors.New("LLWR_JSON_SHAPE")
	}
	if decoder.Decode(new(interface{})) != io.EOF {
		return errors.New("LLWR_JSON_TRAILING")
	}
	return nil
}

// encoding/json's struct decoder otherwise accepts duplicate known fields.
// Walk finite input first, rejecting duplicate names rather than choosing one.
func llwrUniqueJSON(decoder *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("LLWR_JSON_SHAPE")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			key, err := decoder.Token()
			name, isString := key.(string)
			if err != nil || !isString || len(seen) >= 32 {
				return errors.New("LLWR_JSON_SHAPE")
			}
			if _, exists := seen[name]; exists {
				return errors.New("LLWR_JSON_SHAPE")
			}
			seen[name] = struct{}{}
			if err := llwrUniqueJSON(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := llwrUniqueJSON(decoder, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("LLWR_JSON_SHAPE")
	}
	closing, err := decoder.Token()
	if err != nil || delimiter == '{' && closing != json.Delim('}') || delimiter == '[' && closing != json.Delim(']') {
		return errors.New("LLWR_JSON_SHAPE")
	}
	return nil
}

func llwrReadSchedule(path string, initialHash []byte, count int64, requireMonetary bool) ([]llwrScheduleRow, error) {
	if count < 1 || count > llwrFixtureHeights || len(initialHash) != 32 {
		return nil, errors.New("LLWR_SCHEDULE_BOUND")
	}
	raw, err := llwrRead(path, llwrScheduleBytes)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("LLWR_SCHEDULE_TRUNCATED")
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), llwrScheduleLineBytes)
	rows := make([]llwrScheduleRow, 0, count)
	previous := initialHash
	for scanner.Scan() {
		var row llwrScheduleRow
		if int64(len(rows)) >= count || llwrDecode(scanner.Bytes(), &row) != nil {
			return nil, errors.New("LLWR_SCHEDULE_SHAPE")
		}
		before, e1 := llwrHash(row.HeaderAppHashHex)
		after, e2 := llwrHash(row.PostAppHashHex)
		if row.Schema != "cec-llwr-signed-schedule-row-v1" || row.Height != int64(len(rows))+1 || e1 != nil || e2 != nil || !bytes.Equal(before, previous) || len(row.EntriesHex) > 16 {
			return nil, errors.New("LLWR_SCHEDULE_CONTINUITY")
		}
		monetary := row.Height == 4095 || row.Height == 4096 || row.Height == 4097 || row.Height == 8192
		if requireMonetary && ((monetary && len(row.EntriesHex) != 1) || (!monetary && len(row.EntriesHex) != 0)) {
			return nil, errors.New("LLWR_MONETARY_SCHEDULE")
		}
		for _, entry := range row.EntriesHex {
			value, e := llwrHex(entry, 512*1024)
			if e != nil || len(value) == 0 {
				return nil, errors.New("LLWR_ENTRY_BOUND")
			}
		}
		previous = after
		rows = append(rows, row)
	}
	if scanner.Err() != nil || int64(len(rows)) != count {
		return nil, errors.New("LLWR_SCHEDULE_COUNT")
	}
	return rows, nil
}

func llwrWrite(path string, raw []byte) error {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return errors.New("LLWR_OUTPUT_EXISTS_OR_IO")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	written, err := file.Write(raw)
	if err != nil || written != len(raw) || file.Sync() != nil {
		return errors.New("LLWR_OUTPUT_WRITE")
	}
	return nil
}

func llwrKeys() ([]types.GenesisValidator, map[string]ed25519.PrivKey) {
	validators := make([]types.GenesisValidator, 4)
	keys := make(map[string]ed25519.PrivKey, 4)
	for index := range validators {
		key := ed25519.GenPrivKey()
		validators[index] = types.GenesisValidator{Address: key.PubKey().Address(), PubKey: key.PubKey(), Power: 10}
		keys[string(key.PubKey().Address())] = key
	}
	return validators, keys
}

func llwrCommit(chain string, height int64, blockID types.BlockID, roster *types.ValidatorSet, keys map[string]ed25519.PrivKey, timestamp time.Time) (*types.Commit, error) {
	commit := &types.Commit{Height: height, Round: 0, BlockID: blockID, Signatures: make([]types.CommitSig, len(roster.Validators))}
	for index, validator := range roster.Validators {
		vote := &types.Vote{Type: cmtproto.PrecommitType, Height: height, Round: 0, BlockID: blockID, Timestamp: timestamp, ValidatorAddress: validator.Address, ValidatorIndex: int32(index)}
		key, present := keys[string(validator.Address)]
		if !present {
			return nil, errors.New("LLWR_FIXTURE_KEY_MISSING")
		}
		var err error
		vote.Signature, err = key.Sign(types.VoteSignBytes(chain, vote.ToProto()))
		if err != nil {
			return nil, errors.New("LLWR_FIXTURE_SIGNING")
		}
		commit.Signatures[index] = vote.CommitSig()
	}
	if roster.VerifyCommit(chain, blockID, height, commit) != nil {
		return nil, errors.New("LLWR_CONSTRUCTED_COMMIT_REJECTED")
	}
	return commit, nil
}

func llwrBuildBlocks(genesis *types.GenesisDoc, roster *types.ValidatorSet, keys map[string]ed25519.PrivKey, rows []llwrScheduleRow, directory string) (map[string]interface{}, error) {
	return llwrBuildBlocksWithTimes(genesis, roster, keys, rows, nil, directory)
}

// Bounded explicit v3 clocks. Historical callers retain the original one-second
// commit progression by passing no timestamps through llwrBuildBlocks.
func llwrBuildBlocksWithTimes(genesis *types.GenesisDoc, roster *types.ValidatorSet, keys map[string]ed25519.PrivKey, rows []llwrScheduleRow, times []time.Time, directory string) (map[string]interface{}, error) {
	if len(rows) < 1 || len(rows) > llwrFixtureHeights {
		return nil, errors.New("LLWR_SCHEDULE_BOUND")
	}
	if times != nil {
		if len(times) != len(rows) || len(times) > 6 || !times[0].Equal(genesis.GenesisTime) {
			return nil, errors.New("S2_TIMESTAMP_SCHEDULE_BOUND")
		}
		for i, timestamp := range times {
			if timestamp.Unix() < 0 || timestamp.Unix() > 253402300799 || (i == len(times)-1 && timestamp.Unix() == 253402300799 && timestamp.Nanosecond() == 999999999) || (i > 0 && !timestamp.After(times[i-1])) {
				return nil, errors.New("S2_TIMESTAMP_SCHEDULE_ORDER")
			}
		}
	}
	previousID := types.BlockID{}
	previousCommit := &types.Commit{}
	previousResults := types.NewResults(nil).Hash()
	var total int64
	manifestHash := sha256.New()
	var finalTime time.Time
	for rowIndex, row := range rows {
		txs := make([]types.Tx, len(row.EntriesHex))
		results := make([]*abci.ExecTxResult, len(txs))
		for index, entry := range row.EntriesHex {
			value, err := llwrHex(entry, 512*1024)
			if err != nil {
				return nil, err
			}
			txs[index] = types.Tx(value)
			results[index] = &abci.ExecTxResult{}
		}
		block := types.MakeBlock(row.Height, txs, previousCommit, nil)
		block.ChainID = genesis.ChainID
		block.Version.App = genesis.ConsensusParams.Version.App
		block.Time = genesis.GenesisTime
		if row.Height > 1 {
			median, err := state.MedianTime(previousCommit, roster)
			if err != nil {
				return nil, errors.New("LLWR_MEDIAN")
			}
			block.Time = median
		}
		if times != nil && !block.Time.Equal(times[rowIndex]) {
			return nil, errors.New("S2_TIMESTAMP_SCHEDULE_MEDIAN")
		}
		block.LastBlockID = previousID
		block.ValidatorsHash = roster.Hash()
		block.NextValidatorsHash = roster.Hash()
		block.ConsensusHash = genesis.ConsensusParams.Hash()
		block.LastResultsHash = previousResults
		block.ProposerAddress = roster.Validators[0].Address
		var err error
		block.AppHash, err = llwrHash(row.HeaderAppHashHex)
		if err != nil {
			return nil, err
		}
		if block.ValidateBasic() != nil || int64(block.Size()) > genesis.ConsensusParams.Block.MaxBytes {
			return nil, errors.New("LLWR_CONSTRUCTED_BLOCK_REJECTED")
		}
		parts, err := block.MakePartSet(types.BlockPartSizeBytes)
		if err != nil {
			return nil, errors.New("LLWR_PART_SET")
		}
		blockID := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
		commitTime := block.Time.Add(time.Second)
		if times != nil {
			commitTime = block.Time.Add(time.Nanosecond)
			if rowIndex+1 < len(times) {
				commitTime = times[rowIndex+1]
			}
		}
		commit, err := llwrCommit(genesis.ChainID, row.Height, blockID, roster, keys, commitTime)
		if err != nil {
			return nil, err
		}
		objects := []struct {
			name  string
			value interface{}
		}{
			{fmt.Sprintf("block-%d.json", row.Height), rpctypes.ResultBlock{BlockID: blockID, Block: block}},
			{fmt.Sprintf("commit-%d.json", row.Height), rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: true}},
		}
		for _, object := range objects {
			raw, err := cmtjson.Marshal(object.value)
			if err != nil {
				return nil, errors.New("LLWR_NATIVE_JSON")
			}
			total += int64(len(raw))
			if int64(len(raw)) > maxFileBytes || total > llwrFixtureBytes {
				return nil, errors.New("LLWR_FIXTURE_STORAGE_BOUND")
			}
			if err = llwrWrite(filepath.Join(directory, object.name), raw); err != nil {
				return nil, err
			}
			fmt.Fprintf(manifestHash, "%s %s %d\n", object.name, digest(raw), len(raw))
		}
		previousID = blockID
		previousCommit = commit
		previousResults = types.NewResults(results).Hash()
		finalTime = block.Time
	}
	return map[string]interface{}{"schema": "cec-llwr-signed-history-fixture-v1", "status": "CONSTRUCTED_NOT_CEC_QUALIFIED", "heights": len(rows), "validators": len(roster.Validators), "signed_present_signatures_per_commit": len(roster.Validators), "output_bytes": total,
		"builder_source_sha256": digest(llwrBuilderSource), "observer_source_sha256": digest(llwrObserverSource),
		"ordered_files_manifest_sha256": hex.EncodeToString(manifestHash.Sum(nil)), "final_block_hash_hex": hex.EncodeToString(previousID.Hash), "final_part_set_total": previousID.PartSetHeader.Total, "final_part_set_hash_hex": hex.EncodeToString(previousID.PartSetHeader.Hash),
		"final_post_results_hash_hex": hex.EncodeToString(previousResults), "native_initialized": false, "signing_keys_persisted": false, "scope": "OFFLINE_SIGNED_NATIVE_FORMAT_FIXTURE_REQUIRES_PRODUCTION_NATIVE_AND_CEC_REPLAY",
		"final_block_time_rfc3339_nano": finalTime.UTC().Format(time.RFC3339Nano), "terminal_post_app_hash_hex": rows[len(rows)-1].PostAppHashHex,
		"terminal_post_app_hash_status": "SUPPLIED_BY_CEC_DRIVER_NO_NEXT_HEADER_IN_THIS_FIXTURE"}, nil
}

// Release executables retain their required debug information. Hash the exact
// immutable image with a finite buffer rather than imposing a 256 MiB image
// cliff or retaining a whole executable in memory.
func llwrDriverDigest(path string) (string, error) {
	const maximum = int64(1024 * 1024 * 1024)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", errors.New("LLWR_DRIVER_IDENTITY")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	before, err := file.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > maximum || before.Mode().Perm() != 0500 {
		return "", errors.New("LLWR_DRIVER_IMMUTABLE_EXECUTABLE")
	}
	identity, ok := before.Sys().(*syscall.Stat_t)
	if !ok || identity.Uid != uint32(os.Getuid()) {
		return "", errors.New("LLWR_DRIVER_IDENTITY")
	}
	hashed := sha256.New()
	written, err := io.CopyBuffer(hashed, io.LimitReader(file, maximum+1), make([]byte, 64*1024))
	if err != nil || written != before.Size() {
		return "", errors.New("LLWR_DRIVER_IDENTITY")
	}
	after, readErr := file.Stat()
	named, nameErr := os.Lstat(path)
	if readErr != nil || nameErr != nil || named.Mode()&os.ModeSymlink != 0 || !os.SameFile(before, after) || !os.SameFile(before, named) ||
		after.Size() != before.Size() || named.Size() != before.Size() || after.Mode() != before.Mode() || named.Mode() != before.Mode() ||
		!after.ModTime().Equal(before.ModTime()) || !named.ModTime().Equal(before.ModTime()) {
		return "", errors.New("LLWR_DRIVER_IDENTITY")
	}
	last, ok := after.Sys().(*syscall.Stat_t)
	namedIdentity, namedOK := named.Sys().(*syscall.Stat_t)
	if !ok || !namedOK || last.Ctim != identity.Ctim || namedIdentity.Ctim != identity.Ctim || last.Uid != identity.Uid || namedIdentity.Uid != identity.Uid {
		return "", errors.New("LLWR_DRIVER_IDENTITY")
	}
	return hex.EncodeToString(hashed.Sum(nil)), nil
}

func llwrRunDriver(path, expected, directory string, seconds int) error {
	return llwrRunDriverObserved(path, expected, directory, seconds, "")
}

// An optional private receipt preserves the observed child's own exit before
// fixture assertions can replace it with a fixed runner failure class. Existing
// callers retain their original API and lifecycle behavior.
func llwrRunDriverObserved(path, expected, directory string, seconds int, receiptPath string) error {
	if receiptPath != "" && receiptPath != filepath.Join(directory, "driver-command.json") {
		return errors.New("LLWR_DRIVER_RECEIPT_PATH")
	}
	imageDigest, err := llwrDriverDigest(path)
	if err != nil || len(expected) != 64 || imageDigest != expected {
		return errors.New("LLWR_DRIVER_IDENTITY")
	}
	stdout, err := os.OpenFile(filepath.Join(directory, "driver.stdout"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("LLWR_DRIVER_LOG")
	}
	defer stdout.Close()
	stderr, err := os.OpenFile(filepath.Join(directory, "driver.stderr"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("LLWR_DRIVER_LOG")
	}
	defer stderr.Close()
	command := exec.Command(path, "--roster", filepath.Join(directory, "native-roster.json"), "--out", directory)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Stdout = stdout
	command.Stderr = stderr
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "RAYON_NUM_THREADS=2"}
	// Only the explicit component funding option crosses this child boundary.
	// Keep the default historical101 fixture and the environment allowlist.
	if funding := os.Getenv("CEC_LLWR_CHILD_FIXTURE_FUNDING_ATOMIC"); funding != "" {
		if funding != "101" && funding != "102" {
			return errors.New("LLWR_CHILD_FIXTURE_FUNDING_OPTION")
		}
		command.Env = append(command.Env, "CEC_LLWR_CHILD_FIXTURE_FUNDING_ATOMIC="+funding)
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 36, 1, 0, 0, 0, 0); errno != 0 {
		return errors.New("LLWR_CHILD_SUBREAPER")
	}
	started := time.Now()
	if err = command.Start(); err != nil {
		return errors.New("LLWR_DRIVER_START")
	}
	var observationErr error
	observeWait := func(reason string) {
		if receiptPath == "" {
			return
		}
		var exitCode, signal *int
		class := "CHILD_WAIT_UNKNOWN"
		if command.ProcessState != nil {
			if status, ok := command.ProcessState.Sys().(syscall.WaitStatus); ok {
				exitCode, signal, class = llwrDriverWaitOutcome(status)
			}
		}
		raw, encodeErr := json.Marshal(map[string]interface{}{
			"schema": "cec-offline-fixture-child-command-v1", "exit_code": exitCode,
			"signal": signal, "fixed_class": class, "wait_reason": reason,
			"elapsed_seconds": time.Since(started).Seconds(),
		})
		if encodeErr != nil {
			observationErr = encodeErr
			return
		}
		observationErr = llwrWrite(receiptPath, raw)
	}
	finished := make(chan error, 1)
	go func() { finished <- command.Wait() }()
	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()
	var result error
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
waiting:
	for {
		select {
		case err = <-finished:
			observeWait("COMPLETED")
			if err != nil {
				result = errors.New("LLWR_DRIVER_FAILED")
			}
			break waiting
		case <-timer.C:
			syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			<-finished
			observeWait("DEADLINE")
			result = errors.New("LLWR_DRIVER_DEADLINE")
			break waiting
		case <-ticker.C:
			left, e1 := stdout.Stat()
			right, e2 := stderr.Stat()
			if e1 != nil || e2 != nil || left.Size()+right.Size() > 64*1024*1024 {
				syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
				<-finished
				observeWait("LOG_BOUND")
				result = errors.New("LLWR_DRIVER_LOG_BOUND")
				break waiting
			}
		}
	}
	left, e1 := stdout.Stat()
	right, e2 := stderr.Stat()
	if e1 != nil || e2 != nil || left.Size()+right.Size() > 64*1024*1024 {
		result = errors.New("LLWR_DRIVER_LOG_BOUND")
	}
	// The isolated group remains exclusively fixture-owned, including descendants.
	syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var status syscall.WaitStatus
		waited, err := syscall.Wait4(-command.Process.Pid, &status, syscall.WNOHANG, nil)
		if err == syscall.ECHILD {
			break
		}
		if err != nil || time.Now().After(deadline) {
			return errors.New("LLWR_DRIVER_CHILD_NOT_REAPED")
		}
		if waited == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if observationErr != nil {
		return errors.New("LLWR_DRIVER_RECEIPT")
	}
	return result
}

func llwrDriverWaitOutcome(status syscall.WaitStatus) (*int, *int, string) {
	if status.Exited() {
		exit := status.ExitStatus()
		class := "CHILD_EXIT_NONZERO"
		if exit == 0 {
			class = "CHILD_EXIT_ZERO"
		}
		return &exit, nil, class
	}
	if status.Signaled() {
		signal := int(status.Signal())
		return nil, &signal, "CHILD_SIGNALED"
	}
	return nil, nil, "CHILD_WAIT_UNKNOWN"
}

func llwrBuildExternalFixture(directory, driver, driverSHA string, seconds int) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory || !filepath.IsAbs(driver) || filepath.Clean(driver) != driver || seconds < 1 || seconds > 7200 {
		return errors.New("LLWR_JOB_BOUND")
	}
	if llwrCanonical(directory, true) != nil || llwrCanonical(driver, false) != nil {
		return errors.New("LLWR_CANONICAL_PATH")
	}
	parentInfo, err := os.Stat(filepath.Dir(directory))
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode().Perm()&0077 != 0 {
		return errors.New("LLWR_PRIVATE_PARENT")
	}
	if err := os.Mkdir(directory, 0700); err != nil {
		return errors.New("LLWR_FRESH_DIRECTORY_REQUIRED")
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
	rosterRaw, _ := json.Marshal(map[string]interface{}{"schema": "cec-llwr-native-roster-v1", "public_keys_hex": public, "equal_power": 10, "fixture_only": true})
	if err := llwrWrite(filepath.Join(directory, "native-roster.json"), rosterRaw); err != nil {
		return err
	}
	if err := llwrRunDriver(driver, driverSHA, directory, seconds); err != nil {
		return err
	}
	metadataRaw, err := llwrRead(filepath.Join(directory, "cec-fixture.json"), 16384)
	if err != nil {
		return err
	}
	var metadata llwrCECFixture
	if llwrDecode(metadataRaw, &metadata) != nil {
		return errors.New("LLWR_CEC_METADATA")
	}
	if metadata.Schema != "cec-llwr-signed-fixture-cec-v1" || metadata.Heights != llwrFixtureHeights || metadata.ChainID == "" || len(metadata.ChainID) > 50 || fmt.Sprint(metadata.MonetaryHeights) != "[4095 4096 4097 8192]" {
		return errors.New("LLWR_CEC_CONTEXT")
	}
	if _, err = llwrHash(metadata.ConfigHashHex); err != nil {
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
		return errors.New("LLWR_APP_STATE_JSON")
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: metadata.ChainID, InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: appState}
	genesisRaw, err := cmtjson.Marshal(genesis)
	if err != nil {
		return errors.New("LLWR_GENESIS_JSON")
	}
	validated, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("LLWR_NATIVE_GENESIS_REJECTED")
	}
	if err = llwrWrite(filepath.Join(directory, "engine-genesis.json"), genesisRaw); err != nil {
		return err
	}
	rows, err := llwrReadSchedule(filepath.Join(directory, "schedule.jsonl"), initial, llwrFixtureHeights, true)
	if err != nil {
		return err
	}
	blocks := filepath.Join(directory, "blocks")
	if err = os.Mkdir(blocks, 0700); err != nil {
		return errors.New("LLWR_BLOCK_DIRECTORY")
	}
	manifest, err := llwrBuildBlocks(validated, roster, keys, rows, blocks)
	if err != nil {
		return err
	}
	scheduleRaw, err := llwrRead(filepath.Join(directory, "schedule.jsonl"), llwrScheduleBytes)
	if err != nil {
		return err
	}
	manifest["engine_genesis_sha256"] = digest(genesisRaw)
	manifest["driver_sha256"] = driverSHA
	manifest["schedule_sha256"] = digest(scheduleRaw)
	manifest["cec_context_sha256"] = digest(metadataRaw)
	manifest["app_state_sha256"] = digest(appState)
	manifest["chain_id"] = metadata.ChainID
	manifest["config_hash_hex"] = metadata.ConfigHashHex
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return errors.New("LLWR_MANIFEST_ENCODING")
	}
	return llwrWrite(filepath.Join(directory, "manifest.json"), manifestRaw)
}

func TestLLWRBuildSignedHistoryFixture(t *testing.T) {
	directory, driver, driverSHA := os.Getenv("CEC_LLWR_FIXTURE_DIRECTORY"), os.Getenv("CEC_LLWR_FIXTURE_DRIVER"), os.Getenv("CEC_LLWR_FIXTURE_DRIVER_SHA256")
	if directory == "" && driver == "" && driverSHA == "" {
		t.Skip("explicit offline fixture job not selected")
	}
	if err := llwrBuildExternalFixture(directory, driver, driverSHA, 7200); err != nil {
		t.Fatal(err)
	}
}

// These short histories test native format only. Their public arbitrary app
// hashes and transaction bytes make no claim of valid CEC monetary transitions.
func llwrShortHistory(t *testing.T) (string, string, string) {
	t.Helper()
	directory := t.TempDir()
	validators, keys := llwrKeys()
	t.Cleanup(func() {
		for _, key := range keys {
			for index := range key {
				key[index] = 0
			}
		}
	})
	initial := bytes.Repeat([]byte{1}, 32)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 0).UTC(), ChainID: "llwr-structural-native-only", InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: json.RawMessage(`{}`)}
	raw, err := cmtjson.Marshal(genesis)
	if err != nil {
		t.Fatal("short fixture genesis encoding")
	}
	checked, roster, err := loadGenesis(raw)
	if err != nil {
		t.Fatal("short fixture genesis validation")
	}
	genesisPath, blocks := filepath.Join(directory, "engine-genesis.json"), filepath.Join(directory, "blocks")
	if llwrWrite(genesisPath, raw) != nil || os.Mkdir(blocks, 0700) != nil {
		t.Fatal("short fixture storage")
	}
	rows := []llwrScheduleRow{
		{Schema: "cec-llwr-signed-schedule-row-v1", Height: 1, HeaderAppHashHex: hex.EncodeToString(initial), PostAppHashHex: strings.Repeat("02", 32), EntriesHex: []string{"010203"}},
		{Schema: "cec-llwr-signed-schedule-row-v1", Height: 2, HeaderAppHashHex: strings.Repeat("02", 32), PostAppHashHex: strings.Repeat("03", 32), EntriesHex: []string{}},
	}
	manifest, err := llwrBuildBlocks(checked, roster, keys, rows, blocks)
	if err != nil || manifest["status"] != "CONSTRUCTED_NOT_CEC_QUALIFIED" {
		t.Fatal("short fixture construction")
	}
	return genesisPath, digest(raw), blocks
}

// Test-only structural walker. Production Rust reads each final entry buffer
// directly from its controlled process; no production whole-frame collector.
type replayTestDecoder struct {
	raw        *bytes.Buffer
	entries    types.Txs
	kind       byte
	strict     bool
	entryBytes int
	entryCount int
}

func newReplayTestDecoder(raw []byte) *replayTestDecoder {
	return &replayTestDecoder{raw: bytes.NewBuffer(raw)}
}
func (d *replayTestDecoder) DisallowUnknownFields() { d.strict = true }
func (d *replayTestDecoder) Decode(target interface{}) error {
	d.entries = nil
	if d.raw.Len() == 0 {
		return io.EOF
	}
	if d.raw.Len() < 16 {
		return io.ErrUnexpectedEOF
	}
	header := d.raw.Next(16)
	if !bytes.Equal(header[:8], []byte{'C', 'E', 'C', 'O', 'B', 'S', '2', 0}) || header[8] < 1 || header[8] > 3 || !bytes.Equal(header[9:12], []byte{0, 0, 0}) {
		return errors.New("TEST_FRAME_HEADER")
	}
	d.kind = header[8]
	length := uint64(binary.BigEndian.Uint32(header[12:]))
	maximum := uint64(128 * 1024)
	if d.kind == 2 {
		maximum = 64 * 1024 * 1024
	}
	if length > maximum || length > uint64(d.raw.Len()) {
		return io.ErrUnexpectedEOF
	}
	payload := d.raw.Next(int(length))
	metadata := payload
	if d.kind == 2 {
		if len(payload) < 8 {
			return io.ErrUnexpectedEOF
		}
		m := uint64(binary.BigEndian.Uint32(payload[:4]))
		if m > 128*1024 || m > uint64(len(payload)-8) {
			return errors.New("TEST_FRAME_METADATA")
		}
		metadata = payload[4 : 4+int(m)]
		payload = payload[4+int(m):]
		count := uint64(binary.BigEndian.Uint32(payload[:4]))
		payload = payload[4:]
		if count > uint64(len(payload)/4) {
			return errors.New("TEST_FRAME_COUNT")
		}
		d.entries = make(types.Txs, 0, int(count))
		for i := uint64(0); i < count; i++ {
			if len(payload) < 4 {
				return io.ErrUnexpectedEOF
			}
			n := uint64(binary.BigEndian.Uint32(payload[:4]))
			payload = payload[4:]
			if n > uint64(len(payload)) {
				return io.ErrUnexpectedEOF
			}
			d.entries = append(d.entries, payload[:int(n)])
			payload = payload[int(n):]
			d.entryBytes += int(n)
			d.entryCount++
		}
		if len(payload) != 0 {
			return errors.New("TEST_FRAME_TRAILING")
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(metadata))
	if d.strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(interface{})) != io.EOF {
		return errors.New("TEST_METADATA_TRAILING")
	}
	// Frame kind and current metadata schema are one contract, independent of
	// the caller's target type. Never translate or encode another schema.
	var probe struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(metadata, &probe) != nil {
		return errors.New("TEST_METADATA")
	}
	schemas := []string{"", "cec-native-observer-start-v2", "cec-native-observer-block-v2", "cec-native-observer-complete-v2"}
	if probe.Schema != schemas[d.kind] {
		return errors.New("TEST_FRAME_SCHEMA_KIND")
	}
	return nil
}

func TestLLWRHistoryNativeShortFixture(t *testing.T) {
	genesis, sha, blocks := llwrShortHistory(t)
	var output bytes.Buffer
	err := runFrom(genesis, sha, blocks, 2, nil, &output)
	if err != nil {
		t.Fatalf("production native observer rejected short fixture: %v", err)
	}
	// The stream has one start, exactly two authenticated block frames,
	// and one completion. Metadata frames are not additional heights.
	decoder := newReplayTestDecoder(output.Bytes())
	decoder.DisallowUnknownFields()
	var start struct {
		Schema       string        `json:"schema"`
		GenesisSHA   string        `json:"genesis_sha256"`
		ChainID      string        `json:"chain_id"`
		PublicKeys   []string      `json:"engine_public_keys_hex"`
		EqualPower   int64         `json:"equal_power"`
		EndHeight    int64         `json:"end_height"`
		Prefix       *nativePrefix `json:"prefix"`
		GenesisBytes uint64        `json:"genesis_bytes"`
	}
	if decoder.Decode(&start) != nil || start.Schema != "cec-native-observer-start-v2" || start.GenesisSHA != sha ||
		start.ChainID != "llwr-structural-native-only" || start.EqualPower != 10 || start.EndHeight != 2 || len(start.PublicKeys) != 4 {
		t.Fatal("native observer start frame mismatch")
	}
	genesisRaw, err := llwrRead(genesis, maxFileBytes)
	if err != nil {
		t.Fatal("short fixture genesis read")
	}
	checked, _, err := loadGenesis(genesisRaw)
	if err != nil {
		t.Fatal("short fixture genesis readback")
	}
	for index, validator := range checked.Validators {
		if start.PublicKeys[index] != hex.EncodeToString(validator.PubKey.Bytes()) {
			t.Fatal("native observer public roster mismatch")
		}
	}
	if start.Prefix == nil || start.Prefix.Height != 0 || start.Prefix.GenesisSHA != sha || start.GenesisBytes != uint64(len(genesisRaw)) {
		t.Fatal("native observer genesis prefix mismatch")
	}
	for height := int64(1); height <= 2; height++ {
		var frame struct {
			verifiedBlock
			Prefix          *nativePrefix `json:"prefix"`
			BlockBytes      uint64        `json:"block_bytes"`
			CommitBytes     uint64        `json:"commit_bytes"`
			CommitsVerified uint64        `json:"commits_verified"`
		}
		if decoder.Decode(&frame) != nil || frame.Schema != "cec-native-observer-block-v2" || frame.Height != height {
			t.Fatal("native observer authenticated height population mismatch")
		}
		blockRaw, err := llwrRead(filepath.Join(blocks, fmt.Sprintf("block-%d.json", height)), maxFileBytes)
		if err != nil {
			t.Fatal("short fixture block read")
		}
		commitRaw, err := llwrRead(filepath.Join(blocks, fmt.Sprintf("commit-%d.json", height)), maxFileBytes)
		if err != nil {
			t.Fatal("short fixture commit read")
		}
		var block rpctypes.ResultBlock
		if cmtjson.Unmarshal(blockRaw, &block) != nil {
			t.Fatal("short fixture block readback")
		}
		if frame.BlockHashHex != hex.EncodeToString(block.Block.Hash()) || frame.HeaderAppHashHex != strings.Repeat(fmt.Sprintf("%02x", height), 32) ||
			frame.BlockFileSHA256 != digest(blockRaw) || frame.CommitFileSHA256 != digest(commitRaw) ||
			frame.NativeDataHashHex != hex.EncodeToString(block.Block.DataHash) || frame.NativeValidatorsHex != hex.EncodeToString(block.Block.ValidatorsHash) {
			t.Fatal("native observer block identity/linkage evidence mismatch")
		}
		results := make([]*abci.ExecTxResult, len(block.Block.Txs))
		for index := range results {
			results[index] = &abci.ExecTxResult{}
		}
		if frame.NativePostResultsHex != hex.EncodeToString(types.NewResults(results).Hash()) {
			t.Fatal("native observer results link mismatch")
		}
		if (height == 1 && (len(decoder.entries) != 1 || !bytes.Equal(decoder.entries[0], []byte{1, 2, 3}))) || (height == 2 && len(decoder.entries) != 0) {
			t.Fatal("native observer actual transaction population mismatch")
		}
		{
			prefix := frame.Prefix
			commits := uint64(2)
			if height == 1 {
				commits = 1
			}
			if prefix == nil || prefix.Height != height || prefix.GenesisSHA != sha || prefix.ChainID != checked.ChainID ||
				prefix.BlockHash != frame.BlockHashHex || prefix.PartSetTotal != block.BlockID.PartSetHeader.Total ||
				prefix.PartSetHash != hex.EncodeToString(block.BlockID.PartSetHeader.Hash) ||
				prefix.TimeSeconds != block.Block.Time.Unix() || prefix.TimeNanos != int32(block.Block.Time.Nanosecond()) ||
				prefix.ResultsHash != frame.NativePostResultsHex || frame.BlockBytes != uint64(len(blockRaw)) ||
				frame.CommitBytes != uint64(len(commitRaw)) || frame.CommitsVerified != commits {
				t.Fatal("native observer full continuation/resource evidence mismatch")
			}
		}
	}
	var complete struct {
		Schema string `json:"schema"`
		Height int64  `json:"verified_height"`
	}
	if decoder.Decode(&complete) != nil || complete.Schema != "cec-native-observer-complete-v2" || complete.Height != 2 {
		t.Fatal("native observer completion frame mismatch")
	}
	var extra json.RawMessage
	if decoder.Decode(&extra) != io.EOF {
		t.Fatal("unexpected native observer trailing frame")
	}
	t.Logf("CURRENT_FRAME_BYTES bytes=%d raw_entries=%d entry_count=%d signed_heights=2", output.Len(), decoder.entryBytes, decoder.entryCount)

}

func TestLLWRHistoryNativeRejectsTampering(t *testing.T) {
	cases := []struct {
		name, expected string
		mutate         func(*rpctypes.ResultBlock, *rpctypes.ResultCommit)
	}{
		{"extra_present_signature", "native commit", func(_ *rpctypes.ResultBlock, signed *rpctypes.ResultCommit) {
			signed.Commit.Signatures[3].Signature[0] ^= 1
		}},
		{"previous_block_link", "continuity", func(block *rpctypes.ResultBlock, _ *rpctypes.ResultCommit) { block.Block.LastBlockID.Hash[0] ^= 1 }},
		{"previous_result_link", "result hash", func(block *rpctypes.ResultBlock, _ *rpctypes.ResultCommit) { block.Block.LastResultsHash[0] ^= 1 }},
		{"part_set_total", "part-set", func(block *rpctypes.ResultBlock, _ *rpctypes.ResultCommit) { block.BlockID.PartSetHeader.Total++ }},
		{"part_set_hash", "part-set", func(block *rpctypes.ResultBlock, _ *rpctypes.ResultCommit) { block.BlockID.PartSetHeader.Hash[0] ^= 1 }},
		{"median_time", "median timestamp", func(block *rpctypes.ResultBlock, _ *rpctypes.ResultCommit) {
			block.Block.Time = block.Block.Time.Add(time.Nanosecond)
		}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			genesis, hash, blocks := llwrShortHistory(t)
			blockPath, commitPath := filepath.Join(blocks, "block-2.json"), filepath.Join(blocks, "commit-2.json")
			blockRaw, e1 := llwrRead(blockPath, maxFileBytes)
			commitRaw, e2 := llwrRead(commitPath, maxFileBytes)
			var block rpctypes.ResultBlock
			var signed rpctypes.ResultCommit
			if e1 != nil || e2 != nil || cmtjson.Unmarshal(blockRaw, &block) != nil || cmtjson.Unmarshal(commitRaw, &signed) != nil {
				t.Fatal("short fixture mutation setup")
			}
			test.mutate(&block, &signed)
			blockRaw, e1 = cmtjson.Marshal(block)
			commitRaw, e2 = cmtjson.Marshal(signed)
			// Overwriting is confined to this disposable, malformed unit fixture.
			if e1 != nil || e2 != nil || os.WriteFile(blockPath, blockRaw, 0600) != nil || os.WriteFile(commitPath, commitRaw, 0600) != nil {
				t.Fatal("short fixture mutation write")
			}
			err := run(genesis, hash, blocks, 2, io.Discard)
			if err == nil || !strings.Contains(err.Error(), test.expected) {
				t.Fatalf("expected %s rejection, received %v", test.expected, err)
			}
		})
	}
}

func TestLLWRHistoryScheduleBoundsAndContinuity(t *testing.T) {
	initial := bytes.Repeat([]byte{1}, 32)
	first := `{"schema":"cec-llwr-signed-schedule-row-v1","height":1,"header_app_hash_hex":"` + strings.Repeat("01", 32) + `","post_app_hash_hex":"` + strings.Repeat("02", 32) + `","entries_hex":[]}`
	second := `{"schema":"cec-llwr-signed-schedule-row-v1","height":2,"header_app_hash_hex":"` + strings.Repeat("02", 32) + `","post_app_hash_hex":"` + strings.Repeat("03", 32) + `","entries_hex":[]}`
	cases := []struct {
		name, raw string
		valid     bool
	}{
		{"valid_empty_height_changes_state", first + "\n" + second + "\n", true},
		{"reordered_height", second + "\n" + first + "\n", false},
		{"broken_prior_state", first + "\n" + strings.Replace(second, `"header_app_hash_hex":"02`, `"header_app_hash_hex":"04`, 1) + "\n", false},
		{"truncated_tail", first + "\n" + second, false},
		{"extra_height", first + "\n" + second + "\n" + second + "\n", false},
		{"unknown_field", strings.Replace(first, `"height":1`, `"height":1,"unknown":true`, 1) + "\n" + second + "\n", false},
		{"duplicate_known_field", strings.Replace(first, `"height":1`, `"height":1,"height":1`, 1) + "\n" + second + "\n", false},
		{"overlong_frame", strings.Repeat(" ", llwrScheduleLineBytes+1) + "\n", false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "schedule.jsonl")
			if llwrWrite(path, []byte(test.raw)) != nil {
				t.Fatal("schedule fixture write")
			}
			rows, err := llwrReadSchedule(path, initial, 2, false)
			if test.valid && (err != nil || len(rows) != 2) || !test.valid && err == nil {
				t.Fatalf("schedule acceptance mismatch: valid=%t error=%v", test.valid, err)
			}
		})
	}
}

func replayEntriesMatchSchedule(entries types.Txs, encoded []string) bool {
	if len(entries) != len(encoded) {
		return false
	}
	for i, entry := range entries {
		raw, err := hex.DecodeString(encoded[i])
		if err != nil || !bytes.Equal(raw, entry) {
			return false
		}
	}
	return true
}

func TestCurrentReplayWalkerSchemaKind(t *testing.T) {
	schemas := []string{"", "cec-native-observer-start-v2", "cec-native-observer-block-v2", "cec-native-observer-complete-v2"}
	for kind := byte(1); kind <= 3; kind++ {
		for schemaKind := byte(1); schemaKind <= 3; schemaKind++ {
			metadata := []byte(`{"schema":"` + schemas[schemaKind] + `"}`)
			payload := metadata
			if kind == 2 {
				payload = make([]byte, 4)
				binary.BigEndian.PutUint32(payload, uint32(len(metadata)))
				payload = append(payload, metadata...)
				payload = append(payload, 0, 0, 0, 0)
			}
			header := make([]byte, 16)
			copy(header, []byte("CECOBS2\x00"))
			header[8] = kind
			binary.BigEndian.PutUint32(header[12:], uint32(len(payload)))
			decoder := newReplayTestDecoder(append(header, payload...))
			var target struct {
				Schema string `json:"schema"`
			}
			err := decoder.Decode(&target)
			if kind == schemaKind && err != nil {
				t.Fatal("current schema refused")
			}
			if kind != schemaKind && (err == nil || err.Error() != "TEST_FRAME_SCHEMA_KIND") {
				t.Fatal("wrong kind/current schema not refused")
			}
		}
	}
}
