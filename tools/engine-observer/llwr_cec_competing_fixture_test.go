package main

// Explicit OFFLINE adversarial fixture only. Both native branches use one fresh
// roster that deliberately signs conflicting blocks; no node/daemon is started.
// Original CEC genesis/proofs come from the pinned Rust driver. A separate pinned
// real-Ledger driver derives short1..3 state hashes; Go never relabels long-chain
// state hashes or manufactures monetary validity. Native prefixes remain DATA.
import (
	"bytes"
	_ "embed"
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
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

//go:embed llwr_cec_competing_fixture_test.go
var llwrCecCompetingSource []byte

type llwrCecPin struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type llwrCecCompetingJob struct {
	Schema                 string     `json:"schema"`
	FixtureDirectory       string     `json:"fixture_directory"`
	Driver                 llwrCecPin `json:"driver"`
	Deriver                llwrCecPin `json:"deriver"`
	CryptoProfile          llwrCecPin `json:"crypto_profile"`
	CryptoLock             llwrCecPin `json:"crypto_lock"`
	VerificationKey        llwrCecPin `json:"verification_key"`
	CargoLock              llwrCecPin `json:"cargo_lock"`
	NativeObserver         llwrCecPin `json:"native_observer"`
	DriverDeadlineSeconds  int        `json:"driver_deadline_seconds"`
	DeriverDeadlineSeconds int        `json:"deriver_deadline_seconds"`
}

type llwrCecShortResult struct {
	Schema                                    string  `json:"schema"`
	Status                                    string  `json:"status"`
	ChainID                                   string  `json:"chain_id"`
	ConfigHashHex                             string  `json:"config_hash_hex"`
	ProfileIDHex                              string  `json:"profile_id_hex"`
	GenesisAppHashHex                         string  `json:"genesis_app_hash_hex"`
	AppStateSHA256                            string  `json:"app_state_sha256"`
	SourceScheduleSHA256                      string  `json:"source_schedule_sha256"`
	ShortScheduleSHA256                       string  `json:"short_schedule_sha256"`
	Heights                                   int64   `json:"heights"`
	MonetaryHeights                           []int64 `json:"monetary_heights"`
	MonetaryEffects                           int     `json:"monetary_effects"`
	IssuedAtomic                              string  `json:"issued_atomic"`
	FeesAtomic                                string  `json:"fees_atomic"`
	TerminalPostAppHashHex                    string  `json:"terminal_post_app_hash_hex"`
	RecipientAmountPerPayment                 uint64  `json:"recipient_amount_per_payment"`
	TreeSize                                  uint64  `json:"tree_size"`
	CryptoProfileSHA256                       string  `json:"crypto_profile_sha256"`
	CryptoLockSHA256                          string  `json:"crypto_lock_sha256"`
	VerificationKeySHA256                     string  `json:"verification_key_sha256"`
	CargoLockSHA256                           string  `json:"cargo_lock_sha256"`
	NetworkIDHex                              string  `json:"network_id_hex"`
	GenesisHex                                string  `json:"genesis_hex"`
	SourceReceiptHeight                       int64   `json:"source_receipt_height"`
	ActualReceiptCommitHeight                 int64   `json:"actual_receipt_commit_height"`
	WalletOrKeyringOpened                     bool    `json:"wallet_or_keyring_opened"`
	RecipientOwnership                        string  `json:"recipient_ownership"`
	NativeSignaturesOrNativeChainVerification bool    `json:"native_signatures_or_native_chain_verification"`
}

type llwrCecAppState struct {
	Schema             string `json:"schema_version"`
	DescriptorHex      string `json:"network_descriptor_hex"`
	CryptoProfileHex   string `json:"crypto_profile_descriptor_hex"`
	GenesisMetadataHex string `json:"genesis_metadata_hex"`
	GenesisBundlesHex  string `json:"genesis_bundles_hex"`
	ConfigHashHex      string `json:"config_hash_hex"`
}

func llwrCecDescriptorBinding(app llwrCecAppState, metadata llwrCECFixture, public []string, profileID string) error {
	raw, err := llwrHex(app.DescriptorHex, 1024*1024)
	if err != nil {
		return errors.New("LLWR_CEC_DESCRIPTOR_HEX")
	}
	var descriptor struct {
		Schema   string `json:"schema_version"`
		Protocol uint32 `json:"protocol_version"`
		Epoch    uint64 `json:"epoch"`
		Nonce    string `json:"network_nonce_hex"`
		Mode     string `json:"mode"`
		Profile  string `json:"profile_id_hex"`
		Fee      string `json:"fixed_fee_atomic"`
		Roster   []struct {
			CEC   string `json:"cec_public_key_hex"`
			Comet string `json:"comet_public_key_hex"`
			Peer  string `json:"transport_peer_id"`
		} `json:"roster"`
		Limits struct {
			Transaction uint64 `json:"max_transaction_bytes"`
			Frame       uint64 `json:"max_frame_bytes"`
			Checkpoint  uint64 `json:"max_checkpoint_bytes"`
			Count       uint64 `json:"max_checkpoint_transactions"`
		} `json:"consensus_limits"`
	}
	if llwrDecode(raw, &descriptor) != nil || descriptor.Schema != "cec-network-descriptor-v0" || descriptor.Protocol != 0 || descriptor.Epoch != 0 || descriptor.Mode != "cec" || descriptor.Fee != "1" || descriptor.Profile != profileID || len(descriptor.Roster) != 4 || descriptor.Limits.Transaction != 10000 || descriptor.Limits.Frame != 65536 || descriptor.Limits.Checkpoint != 16777216 || descriptor.Limits.Count != 1024 {
		return errors.New("LLWR_CEC_ORDINARY_DESCRIPTOR_CONTEXT")
	}
	for _, value := range []string{descriptor.Nonce, descriptor.Profile, metadata.ConfigHashHex} {
		if _, e := llwrHash(value); e != nil {
			return errors.New("LLWR_CEC_DESCRIPTOR_PUBLIC_HASH")
		}
	}
	comet, cec := make(map[string]bool, 4), make(map[string]bool, 4)
	for _, member := range descriptor.Roster {
		if _, e := llwrHash(member.CEC); e != nil {
			return errors.New("LLWR_CEC_DESCRIPTOR_KEY")
		}
		if _, e := llwrHash(member.Comet); e != nil {
			return errors.New("LLWR_CEC_DESCRIPTOR_KEY")
		}
		if comet[member.Comet] || cec[member.CEC] || len(member.Peer) < 1 || len(member.Peer) > 256 {
			return errors.New("LLWR_CEC_DESCRIPTOR_ROSTER")
		}
		comet[member.Comet], cec[member.CEC] = true, true
	}
	for _, key := range public {
		if !comet[key] {
			return errors.New("LLWR_CEC_NATIVE_CEC_ROSTER_BINDING")
		}
	}
	return nil
}

func llwrCecRead(path string, maximum int64, privateOnly bool) ([]byte, error) {
	if llwrCanonical(path, false) != nil {
		return nil, errors.New("LLWR_CEC_CANONICAL_INPUT")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("LLWR_CEC_INPUT_OPEN")
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maximum || info.Mode().Perm()&0022 != 0 || privateOnly && info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("LLWR_CEC_REGULAR_OWNER_INPUT")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return nil, errors.New("LLWR_CEC_INPUT_OWNER")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(raw)) != info.Size() || int64(len(raw)) > maximum {
		return nil, errors.New("LLWR_CEC_INPUT_BOUND")
	}
	return raw, nil
}

func llwrCecPinned(pin llwrCecPin) ([]byte, error) {
	raw, err := llwrCecRead(pin.Path, 64*1024*1024, false)
	if _, shape := llwrHash(pin.SHA256); err != nil || shape != nil || digest(raw) != pin.SHA256 {
		return nil, errors.New("LLWR_CEC_PROFILE_PIN")
	}
	return raw, nil
}

func llwrCecDirectory(path string) error {
	if llwrCanonical(path, false) != nil {
		return errors.New("LLWR_CEC_CANONICAL_DIRECTORY")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("LLWR_CEC_PRIVATE_DIRECTORY")
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("LLWR_CEC_DIRECTORY_OWNER")
	}
	return nil
}

func llwrCecSyncDirectory(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("LLWR_CEC_DIRECTORY_SYNC")
	}
	defer file.Close()
	if file.Sync() != nil {
		return errors.New("LLWR_CEC_DIRECTORY_SYNC")
	}
	return nil
}

// The derivative uses --plan rather than the original driver's --roster/--out.
// Keep the same immutable1GiB image check, finite private logs, exclusive group,
// parent wait and adopted group-child reaping as the maintained fixture helper.
func llwrCecRunDeriver(pin llwrCecPin, plan, directory string, seconds int) error {
	before, err := llwrDriverDigest(pin.Path)
	if err != nil || before != pin.SHA256 || seconds < 1 || seconds > 600 {
		return errors.New("LLWR_CEC_DERIVER_IDENTITY")
	}
	out, err := os.OpenFile(filepath.Join(directory, "deriver.stdout"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("LLWR_CEC_DERIVER_LOG")
	}
	defer out.Close()
	stderr, err := os.OpenFile(filepath.Join(directory, "deriver.stderr"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("LLWR_CEC_DERIVER_LOG")
	}
	defer stderr.Close()
	command := exec.Command(pin.Path, "--plan", plan)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Stdout, command.Stderr = out, stderr
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "RAYON_NUM_THREADS=2"}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, 36, 1, 0, 0, 0, 0); errno != 0 {
		return errors.New("LLWR_CEC_DERIVER_SUBREAPER")
	}
	if command.Start() != nil {
		return errors.New("LLWR_CEC_DERIVER_START")
	}
	finished := make(chan error, 1)
	go func() { finished <- command.Wait() }()
	timer, ticker := time.NewTimer(time.Duration(seconds)*time.Second), time.NewTicker(time.Second)
	defer timer.Stop()
	defer ticker.Stop()
	var result error
waiting:
	for {
		select {
		case err = <-finished:
			if err != nil {
				result = errors.New("LLWR_CEC_DERIVER_FAILED")
			}
			break waiting
		case <-timer.C:
			syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			<-finished
			result = errors.New("LLWR_CEC_DERIVER_DEADLINE")
			break waiting
		case <-ticker.C:
			left, e1 := out.Stat()
			right, e2 := stderr.Stat()
			if e1 != nil || e2 != nil || left.Size()+right.Size() > 64*1024*1024 {
				syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
				<-finished
				result = errors.New("LLWR_CEC_DERIVER_LOG_BOUND")
				break waiting
			}
		}
	}
	syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
	deadline := time.Now().Add(10 * time.Second)
	for {
		var status syscall.WaitStatus
		waited, err := syscall.Wait4(-command.Process.Pid, &status, syscall.WNOHANG, nil)
		if err == syscall.ECHILD {
			break
		}
		if err != nil || time.Now().After(deadline) {
			return errors.New("LLWR_CEC_DERIVER_CHILD_NOT_REAPED")
		}
		if waited == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	left, e1 := out.Stat()
	right, e2 := stderr.Stat()
	if e1 != nil || e2 != nil || left.Size()+right.Size() > 64*1024*1024 {
		return errors.New("LLWR_CEC_DERIVER_LOG_BOUND")
	}
	after, err := llwrDriverDigest(pin.Path)
	if err != nil || before != after || out.Sync() != nil || stderr.Sync() != nil {
		return errors.New("LLWR_CEC_DERIVER_IMAGE_OR_LOG_CHANGED")
	}
	return result
}

// Common h1 bytes and signatures must be IDENTICAL. Consequently both h2 times
// must be the median of that same common commit. Forkh2 via a different known
// proposer; different h2 vote times produce genuinely different h3 median times.
func llwrCecBuildBranch(genesis *types.GenesisDoc, roster *types.ValidatorSet, keys map[string]ed25519.PrivKey, rows []llwrScheduleRow, directory string, branchB bool) (map[string]llwrCecPin, nativePrefix, error) {
	if len(rows) != 3 || len(roster.Validators) != 4 {
		return nil, nativePrefix{}, errors.New("LLWR_CEC_SHORT_BRANCH_BOUND")
	}
	previousID, previousCommit := types.BlockID{}, &types.Commit{}
	previousResults := types.NewResults(nil).Hash()
	pins := make(map[string]llwrCecPin, 6)
	var tip nativePrefix
	var total int64
	for index, row := range rows {
		if row.Height != int64(index)+1 || len(row.EntriesHex) != func() int {
			if index == 0 {
				return 1
			}
			return 0
		}() {
			return nil, tip, errors.New("LLWR_CEC_EXACT_SHORT_SCHEDULE")
		}
		txs, results := make([]types.Tx, len(row.EntriesHex)), make([]*abci.ExecTxResult, len(row.EntriesHex))
		for i, entry := range row.EntriesHex {
			raw, err := llwrHex(entry, 512*1024)
			if err != nil || len(raw) == 0 {
				return nil, tip, errors.New("LLWR_CEC_SHORT_ENTRY")
			}
			txs[i], results[i] = types.Tx(raw), &abci.ExecTxResult{}
		}
		block := types.MakeBlock(row.Height, txs, previousCommit, nil)
		block.ChainID, block.Version.App = genesis.ChainID, genesis.ConsensusParams.Version.App
		block.Time = genesis.GenesisTime
		if row.Height > 1 {
			median, err := state.MedianTime(previousCommit, roster)
			if err != nil {
				return nil, tip, errors.New("LLWR_CEC_SIGNED_MEDIAN")
			}
			block.Time = median
		}
		block.LastBlockID, block.ValidatorsHash, block.NextValidatorsHash = previousID, roster.Hash(), roster.Hash()
		block.ConsensusHash, block.LastResultsHash = genesis.ConsensusParams.Hash(), previousResults
		block.ProposerAddress = roster.Validators[0].Address
		if branchB && row.Height > 1 {
			block.ProposerAddress = roster.Validators[1].Address
		}
		app, err := llwrHash(row.HeaderAppHashHex)
		if err != nil {
			return nil, tip, errors.New("LLWR_CEC_SHORT_HEADER_APP_HASH")
		}
		block.AppHash = app
		if block.ValidateBasic() != nil || int64(block.Size()) > genesis.ConsensusParams.Block.MaxBytes {
			return nil, tip, errors.New("LLWR_CEC_NATIVE_BLOCK")
		}
		parts, err := block.MakePartSet(types.BlockPartSizeBytes)
		if err != nil {
			return nil, tip, errors.New("LLWR_CEC_NATIVE_PART_SET")
		}
		id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
		voteOffset := time.Second
		if branchB && row.Height > 1 {
			voteOffset = 2 * time.Second
		}
		commit, err := llwrCommit(genesis.ChainID, row.Height, id, roster, keys, block.Time.Add(voteOffset))
		if err != nil {
			return nil, tip, errors.New("LLWR_CEC_NATIVE_COMMIT")
		}
		for _, object := range []struct {
			name  string
			value interface{}
		}{
			{fmt.Sprintf("block-%d.json", row.Height), rpctypes.ResultBlock{BlockID: id, Block: block}},
			{fmt.Sprintf("commit-%d.json", row.Height), rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: true}},
		} {
			raw, err := cmtjson.Marshal(object.value)
			if err != nil {
				return nil, tip, errors.New("LLWR_CEC_NATIVE_ENCODING")
			}
			total += int64(len(raw))
			if int64(len(raw)) > maxFileBytes || total > 16*1024*1024 {
				return nil, tip, errors.New("LLWR_CEC_NATIVE_STORAGE_BOUND")
			}
			if llwrWrite(filepath.Join(directory, object.name), raw) != nil {
				return nil, tip, errors.New("LLWR_CEC_NEW_NATIVE_OUTPUT")
			}
			pins[object.name] = llwrCecPin{Path: object.name, SHA256: digest(raw)}
		}
		previousID, previousCommit = id, commit
		previousResults = types.NewResults(results).Hash()
		tip = prefixFor(genesis, roster, "", row.Height, id, block.Time, previousResults)
	}
	return pins, tip, llwrCecSyncDirectory(directory)
}

func llwrCecNativeCheck(genesis, genesisSHA, directory string, rows []llwrScheduleRow) ([]nativePrefix, error) {
	var output bytes.Buffer
	if runFrom(genesis, genesisSHA, directory, 3, nil, true, &output) != nil || output.Len() > 4*1024*1024 {
		return nil, errors.New("LLWR_CEC_PRODUCTION_NATIVE_BRANCH_REFUSED")
	}
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	started, complete, next := false, false, int64(1)
	prefixes := make([]nativePrefix, 0, 3)
	for {
		var frame struct {
			Schema          string       `json:"schema"`
			GenesisSHA      string       `json:"genesis_sha256"`
			ChainID         string       `json:"chain_id"`
			PublicKeys      []string     `json:"engine_public_keys_hex"`
			EqualPower      int64        `json:"equal_power"`
			EndHeight       int64        `json:"end_height"`
			GenesisBytes    uint64       `json:"genesis_bytes"`
			Height          int64        `json:"height"`
			VerifiedHeight  int64        `json:"verified_height"`
			BlockHash       string       `json:"block_hash_hex"`
			HeaderAppHash   string       `json:"header_app_hash_hex"`
			EntriesHex      []string     `json:"entries_hex"`
			BlockFileSHA    string       `json:"block_file_sha256"`
			CommitFileSHA   string       `json:"commit_file_sha256"`
			DataHash        string       `json:"native_data_hash_hex"`
			ValidatorsHash  string       `json:"native_validators_hash_hex"`
			PostResults     string       `json:"native_post_results_hash_hex"`
			Prefix          nativePrefix `json:"prefix"`
			BlockBytes      uint64       `json:"block_bytes"`
			CommitBytes     uint64       `json:"commit_bytes"`
			CommitsVerified uint64       `json:"commits_verified"`
		}
		err := decoder.Decode(&frame)
		if err == io.EOF {
			break
		}
		if err != nil || complete {
			return nil, errors.New("LLWR_CEC_NATIVE_STREAM_SHAPE")
		}
		switch frame.Schema {
		case "cec-native-observer-start-v1":
			if started || frame.GenesisSHA != genesisSHA || frame.Prefix.GenesisSHA != genesisSHA || frame.Prefix.Height != 0 || frame.EndHeight != 3 || frame.EqualPower != 10 || len(frame.PublicKeys) != 4 || frame.GenesisBytes == 0 {
				return nil, errors.New("LLWR_CEC_NATIVE_START_BINDING")
			}
			started = true
		case "cec-native-observer-block-v1":
			if !started || next > 3 || frame.Height != next || frame.Prefix.Height != next || frame.BlockHash != frame.Prefix.BlockHash || frame.HeaderAppHash != rows[next-1].HeaderAppHashHex || fmt.Sprint(frame.EntriesHex) != fmt.Sprint(rows[next-1].EntriesHex) {
				return nil, errors.New("LLWR_CEC_NATIVE_OUTPUT_LINKAGE")
			}
			block, e1 := llwrCecRead(filepath.Join(directory, fmt.Sprintf("block-%d.json", next)), maxFileBytes, true)
			commit, e2 := llwrCecRead(filepath.Join(directory, fmt.Sprintf("commit-%d.json", next)), maxFileBytes, true)
			if e1 != nil || e2 != nil || frame.BlockFileSHA != digest(block) || frame.CommitFileSHA != digest(commit) || frame.BlockBytes != uint64(len(block)) || frame.CommitBytes != uint64(len(commit)) || frame.CommitsVerified != func() uint64 {
				if next == 1 {
					return 1
				}
				return 2
			}() || frame.PostResults != frame.Prefix.ResultsHash || frame.Prefix.GenesisSHA != genesisSHA {
				return nil, errors.New("LLWR_CEC_NATIVE_ACTUAL_INPUT_WORK")
			}
			prefixes = append(prefixes, frame.Prefix)
			next++
		case "cec-native-observer-complete-v1":
			if !started || next != 4 || frame.VerifiedHeight != 3 {
				return nil, errors.New("LLWR_CEC_NATIVE_COMPLETE_POPULATION")
			}
			complete = true
		default:
			return nil, errors.New("LLWR_CEC_NATIVE_SCHEMA")
		}
	}
	if !complete || len(prefixes) != 3 {
		return nil, errors.New("LLWR_CEC_NATIVE_INCOMPLETE_STREAM")
	}
	if llwrWrite(filepath.Join(directory, "native-observer.jsonl"), output.Bytes()) != nil {
		return nil, errors.New("LLWR_CEC_NATIVE_STREAM_RECEIPT")
	}
	return prefixes, nil
}

func llwrCecPinOutput(directory, name string, maximum int64) (llwrCecPin, error) {
	path := filepath.Join(directory, name)
	raw, err := llwrCecRead(path, maximum, true)
	if err != nil {
		return llwrCecPin{}, err
	}
	return llwrCecPin{Path: path, SHA256: digest(raw)}, nil
}

func llwrCecCheckShort(result llwrCecShortResult, metadata llwrCECFixture, job llwrCecCompetingJob, app, schedule, short []byte, rows, longRows []llwrScheduleRow) error {
	if result.Schema != "cec-llwr-competing-short-cec-result-v1" || result.Status != "DERIVED_GENUINE_CEC_NOT_NATIVE_SIGNED_OR_WALLET_QUALIFIED" || result.Heights != 3 || fmt.Sprint(result.MonetaryHeights) != "[1]" || result.MonetaryEffects != 1 || result.IssuedAtomic != "100" || result.FeesAtomic != "1" || result.TreeSize != 4 || result.RecipientAmountPerPayment != 10 || result.SourceReceiptHeight != 4095 || result.ActualReceiptCommitHeight != 1 || result.WalletOrKeyringOpened || result.NativeSignaturesOrNativeChainVerification || result.ChainID != metadata.ChainID || result.ConfigHashHex != metadata.ConfigHashHex || result.GenesisAppHashHex != metadata.GenesisAppHashHex || result.AppStateSHA256 != digest(app) || result.SourceScheduleSHA256 != digest(schedule) || result.ShortScheduleSHA256 != digest(short) || result.CryptoProfileSHA256 != job.CryptoProfile.SHA256 || result.CryptoLockSHA256 != job.CryptoLock.SHA256 || result.VerificationKeySHA256 != job.VerificationKey.SHA256 || result.CargoLockSHA256 != job.CargoLock.SHA256 || len(rows) != 3 || len(longRows) != 8192 || result.TerminalPostAppHashHex != rows[2].PostAppHashHex {
		return errors.New("LLWR_CEC_GENUINE_SHORT_CONTEXT")
	}
	for _, raw := range []string{result.NetworkIDHex, result.ProfileIDHex, result.GenesisHex, result.GenesisAppHashHex, result.ConfigHashHex, result.TerminalPostAppHashHex} {
		if _, err := llwrHash(raw); err != nil {
			return errors.New("LLWR_CEC_SHORT_PUBLIC_HASH")
		}
	}
	if len(rows[0].EntriesHex) != 1 || len(longRows[4094].EntriesHex) != 1 || rows[0].EntriesHex[0] != longRows[4094].EntriesHex[0] || len(rows[1].EntriesHex) != 0 || len(rows[2].EntriesHex) != 0 || rows[0].HeaderAppHashHex != metadata.GenesisAppHashHex {
		return errors.New("LLWR_CEC_SHORT_EXACT_ORIGINAL_RECEIPT")
	}
	return nil
}

func llwrCecBuildCompeting(jobPath string) error {
	jobRaw, err := llwrCecRead(jobPath, 65536, true)
	if err != nil {
		return err
	}
	var job llwrCecCompetingJob
	if llwrDecode(jobRaw, &job) != nil || job.Schema != "cec-llwr-cec-competing-fixture-job-v1" || job.DriverDeadlineSeconds < 1 || job.DriverDeadlineSeconds > 3600 || job.DeriverDeadlineSeconds < 1 || job.DeriverDeadlineSeconds > 600 {
		return errors.New("LLWR_CEC_EXPLICIT_BOUNDED_JOB")
	}
	for _, pin := range []llwrCecPin{job.Driver, job.Deriver, job.NativeObserver} {
		if llwrCanonical(pin.Path, false) != nil {
			return errors.New("LLWR_CEC_EXACT_ARTIFACT_PATH")
		}
		actual, e := llwrDriverDigest(pin.Path)
		if e != nil || actual != pin.SHA256 {
			return errors.New("LLWR_CEC_EXACT_IMMUTABLE_ARTIFACT")
		}
	}
	profileRaw, err := llwrCecPinned(job.CryptoProfile)
	if err != nil {
		return err
	}
	for _, pin := range []llwrCecPin{job.CryptoLock, job.VerificationKey, job.CargoLock} {
		if _, e := llwrCecPinned(pin); e != nil {
			return e
		}
	}
	directory := job.FixtureDirectory
	if llwrCanonical(directory, true) != nil || llwrCecDirectory(filepath.Dir(directory)) != nil {
		return errors.New("LLWR_CEC_FRESH_CANONICAL_PARENT")
	}
	if os.Mkdir(directory, 0700) != nil {
		return errors.New("LLWR_CEC_FRESH_FIXTURE_ONLY")
	}
	validators, keys := llwrKeys()
	defer func() {
		for address, key := range keys {
			for i := range key {
				key[i] = 0
			}
			delete(keys, address)
		}
	}()
	public := make([]string, len(validators))
	for index, validator := range validators {
		public[index] = hex.EncodeToString(validator.PubKey.Bytes())
	}
	rosterRaw, err := json.Marshal(map[string]interface{}{"schema": "cec-llwr-native-roster-v1", "public_keys_hex": public, "equal_power": 10, "fixture_only": true})
	if err != nil || llwrWrite(filepath.Join(directory, "native-roster.json"), rosterRaw) != nil {
		return errors.New("LLWR_CEC_NEW_PUBLIC_ROSTER")
	}
	if err = llwrRunDriver(job.Driver.Path, job.Driver.SHA256, directory, job.DriverDeadlineSeconds); err != nil {
		return err
	}
	if err = llwrCecDirectory(filepath.Join(directory, "recipient-wallet")); err != nil {
		return err
	}
	if err = llwrCecDirectory(filepath.Join(directory, "recipient-keyring")); err != nil {
		return err
	}
	appPin, err := llwrCecPinOutput(directory, "app-state.json", 8*1024*1024)
	if err != nil {
		return err
	}
	schedulePin, err := llwrCecPinOutput(directory, "schedule.jsonl", llwrScheduleBytes)
	if err != nil {
		return err
	}
	appRaw, err := llwrCecRead(appPin.Path, 8*1024*1024, true)
	if err != nil {
		return err
	}
	var app llwrCecAppState
	if llwrDecode(appRaw, &app) != nil || app.Schema != "cec-engine-app-state-v0" {
		return errors.New("LLWR_CEC_REAL_APP_STATE")
	}
	inlineProfile, err := llwrHex(app.CryptoProfileHex, 1024*1024)
	if err != nil || !bytes.Equal(inlineProfile, profileRaw) {
		return errors.New("LLWR_CEC_EMBEDDED_PROFILE_BINDING")
	}
	metadataRaw, err := llwrCecRead(filepath.Join(directory, "cec-fixture.json"), 16384, true)
	if err != nil {
		return err
	}
	var metadata llwrCECFixture
	if llwrDecode(metadataRaw, &metadata) != nil || metadata.Schema != "cec-llwr-signed-fixture-cec-v1" || metadata.Heights != 8192 || fmt.Sprint(metadata.MonetaryHeights) != "[4095 4096 4097 8192]" || app.ConfigHashHex != metadata.ConfigHashHex {
		return errors.New("LLWR_CEC_ORIGINAL_DRIVER_CONTEXT")
	}
	if _, err = llwrHash(metadata.ConfigHashHex); err != nil || metadata.ChainID != "cec0-"+metadata.ConfigHashHex[:40] {
		return errors.New("LLWR_CEC_CONFIG_CHAIN_BINDING")
	}
	initial, err := llwrHash(metadata.GenesisAppHashHex)
	if err != nil {
		return err
	}
	if _, err = llwrHash(metadata.ConfigHashHex); err != nil {
		return err
	}
	longRows, err := llwrReadSchedule(schedulePin.Path, initial, 8192, true)
	if err != nil {
		return err
	}
	planRaw, err := json.Marshal(map[string]interface{}{"schema": "cec-llwr-competing-schedule-plan-v1", "fixture_directory": directory, "app_state": appPin, "schedule": schedulePin, "crypto_profile": job.CryptoProfile, "crypto_lock": job.CryptoLock, "verification_key": job.VerificationKey, "cargo_lock": job.CargoLock})
	planPath := filepath.Join(directory, "short-deriver-plan.json")
	if err != nil || llwrWrite(planPath, planRaw) != nil {
		return errors.New("LLWR_CEC_SHORT_PRIVATE_PLAN")
	}
	if err = llwrCecRunDeriver(job.Deriver, planPath, directory, job.DeriverDeadlineSeconds); err != nil {
		return err
	}
	shortRaw, err := llwrCecRead(filepath.Join(directory, "short-schedule.jsonl"), llwrScheduleBytes, true)
	if err != nil {
		return err
	}
	rows, err := llwrReadSchedule(filepath.Join(directory, "short-schedule.jsonl"), initial, 3, false)
	if err != nil {
		return err
	}
	resultRaw, err := llwrCecRead(filepath.Join(directory, "short-cec-result.json"), 65536, true)
	if err != nil {
		return err
	}
	var result llwrCecShortResult
	if llwrDecode(resultRaw, &result) != nil {
		return errors.New("LLWR_CEC_SHORT_RESULT_CODEC")
	}
	scheduleRaw, err := llwrCecRead(schedulePin.Path, llwrScheduleBytes, true)
	if err != nil {
		return err
	}
	if err = llwrCecCheckShort(result, metadata, job, appRaw, scheduleRaw, shortRaw, rows, longRows); err != nil {
		return err
	}
	if err = llwrCecDescriptorBinding(app, metadata, public, result.ProfileIDHex); err != nil {
		return err
	}
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	genesis := &types.GenesisDoc{GenesisTime: time.Unix(1700000000, 123456789).UTC(), ChainID: metadata.ChainID, InitialHeight: 1, ConsensusParams: params, Validators: validators, AppHash: initial, AppState: appRaw}
	genesisRaw, err := cmtjson.Marshal(genesis)
	if err != nil {
		return errors.New("LLWR_CEC_NATIVE_GENESIS_ENCODING")
	}
	checked, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("LLWR_CEC_NATIVE_GENESIS_CONTRACT")
	}
	genesisPath := filepath.Join(directory, "engine-genesis.json")
	if llwrWrite(genesisPath, genesisRaw) != nil {
		return errors.New("LLWR_CEC_NEW_NATIVE_GENESIS")
	}
	branches := make(map[string]interface{}, 2)
	prefixes := make(map[string][]nativePrefix, 2)
	for _, name := range []string{"branch-a", "branch-b"} {
		path := filepath.Join(directory, name)
		if os.Mkdir(path, 0700) != nil {
			return errors.New("LLWR_CEC_NEW_BRANCH_DIRECTORY")
		}
		pins, tip, e := llwrCecBuildBranch(checked, roster, keys, rows, path, name == "branch-b")
		if e != nil {
			return e
		}
		for filename, pin := range pins {
			pin.Path = filepath.Join(name, filename)
			pins[filename] = pin
		}
		native, e := llwrCecNativeCheck(genesisPath, digest(genesisRaw), path, rows)
		if e != nil {
			return e
		}
		tip.GenesisSHA = digest(genesisRaw)
		if tip != native[2] {
			return errors.New("LLWR_CEC_NATIVE_TIP_RECOMPUTE")
		}
		branches[name] = map[string]interface{}{"directory": name, "files": pins, "tip": tip, "native_verifier_source_component": "PASS_complete3heightstream"}
		prefixes[name] = native
	}
	for _, name := range []string{"block-1.json", "commit-1.json"} {
		first, e1 := llwrCecRead(filepath.Join(directory, "branch-a", name), maxFileBytes, true)
		second, e2 := llwrCecRead(filepath.Join(directory, "branch-b", name), maxFileBytes, true)
		if e1 != nil || e2 != nil || !bytes.Equal(first, second) {
			return errors.New("LLWR_CEC_EXACT_COMMON_SIGNED_HEIGHT")
		}
	}
	if prefixes["branch-a"][0] != prefixes["branch-b"][0] || prefixes["branch-a"][1].BlockHash == prefixes["branch-b"][1].BlockHash || prefixes["branch-a"][2].BlockHash == prefixes["branch-b"][2].BlockHash || prefixes["branch-a"][1].TimeSeconds != prefixes["branch-b"][1].TimeSeconds || prefixes["branch-a"][1].TimeNanos != prefixes["branch-b"][1].TimeNanos || prefixes["branch-a"][2].TimeSeconds == prefixes["branch-b"][2].TimeSeconds && prefixes["branch-a"][2].TimeNanos == prefixes["branch-b"][2].TimeNanos {
		return errors.New("LLWR_CEC_DISTINCT_LEGAL_NATIVE_FORK")
	}
	configPath := filepath.Join(directory, "recipient-config.json")
	config := map[string]interface{}{"schema": "cec-wallet-cli-v1", "wallet_dir": filepath.Join(directory, "recipient-wallet"), "keyring_dir": filepath.Join(directory, "recipient-keyring"), "api_address": "127.0.0.1:1", "engine_genesis_file": genesisPath, "expected_engine_sha256": digest(genesisRaw), "expected_config_hash": metadata.ConfigHashHex, "native_observer": job.NativeObserver.Path, "crypto_profile": job.CryptoProfile.Path, "crypto_lock": job.CryptoLock.Path, "verification_key": job.VerificationKey.Path, "cargo_lock": job.CargoLock.Path, "history_cache": filepath.Join(directory, "recipient-history-cache"), "proof_threads": 2}
	configRaw, err := json.Marshal(config)
	if err != nil || llwrWrite(configPath, configRaw) != nil {
		return errors.New("LLWR_CEC_PRIVATE_RECIPIENT_CONFIG")
	}
	for _, pin := range []llwrCecPin{job.Driver, job.Deriver, job.NativeObserver} {
		actual, e := llwrDriverDigest(pin.Path)
		if e != nil || actual != pin.SHA256 {
			return errors.New("LLWR_CEC_ARTIFACT_CHANGED_AFTER_BUILD")
		}
	}
	for _, pin := range []llwrCecPin{job.CryptoProfile, job.CryptoLock, job.VerificationKey, job.CargoLock} {
		if _, e := llwrCecPinned(pin); e != nil {
			return e
		}
	}
	// Close every public input and generated native file AFTER both actual
	// production verifier loops, before publishing the completion manifest.
	// Private wallet/keyring contents are deliberately excluded and unopened.
	closure := map[string]llwrCecPin{
		"job":       {Path: jobPath, SHA256: digest(jobRaw)},
		"app_state": appPin, "source_schedule": schedulePin,
		"cec_context":      {Path: filepath.Join(directory, "cec-fixture.json"), SHA256: digest(metadataRaw)},
		"short_schedule":   {Path: filepath.Join(directory, "short-schedule.jsonl"), SHA256: digest(shortRaw)},
		"short_result":     {Path: filepath.Join(directory, "short-cec-result.json"), SHA256: digest(resultRaw)},
		"deriver_plan":     {Path: planPath, SHA256: digest(planRaw)},
		"native_roster":    {Path: filepath.Join(directory, "native-roster.json"), SHA256: digest(rosterRaw)},
		"engine_genesis":   {Path: genesisPath, SHA256: digest(genesisRaw)},
		"recipient_config": {Path: configPath, SHA256: digest(configRaw)},
	}
	for _, name := range []string{"branch-a", "branch-b"} {
		observerPin, e := llwrCecPinOutput(filepath.Join(directory, name), "native-observer.jsonl", 4*1024*1024)
		if e != nil {
			return e
		}
		closure[name+"/native-observer.jsonl"] = observerPin
		files := branches[name].(map[string]interface{})["files"].(map[string]llwrCecPin)
		for filename, pin := range files {
			pin.Path = filepath.Join(directory, pin.Path)
			closure[name+"/"+filename] = pin
		}
	}
	for _, pin := range closure {
		raw, e := llwrCecRead(pin.Path, llwrScheduleBytes, true)
		if e != nil || digest(raw) != pin.SHA256 {
			return errors.New("LLWR_CEC_CLOSED_PUBLIC_INPUT_CHANGED")
		}
	}
	for _, name := range []string{"branch-a", "branch-b"} {
		if err = llwrCecSyncDirectory(filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	manifest := map[string]interface{}{
		"schema": "cec-llwr-cec-competing-fixture-v1",
		"status": "CONSTRUCTED_NOT_CEC_WALLET_QUALIFIED",
		"scope":  "OFFLINE_adversarial_signed_native_fork_real_CEC_common_payment_requires_actual_WalletV2_qualification",
		"sources": map[string]interface{}{
			"builder_source_sha256":        digest(llwrCecCompetingSource),
			"history_helper_source_sha256": digest(llwrBuilderSource), "observer_source_sha256": digest(llwrObserverSource),
			"driver": job.Driver, "deriver": job.Deriver, "native_observer": job.NativeObserver,
		},
		"public_input_closure": closure,
		"profile_inputs":       map[string]llwrCecPin{"crypto_profile": job.CryptoProfile, "crypto_lock": job.CryptoLock, "verification_key": job.VerificationKey, "cargo_lock": job.CargoLock},
		"context":              map[string]interface{}{"chain_id": result.ChainID, "network_id_hex": result.NetworkIDHex, "profile_id_hex": result.ProfileIDHex, "config_hash_hex": result.ConfigHashHex, "genesis_app_hash_hex": result.GenesisAppHashHex, "terminal_post_app_hash_hex": result.TerminalPostAppHashHex},
		"common_height":        1, "selected_height": 2, "target_height": 3,
		"common_prefix": prefixes["branch-a"][0], "branches": branches,
		"monetary":           map[string]interface{}{"effects_per_branch": 1, "fees_atomic_per_branch": "1", "issued_atomic": "100", "recipient_payment_atomic": "10", "additional_branch_effects": 0},
		"budgets":            map[string]int{"driver_deadline_seconds": job.DriverDeadlineSeconds, "deriver_deadline_seconds": job.DeriverDeadlineSeconds, "maximum_branch_heights": 3},
		"native_initialized": false, "signing_keys_persisted": false,
		"recipient_wallet_mutated_by_builder": false,
		"wallet_reservation_proof":            "NOT_RUN_requires_consumer_genuine5input_reservation",
		"fork_time_scope":                     "height2_same_common_signed_median;proposer_fork2;different_signed_median3",
	}
	manifestRaw, err := json.Marshal(manifest)
	// Manifest presence is the final completion marker, never written before
	// source, artifact, profile, and signed-file closure checks finish.
	if err != nil || llwrWrite(filepath.Join(directory, "manifest.json"), manifestRaw) != nil {
		return errors.New("LLWR_CEC_NEW_PUBLIC_MANIFEST")
	}
	return llwrCecSyncDirectory(directory)
}

func TestLLWRBuildCecCompetingFixture(t *testing.T) {
	plan := os.Getenv("CEC_LLWR_CEC_COMPETING_FIXTURE_PLAN600")
	if plan == "" {
		t.Skip("explicit offline genuine CEC competing fixture job not selected")
	}
	if err := llwrCecBuildCompeting(plan); err != nil {
		t.Fatal(err)
	}
}

// Pure structural regressions only: these synthetic DATA values are not CEC
// proofs, signed blocks, wallet authority, or a substitute for fixture replay.
func TestLLWRCecCompetingStrictJobCodec(t *testing.T) {
	for _, input := range []string{
		`{"schema":"a","schema":"b"}`,
		`{"schema":"a","unknown_authority":true}`,
		`{"driver_deadline_seconds":1.5}`,
	} {
		var job llwrCecCompetingJob
		if llwrDecode([]byte(input), &job) == nil {
			t.Fatal("strict competing job accepted malformed DATA")
		}
	}
}

func TestLLWRCecCompetingShortBindingRefusals(t *testing.T) {
	hash := strings.Repeat("00", 32)
	app, schedule, short := []byte("app DATA"), []byte("long DATA"), []byte("short DATA")
	job := llwrCecCompetingJob{}
	metadata := llwrCECFixture{ChainID: "DATA-chain", ConfigHashHex: hash, GenesisAppHashHex: hash}
	rows := make([]llwrScheduleRow, 3)
	rows[0].HeaderAppHashHex, rows[0].EntriesHex = hash, []string{"DATA-entry"}
	rows[2].PostAppHashHex = hash
	long := make([]llwrScheduleRow, 8192)
	long[4094].EntriesHex = []string{"DATA-entry"}
	base := llwrCecShortResult{
		Schema: "cec-llwr-competing-short-cec-result-v1", Status: "DERIVED_GENUINE_CEC_NOT_NATIVE_SIGNED_OR_WALLET_QUALIFIED",
		Heights: 3, MonetaryHeights: []int64{1}, MonetaryEffects: 1, IssuedAtomic: "100", FeesAtomic: "1", TreeSize: 4,
		RecipientAmountPerPayment: 10, SourceReceiptHeight: 4095, ActualReceiptCommitHeight: 1,
		ChainID: metadata.ChainID, ConfigHashHex: hash, GenesisAppHashHex: hash,
		NetworkIDHex: hash, ProfileIDHex: hash, GenesisHex: hash, TerminalPostAppHashHex: hash,
		AppStateSHA256: digest(app), SourceScheduleSHA256: digest(schedule), ShortScheduleSHA256: digest(short),
	}
	if llwrCecCheckShort(base, metadata, job, app, schedule, short, rows, long) != nil {
		t.Fatal("synthetic binding-control DATA refused")
	}
	for _, mutate := range []func(*llwrCecShortResult){
		func(r *llwrCecShortResult) { r.ActualReceiptCommitHeight = 4095 },
		func(r *llwrCecShortResult) { r.WalletOrKeyringOpened = true },
		func(r *llwrCecShortResult) { r.NativeSignaturesOrNativeChainVerification = true },
		func(r *llwrCecShortResult) { r.TerminalPostAppHashHex = strings.Repeat("11", 32) },
		func(r *llwrCecShortResult) { r.SourceScheduleSHA256 = hash },
		func(r *llwrCecShortResult) { r.FeesAtomic = "0" },
	} {
		bad := base
		mutate(&bad)
		if llwrCecCheckShort(bad, metadata, job, app, schedule, short, rows, long) == nil {
			t.Fatal("modified short binding DATA accepted")
		}
	}
}
