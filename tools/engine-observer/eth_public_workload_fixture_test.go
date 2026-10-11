package main

// Explicit long-duration DATA producer. Historical fixture caps are unchanged.
// Native keys enter only private stdin and are zeroed. The genuine Rust ledger
// evaluator must validate every supplied row and protect the resulting prefix.
import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

//go:embed eth_public_workload_fixture_test.go
var ethPublicWorkloadSource []byte

// Respect the production observer's finite 2048-height batch contract. Every
// continuation is obtained from the preceding genuinely verified native stream.
func ethPublicVerifyHistory(genesis, sha, directory string, end, batch int64) (nativePrefix, string, error) {
	if end < 1 || end > 11521 || batch < 1 || batch > maxReplayBatch {
		return nativePrefix{}, "", errors.New("PUBLIC_NATIVE_BATCH_BOUND")
	}
	transcript := sha256.New()
	var prefix *nativePrefix
	for start := int64(0); start < end; {
		last := start + batch
		if last > end {
			last = end
		}
		var output bytes.Buffer
		if err := runFrom(genesis, sha, directory, last, prefix, true, &output); err != nil {
			return nativePrefix{}, "", err
		}
		transcript.Write(output.Bytes())
		decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
		var verified nativePrefix
		blocks, complete := int64(0), false
		for {
			var row struct {
				Schema string       `json:"schema"`
				Prefix nativePrefix `json:"prefix"`
				Height int64        `json:"verified_height"`
			}
			err := decoder.Decode(&row)
			if err == io.EOF {
				break
			}
			if err != nil {
				return nativePrefix{}, "", errors.New("PUBLIC_NATIVE_TRANSCRIPT")
			}
			if row.Schema == "cec-native-observer-block-v1" {
				verified = row.Prefix
				blocks++
			}
			if row.Schema == "cec-native-observer-complete-v1" {
				complete = row.Height == last
			}
		}
		if !complete || blocks != last-start || verified.Height != last {
			return nativePrefix{}, "", errors.New("PUBLIC_NATIVE_BATCH_INCOMPLETE")
		}
		prefix = &verified
		start = last
	}
	return *prefix, hex.EncodeToString(transcript.Sum(nil)), nil
}

func TestETHPublicWorkloadBatchedVerification(t *testing.T) {
	genesis, sha, directory := llwrShortHistory(t)
	var full bytes.Buffer
	if err := runFrom(genesis, sha, directory, 2, nil, true, &full); err != nil {
		t.Fatal("NATIVE_REFERENCE_FAILED")
	}
	wanted := llwrSuffixPrefix(t, full.Bytes(), 2)
	got, _, err := ethPublicVerifyHistory(genesis, sha, directory, 2, 1)
	if err != nil || got != wanted {
		t.Fatal("AUTHENTICATED_BATCH_ORACLE_MISMATCH")
	}
	for _, batch := range []int64{0, maxReplayBatch + 1} {
		if _, _, err := ethPublicVerifyHistory(genesis, sha, directory, 2, batch); err == nil {
			t.Fatal("UNBOUNDED_BATCH_ACCEPTED")
		}
	}
}

func TestETHPublicWorkloadRetainedVerification(t *testing.T) {
	genesis := os.Getenv("CEC_ETH_PUBLIC_REPLAY_GENESIS")
	if genesis == "" {
		t.Skip("explicit retained public history absent")
	}
	started := time.Now()
	last, transcript, err := ethPublicVerifyHistory(genesis, os.Getenv("CEC_ETH_PUBLIC_REPLAY_GENESIS_SHA256"), os.Getenv("CEC_ETH_PUBLIC_REPLAY_HISTORY"), 11520, maxReplayBatch)
	if err != nil {
		t.Fatal("RETAINED_NATIVE_VERIFICATION_FAILED")
	}
	fmt.Printf("PUBLIC_RETAINED_NATIVE_ONLY height=%d batches=6 transcript_sha256=%s actual_ms=%d CEC_NOT_EVALUATED\n", last.Height, transcript, time.Since(started).Milliseconds())
}

func ethPublicBuildWorkload(genesis *types.GenesisDoc, roster *types.ValidatorSet, keys map[string]ed25519.PrivKey, rows []llwrScheduleRow, times []time.Time, directory string) (map[string]interface{}, error) {
	if len(rows) < 1 || len(rows) > 11521 {
		return nil, errors.New("LLWR_SCHEDULE_BOUND")
	}
	if times != nil {
		if len(times) != len(rows) || len(times) > 11521 || !times[0].Equal(genesis.GenesisTime) {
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
			if int64(len(raw)) > maxFileBytes || total > 8*1024*1024*1024 {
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

func ethPublicSignedWorkload(raw []byte, requestPath string, seedInput io.Reader) error {
	var request llwrSwapSignedRequest
	if llwrDecode(raw, &request) != nil || request.Schema != "cec-eth-public-workload-request-v1" || len(request.Rows) < 1 || len(request.Rows) > 11521 ||
		request.Genesis != filepath.Join(filepath.Dir(requestPath), "engine-genesis.json") || request.Output == request.Genesis ||
		filepath.Dir(request.Output) != filepath.Dir(requestPath) || llwrCanonical(request.Output, true) != nil {
		return errors.New("S2_SIGNED_REQUEST")
	}
	if _, err := os.Lstat(request.Output); !os.IsNotExist(err) {
		return errors.New("S2_SIGNED_FRESH_OUTPUT")
	}
	parent, err := os.Lstat(filepath.Dir(request.Output))
	if err != nil || !parent.IsDir() || parent.Mode().Perm() != 0700 {
		return errors.New("S2_SIGNED_PRIVATE_DIRECTORY")
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Getuid()) {
		return errors.New("S2_SIGNED_DIRECTORY_OWNER")
	}
	genesisRaw, err := llwrFairnessRead(request.Genesis)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return errors.New("S2_SIGNED_GENESIS_PIN")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return errors.New("S2_SIGNED_GENESIS")
	}
	var app llwrFairnessApp
	if llwrDecode(genesis.AppState, &app) != nil {
		return errors.New("S2_SIGNED_APP")
	}
	descriptor, err := llwrHex(app.Descriptor, 1024*1024)
	if err != nil {
		return errors.New("S2_SIGNED_DESCRIPTOR")
	}
	var role map[string]interface{}
	if json.Unmarshal(descriptor, &role) != nil || role["schema_version"] != "cec-network-descriptor-v3" {
		return errors.New("S2_SIGNED_V3_ROLE")
	}
	// Reuse strict fresh-wrapper binding; require exact existing genesis bytes,
	// including its native roster, consensus parameters and initial timestamp.
	wrapped, err := json.Marshal(llwrFairnessRequest{Schema: "cec-llwr-backend-fairness-wrapper-v1", Output: request.Genesis, ChainID: genesis.ChainID, AppHash: hex.EncodeToString(genesis.AppHash), AppState: genesis.AppState, NativePublic: request.NativePublic})
	if err != nil {
		return errors.New("S2_SIGNED_GENESIS")
	}
	canonical, _, err := llwrFairnessWrap(wrapped, requestPath)
	if err != nil || !bytes.Equal(canonical, genesisRaw) {
		return errors.New("S2_SIGNED_GENESIS_BINDING")
	}
	rows := make([]llwrScheduleRow, len(request.Rows))
	times := make([]time.Time, len(rows))
	previous := hex.EncodeToString(genesis.AppHash)
	for i, row := range request.Rows {
		if row.Schema != "cec-swap-signed-schedule-row-v1" || row.Height != int64(i+1) || row.HeaderAppHashHex != previous ||
			row.Seconds == nil || row.Nanos == nil || *row.Seconds < 0 || *row.Seconds > 253402300799 || *row.Nanos < 0 || *row.Nanos >= 1000000000 || len(row.EntriesHex) > 16 {
			return errors.New("S2_SIGNED_ROW")
		}
		if _, err := llwrHash(row.PostAppHashHex); err != nil {
			return errors.New("S2_SIGNED_ROW_HASH")
		}
		for _, entry := range row.EntriesHex {
			value, err := llwrHex(entry, 512*1024)
			if err != nil || len(value) == 0 {
				return errors.New("S2_SIGNED_ENTRY")
			}
		}
		times[i] = time.Unix(*row.Seconds, int64(*row.Nanos)).UTC()
		if (i == 0 && !times[i].Equal(genesis.GenesisTime)) || (i > 0 && !times[i].After(times[i-1])) ||
			(i == len(rows)-1 && *row.Seconds == 253402300799 && *row.Nanos == 999999999) {
			return errors.New("S2_SIGNED_TIME")
		}
		rows[i] = llwrScheduleRow{Schema: "cec-llwr-signed-schedule-row-v1", Height: row.Height, HeaderAppHashHex: row.HeaderAppHashHex, PostAppHashHex: row.PostAppHashHex, EntriesHex: row.EntriesHex}
		previous = row.PostAppHashHex
	}
	seeds, err := io.ReadAll(io.LimitReader(seedInput, 129))
	defer func() {
		for i := range seeds {
			seeds[i] = 0
		}
	}()
	if err != nil || len(seeds) != 128 {
		return errors.New("S2_SIGNED_RAM_SEED_BOUND")
	}
	keys, err := llwrFairnessNativeKeys(seeds, request.NativePublic)
	if err != nil {
		return err
	}
	defer llwrFairnessClearKeys(keys)
	if err := os.Mkdir(request.Output, 0700); err != nil {
		return errors.New("S2_SIGNED_OUTPUT_CREATE")
	}
	manifest, err := ethPublicBuildWorkload(genesis, roster, keys, rows, times, request.Output)
	if err != nil {
		return errors.New("S2_SIGNED_BUILD")
	}
	_, transcript, err := ethPublicVerifyHistory(request.Genesis, request.GenesisSHA, request.Output, int64(len(rows)), maxReplayBatch)
	if err != nil {
		return errors.New("S2_SIGNED_NATIVE_VERIFICATION")
	}
	manifest["schema"] = "cec-eth-public-workload-native-fixture-v1"
	manifest["status"] = "NATIVE_SIGNED_VERIFIED_CEC_NOT_EVALUATED"
	manifest["request_sha256"] = digest(raw)
	manifest["engine_genesis_sha256"] = request.GenesisSHA
	manifest["request_builder_source_sha256"] = digest(ethPublicWorkloadSource)
	manifest["authenticated_prefix_stream_sha256"] = transcript
	manifest["native_verification_batch_limit"] = maxReplayBatch
	encoded, err := json.Marshal(manifest)
	if err != nil || llwrWrite(filepath.Join(request.Output, "signed-public-workload-manifest.json"), encoded) != nil {
		return errors.New("S2_SIGNED_MANIFEST")
	}
	for _, path := range []string{request.Output, filepath.Dir(request.Output)} {
		f, err := os.Open(path)
		if err != nil {
			return errors.New("S2_SIGNED_DIRECTORY")
		}
		err = f.Sync()
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return errors.New("S2_SIGNED_DIRECTORY_SYNC")
		}
	}
	again, err := llwrFairnessRead(request.Genesis)
	if err != nil || !bytes.Equal(again, genesisRaw) {
		return errors.New("S2_SIGNED_GENESIS_CHANGED")
	}
	return nil
}

func TestETHPublicPolicySignedWorkload(t *testing.T) {
	path := os.Getenv("CEC_ETH_PUBLIC_WORKLOAD_REQUEST")
	if path == "" {
		t.Skip("explicit fresh workload request absent")
	}
	if digest(ethPublicWorkloadSource) != os.Getenv("CEC_ETH_PUBLIC_WORKLOAD_SOURCE_SHA256") {
		t.Fatal("PUBLIC_WORKLOAD_SOURCE_PIN")
	}
	raw, err := llwrFairnessRead(path)
	if err != nil || digest(raw) != os.Getenv("CEC_ETH_PUBLIC_WORKLOAD_REQUEST_SHA256") {
		t.Fatal("PUBLIC_WORKLOAD_REQUEST_PIN")
	}
	if err := ethPublicSignedWorkload(raw, path, os.Stdin); err != nil {
		t.Fatal(err.Error())
	}
	again, err := llwrFairnessRead(path)
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("PUBLIC_WORKLOAD_REQUEST_CHANGED")
	}
}
