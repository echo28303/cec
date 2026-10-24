// cec-engine-observer verifies public native CometBFT blocks and every commit
// signature. It never reads a node database, signer key, wallet or network URL.
// Build this exact file inside the pinned, dependency-repaired engine module.
// The Rust parent verifies CEC genesis and independently replays these entries.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"
)

const maxFileBytes int64 = 64 * 1024 * 1024
const maxReplayBatch int64 = 2048
const maxPrefixBytes int64 = 16384
const maxValidators = 1024

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > maxFileBytes {
		return nil, errors.New("input is not a bounded regular public file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil || int64(len(b)) > maxFileBytes {
		return nil, errors.New("input read exceeds bound")
	}
	return b, nil
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// RPC exports may contain either the result alone or the complete RPC envelope.
func decodeResult(raw []byte, target interface{}) error {
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return err
	}
	if len(envelope.Error) != 0 && string(envelope.Error) != "null" {
		return errors.New("RPC error response")
	}
	if len(envelope.Result) != 0 {
		raw = envelope.Result
	}
	return cmtjson.Unmarshal(raw, target)
}

func loadGenesis(raw []byte) (*types.GenesisDoc, *types.ValidatorSet, error) {
	var genesis types.GenesisDoc
	if err := cmtjson.Unmarshal(raw, &genesis); err != nil {
		return nil, nil, err
	}
	if genesis.InitialHeight != 1 || genesis.GenesisTime.IsZero() || genesis.ConsensusParams == nil || len(genesis.Validators) == 0 || len(genesis.Validators) > maxValidators {
		return nil, nil, errors.New("incomplete or oversized engine genesis")
	}
	if genesis.ConsensusParams.ABCI.VoteExtensionsEnableHeight != 0 {
		return nil, nil, errors.New("vote extensions must remain disabled")
	}
	if genesis.ConsensusParams.Block.MaxBytes < 1 || genesis.ConsensusParams.Block.MaxBytes > maxFileBytes/2 {
		return nil, nil, errors.New("unsupported native block size")
	}
	if genesis.ConsensusParams.Block.MaxBytes < types.MaxOverheadForBlock+types.MaxHeaderBytes+types.MaxCommitBytes(len(genesis.Validators))+genesis.ConsensusParams.Evidence.MaxBytes {
		return nil, nil, errors.New("native block cannot accommodate frozen evidence and validator overhead")
	}
	validators := make([]*types.Validator, len(genesis.Validators))
	seen := make(map[string]bool)
	power := genesis.Validators[0].Power
	if power < 1 || power > types.MaxTotalVotingPower/int64(len(validators)) {
		return nil, nil, errors.New("invalid equal voting power")
	}
	for i, validator := range genesis.Validators {
		if validator.PubKey == nil || validator.PubKey.Type() != "ed25519" || len(validator.PubKey.Bytes()) != 32 || validator.Power != power {
			return nil, nil, errors.New("invalid native validator key/power")
		}
		address := string(validator.PubKey.Address())
		if seen[address] {
			return nil, nil, errors.New("duplicate native validator")
		}
		seen[address] = true
		validators[i] = types.NewValidator(validator.PubKey, validator.Power)
	}
	if err := genesis.ValidateAndComplete(); err != nil {
		return nil, nil, err
	}
	return &genesis, types.NewValidatorSet(validators), nil
}

// This follows the pinned Handshaker's native InitChain construction. It avoids
// inventing a second JSON duration, key-interface or validator-order mapping.
func inspectGenesis(genesisFile, expectedSHA string, out io.Writer) error {
	raw, err := readBounded(genesisFile)
	if err != nil {
		return err
	}
	if len(expectedSHA) != 64 || digest(raw) != expectedSHA {
		return errors.New("engine genesis file digest mismatch")
	}
	genesis, validators, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	params := genesis.ConsensusParams.ToProto()
	request := abci.RequestInitChain{
		Time: genesis.GenesisTime, ChainId: genesis.ChainID, InitialHeight: genesis.InitialHeight,
		ConsensusParams: &params, Validators: types.TM2PB.ValidatorUpdates(validators), AppStateBytes: genesis.AppState,
	}
	encoded, err := request.Marshal()
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]interface{}{
		"schema": "cec-native-genesis-contract-v0", "genesis_sha256": digest(raw),
		"request_init_chain_proto_hex": hex.EncodeToString(encoded),
		"max_data_bytes":               types.MaxDataBytes(genesis.ConsensusParams.Block.MaxBytes, genesis.ConsensusParams.Evidence.MaxBytes, len(genesis.Validators)),
	})
}

type verifiedBlock struct {
	Schema               string `json:"schema"`
	Height               int64  `json:"height"`
	BlockHashHex         string `json:"block_hash_hex"`
	HeaderAppHashHex     string `json:"header_app_hash_hex"`
	BlockFileSHA256      string `json:"block_file_sha256"`
	CommitFileSHA256     string `json:"commit_file_sha256"`
	NativeDataHashHex    string `json:"native_data_hash_hex"`
	NativeValidatorsHex  string `json:"native_validators_hash_hex"`
	NativePostResultsHex string `json:"native_post_results_hash_hex"`
}

// Continuation is untrusted input to this helper. Only the Rust observer may
// supply it from an intact protected joint head or its just-completed replay.
// Reloaded genesis binds every static native parameter; signatures authenticate
// only the suffix and do not independently authenticate a caller's prefix.
type nativePrefix struct {
	Schema         string `json:"schema"`
	Height         int64  `json:"height"`
	GenesisSHA     string `json:"genesis_sha256"`
	ChainID        string `json:"chain_id"`
	ValidatorsHash string `json:"validators_hash_hex"`
	ConsensusHash  string `json:"consensus_hash_hex"`
	BlockVersion   uint64 `json:"block_version"`
	AppVersion     uint64 `json:"app_version"`
	BlockHash      string `json:"block_hash_hex"`
	PartSetTotal   uint32 `json:"part_set_total"`
	PartSetHash    string `json:"part_set_hash_hex"`
	TimeSeconds    int64  `json:"time_seconds"`
	TimeNanos      int32  `json:"time_nanos"`
	ResultsHash    string `json:"results_hash_hex"`
}

func prefixFor(genesis *types.GenesisDoc, validators *types.ValidatorSet, sha string, height int64, id types.BlockID, timestamp time.Time, results []byte) nativePrefix {
	return nativePrefix{Schema: "cec-native-prefix-v1", Height: height, GenesisSHA: sha, ChainID: genesis.ChainID,
		ValidatorsHash: hex.EncodeToString(validators.Hash()), ConsensusHash: hex.EncodeToString(genesis.ConsensusParams.Hash()),
		BlockVersion: version.BlockProtocol, AppVersion: genesis.ConsensusParams.Version.App,
		BlockHash: hex.EncodeToString(id.Hash), PartSetTotal: id.PartSetHeader.Total, PartSetHash: hex.EncodeToString(id.PartSetHeader.Hash),
		TimeSeconds: timestamp.Unix(), TimeNanos: int32(timestamp.Nanosecond()), ResultsHash: hex.EncodeToString(results)}
}

func decodePrefix(in io.Reader) (*nativePrefix, error) {
	raw, err := io.ReadAll(io.LimitReader(in, maxPrefixBytes+1))
	if err != nil || int64(len(raw)) > maxPrefixBytes {
		return nil, errors.New("invalid bounded prefix input")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var prefix nativePrefix
	if err := decoder.Decode(&prefix); err != nil {
		return nil, errors.New("invalid prefix encoding")
	}
	var extra interface{}
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("extra prefix input")
	}
	return &prefix, nil
}

func prefixState(prefix nativePrefix, genesis *types.GenesisDoc, validators *types.ValidatorSet, sha string) (types.BlockID, time.Time, []byte, error) {
	empty := types.BlockID{}
	if prefix.Schema != "cec-native-prefix-v1" || prefix.Height < 1 || prefix.GenesisSHA != sha || prefix.ChainID != genesis.ChainID ||
		prefix.ValidatorsHash != hex.EncodeToString(validators.Hash()) || prefix.ConsensusHash != hex.EncodeToString(genesis.ConsensusParams.Hash()) ||
		prefix.BlockVersion != version.BlockProtocol || prefix.AppVersion != genesis.ConsensusParams.Version.App || prefix.PartSetTotal == 0 ||
		prefix.TimeNanos < 0 || prefix.TimeNanos >= 1000000000 || prefix.TimeSeconds < -62135596800 || prefix.TimeSeconds > 253402300799 {
		return empty, time.Time{}, nil, errors.New("prefix context mismatch")
	}
	hash, e1 := hex.DecodeString(prefix.BlockHash)
	parts, e2 := hex.DecodeString(prefix.PartSetHash)
	results, e3 := hex.DecodeString(prefix.ResultsHash)
	if e1 != nil || e2 != nil || e3 != nil || len(hash) != 32 || len(parts) != 32 || len(results) != 32 {
		return empty, time.Time{}, nil, errors.New("invalid prefix hashes")
	}
	timestamp := time.Unix(prefix.TimeSeconds, int64(prefix.TimeNanos)).UTC()
	if timestamp.Before(genesis.GenesisTime) {
		return empty, time.Time{}, nil, errors.New("prefix time precedes genesis")
	}
	return types.BlockID{Hash: hash, PartSetHeader: types.PartSetHeader{Total: prefix.PartSetTotal, Hash: parts}}, timestamp, results, nil
}

func run(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, out io.Writer) error {
	return runFrom(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, nil, out)
}

func runFrom(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer) error {
	startHeight := int64(0)
	if prefix != nil {
		startHeight = prefix.Height
	}
	if startHeight < 0 || endHeight <= startHeight || endHeight-startHeight > maxReplayBatch || len(expectedGenesisSHA) != 64 {
		return errors.New("invalid finite replay batch or missing trusted genesis SHA-256")
	}

	rawGenesis, err := readBounded(genesisFile)
	if err != nil {
		return err
	}
	if digest(rawGenesis) != expectedGenesisSHA {
		return errors.New("engine genesis file digest mismatch")
	}
	genesis, validators, err := loadGenesis(rawGenesis)
	if err != nil {
		return err
	}
	publicKeys := make([]string, len(genesis.Validators))
	for i, validator := range genesis.Validators {
		publicKeys[i] = hex.EncodeToString(validator.PubKey.Bytes())
	}
	var previousID types.BlockID
	previousTime := genesis.GenesisTime
	previousResults := types.NewResults(nil).Hash()
	if prefix != nil {
		previousID, previousTime, previousResults, err = prefixState(*prefix, genesis, validators, expectedGenesisSHA)
		if err != nil {
			return err
		}
	}
	start := map[string]interface{}{"schema": "cec-native-observer-start-v2", "genesis_sha256": digest(rawGenesis), "chain_id": genesis.ChainID,
		"engine_public_keys_hex": publicKeys, "equal_power": genesis.Validators[0].Power, "end_height": endHeight,
		"prefix": prefixFor(genesis, validators, expectedGenesisSHA, startHeight, previousID, previousTime, previousResults), "genesis_bytes": uint64(len(rawGenesis))}
	if err := writeMetadataFrame(out, 1, start); err != nil {
		return err
	}
	// endHeight is positive int64 and the final iteration breaks before increment.
	for height := startHeight + 1; ; height++ {
		blockBytes, err := readBounded(filepath.Join(blockDirectory, fmt.Sprintf("block-%d.json", height)))
		if err != nil {
			return err
		}
		commitBytes, err := readBounded(filepath.Join(blockDirectory, fmt.Sprintf("commit-%d.json", height)))
		if err != nil {
			return err
		}
		var result rpctypes.ResultBlock
		var signed rpctypes.ResultCommit
		if err := decodeResult(blockBytes, &result); err != nil {
			return err
		}
		if err := decodeResult(commitBytes, &signed); err != nil {
			return err
		}
		block := result.Block
		if block == nil || signed.Header == nil || signed.Commit == nil {
			return errors.New("missing complete block or signed commit")
		}
		if err := block.ValidateBasic(); err != nil {
			return fmt.Errorf("height %d native block validation: %w", height, err)
		}
		if int64(block.Size()) > genesis.ConsensusParams.Block.MaxBytes {
			return errors.New("block exceeds frozen native limit")
		}
		if block.ChainID != genesis.ChainID || block.Height != height || block.Version.Block != version.BlockProtocol || block.Version.App != genesis.ConsensusParams.Version.App {
			return errors.New("chain, height or native version mismatch")
		}
		if !block.LastBlockID.Equals(previousID) || !bytes.Equal(block.ValidatorsHash, validators.Hash()) || !bytes.Equal(block.NextValidatorsHash, validators.Hash()) || !bytes.Equal(block.ConsensusHash, genesis.ConsensusParams.Hash()) || !bytes.Equal(block.LastResultsHash, previousResults) || !validators.HasAddress(block.ProposerAddress) {
			return errors.New("native continuity, roster, parameters or result hash mismatch")
		}
		if block.Evidence.ByteSize() > genesis.ConsensusParams.Evidence.MaxBytes {
			return errors.New("native evidence exceeds frozen limit")
		}
		if height == 1 {
			if len(block.LastCommit.Signatures) != 0 || !block.Time.Equal(genesis.GenesisTime) {
				return errors.New("invalid initial native commit/time")
			}
		} else {
			if err := validators.VerifyCommit(genesis.ChainID, previousID, height-1, block.LastCommit); err != nil {
				return fmt.Errorf("height %d previous commit: %w", height, err)
			}
			median, err := state.MedianTime(block.LastCommit, validators)
			if err != nil || !block.Time.Equal(median) || !block.Time.After(previousTime) {
				return errors.New("invalid native median timestamp")
			}
		}
		parts, err := block.MakePartSet(types.BlockPartSizeBytes)
		if err != nil {
			return err
		}
		blockID := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
		if !blockID.Equals(result.BlockID) || !bytes.Equal(signed.Header.Hash(), block.Hash()) {
			return errors.New("block ID/part-set or signed header mismatch")
		}
		if err := signed.SignedHeader.ValidateBasic(genesis.ChainID); err != nil {
			return err
		}
		if err := validators.VerifyCommit(genesis.ChainID, blockID, height, signed.Commit); err != nil {
			return fmt.Errorf("height %d native commit: %w", height, err)
		}
		results := make([]*abci.ExecTxResult, len(block.Txs))
		for i := range block.Txs {
			results[i] = &abci.ExecTxResult{} // CEC FinalizeBlock emits exactly this.
		}
		previousResults = types.NewResults(results).Hash()
		verified := verifiedBlock{
			Schema: "cec-native-observer-block-v2", Height: height,
			BlockHashHex: hex.EncodeToString(block.Hash()), HeaderAppHashHex: hex.EncodeToString(block.AppHash),
			BlockFileSHA256: digest(blockBytes), CommitFileSHA256: digest(commitBytes),
			NativeDataHashHex: hex.EncodeToString(block.DataHash), NativeValidatorsHex: hex.EncodeToString(block.ValidatorsHash),
			NativePostResultsHex: hex.EncodeToString(previousResults),
		}
		metadata := struct {
			verifiedBlock
			Prefix          nativePrefix `json:"prefix"`
			BlockBytes      uint64       `json:"block_bytes"`
			CommitBytes     uint64       `json:"commit_bytes"`
			CommitsVerified uint64       `json:"commits_verified"`
		}{verified, prefixFor(genesis, validators, expectedGenesisSHA, height, blockID, block.Time, previousResults), uint64(len(blockBytes)), uint64(len(commitBytes)), func() uint64 {
			if height == 1 {
				return 1
			}
			return 2
		}()}
		if err := writeBlockFrame(out, metadata, block.Txs); err != nil {
			return err
		}

		previousID, previousTime = blockID, block.Time
		if height == endHeight {
			break
		}
	}
	return writeMetadataFrame(out, 3, map[string]interface{}{"schema": "cec-native-observer-complete-v2", "verified_height": endHeight})
}

const maxReplayMetadata = 128 * 1024
const maxReplayPayload = 64 * 1024 * 1024

var replayMagic = [8]byte{'C', 'E', 'C', 'O', 'B', 'S', '2', 0}

func writeAll(out io.Writer, raw []byte) error {
	for len(raw) > 0 {
		n, err := out.Write(raw)
		if n < 0 || n > len(raw) {
			return io.ErrShortWrite
		}
		raw = raw[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func writeFrameHeader(out io.Writer, kind byte, size uint64) error {
	bound := uint64(maxReplayMetadata)
	if kind == 2 {
		bound = maxReplayPayload
	}
	if kind < 1 || kind > 3 || size > bound {
		return errors.New("native frame limit")
	}
	var header [16]byte
	copy(header[:8], replayMagic[:])
	header[8] = kind
	binary.BigEndian.PutUint32(header[12:], uint32(size))
	return writeAll(out, header[:])
}
func writeMetadataFrame(out io.Writer, kind byte, metadata interface{}) error {
	if kind != 1 && kind != 3 {
		return errors.New("native frame kind")
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	if len(raw) > maxReplayMetadata {
		return errors.New("native metadata limit")
	}
	if err = writeFrameHeader(out, kind, uint64(len(raw))); err != nil {
		return err
	}
	return writeAll(out, raw)
}
func writeBlockFrame(out io.Writer, metadata interface{}, entries types.Txs) error {
	raw, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	if len(raw) > maxReplayMetadata || len(entries) > maxReplayPayload/4 {
		return errors.New("native frame limit")
	}
	size := uint64(8+len(raw)) + 4*uint64(len(entries))
	if size > maxReplayPayload {
		return errors.New("native frame limit")
	}
	for _, entry := range entries {
		if uint64(len(entry)) > uint64(maxReplayPayload)-size {
			return errors.New("native frame limit")
		}
		size += uint64(len(entry))
	}
	if err = writeFrameHeader(out, 2, size); err != nil {
		return err
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(raw)))
	if err = writeAll(out, length[:]); err != nil {
		return err
	}
	if err = writeAll(out, raw); err != nil {
		return err
	}
	binary.BigEndian.PutUint32(length[:], uint32(len(entries)))
	if err = writeAll(out, length[:]); err != nil {
		return err
	}
	for _, entry := range entries {
		binary.BigEndian.PutUint32(length[:], uint32(len(entry)))
		if err = writeAll(out, length[:]); err != nil {
			return err
		}
		if err = writeAll(out, entry); err != nil {
			return err
		}
	}
	return nil
}

// Complete native height-zero continuation from the pinned genesis, never a
// caller-supplied JSON snapshot. The Rust parent additionally verifies CEC genesis.
func inspectPrefix(genesisFile, expectedSHA string, out io.Writer) error {
	raw, err := readBounded(genesisFile)
	if err != nil || len(expectedSHA) != 64 || digest(raw) != expectedSHA {
		return errors.New("engine genesis file digest mismatch")
	}
	genesis, validators, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Schema       string       `json:"schema"`
		Prefix       nativePrefix `json:"prefix"`
		GenesisBytes uint64       `json:"genesis_bytes"`
	}{"cec-native-prefix-inspection-v1", prefixFor(genesis, validators, expectedSHA, 0, types.BlockID{}, genesis.GenesisTime, types.NewResults(nil).Hash()), uint64(len(raw))})
}

func observerCommand(arguments []string, input io.Reader, output io.Writer) error {
	flags := flag.NewFlagSet("observer", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	genesis := flags.String("genesis", "", "public frozen engine genesis file")
	genesisSHA := flags.String("genesis-sha256", "", "expected public genesis SHA-256")
	blocks := flags.String("blocks", "", "public block-N.json and commit-N.json directory")
	height := flags.Int64("height", 0, "last height to verify, inclusive")
	suffix := flags.Bool("suffix", false, "read bounded retained-prefix JSON from stdin")
	streamV2 := flags.Bool("stream-v2", false, "emit bounded native replay frames v2")
	inspectPrefixOnly := flags.Bool("inspect-prefix", false, "emit verified native genesis continuation only")
	inspect := flags.Bool("inspect-genesis", false, "emit hash-checked native InitChain protobuf only")
	if flags.Parse(arguments) != nil || flags.NArg() != 0 {
		return errors.New("invalid observer arguments")
	}
	replayArgument := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "height", "blocks", "suffix", "stream-v2":
			replayArgument = true
		}
	})
	if (*inspect || *inspectPrefixOnly) && replayArgument {
		return errors.New("inspection does not accept replay arguments")
	}
	var err error
	if *inspectPrefixOnly {
		if *inspect || *height != 0 || *blocks != "" || *suffix || *streamV2 {
			err = errors.New("prefix inspection does not accept replay arguments")
		} else {
			err = inspectPrefix(*genesis, *genesisSHA, output)
		}
	} else if *inspect {
		if *height != 0 || *blocks != "" || *suffix || *streamV2 {
			err = errors.New("genesis inspection does not accept block replay arguments")
		} else {
			err = inspectGenesis(*genesis, *genesisSHA, output)
		}
	} else if !*streamV2 {
		return errors.New("native replay requires stream-v2")
	} else {
		var prefix *nativePrefix
		if *suffix {
			prefix, err = decodePrefix(input)
		}
		if err == nil {
			err = runFrom(*genesis, *genesisSHA, *blocks, *height, prefix, output)
		}
	}
	return err
}
func main() {
	if err := observerCommand(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "native observer failed:", err)
		os.Exit(1)
	}
}
