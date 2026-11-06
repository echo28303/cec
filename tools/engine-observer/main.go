// cec-engine-observer verifies public native CometBFT blocks and every commit
// signature. It never reads a node database, signer key or wallet. The separate
// live ABCI inspection mode fetches only an explicitly selected loopback RPC.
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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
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
const maxPrefixBytes int64 = 65536
const maxValidators = 1024
const s06KnownSubsetProfile = "e2d7f7284ff74637517ca71afc0c3a00b394a8030541659b592753df0f2b82b2"

// The reviewed execution capability is explicit, and the frozen public
// genesis must independently select exactly this original four-key S06 cohort.
func checkKnownSubsetGenesis(genesis *types.GenesisDoc) error {
	var wrapper struct {
		Schema     string `json:"schema_version"`
		Descriptor string `json:"network_descriptor_hex"`
	}
	var descriptor struct {
		Schema string `json:"schema_version"`
		Roster []struct {
			Consensus string `json:"comet_public_key_hex"`
		} `json:"roster"`
		Staking struct {
			Profile string `json:"local_profile_hex"`
		} `json:"staking"`
	}
	if genesis == nil || len(genesis.Validators) != 4 || json.Unmarshal(genesis.AppState, &wrapper) != nil || wrapper.Schema != "cec-engine-app-state-nam-v1" || len(wrapper.Descriptor) > 2*1024*1024 {
		return errors.New("S06 known-subset genesis required")
	}
	raw, err := hex.DecodeString(wrapper.Descriptor)
	if err != nil || hex.EncodeToString(raw) != wrapper.Descriptor || json.Unmarshal(raw, &descriptor) != nil || descriptor.Schema != "cec-network-dpos-s06-local-v2" || descriptor.Staking.Profile != s06KnownSubsetProfile || len(descriptor.Roster) != 4 {
		return errors.New("S06 known-subset descriptor required")
	}
	keys := make(map[string]bool)
	for _, member := range genesis.Validators {
		keys[hex.EncodeToString(member.PubKey.Bytes())] = true
	}
	for _, member := range descriptor.Roster {
		if !keys[member.Consensus] {
			return errors.New("S06 original genesis key mismatch")
		}
		delete(keys, member.Consensus)
	}
	if len(keys) != 0 {
		return errors.New("S06 original genesis key mismatch")
	}
	return nil
}

func knownSubsetTransition(old, next *types.ValidatorSet) error {
	if old == nil || next == nil || len(old.Validators) < 3 || len(old.Validators) > 4 || len(next.Validators) < 3 || len(next.Validators) > len(old.Validators) {
		return errors.New("invalid S06 known-subset transition")
	}
	for _, member := range next.Validators {
		_, prior := old.GetByAddress(member.Address)
		if prior == nil || !bytes.Equal(prior.PubKey.Bytes(), member.PubKey.Bytes()) {
			return errors.New("S06 removed genesis key cannot return")
		}
	}
	return nil
}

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
	var total int64
	for i, validator := range genesis.Validators {
		if validator.PubKey == nil || validator.PubKey.Type() != "ed25519" || len(validator.PubKey.Bytes()) != 32 || validator.Power < 1 || validator.Power > types.MaxTotalVotingPower-total {
			return nil, nil, errors.New("invalid native validator key/power")
		}
		total += validator.Power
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
	NativeEvidenceHash   string             `json:"native_evidence_hash_hex"`
	NativeEvidence       []observedEvidence `json:"native_evidence"`
	ValidatorBytes       uint64             `json:"validator_bytes"`
	Schema               string             `json:"schema"`
	Height               int64              `json:"height"`
	BlockHashHex         string             `json:"block_hash_hex"`
	HeaderAppHashHex     string             `json:"header_app_hash_hex"`
	BlockFileSHA256      string             `json:"block_file_sha256"`
	CommitFileSHA256     string             `json:"commit_file_sha256"`
	NativeDataHashHex    string             `json:"native_data_hash_hex"`
	NativeValidatorsHex  string             `json:"native_validators_hash_hex"`
	NativePostResultsHex string             `json:"native_post_results_hash_hex"`
}

// Continuation is untrusted input to this helper. Only the Rust observer may
// supply it from an intact protected joint head or its just-completed replay.
// Reloaded genesis binds every static native parameter; signatures authenticate
// only the suffix and do not independently authenticate a caller's prefix.
type nativePrefix struct {
	CurrentPowers      []uint64 `json:"current_powers"`
	NextPowers         []uint64 `json:"next_powers"`
	NextValidatorsHash string   `json:"next_validators_hash_hex"`
	Schema             string   `json:"schema"`
	Height             int64    `json:"height"`
	GenesisSHA         string   `json:"genesis_sha256"`
	ChainID            string   `json:"chain_id"`
	ValidatorsHash     string   `json:"validators_hash_hex"`
	ConsensusHash      string   `json:"consensus_hash_hex"`
	BlockVersion       uint64   `json:"block_version"`
	AppVersion         uint64   `json:"app_version"`
	BlockHash          string   `json:"block_hash_hex"`
	PartSetTotal       uint32   `json:"part_set_total"`
	PartSetHash        string   `json:"part_set_hash_hex"`
	TimeSeconds        int64    `json:"time_seconds"`
	TimeNanos          int32    `json:"time_nanos"`
	ResultsHash        string   `json:"results_hash_hex"`
}

func prefixFor(genesis *types.GenesisDoc, validators *types.ValidatorSet, sha string, height int64, id types.BlockID, timestamp time.Time, results []byte) nativePrefix {
	return prefixForSets(genesis, validators, validators, sha, height, id, timestamp, results)
}

func prefixForSets(genesis *types.GenesisDoc, validators, next *types.ValidatorSet, sha string, height int64, id types.BlockID, timestamp time.Time, results []byte) nativePrefix {
	return nativePrefix{Schema: "cec-native-prefix-v2", CurrentPowers: powersFor(genesis, validators), NextPowers: powersFor(genesis, next), NextValidatorsHash: hex.EncodeToString(next.Hash()), Height: height, GenesisSHA: sha, ChainID: genesis.ChainID,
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
	// The bounded prefix has one exact object schema. Reject duplicate keys
	// rather than allowing a later value to reinterpret a protected record.
	fields := json.NewDecoder(bytes.NewReader(raw))
	opening, err := fields.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.New("invalid prefix object")
	}
	seen := make(map[string]bool)
	for fields.More() {
		token, err := fields.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return nil, errors.New("duplicate or invalid prefix field")
		}
		seen[key] = true
		var value json.RawMessage
		if fields.Decode(&value) != nil {
			return nil, errors.New("invalid prefix value")
		}
	}
	if _, err = fields.Token(); err != nil {
		return nil, errors.New("invalid prefix object")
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
	return prefixStateMode(prefix, genesis, validators, sha, false)
}
func prefixStateMode(prefix nativePrefix, genesis *types.GenesisDoc, validators *types.ValidatorSet, sha string, subset bool) (types.BlockID, time.Time, []byte, error) {
	empty := types.BlockID{}
	if prefix.Schema != "cec-native-prefix-v2" || prefix.Height < 1 || prefix.GenesisSHA != sha || prefix.ChainID != genesis.ChainID ||
		prefix.ConsensusHash != hex.EncodeToString(genesis.ConsensusParams.Hash()) ||
		prefix.BlockVersion != version.BlockProtocol || prefix.AppVersion != genesis.ConsensusParams.Version.App || prefix.PartSetTotal == 0 ||
		prefix.TimeNanos < 0 || prefix.TimeNanos >= 1000000000 || prefix.TimeSeconds < -62135596800 || prefix.TimeSeconds > 253402300799 {
		return empty, time.Time{}, nil, errors.New("prefix context mismatch")
	}
	current, err := setForPowersMode(genesis, prefix.CurrentPowers, subset)
	if err != nil || prefix.ValidatorsHash != hex.EncodeToString(current.Hash()) {
		return empty, time.Time{}, nil, errors.New("invalid prefix current authority")
	}
	next, err := setForPowersMode(genesis, prefix.NextPowers, subset)
	if err != nil || prefix.NextValidatorsHash != hex.EncodeToString(next.Hash()) {
		return empty, time.Time{}, nil, errors.New("invalid prefix next authority")
	}
	if subset {
		if err := knownSubsetTransition(current, next); err != nil {
			return empty, time.Time{}, nil, err
		}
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

// Canonical vectors bind powers to the immutable genesis key cohort. A power
// update can reorder CometBFT's voting-power-sorted internal validator array.
func genesisKeys(genesis *types.GenesisDoc) []types.GenesisValidator {
	keys := append([]types.GenesisValidator(nil), genesis.Validators...)
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i].PubKey.Bytes(), keys[j].PubKey.Bytes()) < 0 })
	return keys
}
func powersFor(genesis *types.GenesisDoc, set *types.ValidatorSet) []uint64 {
	powers := make([]uint64, len(genesis.Validators))
	for i, key := range genesisKeys(genesis) {
		_, v := set.GetByAddress(key.PubKey.Address())
		if v != nil {
			powers[i] = uint64(v.VotingPower)
		}
	}
	return powers
}
func setForPowers(genesis *types.GenesisDoc, powers []uint64) (*types.ValidatorSet, error) {
	return setForPowersMode(genesis, powers, false)
}
func setForPowersMode(genesis *types.GenesisDoc, powers []uint64, subset bool) (*types.ValidatorSet, error) {
	if subset {
		if err := checkKnownSubsetGenesis(genesis); err != nil {
			return nil, err
		}
	}
	if len(powers) != len(genesis.Validators) {
		return nil, errors.New("incomplete authority vector")
	}
	vals := make([]*types.Validator, 0, len(powers))
	var total uint64
	for i, key := range genesisKeys(genesis) {
		power := powers[i]
		if subset && power == 0 {
			continue
		}
		if power == 0 || power > uint64(types.MaxTotalVotingPower)-total {
			return nil, errors.New("invalid native voting power")
		}
		total += power
		vals = append(vals, types.NewValidator(key.PubKey, int64(power)))
	}
	if subset && len(vals) < 3 {
		return nil, errors.New("S06 requires at least three original validators")
	}
	return types.NewValidatorSet(vals), nil
}
func loadNextValidators(directory string, height int64, genesis *types.GenesisDoc, hash []byte) (*types.ValidatorSet, uint64, error) {
	return loadNextValidatorsMode(directory, height, genesis, hash, false)
}
func loadNextValidatorsMode(directory string, height int64, genesis *types.GenesisDoc, hash []byte, subset bool) (*types.ValidatorSet, uint64, error) {
	raw, err := readBounded(filepath.Join(directory, fmt.Sprintf("validators-%d.json", height)))
	if err != nil {
		return nil, 0, err
	}
	var result rpctypes.ResultValidators
	if err = decodeResult(raw, &result); err != nil {
		return nil, 0, err
	}
	if result.BlockHeight != height || result.Count != len(result.Validators) || result.Total != result.Count || (result.Count != len(genesis.Validators) && !(subset && result.Count == 3)) || result.Count > maxValidators {
		return nil, 0, errors.New("incomplete exact-height native validators export")
	}
	byKey := make(map[string]uint64)
	known := make(map[string]bool)
	for _, key := range genesisKeys(genesis) {
		known[string(key.PubKey.Bytes())] = true
	}
	var total uint64
	for _, v := range result.Validators {
		if v == nil || v.PubKey == nil || v.PubKey.Type() != "ed25519" || len(v.PubKey.Bytes()) != 32 || !bytes.Equal(v.Address, v.PubKey.Address()) || v.VotingPower <= 0 || uint64(v.VotingPower) > uint64(types.MaxTotalVotingPower)-total {
			return nil, 0, errors.New("invalid native validator export")
		}
		key := string(v.PubKey.Bytes())
		if !known[key] {
			return nil, 0, errors.New("unknown original native validator")
		}
		if _, exists := byKey[key]; exists {
			return nil, 0, errors.New("duplicate native validator export")
		}
		byKey[key] = uint64(v.VotingPower)
		total += uint64(v.VotingPower)
	}
	powers := make([]uint64, len(genesis.Validators))
	for i, key := range genesisKeys(genesis) {
		powers[i] = byKey[string(key.PubKey.Bytes())]
	}
	set, err := setForPowersMode(genesis, powers, subset)
	if err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(set.Hash(), hash) {
		return nil, 0, errors.New("native validator export does not match signed header")
	}
	return set, uint64(len(raw)), nil
}

type observedEvidence struct {
	Identity         string  `json:"identity_hex"`
	Validator        *string `json:"validator_hex"`
	OffenseHeight    int64   `json:"offense_height"`
	OffenseSeconds   int64   `json:"offense_seconds"`
	OffenseNanos     uint32  `json:"offense_nanos"`
	FinalizedHeight  int64   `json:"finalized_height"`
	FinalizedSeconds int64   `json:"finalized_seconds"`
	FinalizedNanos   uint32  `json:"finalized_nanos"`
	Kind             uint32  `json:"kind"`
}

func evidenceFor(block *types.Block) ([]observedEvidence, error) {
	evidence := make([]observedEvidence, 0, len(block.Evidence.Evidence))
	for _, e := range block.Evidence.Evidence {
		// Basic validity and the signed EvidenceHash authenticate inclusion, not a
		// complete misconduct verdict. Retain conservative opaque unresolved holds.
		if e.Height() < 1 || e.Height() > block.Height || e.Time().Unix() < 0 || e.Time().After(block.Time) {
			return nil, errors.New("invalid native evidence context")
		}
		evidence = append(evidence, observedEvidence{Identity: digest(e.Bytes()), OffenseHeight: e.Height(), OffenseSeconds: e.Time().Unix(), OffenseNanos: uint32(e.Time().Nanosecond()), FinalizedHeight: block.Height, FinalizedSeconds: block.Time.Unix(), FinalizedNanos: uint32(block.Time.Nanosecond()), Kind: 0})
	}
	return evidence, nil
}

func run(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, out io.Writer) error {
	return runFrom(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, nil, out)
}

func runFrom(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer) error {
	return runFromMode(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, prefix, out, false)
}
func runFromMode(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer, subset bool) error {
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
	if subset {
		if err := checkKnownSubsetGenesis(genesis); err != nil {
			return err
		}
	}
	publicKeys := make([]string, len(genesis.Validators))
	for i, validator := range genesis.Validators {
		publicKeys[i] = hex.EncodeToString(validator.PubKey.Bytes())
	}
	previousValidators := validators
	nextValidators := validators
	var previousID types.BlockID
	previousTime := genesis.GenesisTime
	previousResults := types.NewResults(nil).Hash()
	if prefix != nil {
		previousID, previousTime, previousResults, err = prefixStateMode(*prefix, genesis, validators, expectedGenesisSHA, subset)
		if err != nil {
			return err
		}
		previousValidators, err = setForPowersMode(genesis, prefix.CurrentPowers, subset)
		if err != nil {
			return err
		}
		nextValidators, err = setForPowersMode(genesis, prefix.NextPowers, subset)
		if err != nil {
			return err
		}
	}
	startPrefix := prefixForSets(genesis, previousValidators, nextValidators, expectedGenesisSHA, startHeight, previousID, previousTime, previousResults)
	start := map[string]interface{}{"schema": "cec-native-observer-start-v2", "genesis_sha256": digest(rawGenesis), "chain_id": genesis.ChainID,
		"engine_public_keys_hex": publicKeys, "equal_power": genesis.Validators[0].Power, "end_height": endHeight,
		"prefix": startPrefix, "genesis_bytes": uint64(len(rawGenesis))}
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
		validators = nextValidators
		var validatorBytes uint64
		if !bytes.Equal(block.NextValidatorsHash, validators.Hash()) {
			nextValidators, validatorBytes, err = loadNextValidatorsMode(blockDirectory, height+1, genesis, block.NextValidatorsHash, subset)
			if err != nil {
				return err
			}
		}
		if subset {
			if err := knownSubsetTransition(validators, nextValidators); err != nil {
				return err
			}
		}
		if !block.LastBlockID.Equals(previousID) || !bytes.Equal(block.ValidatorsHash, validators.Hash()) || !bytes.Equal(block.NextValidatorsHash, nextValidators.Hash()) || !bytes.Equal(block.ConsensusHash, genesis.ConsensusParams.Hash()) || !bytes.Equal(block.LastResultsHash, previousResults) || !validators.HasAddress(block.ProposerAddress) {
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
			if err := previousValidators.VerifyCommit(genesis.ChainID, previousID, height-1, block.LastCommit); err != nil {
				return fmt.Errorf("height %d previous commit: %w", height, err)
			}
			median, err := state.MedianTime(block.LastCommit, previousValidators)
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
		evidence, err := evidenceFor(block)
		if err != nil {
			return err
		}
		verified := verifiedBlock{
			Schema: "cec-native-observer-block-v2", Height: height,
			NativeEvidenceHash: digest(block.EvidenceHash), NativeEvidence: evidence, ValidatorBytes: validatorBytes,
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
		}{verified, prefixForSets(genesis, validators, nextValidators, expectedGenesisSHA, height, blockID, block.Time, previousResults), uint64(len(blockBytes)), uint64(len(commitBytes)), func() uint64 {
			if height == 1 {
				return 1
			}
			return 2
		}()}
		if err := writeBlockFrame(out, metadata, block.Txs); err != nil {
			return err
		}

		previousID, previousTime = blockID, block.Time
		previousValidators = validators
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

// FinalizeBlock is reached after the pinned engine saves the complete block.
// RPC supplies bytes only; the ABCI request hash/time/height and the application
// scheduler's key powers are independent trust anchors for this inspection.
func inspectFinalizedBlock(genesisFile, sha, rpc, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer) error {
	return inspectFinalizedBlockMode(genesisFile, sha, rpc, expectedHash, height, seconds, nanos, input, out, false)
}
func inspectFinalizedBlockMode(genesisFile, sha, rpc, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer, subset bool) error {
	raw, err := readBounded(genesisFile)
	if err != nil || digest(raw) != sha {
		return errors.New("engine genesis digest mismatch")
	}
	genesis, _, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	endpoint, err := url.Parse(rpc)
	if err != nil || endpoint.Scheme != "http" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" && endpoint.Path != "/" || endpoint.Port() == "" {
		return errors.New("exact loopback engine RPC required")
	}
	ip := net.ParseIP(endpoint.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return errors.New("loopback engine RPC required")
	}
	if height < 1 || nanos < 0 || nanos >= 1000000000 || len(expectedHash) != 64 {
		return errors.New("invalid finalized context")
	}
	var authority struct {
		Current []uint64 `json:"current_powers"`
		Next    []uint64 `json:"next_powers"`
		Last    []uint64 `json:"last_commit_powers"`
		AppHash string   `json:"app_hash_hex"`
	}
	bounded := io.LimitReader(input, maxPrefixBytes+1)
	authorityRaw, err := io.ReadAll(bounded)
	if err != nil || int64(len(authorityRaw)) > maxPrefixBytes {
		return errors.New("invalid bounded finalized authority")
	}
	decoder := json.NewDecoder(bytes.NewReader(authorityRaw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&authority) != nil || decoder.Decode(new(interface{})) != io.EOF {
		return errors.New("invalid finalized authority")
	}
	current, err := setForPowersMode(genesis, authority.Current, subset)
	if err != nil {
		return err
	}
	next, err := setForPowersMode(genesis, authority.Next, subset)
	if err != nil {
		return err
	}
	var last *types.ValidatorSet
	if height == 1 {
		if len(authority.Last) != 0 {
			return errors.New("initial block has no last-commit authority")
		}
	} else {
		last, err = setForPowersMode(genesis, authority.Last, subset)
		if err != nil {
			return err
		}
	}
	if subset {
		if err := knownSubsetTransition(current, next); err != nil {
			return err
		}
		if last != nil {
			if err := knownSubsetTransition(last, current); err != nil {
				return err
			}
		}
	}
	appHash, err := hex.DecodeString(authority.AppHash)
	if err != nil || len(appHash) != 32 {
		return errors.New("invalid previous application hash")
	}
	endpoint.Path = "/block"
	endpoint.RawQuery = "height=" + strconv.FormatInt(height, 10)
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return errors.New("RPC redirect refused") }}
	fetch := func(at int64) (*rpctypes.ResultBlock, error) {
		endpoint.RawQuery = "height=" + strconv.FormatInt(at, 10)
		response, err := client.Get(endpoint.String())
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || response.ContentLength > maxFileBytes {
			return nil, errors.New("invalid bounded native block response")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxFileBytes+1))
		if err != nil || int64(len(body)) > maxFileBytes {
			return nil, errors.New("native block response exceeds bound")
		}
		var result rpctypes.ResultBlock
		if err = decodeResult(body, &result); err != nil {
			return nil, err
		}
		return &result, nil
	}
	result, err := fetch(height)
	if err != nil {
		return err
	}
	block := result.Block
	if block == nil {
		return errors.New("missing finalized native block")
	}
	if err = block.ValidateBasic(); err != nil {
		return err
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		return err
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	if block.Height != height || !bytes.Equal(block.AppHash, appHash) || !current.HasAddress(block.ProposerAddress) || block.ChainID != genesis.ChainID || block.Time.Unix() != seconds || block.Time.Nanosecond() != nanos || hex.EncodeToString(block.Hash()) != expectedHash || !id.Equals(result.BlockID) || !bytes.Equal(block.ValidatorsHash, current.Hash()) || !bytes.Equal(block.NextValidatorsHash, next.Hash()) || !bytes.Equal(block.ConsensusHash, genesis.ConsensusParams.Hash()) || block.Version.Block != version.BlockProtocol || block.Version.App != genesis.ConsensusParams.Version.App || int64(block.Size()) > genesis.ConsensusParams.Block.MaxBytes || block.Evidence.ByteSize() > genesis.ConsensusParams.Evidence.MaxBytes {
		return errors.New("finalized native block context mismatch")
	}
	// The engine's current set and previous commit set diverge at activation.
	// Verify the actual prior signatures using their historical powers, never
	// the current or next vector merely because it has the same keys.
	if height == 1 {
		if len(block.LastCommit.Signatures) != 0 || !block.LastBlockID.IsZero() || !block.Time.Equal(genesis.GenesisTime) {
			return errors.New("invalid initial native commit/time")
		}
	} else {
		previous, err := fetch(height - 1)
		if err != nil || previous.Block == nil {
			return errors.New("missing previous native block")
		}
		prior := previous.Block
		if prior.ValidateBasic() != nil || prior.Height != height-1 || prior.ChainID != genesis.ChainID ||
			!bytes.Equal(prior.Hash(), block.LastBlockID.Hash) || !previous.BlockID.Equals(block.LastBlockID) ||
			!bytes.Equal(prior.ValidatorsHash, last.Hash()) {
			return errors.New("previous native authority mismatch")
		}
		priorParts, err := prior.MakePartSet(types.BlockPartSizeBytes)
		if err != nil || !priorParts.Header().Equals(block.LastBlockID.PartSetHeader) {
			return errors.New("previous native part-set mismatch")
		}
		if err := last.VerifyCommit(genesis.ChainID, block.LastBlockID, height-1, block.LastCommit); err != nil {
			return fmt.Errorf("finalized previous commit: %w", err)
		}
		median, err := state.MedianTime(block.LastCommit, last)
		if err != nil || !block.Time.Equal(median) {
			return errors.New("invalid finalized median timestamp")
		}
	}
	evidence, err := evidenceFor(block)
	if err != nil {
		return err
	}
	metadata := struct {
		Schema       string             `json:"schema"`
		Height       int64              `json:"height"`
		Hash         string             `json:"block_hash_hex"`
		Seconds      int64              `json:"time_seconds"`
		Nanos        int                `json:"time_nanos"`
		EvidenceHash string             `json:"native_evidence_hash_hex"`
		Evidence     []observedEvidence `json:"native_evidence"`
	}{"cec-native-finalized-block-v1", height, expectedHash, seconds, nanos, digest(block.EvidenceHash), evidence}
	return writeBlockFrame(out, metadata, block.Txs)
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
	finalized := flags.Bool("inspect-finalized-block", false, "inspect actual full block bound to live ABCI finalization")
	rpc := flags.String("rpc-url", "", "exact loopback engine RPC")
	blockHash := flags.String("expected-block-hash", "", "ABCI finalized block hash")
	seconds := flags.Int64("time-seconds", 0, "ABCI finalized seconds")
	nanos := flags.Int("time-nanos", 0, "ABCI finalized nanos")
	inspect := flags.Bool("inspect-genesis", false, "emit hash-checked native InitChain protobuf only")
	subset := flags.Bool("s06-known-subset", false, "reviewed S06 original-key subset verifier capability")
	if flags.Parse(arguments) != nil || flags.NArg() != 0 {
		return errors.New("invalid observer arguments")
	}
	if *subset {
		raw, err := readBounded(*genesis)
		if err != nil || digest(raw) != *genesisSHA {
			return errors.New("S06 known-subset genesis digest mismatch")
		}
		doc, _, err := loadGenesis(raw)
		if err != nil {
			return err
		}
		if err = checkKnownSubsetGenesis(doc); err != nil {
			return err
		}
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
	if *finalized {
		if *inspect || *inspectPrefixOnly || *suffix || *streamV2 || *blocks != "" {
			return errors.New("invalid finalized inspection mode")
		}
		return inspectFinalizedBlockMode(*genesis, *genesisSHA, *rpc, *blockHash, *height, *seconds, *nanos, input, output, *subset)
	}
	suppliedFinalizedArgument := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "rpc-url", "expected-block-hash", "time-seconds", "time-nanos":
			suppliedFinalizedArgument = true
		}
	})
	if suppliedFinalizedArgument {
		return errors.New("finalized arguments require finalized inspection")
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
			err = runFromMode(*genesis, *genesisSHA, *blocks, *height, prefix, output, *subset)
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
