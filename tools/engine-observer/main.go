// cec-engine-observer verifies public native CometBFT blocks and every commit
// signature. It never reads a node database, signer key or wallet. The separate
// live ABCI inspection mode reads explicitly selected public files or loopback RPC.
// Build this exact file inside the pinned, dependency-repaired engine module.
// The historical S08 rotation capability is offline only. P6 selects its own
// keyed capability for live inspection and signed public replay.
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
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	engineevidence "github.com/cometbft/cometbft/evidence"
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
const s08EmergencyRemovalProfile = "5e743d29f53ea1cb7e805221db1cd6ea27c555faefeed9811511b629c74a34ec"
const s08RotationRemovalProfile = "f9fccc8600a9d6c7cf08527e833b385c4eaaca3e4fcdc178265473cd4ff9c4db"
const swapsS18Schema = "cec-network-swaps-s18-local-v1"
const swapsS18Profile = "d1b58f1df4d45fd4967b7395e7c0889c58e214aac68b75152603285a41a9498c"
const s08OperationalEntrySchema = "cec-network-dpos-s08-operational-entry-local-v1"
const b03AuthorityContinuitySchema = "cec-network-dpos-b03-authority-continuity-local-v1"
const b10RetainedSchema = "cec-network-dpos-b10-retained-inactive-v1"
const b10RetainedProfile = "ec4452ff22d1da4f63bfbfbc2c1ef167acf88e1e001e78515bb526e1a0503dad"
const b10A7LiveSchema = "cec-network-dpos-b10-retained-frontier-live-local-v1"
const b10A7LiveProfile = "8d26f3fd8679320a0e91d7235f2c262850f97962466099051e824f848fbad03d"
const b10A8MembershipSchema = "cec-network-dpos-b10-retained-frontier-live-membership-v1"
const b10A8MembershipProfile = "7f16e0ef3d711c0673e38c0b6e3ac44dd1d2cb30ab11999b80aac0b14dafab10"
const b10A8MaxActiveNative = 5
const dposS01Schema = "cec-network-dpos-s01-synthetic-candidate-v1"
const dposS01Profile = "78234d4a98243889157f164ec6a870e1adf4c071a0a485a3ad8f792fcd0ce412"
const dposS02Schema = "cec-network-dpos-s02-synthetic-candidate-v1"
const dposS02Profile = "cc84e4fa9855750ce4595327b35b96ad388183a94cb120fccc14502d6eb01ef4"
const b10A6V2Schema = "cec-network-dpos-b10-retained-frontier-inactive-v2"
const b10A6V2Profile = "8fbeeda83152f64ff5b0d0aa40bf593f490dfb700be0dcd3dec204cf96eb1e98"
const b10LifetimeSchema = "cec-network-dpos-b10-lifetime-inactive-v1"
const b10LifetimeProfile = "f28443cddd339f8673c2f2c3ecd97e93cc230e504bb9537a2f9b38685637b430"
const b10IntegratedSchema = "cec-network-dpos-b10-integrated-inactive-v1"
const b10IntegratedProfile = "0851eef052b6e2c69c24ea8f9b102a3c64a7903399970fe7f34d28fcd14785a2"
const b10SwapLocalSchema = "cec-network-dpos-b10-swap-admission-local-v1"
const b10SwapLocalProfile = "9705ebc923ac573c6f42b223799c7e261bb51c20c1cec4d71f2ff0f2ff1445c6"
const b10ConditionalLocalSchema = "cec-network-dpos-b10-conditional-admission-local-v1"
const b10ConditionalLocalProfile = "896fe2e14537fdc5fdef8ff248202ec68b3eb37527cec2a19b0053465403c914"
const b10SupplyVestingF1LocalSchema = "cec-network-dpos-b10-supply-vesting-admission-local-f1-v1"
const b10SupplyVestingF1LocalProfile = "e1982513c1c04796e5f75860ab25e1a55c4457ffa359f82593081bf3cafdd146"
const b10SupplyVestingLocalSchema = "cec-network-dpos-b10-supply-vesting-admission-local-v1"
const b10SupplyVestingLocalProfile = "d70bf1498b6ff7041a9db9ed421ba380d9fc5ab3ca2eb4dde9ef560523f58542"
const b10OwnerLocalSchema = "cec-network-dpos-b10-owner-admission-local-v1"
const b10OwnerLocalProfile = "99ffeada6d95fcedace0bdf82ae3d482eb87aa009ba69548d5ed59c43fe14fd1"
const b10LocalSchema = "cec-network-dpos-b10-admission-local-v1"
const b10LocalProfile = "e990aa8ffb9173fc7f967ff5888f504f5bc75aa90c93d853fc674c439982569e"
const b08LocalSchema = "cec-network-dpos-b08-synthetic-local-v1"
const b08LocalProfile = "ffe42213be2fae2797a55b6e165cb07c4fc0ce4a328c058c68ca0b6de51f7de3"
const b07LocalSchema = "cec-network-dpos-b07-service-local-v1"
const b06LocalSchema = "cec-network-dpos-b06-f1-local-v1"
const b04LocalSchema = "cec-network-dpos-b04-local-v1"

// Filled from the matching implemented staking profile before build selection.
const b03AuthorityContinuityProfile = "144da3014a12d00bd66aca7c57909c9ec0a857a398de04a856da060e2997ff55"
const b03MaxActiveNative = 32
const b03MaxNativeKeys = 192 // 128 candidates plus 64 accepted control records
const b01NativeLifecycleSchema = "cec-network-dpos-b01-native-lifecycle-local-v1"
const b01NativeLifecycleProfile = "91694d0e6b5a4fc1a0d616b36b705376fab7c1b0538ea5a33573bb4af9511a31"
const s08OperationalEntryProfile = "c2e56a2695836bb25757fbcefd557ee0b62bbad1f32b9e3348054736772a911c"
const s08RotationProfile = "3a98cf7febbcd61ba462ccab9a8bb74575dcfc0d00fad63033eca86a6e4316e8"
const s08RetirementProfile = "0f87207ec325ca4551d2c959aa888e4374e1671ebe331e39f2d78966560a684c"
const s07KnownSubsetProfile = "f5570084872b5ef4f400ff6c7c31aa3c9f2a15c8b7b806eeebd89b939575226a"
const s06KnownSubsetProfile = "7a2ae76220e95f0ca91ad3cd6234b697ed0b53a5502e4dc3704ba5e6bdabffde"

// The reviewed execution capability is explicit, and the frozen public
// genesis must independently select an exact supported original four-key cohort.
type knownSubsetCapability uint8

const (
	s06SubsetCapability knownSubsetCapability = iota + 1
	s07EvidenceCapability
	s08RotationCapability
	s08EmergencyRemovalCapability
	s08OperationalEntryCapability
	b01NativeLifecycleCapability
	b03AuthorityContinuityCapability
	swapsS18Capability
	b10A7LiveCapability
	b10A8MembershipCapability
	dposS01CandidateCapability
	dposS02CandidateCapability
)

// The caller can select the closed subset lane, but only the authenticated
// descriptor selects its membership rule. No count or power vector selects it.
func subsetCapabilityFor(genesis *types.GenesisDoc) (knownSubsetCapability, error) {
	return nativeCapabilityFor(genesis, false)
}
func checkRotationGenesis(genesis *types.GenesisDoc) error {
	_, err := nativeCapabilityFor(genesis, true)
	return err
}
func nativeCapabilityFor(genesis *types.GenesisDoc, rotation bool) (knownSubsetCapability, error) {
	if rotation {
		return selectNativeCapability(genesis, s08RotationCapability)
	}
	return selectNativeCapability(genesis, 0)
}

type nativeDescriptorSelection struct {
	Schema string `json:"schema_version"`
	Roster []struct {
		Consensus string `json:"comet_public_key_hex"`
	} `json:"roster"`
	Staking struct {
		Profile string `json:"local_profile_hex"`
	} `json:"staking"`
}

func readNativeDescriptorSelection(genesis *types.GenesisDoc) (nativeDescriptorSelection, error) {
	var descriptor nativeDescriptorSelection
	var wrapper struct {
		Schema     string `json:"schema_version"`
		Descriptor string `json:"network_descriptor_hex"`
	}
	if genesis == nil || json.Unmarshal(genesis.AppState, &wrapper) != nil || wrapper.Schema != "cec-engine-app-state-nam-v1" || len(wrapper.Descriptor) > 2*1024*1024 {
		return descriptor, errors.New("known-subset descriptor required")
	}
	raw, err := hex.DecodeString(wrapper.Descriptor)
	if err != nil || hex.EncodeToString(raw) != wrapper.Descriptor || json.Unmarshal(raw, &descriptor) != nil {
		return descriptor, errors.New("known-subset descriptor required")
	}
	return descriptor, nil
}

func (d nativeDescriptorSelection) claimsOperationalEntry() bool {
	return d.Schema == s08OperationalEntrySchema || d.Staking.Profile == s08OperationalEntryProfile
}

func (d nativeDescriptorSelection) retainedNative() bool {
	return (d.Schema == b10RetainedSchema && d.Staking.Profile == b10RetainedProfile) || (d.Schema == b10A6V2Schema && d.Staking.Profile == b10A6V2Profile)
}

func (d nativeDescriptorSelection) a7Live() bool {
	return d.Schema == b10A7LiveSchema && d.Staking.Profile == b10A7LiveProfile
}

func (d nativeDescriptorSelection) a8Membership() bool {
	return d.Schema == b10A8MembershipSchema && d.Staking.Profile == b10A8MembershipProfile
}

func (d nativeDescriptorSelection) dposS01Candidate() bool {
	return d.Schema == dposS01Schema && d.Staking.Profile == dposS01Profile
}

func (d nativeDescriptorSelection) dposS02Candidate() bool {
	return d.Schema == dposS02Schema && d.Staking.Profile == dposS02Profile
}

func (d nativeDescriptorSelection) claimsOperationalNative() bool {
	return d.Schema == dposS02Schema || d.Staking.Profile == dposS02Profile ||
		d.Schema == dposS01Schema || d.Staking.Profile == dposS01Profile ||
		d.Schema == b10A8MembershipSchema || d.Staking.Profile == b10A8MembershipProfile || d.Schema == b10A7LiveSchema || d.Staking.Profile == b10A7LiveProfile || d.Schema == swapsS18Schema || d.Staking.Profile == swapsS18Profile || d.Schema == b10A6V2Schema || d.Staking.Profile == b10A6V2Profile || d.Schema == b10RetainedSchema || d.Staking.Profile == b10RetainedProfile || d.Schema == b10LifetimeSchema || d.Staking.Profile == b10LifetimeProfile || d.Schema == b10IntegratedSchema || d.Staking.Profile == b10IntegratedProfile || d.Schema == b10SwapLocalSchema || d.Staking.Profile == b10SwapLocalProfile || d.Schema == b10ConditionalLocalSchema || d.Staking.Profile == b10ConditionalLocalProfile || d.Schema == b10SupplyVestingF1LocalSchema || d.Staking.Profile == b10SupplyVestingF1LocalProfile || d.Schema == b10SupplyVestingLocalSchema || d.Staking.Profile == b10SupplyVestingLocalProfile || d.Schema == b10OwnerLocalSchema || d.Staking.Profile == b10OwnerLocalProfile || d.Schema == b10LocalSchema || d.Staking.Profile == b10LocalProfile || d.Schema == b08LocalSchema || d.Staking.Profile == b08LocalProfile || d.Schema == b07LocalSchema || d.Schema == b03AuthorityContinuitySchema || d.Schema == b06LocalSchema || d.Schema == b04LocalSchema || d.Staking.Profile == b03AuthorityContinuityProfile || d.claimsOperationalEntry() || d.Schema == b01NativeLifecycleSchema || d.Staking.Profile == b01NativeLifecycleProfile
}

func selectNativeCapability(genesis *types.GenesisDoc, keyed knownSubsetCapability) (knownSubsetCapability, error) {
	if genesis == nil || len(genesis.Validators) != 4 {
		return 0, errors.New("known-subset four-key genesis required")
	}
	descriptor, err := readNativeDescriptorSelection(genesis)
	if err != nil || len(descriptor.Roster) != 4 {
		return 0, errors.New("known-subset descriptor required")
	}
	var capability knownSubsetCapability
	switch {
	case keyed == dposS02CandidateCapability && descriptor.dposS02Candidate():
		capability = dposS02CandidateCapability
	case keyed == dposS01CandidateCapability && descriptor.dposS01Candidate():
		capability = dposS01CandidateCapability
	case keyed == b10A8MembershipCapability && descriptor.a8Membership():
		capability = b10A8MembershipCapability
	case keyed == b10A7LiveCapability && descriptor.a7Live():
		capability = b10A7LiveCapability
	case keyed == swapsS18Capability && descriptor.Schema == swapsS18Schema && descriptor.Staking.Profile == swapsS18Profile:
		capability = swapsS18Capability
	case keyed == b03AuthorityContinuityCapability && descriptor.retainedNative():
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10LifetimeSchema && descriptor.Staking.Profile == b10LifetimeProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10IntegratedSchema && descriptor.Staking.Profile == b10IntegratedProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10SwapLocalSchema && descriptor.Staking.Profile == b10SwapLocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10ConditionalLocalSchema && descriptor.Staking.Profile == b10ConditionalLocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10SupplyVestingF1LocalSchema && descriptor.Staking.Profile == b10SupplyVestingF1LocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10SupplyVestingLocalSchema && descriptor.Staking.Profile == b10SupplyVestingLocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10OwnerLocalSchema && descriptor.Staking.Profile == b10OwnerLocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b10LocalSchema && descriptor.Staking.Profile == b10LocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && descriptor.Schema == b08LocalSchema && descriptor.Staking.Profile == b08LocalProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b03AuthorityContinuityCapability && (descriptor.Schema == b07LocalSchema || descriptor.Schema == b03AuthorityContinuitySchema || descriptor.Schema == b06LocalSchema || descriptor.Schema == b04LocalSchema) && descriptor.Staking.Profile == b03AuthorityContinuityProfile:
		capability = b03AuthorityContinuityCapability
	case keyed == b01NativeLifecycleCapability && descriptor.Schema == b01NativeLifecycleSchema && descriptor.Staking.Profile == b01NativeLifecycleProfile:
		capability = b01NativeLifecycleCapability
	case keyed == s08OperationalEntryCapability && descriptor.Schema == s08OperationalEntrySchema && descriptor.Staking.Profile == s08OperationalEntryProfile:
		capability = s08OperationalEntryCapability
	case keyed == s08RotationCapability && (descriptor.Schema == "cec-network-dpos-s08-rotation-core-v1" && descriptor.Staking.Profile == s08RotationProfile ||
		descriptor.Schema == "cec-network-dpos-s08-rotation-removal-core-v1" && descriptor.Staking.Profile == s08RotationRemovalProfile):
		capability = s08RotationCapability
	case keyed != 0 || descriptor.claimsOperationalNative():
		return 0, errors.New("keyed schema/profile mismatch")
	case descriptor.Schema == "cec-network-dpos-s06-local-v3" && descriptor.Staking.Profile == s06KnownSubsetProfile:
		capability = s06SubsetCapability
	case descriptor.Schema == "cec-network-dpos-s08-emergency-removal-core-v1" && descriptor.Staking.Profile == s08EmergencyRemovalProfile:
		capability = s08EmergencyRemovalCapability
	case descriptor.Schema == "cec-network-dpos-s08-retirement-core-v1" && descriptor.Staking.Profile == s08RetirementProfile:
		capability = s07EvidenceCapability
	case descriptor.Schema == "cec-network-dpos-s07-core-v1" && descriptor.Staking.Profile == s07KnownSubsetProfile:
		capability = s07EvidenceCapability
	default:
		return 0, errors.New("known-subset schema/profile mismatch")
	}
	keys := make(map[string]bool)
	var total int64
	for _, member := range genesis.Validators {
		if member.PubKey == nil || member.PubKey.Type() != "ed25519" || len(member.PubKey.Bytes()) != 32 || member.Power < 1 || member.Power > types.MaxTotalVotingPower-total {
			return 0, errors.New("invalid original genesis key/power")
		}
		total += member.Power
		key := hex.EncodeToString(member.PubKey.Bytes())
		if keys[key] {
			return 0, errors.New("duplicate original genesis key")
		}
		keys[key] = true
	}
	for _, member := range descriptor.Roster {
		if !keys[member.Consensus] {
			return 0, errors.New("original genesis key mismatch")
		}
		delete(keys, member.Consensus)
	}
	if len(keys) != 0 {
		return 0, errors.New("original genesis key mismatch")
	}
	return capability, nil
}

func checkKnownSubsetGenesis(genesis *types.GenesisDoc) error {
	_, err := subsetCapabilityFor(genesis)
	return err
}

func (capability knownSubsetCapability) keyedValidatorMax() int {
	switch capability {
	case b10A8MembershipCapability, dposS01CandidateCapability, dposS02CandidateCapability:
		return b10A8MaxActiveNative
	case b03AuthorityContinuityCapability, b10A7LiveCapability:
		return b03MaxActiveNative
	default:
		return 4
	}
}

// Retained V2 live profiles carry the exact key window. The independent
// application schedule owns historical membership and permanent exclusions.
func (capability knownSubsetCapability) keyedWindow() bool {
	switch capability {
	case b10A7LiveCapability, b10A8MembershipCapability, dposS01CandidateCapability, dposS02CandidateCapability:
		return true
	default:
		return false
	}
}

func (capability knownSubsetCapability) operational() bool {
	switch capability {
	case s08OperationalEntryCapability, b01NativeLifecycleCapability, b03AuthorityContinuityCapability, b10A7LiveCapability, b10A8MembershipCapability, dposS01CandidateCapability, dposS02CandidateCapability:
		return true
	default:
		return false
	}
}

func (capability knownSubsetCapability) acceptsCount(count int) bool {
	switch capability {
	case b03AuthorityContinuityCapability, b10A7LiveCapability, b10A8MembershipCapability, dposS01CandidateCapability, dposS02CandidateCapability:
		return count >= 1 && count <= capability.keyedValidatorMax()
	case s06SubsetCapability:
		return count >= 3 && count <= 4
	case s07EvidenceCapability, s08RotationCapability, s08EmergencyRemovalCapability, s08OperationalEntryCapability, b01NativeLifecycleCapability:
		return count >= 1 && count <= 4
	default:
		return false
	}
}

func knownSubsetTransition(genesis *types.GenesisDoc, old, next *types.ValidatorSet) error {
	capability, err := subsetCapabilityFor(genesis)
	if err != nil {
		return err
	}
	if old == nil || next == nil || !capability.acceptsCount(len(old.Validators)) || !capability.acceptsCount(len(next.Validators)) || len(next.Validators) > len(old.Validators) {
		return errors.New("invalid known-subset transition")
	}
	// Historical live-RPC sets also enter here. Bind every key and power back
	// to its original slot before checking monotonic exclusion.
	for _, set := range []*types.ValidatorSet{old, next} {
		original, err := setForPowersMode(genesis, powersFor(genesis, set), true)
		if err != nil || !bytes.Equal(original.Hash(), set.Hash()) {
			return errors.New("known-subset original key/power mismatch")
		}
	}
	for _, member := range next.Validators {
		_, prior := old.GetByAddress(member.Address)
		if prior == nil || !bytes.Equal(prior.PubKey.Bytes(), member.PubKey.Bytes()) {
			return errors.New("removed genesis key cannot return")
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
	CurrentValidators  []evidenceValidator `json:"current_validators,omitempty"`
	NextValidators     []evidenceValidator `json:"next_validators,omitempty"`
	PreviousValidators []evidenceValidator `json:"previous_validators,omitempty"`
	RotationUsedKeys   []string            `json:"rotation_used_keys_hex,omitempty"`
	CurrentPowers      []uint64            `json:"current_powers"`
	NextPowers         []uint64            `json:"next_powers"`
	NextValidatorsHash string              `json:"next_validators_hash_hex"`
	Schema             string              `json:"schema"`
	Height             int64               `json:"height"`
	GenesisSHA         string              `json:"genesis_sha256"`
	ChainID            string              `json:"chain_id"`
	ValidatorsHash     string              `json:"validators_hash_hex"`
	ConsensusHash      string              `json:"consensus_hash_hex"`
	BlockVersion       uint64              `json:"block_version"`
	AppVersion         uint64              `json:"app_version"`
	BlockHash          string              `json:"block_hash_hex"`
	PartSetTotal       uint32              `json:"part_set_total"`
	PartSetHash        string              `json:"part_set_hash_hex"`
	TimeSeconds        int64               `json:"time_seconds"`
	TimeNanos          int32               `json:"time_nanos"`
	ResultsHash        string              `json:"results_hash_hex"`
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
	if prefix.CurrentValidators != nil || prefix.NextValidators != nil || prefix.PreviousValidators != nil || prefix.RotationUsedKeys != nil {
		return empty, time.Time{}, nil, errors.New("keyed rotation prefix requires rotation capability")
	}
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
	if prefix.Height == 1 && !bytes.Equal(current.Hash(), validators.Hash()) {
		return empty, time.Time{}, nil, errors.New("prefix initial authority differs from genesis")
	}
	next, err := setForPowersMode(genesis, prefix.NextPowers, subset)
	if err != nil || prefix.NextValidatorsHash != hex.EncodeToString(next.Hash()) {
		return empty, time.Time{}, nil, errors.New("invalid prefix next authority")
	}
	if subset {
		if err := knownSubsetTransition(genesis, current, next); err != nil {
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
	var capability knownSubsetCapability
	if subset {
		var err error
		capability, err = subsetCapabilityFor(genesis)
		if err != nil {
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
	if subset && !capability.acceptsCount(len(vals)) {
		return nil, errors.New("active original validator count refused by schema/profile")
	}
	return types.NewValidatorSet(vals), nil
}
func loadNextValidators(directory string, height int64, genesis *types.GenesisDoc, hash []byte) (*types.ValidatorSet, uint64, error) {
	return loadNextValidatorsMode(directory, height, genesis, hash, false)
}
func loadNextValidatorsMode(directory string, height int64, genesis *types.GenesisDoc, hash []byte, subset bool) (*types.ValidatorSet, uint64, error) {
	return loadNextValidatorsModeRecorded(directory, height, genesis, hash, subset, nil)
}
func loadNextValidatorsModeRecorded(directory string, height int64, genesis *types.GenesisDoc, hash []byte, subset bool, record func([]byte) error) (*types.ValidatorSet, uint64, error) {
	var capability knownSubsetCapability
	if subset {
		var err error
		capability, err = subsetCapabilityFor(genesis)
		if err != nil {
			return nil, 0, err
		}
	}
	raw, err := readBounded(filepath.Join(directory, fmt.Sprintf("validators-%d.json", height)))
	if err != nil {
		return nil, 0, err
	}
	var result rpctypes.ResultValidators
	if err = decodeResult(raw, &result); err != nil {
		return nil, 0, err
	}
	if result.BlockHeight != height || result.Count != len(result.Validators) || result.Total != result.Count || (result.Count != len(genesis.Validators) && !(subset && capability.acceptsCount(result.Count))) || result.Count > maxValidators {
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
	if record != nil {
		if err := record(raw); err != nil {
			return nil, 0, err
		}
	}
	return set, uint64(len(raw)), nil
}

type observedEvidence struct {
	Identity         string                `json:"identity_hex"`
	Validator        *string               `json:"validator_hex"`
	OffenseHeight    int64                 `json:"offense_height"`
	OffenseSeconds   int64                 `json:"offense_seconds"`
	OffenseNanos     uint32                `json:"offense_nanos"`
	FinalizedHeight  int64                 `json:"finalized_height"`
	FinalizedSeconds int64                 `json:"finalized_seconds"`
	FinalizedNanos   uint32                `json:"finalized_nanos"`
	Kind             uint32                `json:"kind"`
	Verification     *evidenceVerification `json:"verification,omitempty"`
}

// No JSON constructor grants this result authority: only this pinned executable,
// its authenticated block anchor and the complete owning history boundary do.
// Legacy fields deliberately remain opaque so old consumers cannot treat a new
// policy verdict as a completed penalty.
type evidenceVerification struct {
	Schema              string             `json:"schema"`
	Category            uint32             `json:"category"`
	Disposition         string             `json:"disposition"`
	RawEvidence         string             `json:"raw_evidence_hex"`
	InclusionHash       string             `json:"inclusion_block_hash_hex"`
	EvidenceRoot        string             `json:"native_evidence_root_hex"`
	HistoryDigest       string             `json:"history_digest_hex"`
	ReferenceHeader     string             `json:"reference_header_hex"`
	TrustedHeader       string             `json:"trusted_header_hex"`
	ReferenceHeaderHash string             `json:"reference_header_hash_hex"`
	TrustedHeaderHash   string             `json:"trusted_header_hash_hex"`
	ReferenceSeconds    int64              `json:"reference_seconds"`
	ReferenceNanos      int                `json:"reference_nanos"`
	TrustedHeight       int64              `json:"trusted_height"`
	UnresolvedReason    string             `json:"unresolved_reason"`
	ConflictingHeight   int64              `json:"conflicting_height"`
	EngineExpired       bool               `json:"engine_expired"`
	Offenders           []evidenceOffender `json:"offenders"`
}
type evidenceOffender struct {
	ConsensusKey      string `json:"consensus_key_hex"`
	Power             int64  `json:"power"`
	AttributionHeight int64  `json:"attribution_height"`
}
type evidenceHistoryEntry struct {
	header     *types.SignedHeader
	validators *types.ValidatorSet
}
type evidenceHistory struct {
	entries   map[int64]evidenceHistoryEntry
	committed map[string]bool
	// Complete from genesis, rather than an arbitrary truncated lookup cache.
	complete       bool
	closure        hash.Hash
	lastBlock      *types.Block
	lastCurrent    *types.ValidatorSet
	lastNext       *types.ValidatorSet
	lastRows       []observedEvidence
	boundedClosure bool
	closureBytes   int64
}

func newEvidenceHistory(complete bool) *evidenceHistory {
	return &evidenceHistory{entries: make(map[int64]evidenceHistoryEntry), committed: make(map[string]bool), complete: complete, closure: sha256.New()}
}

func appendClosure(h hash.Hash, raw []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(raw)))
	h.Write(length[:])
	h.Write(raw)
}

func (history *evidenceHistory) accountClosureBytes(size int64) error {
	if history.boundedClosure {
		if size < 0 || size > maxFileBytes-history.closureBytes {
			return errors.New("evidence public closure exceeds byte bound")
		}
		history.closureBytes += size
	}
	return nil
}

// The caller already authenticated the canonical block anchor. Each dependency
// must be a signed header on its contiguous history, never a free-standing signed
// fork. Both replay and ABCI inspection use this same proof-owning core.
func evidenceForChecked(block *types.Block, history *evidenceHistory, params types.EvidenceParams) ([]observedEvidence, error) {
	return evidenceForCheckedReuse(block, history, params, true)
}

// The private uncached control changes only repeated immutable signature work;
// it cannot bypass any validation and is never selected by process input.
func evidenceForCheckedReuse(block *types.Block, history *evidenceHistory, params types.EvidenceParams, reuse bool) ([]observedEvidence, error) {
	rows, err := evidenceFor(block)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(block.EvidenceHash, block.Evidence.Evidence.Hash()) {
		return nil, errors.New("native evidence-root mismatch")
	}
	checkedHeaders := make(map[int64]bool)
	authenticate := func(entry evidenceHistoryEntry) error {
		if entry.header == nil || entry.header.Header == nil || entry.header.Commit == nil || entry.validators == nil {
			return errors.New("incomplete authenticated evidence dependency")
		}
		if reuse && checkedHeaders[entry.header.Height] {
			return nil
		}
		if entry.header.ValidateBasic(block.ChainID) != nil || !bytes.Equal(entry.header.ValidatorsHash, entry.validators.Hash()) || entry.validators.VerifyCommit(block.ChainID, entry.header.Commit.BlockID, entry.header.Height, entry.header.Commit) != nil {
			return errors.New("invalid authenticated evidence header")
		}
		checkedHeaders[entry.header.Height] = true
		return nil
	}
	// Local dependencies are verification prerequisites, never accepted economic
	// holds. Empty blocks need no evidence-history lookup.
	if len(rows) != 0 && (history == nil || !history.complete) {
		return nil, errors.New("missing complete authenticated evidence history")
	}
	seenEvidence := make(map[string]bool)
	for i, e := range block.Evidence.Evidence {
		if err := e.ValidateBasic(); err != nil {
			return nil, fmt.Errorf("invalid evidence: %w", err)
		}
		v := &evidenceVerification{Schema: "cec-native-evidence-verdict-v1", RawEvidence: hex.EncodeToString(e.Bytes()), InclusionHash: hex.EncodeToString(block.Hash()), EvidenceRoot: hex.EncodeToString(block.EvidenceHash), Offenders: []evidenceOffender{}}
		rows[i].Verification = v
		prior, priorOK := history.entries[block.Height-1]
		if !priorOK || prior.header == nil || prior.header.Header == nil {
			return nil, errors.New("missing authenticated prior evidence history")
		}
		ref, ok := history.entries[e.Height()]
		if !ok {
			return nil, errors.New("missing authenticated evidence reference")
		}
		if ref.header == nil || ref.validators == nil || ref.header.Header == nil || ref.header.Commit == nil {
			return nil, errors.New("incomplete authenticated evidence dependency")
		}
		if !e.Time().Equal(ref.header.Time) {
			return nil, errors.New("evidence canonical time mismatch")
		}
		if err := authenticate(ref); err != nil {
			return nil, err
		}
		trusted := ref
		attributionHeight := e.Height()
		var offenders []*types.Validator
		switch ev := e.(type) {
		case *types.DuplicateVoteEvidence:
			v.Category = 1
			if err := engineevidence.VerifyDuplicateVote(ev, block.ChainID, ref.validators); err != nil {
				return nil, err
			}
			_, offender := ref.validators.GetByAddress(ev.VoteA.ValidatorAddress)
			offenders = []*types.Validator{offender}
		case *types.LightClientAttackEvidence:
			v.Category = 2
			v.ConflictingHeight = ev.ConflictingBlock.Height
			if ev.ConflictingBlock.ChainID != block.ChainID {
				return nil, errors.New("conflicting evidence chain mismatch")
			}
			if ev.ConflictingBlock.Height != e.Height() {
				var exists bool
				trusted, exists = history.entries[ev.ConflictingBlock.Height]
				if !exists {
					// Forward attacks compare the latest *prior committed* header,
					// as the pinned pool does, not the block currently including it.
					trusted, exists = history.entries[block.Height-1]
					if !exists || trusted.header == nil || trusted.header.Header == nil || trusted.header.Time.Before(ev.ConflictingBlock.Time) {
						return nil, errors.New("missing authenticated light-client comparison")
					}
				}
			}
			if err := authenticate(trusted); err != nil {
				return nil, err
			}
			if err := engineevidence.VerifyLightClientAttack(ev, ref.header, trusted.header, ref.validators, block.Time, params.MaxAgeDuration); err != nil {
				return nil, err
			}
			offenders = ev.GetByzantineValidators(ref.validators, trusted.header)
			if !ev.ConflictingHeaderIsInvalid(trusted.header.Header) {
				attributionHeight = trusted.header.Height
			}
		default:
			return nil, errors.New("unsupported native evidence type")
		}
		refBytes, err := ref.header.Header.ToProto().Marshal()
		if err != nil {
			return nil, err
		}
		trustedBytes, err := trusted.header.Header.ToProto().Marshal()
		if err != nil {
			return nil, err
		}
		v.ReferenceHeader, v.TrustedHeader = hex.EncodeToString(refBytes), hex.EncodeToString(trustedBytes)
		v.ReferenceHeaderHash, v.TrustedHeaderHash = hex.EncodeToString(ref.header.Hash()), hex.EncodeToString(trusted.header.Hash())
		v.ReferenceSeconds, v.ReferenceNanos, v.TrustedHeight = ref.header.Time.Unix(), ref.header.Time.Nanosecond(), trusted.header.Height
		closure := sha256.New()
		for _, dependency := range []evidenceHistoryEntry{ref, trusted} {
			h, err := dependency.header.Header.ToProto().Marshal()
			if err != nil {
				return nil, err
			}
			c, err := dependency.header.Commit.ToProto().Marshal()
			if err != nil {
				return nil, err
			}
			vp, err := dependency.validators.ToProto()
			if err != nil {
				return nil, err
			}
			vb, err := vp.Marshal()
			if err != nil {
				return nil, err
			}
			for _, raw := range [][]byte{h, c, vb} {
				var length [8]byte
				binary.BigEndian.PutUint64(length[:], uint64(len(raw)))
				closure.Write(length[:])
				closure.Write(raw)
			}
		}
		v.HistoryDigest = hex.EncodeToString(closure.Sum(nil))
		for _, offender := range offenders {
			if offender == nil || offender.PubKey == nil || offender.PubKey.Type() != "ed25519" || len(offender.PubKey.Bytes()) != 32 || !bytes.Equal(offender.Address, offender.PubKey.Address()) {
				return nil, errors.New("invalid derived evidence offender")
			}
			v.Offenders = append(v.Offenders, evidenceOffender{hex.EncodeToString(offender.PubKey.Bytes()), offender.VotingPower, attributionHeight})
		}
		sort.Slice(v.Offenders, func(a, b int) bool { return v.Offenders[a].ConsensusKey < v.Offenders[b].ConsensusKey })
		v.EngineExpired = engineevidence.IsEvidenceExpired(block.Height-1, prior.header.Time, e.Height(), ref.header.Time, params)
		switch {
		case history.committed[string(e.Hash())] || seenEvidence[string(e.Hash())]:
			v.Disposition = "duplicate"
		case v.EngineExpired:
			v.Disposition = "verified_late"
		case len(offenders) == 0:
			v.Disposition = "verified_non_attributable"
		case block.Time.After(ref.header.Time.Add(6 * 24 * time.Hour)):
			v.Disposition = "verified_late"
		default:
			v.Disposition = "verified_attributable_timely"
		}
		seenEvidence[string(e.Hash())] = true
	}
	return rows, nil
}

func evidenceFor(block *types.Block) ([]observedEvidence, error) {
	evidence := make([]observedEvidence, 0, len(block.Evidence.Evidence))
	for _, e := range block.Evidence.Evidence {
		// Basic validity and the signed EvidenceHash authenticate inclusion only.
		// Unsupported protocol objects cannot become unresolved economic holds.
		switch e.(type) {
		case *types.DuplicateVoteEvidence, *types.LightClientAttackEvidence:
		default:
			return nil, errors.New("unsupported native evidence type")
		}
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
	return runFromModeHistory(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, prefix, out, subset, newEvidenceHistory(prefix == nil))
}
func runFromModeHistory(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer, subset bool, history *evidenceHistory) error {
	return runFromCapabilityHistory(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, prefix, out, subset, false, history)
}
func runFromCapabilityHistory(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer, subset, rotation bool, history *evidenceHistory) error {
	var keyed knownSubsetCapability
	if rotation {
		keyed = s08RotationCapability
	}
	return runFromSelectedHistory(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, prefix, out, subset, keyed, history)
}

// canonicalParticipation is a projection of an already authenticated successor
// LastCommit and its exact previous effective roster, never a separate RPC commit.
type canonicalParticipationSlot struct {
	ConsensusHex string `json:"consensus_hex"`
	Power        uint64 `json:"power"`
	Slot         string `json:"slot"`
}

type canonicalParticipation struct {
	Schema            string                       `json:"schema"`
	DutyHeight        int64                        `json:"duty_height"`
	Round             int32                        `json:"round"`
	BlockHashHex      string                       `json:"block_hash_hex"`
	ValidatorsHashHex string                       `json:"validators_hash_hex"`
	Slots             []canonicalParticipationSlot `json:"slots"`
}

// Call only after complete VerifyCommit and containing-block authentication.
// Absent signatures carry no address: their full-roster position owns identity.
func participationForChecked(block *types.Block, previous *types.ValidatorSet) (*canonicalParticipation, error) {
	if block.Height == 1 {
		return nil, nil
	}
	commit := block.LastCommit
	if commit == nil || len(commit.Signatures) != len(previous.Validators) {
		return nil, errors.New("canonical participation roster mismatch")
	}
	rows := make([]canonicalParticipationSlot, len(previous.Validators))
	for i, validator := range previous.Validators {
		if len(validator.PubKey.Bytes()) != ed25519.PubKeySize || validator.VotingPower <= 0 {
			return nil, errors.New("canonical participation validator")
		}
		var slot string
		switch commit.Signatures[i].BlockIDFlag {
		case types.BlockIDFlagCommit:
			slot = "COMMIT"
		case types.BlockIDFlagNil:
			slot = "NIL"
		case types.BlockIDFlagAbsent:
			slot = "ABSENT"
		default:
			return nil, errors.New("canonical participation slot")
		}
		rows[i] = canonicalParticipationSlot{hex.EncodeToString(validator.PubKey.Bytes()), uint64(validator.VotingPower), slot}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ConsensusHex < rows[j].ConsensusHex })
	return &canonicalParticipation{"cec-native-canonical-participation-v1", block.Height - 1, commit.Round,
		hex.EncodeToString(block.LastBlockID.Hash), hex.EncodeToString(previous.Hash()), rows}, nil
}

func runFromSelectedHistory(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer, subset bool, keyed knownSubsetCapability, history *evidenceHistory) error {
	return runFromSelectedHistoryParticipation(genesisFile, expectedGenesisSHA, blockDirectory, endHeight, prefix, out, subset, keyed, history, false)
}

func runFromSelectedHistoryParticipation(genesisFile, expectedGenesisSHA, blockDirectory string, endHeight int64, prefix *nativePrefix, out io.Writer, subset bool, keyed knownSubsetCapability, history *evidenceHistory, participation bool) error {
	rotation := keyed != 0 && keyed != swapsS18Capability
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
	appendClosure(history.closure, rawGenesis)
	if err := history.accountClosureBytes(int64(len(rawGenesis))); err != nil {
		return err
	}
	if keyed != 0 {
		if subset {
			return errors.New("crossed native capabilities")
		}
		if _, err := selectNativeCapability(genesis, keyed); err != nil {
			return err
		}
	} else if descriptor, err := readNativeDescriptorSelection(genesis); err == nil && descriptor.claimsOperationalNative() {
		return errors.New("operational entry requires explicit keyed capability")
	}
	var keyHistory *rotationKeyHistory
	if rotation {
		keyHistory = newRotationKeyHistory(genesis)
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
	if prefix != nil && rotation {
		previousID, previousTime, previousResults, err = rotationPrefixState(*prefix, genesis, validators, expectedGenesisSHA, keyed)
		if err != nil {
			return err
		}
		previousValidators, _ = setForKeyedSelected(prefix.CurrentValidators, keyed)
		nextValidators, _ = setForKeyedSelected(prefix.NextValidators, keyed)
		keyHistory, err = rotationHistoryFromPrefix(genesis, *prefix, nextValidators)
		if err != nil {
			return err
		}
	} else if prefix != nil {
		if prefix.CurrentValidators != nil || prefix.NextValidators != nil || prefix.PreviousValidators != nil || prefix.RotationUsedKeys != nil {
			return errors.New("rotation prefix in original-key mode")
		}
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
	makePrefix := func(current, next, previous *types.ValidatorSet, h int64, id types.BlockID, at time.Time, results []byte) nativePrefix {
		p := prefixForSets(genesis, current, next, expectedGenesisSHA, h, id, at, results)
		if rotation {
			p.Schema = "cec-native-rotation-prefix-v1"
			p.CurrentPowers = nil
			p.NextPowers = nil
			p.CurrentValidators = evidenceSetWire(current)
			p.NextValidators = evidenceSetWire(next)
			p.PreviousValidators = evidenceSetWire(previous)
			p.RotationUsedKeys = keyHistory.prefixKeys(genesis, p)
		}
		return p
	}
	startPrefix := makePrefix(previousValidators, nextValidators, previousValidators, startHeight, previousID, previousTime, previousResults)
	if rotation && prefix != nil {
		startPrefix.PreviousValidators = prefix.PreviousValidators
		startPrefix.RotationUsedKeys = keyHistory.prefixKeys(genesis, startPrefix)
	}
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
		if err := history.accountClosureBytes(int64(len(blockBytes) + len(commitBytes))); err != nil {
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
			load := func(record func([]byte) error) (*types.ValidatorSet, uint64, error) {
				if rotation {
					return loadRotationValidatorsSelected(blockDirectory, height+1, block.NextValidatorsHash, record, keyed)
				}
				return loadNextValidatorsModeRecorded(blockDirectory, height+1, genesis, block.NextValidatorsHash, subset, record)
			}
			nextValidators, validatorBytes, err = load(func(raw []byte) error {
				if err := history.accountClosureBytes(int64(len(raw))); err != nil {
					return err
				}
				appendClosure(history.closure, raw)
				return nil
			})
			if err != nil {
				return err
			}
		}
		if rotation {
			if err := keyHistory.transition(validators, nextValidators); err != nil {
				return err
			}
		}
		if subset {
			if err := knownSubsetTransition(genesis, validators, nextValidators); err != nil {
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
		previousResults = cecResultsHash(block.Txs)
		// commit-N.json proves the selected tip, but is not the canonical
		// certificate used for historical attribution: another valid round or
		// signer subset can certify the same header. The successor commits its
		// exact LastCommit bytes, matching the live backwards-history adapter.
		if prior, exists := history.entries[height-1]; exists {
			prior.header.Commit = block.LastCommit
		}
		// A suffix carries inclusion DATA only. The application independently
		// adjudicates it with --verify-evidence over its complete retained closure.
		// Never turn an incomplete suffix into a decoded misconduct verdict.
		var evidence []observedEvidence
		if history.complete {
			evidence, err = evidenceForChecked(block, history, genesis.ConsensusParams.Evidence)
		} else {
			evidence, err = evidenceFor(block)
		}
		if err != nil {
			return err
		}
		vp, err := validators.ToProto()
		if err != nil {
			return err
		}
		vb, err := vp.Marshal()
		if err != nil {
			return err
		}
		for _, raw := range [][]byte{blockBytes, commitBytes, vb} {
			appendClosure(history.closure, raw)
		}
		history.entries[height] = evidenceHistoryEntry{&types.SignedHeader{Header: &block.Header}, validators}
		history.lastBlock, history.lastRows = block, evidence
		history.lastCurrent, history.lastNext = validators, nextValidators
		for _, item := range block.Evidence.Evidence {
			history.committed[string(item.Hash())] = true
		}
		verified := verifiedBlock{
			Schema: "cec-native-observer-block-v2", Height: height,
			NativeEvidenceHash: digest(block.EvidenceHash), NativeEvidence: evidence, ValidatorBytes: validatorBytes,
			BlockHashHex: hex.EncodeToString(block.Hash()), HeaderAppHashHex: hex.EncodeToString(block.AppHash),
			BlockFileSHA256: digest(blockBytes), CommitFileSHA256: digest(commitBytes),
			NativeDataHashHex: hex.EncodeToString(block.DataHash), NativeValidatorsHex: hex.EncodeToString(block.ValidatorsHash),
			NativePostResultsHex: hex.EncodeToString(previousResults),
		}
		var canonical *canonicalParticipation
		if participation {
			canonical, err = participationForChecked(block, previousValidators)
			if err != nil {
				return err
			}
		}
		metadata := struct {
			verifiedBlock
			Prefix                 nativePrefix            `json:"prefix"`
			BlockBytes             uint64                  `json:"block_bytes"`
			CommitBytes            uint64                  `json:"commit_bytes"`
			CommitsVerified        uint64                  `json:"commits_verified"`
			CanonicalParticipation *canonicalParticipation `json:"canonical_participation,omitempty"`
		}{verified, makePrefix(validators, nextValidators, previousValidators, height, blockID, block.Time, previousResults), uint64(len(blockBytes)), uint64(len(commitBytes)), func() uint64 {
			if height == 1 {
				return 1
			}
			return 2
		}(), canonical}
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

// A sealed component ledger re-executes this command from its own retained public
// closure. It cannot recreate proof authority by deserializing a prior verdict.
func verifyEvidenceClosure(genesisFile, sha, directory string, height int64, out io.Writer, subset bool) error {
	history := newEvidenceHistory(true)
	history.boundedClosure = true
	if err := runFromModeHistory(genesisFile, sha, directory, height, nil, io.Discard, subset, history); err != nil {
		return err
	}
	return writeCheckedEvidenceBatch(out, sha, history.lastBlock, hex.EncodeToString(history.closure.Sum(nil)), history.lastRows, history.lastCurrent, history.lastNext)
}

func writeCheckedEvidenceBatch(out io.Writer, sha string, block *types.Block, closure string, rows []observedEvidence, current, next *types.ValidatorSet) error {
	return writeMetadataFrame(out, 1, struct {
		Schema       string              `json:"schema"`
		GenesisSHA   string              `json:"genesis_sha256"`
		ChainID      string              `json:"chain_id"`
		Height       int64               `json:"height"`
		BlockHash    string              `json:"block_hash_hex"`
		Seconds      int64               `json:"time_seconds"`
		Nanos        int                 `json:"time_nanos"`
		EvidenceHash string              `json:"native_evidence_hash_hex"`
		Closure      string              `json:"closure_digest_hex"`
		Evidence     []observedEvidence  `json:"native_evidence"`
		AppHash      string              `json:"header_app_hash_hex"`
		Current      []evidenceValidator `json:"current_validators"`
		Next         []evidenceValidator `json:"next_validators"`
	}{"cec-s07-evidence-v1", sha, block.ChainID, block.Height, hex.EncodeToString(block.Hash()), block.Time.Unix(), block.Time.Nanosecond(), digest(block.EvidenceHash), closure, rows, hex.EncodeToString(block.AppHash), evidenceSetWire(current), evidenceSetWire(next)})
}

type evidenceValidator struct {
	ConsensusKey string `json:"consensus_key_hex"`
	Power        int64  `json:"power"`
}

func evidenceSetWire(set *types.ValidatorSet) []evidenceValidator {
	result := make([]evidenceValidator, 0, len(set.Validators))
	for _, v := range set.Validators {
		result = append(result, evidenceValidator{ConsensusKey: hex.EncodeToString(v.PubKey.Bytes()), Power: v.VotingPower})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ConsensusKey < result[j].ConsensusKey })
	return result
}

// Build a bounded immutable snapshot by walking backwards from the ABCI-pinned
// containing block. Hash links authenticate canonical ancestry; each fresh set
// export must match that header and verify every prior commit signature. A
// truncated snapshot is never treated as complete committed-evidence history.
func finalizedEvidenceHistory(block *types.Block, genesis *types.GenesisDoc, fetch func(int64) (*rpctypes.ResultBlock, error), fetchVals func(int64) (*types.ValidatorSet, error), current *types.ValidatorSet, subset bool) (*evidenceHistory, error) {
	return finalizedEvidenceHistoryMode(block, genesis, fetch, fetchVals, current, nil, subset, false)
}

func finalizedEvidenceHistoryMode(block *types.Block, genesis *types.GenesisDoc, fetch func(int64) (*rpctypes.ResultBlock, error), fetchVals func(int64) (*types.ValidatorSet, error), current, scheduled *types.ValidatorSet, subset, operational bool) (*evidenceHistory, error) {
	if len(block.Evidence.Evidence) == 0 {
		return nil, nil
	}
	if operational && block.Height == 1 {
		return nil, errors.New("initial block has no evidence history")
	}
	var keyHistory *rotationKeyHistory
	if operational {
		keyHistory = newRotationKeyHistory(genesis)
	}
	earliest := int64(1)
	if keyHistory != nil && keyHistory.capability.keyedWindow() {
		// An exact evidence identity cannot precede its reference. Walk the
		// authenticated ancestry from the finalized block through the oldest
		// dependency and check duplicate inclusion within that entire range.
		earliest = block.Height - 1
		for _, item := range block.Evidence.Evidence {
			if item == nil || item.ValidateBasic() != nil || item.Height() < 1 || item.Height() >= block.Height {
				return nil, errors.New("invalid finalized evidence reference height")
			}
			earliest = min(earliest, item.Height())
		}
		if block.Height-earliest > maxReplayBatch {
			return nil, errors.New("finalized evidence reference exceeds history work bound")
		}
	} else if block.Height > maxReplayBatch {
		return nil, nil
	}
	history := newEvidenceHistory(true)
	next, nextValidators := block, current
	for height := block.Height - 1; height >= earliest; height-- {
		result, err := fetch(height)
		if err != nil {
			return nil, err
		}
		prior := result.Block
		if prior == nil || prior.ValidateBasic() != nil || prior.Height != height || prior.ChainID != genesis.ChainID || !result.BlockID.Equals(next.LastBlockID) || !bytes.Equal(prior.Hash(), next.LastBlockID.Hash) || !bytes.Equal(prior.NextValidatorsHash, next.ValidatorsHash) || !bytes.Equal(prior.ConsensusHash, genesis.ConsensusParams.Hash()) {
			return nil, errors.New("evidence historical ancestry mismatch")
		}
		parts, err := prior.MakePartSet(types.BlockPartSizeBytes)
		if err != nil || !parts.Header().Equals(next.LastBlockID.PartSetHeader) {
			return nil, errors.New("evidence historical parts mismatch")
		}
		vals, err := fetchVals(height)
		if err != nil {
			return nil, err
		}
		if subset {
			if err := knownSubsetTransition(genesis, vals, nextValidators); err != nil {
				return nil, err
			}
		}
		if !bytes.Equal(vals.Hash(), prior.ValidatorsHash) || vals.VerifyCommit(genesis.ChainID, next.LastBlockID, height, next.LastCommit) != nil {
			return nil, errors.New("evidence historical authority mismatch")
		}
		median, err := state.MedianTime(next.LastCommit, vals)
		if err != nil || !median.Equal(next.Time) || !next.Time.After(prior.Time) {
			return nil, errors.New("evidence historical median time mismatch")
		}
		if height == 1 {
			initialVals := make([]*types.Validator, len(genesis.Validators))
			for i, v := range genesis.Validators {
				initialVals[i] = types.NewValidator(v.PubKey, v.Power)
			}
			initial := types.NewValidatorSet(initialVals)
			if !bytes.Equal(initial.Hash(), vals.Hash()) || !prior.Time.Equal(genesis.GenesisTime) || !prior.LastBlockID.IsZero() {
				return nil, errors.New("evidence historical genesis mismatch")
			}
		}
		history.entries[height] = evidenceHistoryEntry{&types.SignedHeader{Header: &prior.Header, Commit: next.LastCommit}, vals}
		for _, e := range prior.Evidence.Evidence {
			history.committed[string(e.Hash())] = true
		}
		next, nextValidators = prior, vals
	}
	if keyHistory != nil && !keyHistory.capability.keyedWindow() {
		prior := history.entries[1].validators
		for at := int64(2); at < block.Height; at++ {
			target := history.entries[at].validators
			if err := keyHistory.transition(prior, target); err != nil {
				return nil, err
			}
			prior = target
		}
		if err := keyHistory.transition(prior, current); err != nil {
			return nil, err
		}
		if err := keyHistory.transition(current, scheduled); err != nil {
			return nil, err
		}
	}
	return history, nil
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
	return inspectPrefixCapability(genesisFile, expectedSHA, out, 0)
}
func inspectPrefixCapability(genesisFile, expectedSHA string, out io.Writer, capability knownSubsetCapability) error {
	raw, err := readBounded(genesisFile)
	if err != nil || len(expectedSHA) != 64 || digest(raw) != expectedSHA {
		return errors.New("engine genesis file digest mismatch")
	}
	genesis, validators, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	if capability == swapsS18Capability {
		if _, err := selectNativeCapability(genesis, capability); err != nil {
			return err
		}
	} else if descriptor, err := readNativeDescriptorSelection(genesis); err == nil && descriptor.claimsOperationalNative() {
		return errors.New("operational entry requires explicit keyed capability")
	}
	return json.NewEncoder(out).Encode(struct {
		Schema       string       `json:"schema"`
		Prefix       nativePrefix `json:"prefix"`
		GenesisBytes uint64       `json:"genesis_bytes"`
	}{"cec-native-prefix-inspection-v1", prefixFor(genesis, validators, expectedSHA, 0, types.BlockID{}, genesis.GenesisTime, types.NewResults(nil).Hash()), uint64(len(raw))})
}

// FinalizeBlock is reached after the pinned engine saves the complete block.
// Public files or RPC supply bytes only; the ABCI request hash/time/height and
// the application's scheduler powers independently bind this inspection.
func cecResultsHash(entries types.Txs) []byte {
	results := make([]*abci.ExecTxResult, len(entries))
	for i := range results {
		results[i] = &abci.ExecTxResult{} // CEC FinalizeBlock emits exactly this.
	}
	return types.NewResults(results).Hash()
}

func inspectFinalizedBlock(genesisFile, sha, rpc, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer) error {
	return inspectFinalizedBlockMode(genesisFile, sha, rpc, expectedHash, height, seconds, nanos, input, out, false)
}
func inspectFinalizedBlockMode(genesisFile, sha, rpc, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer, subset bool) error {
	return inspectFinalizedBlockOutput(genesisFile, sha, rpc, expectedHash, height, seconds, nanos, input, out, subset, false)
}
func inspectFinalizedBlockOutput(genesisFile, sha, rpc, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer, subset, evidenceOnly bool) error {
	return inspectFinalizedSelected(genesisFile, sha, rpc, expectedHash, height, seconds, nanos, input, out, subset, evidenceOnly, false)
}

func inspectFinalizedSelected(genesisFile, sha, rpc, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer, subset, evidenceOnly, operational bool) error {
	var keyed knownSubsetCapability
	if operational {
		keyed = s08OperationalEntryCapability
	}
	return inspectFinalizedCapability(genesisFile, sha, rpc, "", expectedHash, height, seconds, nanos, input, out, subset, evidenceOnly, keyed)
}

// Live operational capabilities share the exact verifier but retain independent
// descriptor/profile selectors. Offline lifecycle descriptors never enter here.
func inspectFinalizedCapability(genesisFile, sha, rpc, blocks, expectedHash string, height, seconds int64, nanos int, input io.Reader, out io.Writer, subset, evidenceOnly bool, keyed knownSubsetCapability) error {
	operational := keyed.operational()
	if keyed != 0 && !operational && keyed != swapsS18Capability {
		return errors.New("unsupported live keyed capability")
	}
	raw, err := readBounded(genesisFile)
	if err != nil || digest(raw) != sha {
		return errors.New("engine genesis digest mismatch")
	}
	genesis, initialValidators, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	// P3 selects offline component verification only. The matched subset gate
	// does not grant admission to either live finalized inspection path.
	if capability, err := subsetCapabilityFor(genesis); err == nil && capability == s08EmergencyRemovalCapability {
		return errors.New("emergency removal is an offline-only capability")
	}
	descriptor, descriptorErr := readNativeDescriptorSelection(genesis)
	if operational || keyed == swapsS18Capability {
		if subset {
			return errors.New("crossed live authority modes")
		}
		if _, err := selectNativeCapability(genesis, keyed); err != nil {
			return err
		}
	} else if descriptorErr == nil {
		switch {
		case descriptor.claimsOperationalNative():
			return errors.New("operational entry requires explicit keyed capability")
		case descriptor.Schema == "cec-network-dpos-s08-rotation-core-v1" ||
			descriptor.Schema == "cec-network-dpos-s08-rotation-removal-core-v1":
			return errors.New("rotation is an offline-only capability")
		}
	}
	if (rpc == "") == (blocks == "") {
		return errors.New("exactly one finalized public block source required")
	}
	var endpoint *url.URL
	if rpc != "" {
		endpoint, err = url.Parse(rpc)
		if err != nil || endpoint.Scheme != "http" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" && endpoint.Path != "/" || endpoint.Port() == "" {
			return errors.New("exact loopback engine RPC required")
		}
		ip := net.ParseIP(endpoint.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return errors.New("loopback engine RPC required")
		}
	}
	if height < 1 || nanos < 0 || nanos >= 1000000000 || len(expectedHash) != 64 {
		return errors.New("invalid finalized context")
	}
	var authority struct {
		Current           []uint64            `json:"current_powers"`
		Next              []uint64            `json:"next_powers"`
		Last              []uint64            `json:"last_commit_powers"`
		AppHash           string              `json:"app_hash_hex"`
		CurrentValidators []evidenceValidator `json:"current_validators"`
		NextValidators    []evidenceValidator `json:"next_validators"`
		LastValidators    []evidenceValidator `json:"last_commit_validators"`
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
	if !operational && authority.LastValidators != nil {
		return errors.New("keyed last-commit authority requires operational entry")
	}
	if evidenceOnly && !operational {
		if authority.Current != nil || authority.Next != nil || authority.Last != nil {
			return errors.New("live evidence requires keyed current authority only")
		}
		keyedPowers := func(rows []evidenceValidator) ([]uint64, error) {
			if len(rows) == 0 || len(rows) > len(genesis.Validators) {
				return nil, errors.New("invalid live evidence authority")
			}
			byKey := make(map[string]int64)
			for _, row := range rows {
				if row.Power <= 0 || byKey[row.ConsensusKey] != 0 {
					return nil, errors.New("invalid live evidence power")
				}
				byKey[row.ConsensusKey] = row.Power
			}
			powers := make([]uint64, len(genesis.Validators))
			for i, key := range genesisKeys(genesis) {
				encoded := hex.EncodeToString(key.PubKey.Bytes())
				powers[i] = uint64(byKey[encoded])
				delete(byKey, encoded)
			}
			if len(byKey) != 0 {
				return nil, errors.New("unknown live evidence key")
			}
			return powers, nil
		}
		authority.Current, err = keyedPowers(authority.CurrentValidators)
		if err != nil {
			return err
		}
		authority.Next, err = keyedPowers(authority.NextValidators)
		if err != nil {
			return err
		}
	} else if !operational && (authority.CurrentValidators != nil || authority.NextValidators != nil) {
		return errors.New("finalized inspection requires positional authority")
	}
	var current, next, last *types.ValidatorSet
	if operational {
		if authority.Current != nil || authority.Next != nil || authority.Last != nil || authority.LastValidators == nil {
			return errors.New("operational entry requires exact keyed authority")
		}
		if current, err = setForKeyedSelected(authority.CurrentValidators, keyed); err != nil {
			return err
		}
		if next, err = setForKeyedSelected(authority.NextValidators, keyed); err != nil {
			return err
		}
		if height == 1 {
			if len(authority.LastValidators) != 0 {
				return errors.New("initial block has no last-commit authority")
			}
		} else if last, err = setForKeyedSelected(authority.LastValidators, keyed); err != nil {
			return err
		}
		window := []*types.ValidatorSet{current, next}
		if last != nil {
			window = append([]*types.ValidatorSet{last}, window...)
		}
		if err := checkOperationalEntryWindow(genesis, window); err != nil {
			return err
		}
	} else {
		if current, err = setForPowersMode(genesis, authority.Current, subset); err != nil {
			return err
		}
		if next, err = setForPowersMode(genesis, authority.Next, subset); err != nil {
			return err
		}
		if height == 1 {
			if len(authority.Last) != 0 {
				return errors.New("initial block has no last-commit authority")
			}
		} else if !evidenceOnly {
			if last, err = setForPowersMode(genesis, authority.Last, subset); err != nil {
				return err
			}
		}
	}
	if height == 1 && !bytes.Equal(current.Hash(), initialValidators.Hash()) {
		return errors.New("initial finalized authority differs from genesis")
	}
	if subset {
		if err := knownSubsetTransition(genesis, current, next); err != nil {
			return err
		}
		if last != nil {
			if err := knownSubsetTransition(genesis, last, current); err != nil {
				return err
			}
		}
	}
	appHash, err := hex.DecodeString(authority.AppHash)
	if err != nil || len(appHash) != 32 {
		return errors.New("invalid previous application hash")
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return errors.New("RPC redirect refused") }}
	var historyReadBytes int64
	closure := sha256.New()
	appendClosure(closure, raw)
	fetch := func(at int64) (*rpctypes.ResultBlock, error) {
		var body []byte
		var err error
		if blocks != "" {
			body, err = readBounded(filepath.Join(blocks, fmt.Sprintf("block-%d.json", at)))
		} else {
			endpoint.Path = "/block"
			endpoint.RawQuery = "height=" + strconv.FormatInt(at, 10)
			response, fetchErr := client.Get(endpoint.String())
			if fetchErr != nil {
				return nil, fetchErr
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK || response.ContentLength > maxFileBytes {
				return nil, errors.New("invalid bounded native block response")
			}
			body, err = io.ReadAll(io.LimitReader(response.Body, maxFileBytes+1))
		}
		if err != nil || int64(len(body)) > maxFileBytes {
			return nil, errors.New("native block response exceeds bound")
		}
		historyReadBytes += int64(len(body))
		appendClosure(closure, body)
		if historyReadBytes > maxFileBytes {
			return nil, errors.New("native evidence history byte bound")
		}
		var result rpctypes.ResultBlock
		if err = decodeResult(body, &result); err != nil {
			return nil, err
		}
		return &result, nil
	}
	validatorLimit := maxValidators
	if keyed.keyedWindow() {
		validatorLimit = keyed.keyedValidatorMax()
	}
	fetchVals := func(at int64) (*types.ValidatorSet, error) {
		var validators []*types.Validator
		for page := 1; page <= 1+validatorLimit/100; page++ {
			var body []byte
			var readErr error
			if blocks != "" {
				body, readErr = readBounded(filepath.Join(blocks, fmt.Sprintf("validators-%d.json", at)))
			} else {
				endpoint.Path = "/validators"
				endpoint.RawQuery = "height=" + strconv.FormatInt(at, 10) + "&per_page=100&page=" + strconv.Itoa(page)
				response, err := client.Get(endpoint.String())
				if err != nil {
					return nil, err
				}
				body, readErr = io.ReadAll(io.LimitReader(response.Body, maxFileBytes+1))
				response.Body.Close()
				if response.StatusCode != http.StatusOK {
					return nil, errors.New("bounded evidence validator response")
				}
			}
			historyReadBytes += int64(len(body))
			appendClosure(closure, body)
			if readErr != nil || historyReadBytes > maxFileBytes {
				return nil, errors.New("bounded evidence validator response")
			}
			var result rpctypes.ResultValidators
			if decodeResult(body, &result) != nil || result.BlockHeight != at || result.Count != len(result.Validators) || result.Count < 1 || result.Total < 1 || result.Total > validatorLimit || len(validators)+result.Count > result.Total || (blocks != "" && result.Count != result.Total) {
				return nil, errors.New("invalid evidence validator page")
			}
			validators = append(validators, result.Validators...)
			if len(validators) == result.Total {
				seen := map[string]bool{}
				var total int64
				for _, v := range validators {
					if v == nil || v.PubKey == nil || v.PubKey.Type() != "ed25519" || len(v.PubKey.Bytes()) != 32 || !bytes.Equal(v.Address, v.PubKey.Address()) || v.VotingPower <= 0 || v.VotingPower > types.MaxTotalVotingPower-total || seen[string(v.Address)] {
						return nil, errors.New("invalid evidence historical validator")
					}
					total += v.VotingPower
					seen[string(v.Address)] = true
				}
				return types.NewValidatorSet(validators), nil
			}
		}
		return nil, errors.New("incomplete evidence validator pagination")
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
		if evidenceOnly && !operational {
			last, err = fetchVals(height - 1)
			if err != nil {
				return err
			}
			if subset {
				if err := knownSubsetTransition(genesis, last, current); err != nil {
					return err
				}
			}
		}
		if prior.ValidateBasic() != nil || prior.Height != height-1 || prior.ChainID != genesis.ChainID ||
			!bytes.Equal(prior.Hash(), block.LastBlockID.Hash) || !previous.BlockID.Equals(block.LastBlockID) ||
			!bytes.Equal(prior.ValidatorsHash, last.Hash()) {
			return errors.New("previous native authority mismatch")
		}
		if operational && (!bytes.Equal(prior.NextValidatorsHash, current.Hash()) ||
			!bytes.Equal(prior.ConsensusHash, genesis.ConsensusParams.Hash()) ||
			!block.Time.After(prior.Time) || !bytes.Equal(block.LastResultsHash, cecResultsHash(prior.Txs))) {
			return errors.New("previous operational-entry commitments mismatch")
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
	if operational && height == 1 && !bytes.Equal(block.LastResultsHash, cecResultsHash(nil)) {
		return errors.New("initial operational-entry results hash mismatch")
	}
	history, err := finalizedEvidenceHistoryMode(block, genesis, fetch, fetchVals, current, next, subset, operational)
	if err != nil {
		return err
	}
	evidence, err := evidenceForChecked(block, history, genesis.ConsensusParams.Evidence)
	if err != nil {
		return err
	}
	if evidenceOnly {
		return writeCheckedEvidenceBatch(out, sha, block, hex.EncodeToString(closure.Sum(nil)), evidence, current, next)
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
	participation := flags.Bool("participation-v1", false, "include authenticated canonical participation in stream-v2 replay")
	inspectPrefixOnly := flags.Bool("inspect-prefix", false, "emit verified native genesis continuation only")
	finalized := flags.Bool("inspect-finalized-block", false, "inspect actual full block bound to live ABCI finalization")
	rpc := flags.String("rpc-url", "", "exact loopback engine RPC")
	blockHash := flags.String("expected-block-hash", "", "ABCI finalized block hash")
	seconds := flags.Int64("time-seconds", 0, "ABCI finalized seconds")
	nanos := flags.Int("time-nanos", 0, "ABCI finalized nanos")
	inspect := flags.Bool("inspect-genesis", false, "emit hash-checked native InitChain protobuf only")
	swapsS18 := flags.Bool("cec-swaps-s18", false, "closed S18 fixed-four reweighting live and retained verifier")
	rotation := flags.Bool("cec-dpos-s08-rotation", false, "reviewed finite offline S08 key-rotation capability")
	s01Candidate := flags.Bool("cec-dpos-s01-candidate", false, "inactive S01 synthetic candidate evidence and retained replay capability")
	s02Candidate := flags.Bool("cec-dpos-s02-candidate", false, "inactive S02 synthetic candidate evidence and retained replay capability")
	a8Membership := flags.Bool("cec-dpos-b10-a8-live-membership", false, "closed A8 live membership evidence and retained replay capability")
	a7Live := flags.Bool("cec-dpos-b10-a7-live-local", false, "closed A7 live-local native evidence and retained replay capability")
	continuity := flags.Bool("cec-dpos-b03-authority-continuity", false, "closed B03 authenticated dynamic membership and retained replay capability")
	lifecycle := flags.Bool("cec-dpos-b01-native-lifecycle", false, "reviewed closed B01 native lifecycle live and retained replay capability")
	operational := flags.Bool("cec-dpos-s08-operational-entry", false, "reviewed keyed S08-P6 live and retained replay capability")
	subset := flags.Bool("s06-known-subset", false, "reviewed S06 original-key subset verifier capability")
	verifyEvidence := flags.Bool("verify-evidence", false, "verify complete retained signed public evidence closure from genesis")
	verifyFinalizedEvidence := flags.Bool("verify-finalized-evidence", false, "verify exact ABCI-finalized evidence using bounded live signed history")
	if flags.Parse(arguments) != nil || flags.NArg() != 0 {
		return errors.New("invalid observer arguments")
	}
	participationSupplied := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "participation-v1" {
			participationSupplied = true
		}
	})
	if participationSupplied && (!*streamV2 || *inspect || *inspectPrefixOnly || *finalized || *verifyEvidence || *verifyFinalizedEvidence) {
		return errors.New("participation-v1 requires stream-v2 replay")
	}
	var keyed knownSubsetCapability
	if *s02Candidate || *s01Candidate {
		if *a8Membership || *a7Live || *swapsS18 || *continuity || *lifecycle || *operational || *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		if *s01Candidate && *s02Candidate {
			return errors.New("crossed native capabilities")
		}
		keyed = dposS01CandidateCapability
		if *s02Candidate {
			keyed = dposS02CandidateCapability
		}
	} else if *a8Membership {
		if *a7Live || *swapsS18 || *continuity || *lifecycle || *operational || *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		keyed = b10A8MembershipCapability
	} else if *a7Live {
		if *swapsS18 || *continuity || *lifecycle || *operational || *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		keyed = b10A7LiveCapability
	} else if *swapsS18 {
		if *continuity || *lifecycle || *operational || *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		keyed = swapsS18Capability
	} else if *continuity {
		if *lifecycle || *operational || *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		keyed = b03AuthorityContinuityCapability
	} else if *lifecycle {
		if *operational || *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		keyed = b01NativeLifecycleCapability
	} else if *operational {
		if *rotation || *subset {
			return errors.New("crossed native capabilities")
		}
		keyed = s08OperationalEntryCapability
	} else if *rotation {
		if *subset || *verifyFinalizedEvidence || *finalized || *rpc != "" || *blockHash != "" || *seconds != 0 || *nanos != 0 {
			return errors.New("rotation is a separate offline-only capability")
		}
		keyed = s08RotationCapability
	}
	operationalNative := keyed.operational()
	if keyed != 0 {
		raw, err := readBounded(*genesis)
		if err != nil || digest(raw) != *genesisSHA {
			return errors.New("rotation genesis digest mismatch")
		}
		doc, _, err := loadGenesis(raw)
		if err != nil {
			return err
		}
		if _, err := selectNativeCapability(doc, keyed); err != nil {
			return err
		}
	}
	if *verifyFinalizedEvidence {
		if *verifyEvidence || *inspect || *inspectPrefixOnly || *finalized || *suffix || *streamV2 || *blocks != "" {
			return errors.New("invalid live evidence verification mode")
		}
		return inspectFinalizedCapability(*genesis, *genesisSHA, *rpc, "", *blockHash, *height, *seconds, *nanos, input, output, !operationalNative, true, keyed)
	}
	if *verifyEvidence {
		if *inspect || *inspectPrefixOnly || *finalized || *suffix || *streamV2 || *rpc != "" || *blockHash != "" || *seconds != 0 || *nanos != 0 {
			return errors.New("invalid evidence closure mode")
		}
		if keyed != 0 {
			history := newEvidenceHistory(true)
			history.boundedClosure = true
			if err := runFromSelectedHistory(*genesis, *genesisSHA, *blocks, *height, nil, io.Discard, false, keyed, history); err != nil {
				return err
			}
			return writeCheckedEvidenceBatch(output, *genesisSHA, history.lastBlock, hex.EncodeToString(history.closure.Sum(nil)), history.lastRows, history.lastCurrent, history.lastNext)
		}
		return verifyEvidenceClosure(*genesis, *genesisSHA, *blocks, *height, output, *subset)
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
		if *inspect || *inspectPrefixOnly || *suffix || *streamV2 {
			return errors.New("invalid finalized inspection mode")
		}
		return inspectFinalizedCapability(*genesis, *genesisSHA, *rpc, *blocks, *blockHash, *height, *seconds, *nanos, input, output, *subset, false, keyed)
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
			if keyed == swapsS18Capability {
				err = inspectPrefixCapability(*genesis, *genesisSHA, output, keyed)
			} else if keyed != 0 {
				err = inspectRotationPrefix(*genesis, *genesisSHA, output, keyed)
			} else {
				err = inspectPrefix(*genesis, *genesisSHA, output)
			}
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
			err = runFromSelectedHistoryParticipation(*genesis, *genesisSHA, *blocks, *height, prefix, output, *subset, keyed, newEvidenceHistory(prefix == nil), *participation)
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

// Keyed authority is confined to explicitly selected closed capabilities.
// These rows authenticate native signatures and hashes. Rust independently joins
// them to checked application schedules; an export never authorizes a rotation.
func setForKeyed(rows []evidenceValidator) (*types.ValidatorSet, error) {
	return setForKeyedSelected(rows, s08RotationCapability)
}
func setForKeyedSelected(rows []evidenceValidator, capability knownSubsetCapability) (*types.ValidatorSet, error) {
	if len(rows) < 1 || len(rows) > capability.keyedValidatorMax() {
		return nil, errors.New("rotation authority count")
	}
	vals := make([]*types.Validator, len(rows))
	var total int64
	last := ""
	for i, row := range rows {
		raw, err := hex.DecodeString(row.ConsensusKey)
		if err != nil || len(raw) != ed25519.PubKeySize || hex.EncodeToString(raw) != row.ConsensusKey || row.ConsensusKey <= last || row.Power < 1 || row.Power > types.MaxTotalVotingPower-total {
			return nil, errors.New("invalid canonical keyed authority")
		}
		total += row.Power
		last = row.ConsensusKey
		vals[i] = types.NewValidator(ed25519.PubKey(raw), row.Power)
	}
	return types.NewValidatorSet(vals), nil
}

// The matched Rust ledger owns complete authorized key history. Historical
// lanes retain five-key/no-return bounds; B03 permits bounded enrollment and
// voluntary return, whose administration and tombstones remain ledger checks.
// This helper verifies native signatures/sets and the local public history window.
func checkOperationalEntryWindow(genesis *types.GenesisDoc, sets []*types.ValidatorSet) error {
	h := newRotationKeyHistory(genesis)
	initial := make(map[string]bool)
	for _, row := range evidenceSetWire(sets[0]) {
		initial[row.ConsensusKey] = true
	}
	for key := range h.used {
		if !initial[key] {
			h.removed[key] = true
		}
	}
	for key := range initial {
		h.used[key] = true
	}
	if !h.capability.keyedWindow() && len(h.used) > h.maxKeys() {
		return errors.New("operational-entry key-history budget exceeded")
	}
	for i := 1; i < len(sets); i++ {
		if err := h.transition(sets[i-1], sets[i]); err != nil {
			return err
		}
	}
	return nil
}

type rotationKeyHistory struct {
	used, removed map[string]bool
	capability    knownSubsetCapability
}

func (h *rotationKeyHistory) maxKeys() int {
	if h.capability == b03AuthorityContinuityCapability {
		return b03MaxNativeKeys
	}
	return 5
}

func newRotationKeyHistory(genesis *types.GenesisDoc) *rotationKeyHistory {
	h := &rotationKeyHistory{used: make(map[string]bool), removed: make(map[string]bool)}
	d, err := readNativeDescriptorSelection(genesis)
	if err == nil && d.dposS02Candidate() {
		h.capability = dposS02CandidateCapability
	} else if err == nil && d.dposS01Candidate() {
		h.capability = dposS01CandidateCapability
	} else if err == nil && d.a8Membership() {
		h.capability = b10A8MembershipCapability
	} else if err == nil && d.a7Live() {
		h.capability = b10A7LiveCapability
	} else if err == nil && (d.retainedNative() || (d.Schema == b10LifetimeSchema && d.Staking.Profile == b10LifetimeProfile) || (d.Schema == b10IntegratedSchema && d.Staking.Profile == b10IntegratedProfile) || (d.Schema == b10SwapLocalSchema && d.Staking.Profile == b10SwapLocalProfile) || (d.Schema == b10ConditionalLocalSchema && d.Staking.Profile == b10ConditionalLocalProfile) || (d.Schema == b10SupplyVestingF1LocalSchema && d.Staking.Profile == b10SupplyVestingF1LocalProfile) || (d.Schema == b10SupplyVestingLocalSchema && d.Staking.Profile == b10SupplyVestingLocalProfile) || (d.Schema == b10OwnerLocalSchema && d.Staking.Profile == b10OwnerLocalProfile) || (d.Schema == b10LocalSchema && d.Staking.Profile == b10LocalProfile) || (d.Schema == b08LocalSchema && d.Staking.Profile == b08LocalProfile) || ((d.Schema == b07LocalSchema || d.Schema == b03AuthorityContinuitySchema || d.Schema == b06LocalSchema || d.Schema == b04LocalSchema) && d.Staking.Profile == b03AuthorityContinuityProfile)) {
		h.capability = b03AuthorityContinuityCapability
	}
	for _, v := range genesis.Validators {
		h.used[hex.EncodeToString(v.PubKey.Bytes())] = true
	}
	return h
}
func (h *rotationKeyHistory) keys() []string {
	keys := make([]string, 0, len(h.used))
	for key := range h.used {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// The exact previous/current/next sets have already been authenticated at
// the corresponding block headers. The application independently checks
// those sets against its schedule, which owns role history and key exclusions.
// Keep the native continuation bounded to the keys it actually needs.
func (h *rotationKeyHistory) prefixKeys(genesis *types.GenesisDoc, p nativePrefix) []string {
	if !h.capability.keyedWindow() {
		return h.keys()
	}
	keys := make(map[string]bool)
	for _, member := range genesis.Validators {
		keys[hex.EncodeToString(member.PubKey.Bytes())] = true
	}
	for _, rows := range [][]evidenceValidator{p.CurrentValidators, p.NextValidators, p.PreviousValidators} {
		for _, row := range rows {
			keys[row.ConsensusKey] = true
		}
	}
	sorted := make([]string, 0, len(keys))
	for key := range keys {
		sorted = append(sorted, key)
	}
	sort.Strings(sorted)
	return sorted
}

func (h *rotationKeyHistory) transition(old, next *types.ValidatorSet) error {
	if old == nil || next == nil {
		return errors.New("missing rotation authority")
	}
	oldRows, nextRows := evidenceSetWire(old), evidenceSetWire(next)
	if _, err := setForKeyedSelected(oldRows, h.capability); err != nil {
		return err
	}
	if _, err := setForKeyedSelected(nextRows, h.capability); err != nil {
		return err
	}
	if h.capability.keyedWindow() {
		return nil
	}
	if h.capability != b03AuthorityContinuityCapability && len(nextRows) > len(oldRows) {
		return errors.New("rotation cannot expand native membership")
	}
	oldKeys, nextKeys := make(map[string]bool), make(map[string]bool)
	for _, row := range oldRows {
		if !h.used[row.ConsensusKey] {
			return errors.New("unknown current rotation key")
		}
		oldKeys[row.ConsensusKey] = true
	}
	added := 0
	for _, row := range nextRows {
		nextKeys[row.ConsensusKey] = true
		if !oldKeys[row.ConsensusKey] {
			added++
			if h.capability != b03AuthorityContinuityCapability && h.removed[row.ConsensusKey] {
				return errors.New("retired native key cannot return")
			}
		}
	}
	if h.capability != b03AuthorityContinuityCapability && added > 1 {
		return errors.New("only one native successor is allowed")
	}
	// Validate against a copy before updating retained history on success.
	used := make(map[string]bool)
	for key := range h.used {
		used[key] = true
	}
	for key := range nextKeys {
		used[key] = true
	}
	if len(used) > h.maxKeys() {
		return errors.New("rotation native key-history budget exceeded")
	}
	h.used = used
	for key := range oldKeys {
		if !nextKeys[key] {
			h.removed[key] = true
		}
	}
	return nil
}
func rotationHistoryFromPrefix(genesis *types.GenesisDoc, p nativePrefix, next *types.ValidatorSet) (*rotationKeyHistory, error) {
	h := newRotationKeyHistory(genesis)
	if h.capability.keyedWindow() {
		for _, rows := range [][]evidenceValidator{p.CurrentValidators, p.NextValidators, p.PreviousValidators} {
			if _, err := setForKeyedSelected(rows, h.capability); err != nil {
				return nil, err
			}
		}
		if !slices.Equal(p.RotationUsedKeys, h.prefixKeys(genesis, p)) {
			return nil, errors.New("retained rotation prefix key window mismatch")
		}
		return h, nil
	}
	if len(p.RotationUsedKeys) < 4 || len(p.RotationUsedKeys) > h.maxKeys() {
		return nil, errors.New("rotation prefix key-history count")
	}
	seen := make(map[string]bool)
	last := ""
	for _, key := range p.RotationUsedKeys {
		raw, err := hex.DecodeString(key)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != key || key <= last {
			return nil, errors.New("rotation prefix key-history encoding")
		}
		seen[key] = true
		last = key
	}
	for key := range h.used {
		if !seen[key] {
			return nil, errors.New("rotation prefix lost original key history")
		}
	}
	h.used = seen
	for _, rows := range [][]evidenceValidator{p.CurrentValidators, p.NextValidators, p.PreviousValidators} {
		if _, err := setForKeyedSelected(rows, h.capability); err != nil {
			return nil, err
		}
		for _, row := range rows {
			if !seen[row.ConsensusKey] {
				return nil, errors.New("rotation prefix lost used key")
			}
		}
	}
	activeNext := make(map[string]bool)
	for _, row := range evidenceSetWire(next) {
		activeNext[row.ConsensusKey] = true
	}
	for key := range seen {
		if !activeNext[key] {
			h.removed[key] = true
		}
	}
	return h, nil
}
func rotationPrefixState(p nativePrefix, genesis *types.GenesisDoc, initial *types.ValidatorSet, sha string, keyed knownSubsetCapability) (types.BlockID, time.Time, []byte, error) {
	fail := func() (types.BlockID, time.Time, []byte, error) {
		return types.BlockID{}, time.Time{}, nil, errors.New("rotation prefix authority/context mismatch")
	}
	if _, err := selectNativeCapability(genesis, keyed); err != nil || p.Schema != "cec-native-rotation-prefix-v1" || len(p.CurrentPowers) != 0 || len(p.NextPowers) != 0 {
		return fail()
	}
	current, err := setForKeyedSelected(p.CurrentValidators, keyed)
	if err != nil || p.ValidatorsHash != hex.EncodeToString(current.Hash()) {
		return fail()
	}
	next, err := setForKeyedSelected(p.NextValidators, keyed)
	if err != nil || p.NextValidatorsHash != hex.EncodeToString(next.Hash()) {
		return fail()
	}
	h, err := rotationHistoryFromPrefix(genesis, p, next)
	if err != nil {
		return fail()
	}
	if err := h.transition(current, next); err != nil {
		return fail()
	}
	if p.Height == 1 && !bytes.Equal(current.Hash(), initial.Hash()) {
		return fail()
	}
	// Reuse the existing exact static context/hash/time decoder with genesis
	// authority only; the actual changing keyed sets were validated above.
	p.Schema = "cec-native-prefix-v2"
	p.CurrentValidators = nil
	p.NextValidators = nil
	p.PreviousValidators = nil
	p.RotationUsedKeys = nil
	p.CurrentPowers, p.NextPowers = powersFor(genesis, initial), powersFor(genesis, initial)
	p.ValidatorsHash, p.NextValidatorsHash = hex.EncodeToString(initial.Hash()), hex.EncodeToString(initial.Hash())
	return prefixStateMode(p, genesis, initial, sha, false)
}
func loadRotationValidators(directory string, height int64, expected []byte, record func([]byte) error) (*types.ValidatorSet, uint64, error) {
	return loadRotationValidatorsSelected(directory, height, expected, record, s08RotationCapability)
}
func loadRotationValidatorsSelected(directory string, height int64, expected []byte, record func([]byte) error, keyed knownSubsetCapability) (*types.ValidatorSet, uint64, error) {
	raw, err := readBounded(filepath.Join(directory, fmt.Sprintf("validators-%d.json", height)))
	if err != nil {
		return nil, 0, err
	}
	var result rpctypes.ResultValidators
	if decodeResult(raw, &result) != nil || result.BlockHeight != height || result.Count != len(result.Validators) || result.Total != result.Count || result.Count < 1 || result.Count > keyed.keyedValidatorMax() {
		return nil, 0, errors.New("incomplete exact-height rotation validator export")
	}
	rows := make([]evidenceValidator, 0, result.Count)
	for _, v := range result.Validators {
		if v == nil || v.PubKey == nil || v.PubKey.Type() != "ed25519" || len(v.PubKey.Bytes()) != 32 || !bytes.Equal(v.Address, v.PubKey.Address()) {
			return nil, 0, errors.New("invalid rotation validator export")
		}
		rows = append(rows, evidenceValidator{hex.EncodeToString(v.PubKey.Bytes()), v.VotingPower})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ConsensusKey < rows[j].ConsensusKey })
	set, err := setForKeyedSelected(rows, keyed)
	if err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(set.Hash(), expected) {
		return nil, 0, errors.New("rotation validator export does not match signed header")
	}
	if record != nil {
		if err := record(raw); err != nil {
			return nil, 0, err
		}
	}
	return set, uint64(len(raw)), nil
}
func inspectRotationPrefix(file, sha string, out io.Writer, keyed knownSubsetCapability) error {
	raw, err := readBounded(file)
	if err != nil || digest(raw) != sha {
		return errors.New("rotation genesis digest mismatch")
	}
	genesis, initial, err := loadGenesis(raw)
	if err != nil {
		return err
	}
	if _, err := selectNativeCapability(genesis, keyed); err != nil {
		return err
	}
	p := prefixFor(genesis, initial, sha, 0, types.BlockID{}, genesis.GenesisTime, types.NewResults(nil).Hash())
	p.Schema = "cec-native-rotation-prefix-v1"
	p.CurrentPowers = nil
	p.NextPowers = nil
	p.CurrentValidators = evidenceSetWire(initial)
	p.NextValidators = evidenceSetWire(initial)
	p.PreviousValidators = evidenceSetWire(initial)
	p.RotationUsedKeys = newRotationKeyHistory(genesis).prefixKeys(genesis, p)
	return json.NewEncoder(out).Encode(struct {
		Schema       string       `json:"schema"`
		Prefix       nativePrefix `json:"prefix"`
		GenesisBytes uint64       `json:"genesis_bytes"`
	}{"cec-native-prefix-inspection-v1", p, uint64(len(raw))})
}
