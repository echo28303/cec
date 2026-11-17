package main

// Genuine fresh-key, native-format COMPONENT DATA. This is not live consensus.
import (
	"bufio"
	"bytes"
	stded "crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/crypto/ed25519"
	engineevidence "github.com/cometbft/cometbft/evidence"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

// Power vectors use lexicographic genesis public-key order, as powersFor does.
// All four original identity slots stay present. These are scripted COMPONENT inputs,
// not a live validator-set transition or a new evidence verification boundary.
type s07BlockRequest struct {
	Op                 string              `json:"op"`
	Height             int64               `json:"height"`
	Header             string              `json:"header_app_hash_hex"`
	Entries            []string            `json:"entries_hex"`
	Evidence           string              `json:"evidence_case"`
	CurrentKeyed       []evidenceValidator `json:"current_validators,omitempty"`
	NextKeyed          []evidenceValidator `json:"next_validators,omitempty"`
	PreviousKeyed      []evidenceValidator `json:"previous_validators,omitempty"`
	Current            []uint64            `json:"current_powers,omitempty"`
	Next               []uint64            `json:"next_powers,omitempty"`
	Seconds            *int64              `json:"time_seconds,omitempty"`
	Nanos              int                 `json:"time_nanos,omitempty"`
	Reference          int64               `json:"reference_height,omitempty"`
	Conflicting        int64               `json:"conflicting_height,omitempty"`
	DuplicateConsensus string              `json:"duplicate_consensus_hex,omitempty"`
	RetainedEvidence   string              `json:"retained_evidence_hash_hex,omitempty"`
}

// Test-only generation selects the exact live descriptor/capability used by
// the production observer. Historical rotation keeps its independent selector.
func s07FixtureKeyedCapability(genesis *types.GenesisDoc) knownSubsetCapability {
	if _, err := selectNativeCapability(genesis, b03AuthorityContinuityCapability); err == nil {
		return b03AuthorityContinuityCapability
	}
	if _, err := selectNativeCapability(genesis, b01NativeLifecycleCapability); err == nil {
		return b01NativeLifecycleCapability
	}
	if checkRotationGenesis(genesis) == nil {
		return s08RotationCapability
	}
	return 0
}

func s07RosterAt(f *s03Fixture, height int64) (*types.ValidatorSet, error) {
	at := height
	if height == f.height+1 {
		at = f.height // The signed tip already promises its successor authority.
	}
	block, _, err := s07ReadBlock(f, at)
	if err != nil || block.Block == nil {
		return nil, errors.New("S07_HISTORICAL_ROSTER")
	}
	hash := block.Block.ValidatorsHash
	if at != height {
		hash = block.Block.NextValidatorsHash
	}
	if keyed := s07FixtureKeyedCapability(f.genesis); keyed != 0 {
		set, _, err := loadRotationValidatorsSelected(filepath.Join(f.root, "blocks"), height, hash, nil, keyed)
		return set, err
	}
	set, _, err := loadNextValidatorsMode(filepath.Join(f.root, "blocks"), height, f.genesis, hash, checkKnownSubsetGenesis(f.genesis) == nil)
	return set, err
}

func s07ReadBlock(f *s03Fixture, height int64) (*rpctypes.ResultBlock, *types.SignedHeader, error) {
	raw, err := os.ReadFile(filepath.Join(f.root, "blocks", fmt.Sprintf("block-%d.json", height)))
	if err != nil {
		return nil, nil, err
	}
	var block rpctypes.ResultBlock
	if cmtjson.Unmarshal(raw, &block) != nil {
		return nil, nil, errors.New("S07_REFERENCE_BLOCK")
	}
	raw, err = os.ReadFile(filepath.Join(f.root, "blocks", fmt.Sprintf("commit-%d.json", height)))
	if err != nil {
		return nil, nil, err
	}
	var signed rpctypes.ResultCommit
	if cmtjson.Unmarshal(raw, &signed) != nil {
		return nil, nil, errors.New("S07_REFERENCE_COMMIT")
	}
	return &block, &signed.SignedHeader, nil
}

func s07Evidence(f *s03Fixture, kind string) ([]types.Evidence, error) {
	return s07EvidenceAt(f, s07BlockRequest{Evidence: kind, Reference: 1, Conflicting: 1})
}

func s07EvidenceAt(f *s03Fixture, request s07BlockRequest) ([]types.Evidence, error) {
	kind := request.Evidence
	if kind == "" || kind == "none" {
		return nil, nil
	}
	refHeight, conflictHeight := request.Reference, request.Conflicting
	if refHeight == 0 {
		refHeight = 1
	}
	if conflictHeight == 0 {
		conflictHeight = refHeight
	}
	if refHeight < 1 || conflictHeight < refHeight || conflictHeight >= request.Height && request.Height != 0 {
		return nil, errors.New("S07_EVIDENCE_HEIGHTS")
	}
	original, _, err := s07ReadBlock(f, refHeight)
	if err != nil {
		return nil, err
	}
	comparison, trusted, err := s07ReadBlock(f, conflictHeight)
	if err != nil {
		return nil, err
	}
	commonVals, err := s07RosterAt(f, refHeight)
	if err != nil {
		return nil, err
	}
	conflictVals, err := s07RosterAt(f, conflictHeight)
	if err != nil {
		return nil, err
	}
	// Equivocation changes nondeterministic data only. The invalid-header
	// variant changes AppHash and therefore attributes common-height signers.
	header := comparison.Block.Header
	header.DataHash = bytes.Repeat([]byte{73}, 32)
	if kind == "light_client_invalid_header" {
		if conflictHeight == refHeight {
			return nil, errors.New("S07_INVALID_HEADER_NEEDS_DISTINCT_COMMON")
		}
		header.AppHash = bytes.Repeat([]byte{75}, 32)
	}
	id := types.BlockID{Hash: header.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{74}, 32)}}
	if kind == "duplicate_vote" {
		dv, err := s07DuplicateVote(f, request, original, commonVals, id)
		if err != nil {
			return nil, err
		}
		return []types.Evidence{dv}, nil
	}
	commit, err := llwrCommit(f.genesis.ChainID, conflictHeight, id, conflictVals, f.keys, comparison.Block.Time.Add(time.Second))
	if err != nil {
		return nil, err
	}
	if kind == "amnesia" {
		commit.Round = 1
		for i, v := range conflictVals.Validators {
			vote := &types.Vote{Type: cmtproto.PrecommitType, Height: conflictHeight, Round: 1, BlockID: id, Timestamp: comparison.Block.Time.Add(time.Second), ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
			vote.Signature, err = f.keys[string(v.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, vote.ToProto()))
			if err != nil {
				return nil, err
			}
			commit.Signatures[i] = vote.CommitSig()
		}
	}
	attack := &types.LightClientAttackEvidence{ConflictingBlock: &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &header, Commit: commit}, ValidatorSet: conflictVals}, CommonHeight: refHeight, TotalVotingPower: commonVals.TotalVotingPower(), Timestamp: original.Block.Time}
	attack.ByzantineValidators = attack.GetByzantineValidators(commonVals, trusted)
	switch kind {
	case "light_client_attack", "light_client_invalid_header", "amnesia":
		return []types.Evidence{attack}, nil
	case "both":
		dv, err := s07DuplicateVote(f, request, original, commonVals, id)
		if err != nil {
			return nil, err
		}
		return []types.Evidence{dv, attack}, nil
	default:
		return nil, errors.New("S07_EVIDENCE_CASE")
	}
}

func s07DuplicateVote(f *s03Fixture, request s07BlockRequest, original *rpctypes.ResultBlock, commonVals *types.ValidatorSet, id types.BlockID) (*types.DuplicateVoteEvidence, error) {
	var err error
	val := commonVals.Validators[0]
	if request.DuplicateConsensus != "" {
		key, err := llwrHash(request.DuplicateConsensus)
		if err != nil {
			return nil, errors.New("S07_DUPLICATE_KEY")
		}
		val = nil
		for _, v := range commonVals.Validators {
			if bytes.Equal(v.PubKey.Bytes(), key) {
				val = v
				break
			}
		}
		if val == nil {
			return nil, errors.New("S07_DUPLICATE_KEY")
		}
	}
	validatorIndex, _ := commonVals.GetByAddress(val.Address)
	a := &types.Vote{Type: cmtproto.PrecommitType, Height: original.Block.Height, Round: 0, BlockID: original.BlockID, Timestamp: original.Block.Time.Add(time.Second), ValidatorAddress: val.Address, ValidatorIndex: validatorIndex}
	b := *a
	b.BlockID = id
	// Even when a separate conflicting height was selected for an LCA, the
	// duplicate vote signs the reference height and two different BlockIDs.
	a.Signature, err = f.keys[string(val.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, a.ToProto()))
	if err != nil {
		return nil, err
	}
	b.Signature, err = f.keys[string(val.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, b.ToProto()))
	if err != nil {
		return nil, err
	}
	dv, err := types.NewDuplicateVoteEvidence(a, &b, original.Block.Time, commonVals)
	if err != nil {
		return nil, err
	}
	return dv, nil
}

// These are the actual generated genesis bounds, not CEC's retained-block limit.
type s07EvidenceParams struct {
	MaxAgeNumBlocks int64 `json:"max_age_num_blocks"`
	MaxAgeDuration  int64 `json:"max_age_duration_nanos"`
	MaxBytes        int64 `json:"max_bytes"`
}

func s07NativeEvidenceParams(f *s03Fixture) s07EvidenceParams {
	p := f.genesis.ConsensusParams.Evidence
	return s07EvidenceParams{p.MaxAgeNumBlocks, int64(p.MaxAgeDuration), p.MaxBytes}
}

type s07RetainedEvidence struct {
	Op                 string            `json:"op"`
	Raw                string            `json:"raw_evidence_hex"`
	Identity           string            `json:"identity_hex"`
	NativeHash         string            `json:"native_evidence_hash_hex"`
	MaterializedHeight int64             `json:"materialized_height"`
	MaterializedHash   string            `json:"materialized_block_hash_hex"`
	Seconds            int64             `json:"materialized_seconds"`
	Nanos              int               `json:"materialized_nanos"`
	ReferenceHeight    int64             `json:"reference_height"`
	ReferenceSeconds   int64             `json:"reference_seconds"`
	ReferenceNanos     int               `json:"reference_nanos"`
	SignatureCount     int               `json:"proof_signature_count"`
	Params             s07EvidenceParams `json:"native_evidence_params"`
}

// Materialization authenticates existing signed history and the genuine proof,
// without constructing an inclusion block or calling the finalized verdict path
// for this proof. The retained record is fixture availability DATA, not a receipt
// of gossip, submission, timely finalization or a new economic hold.
func s07MaterializeEvidence(f *s03Fixture, raw []byte) (interface{}, error) {
	var request struct {
		Op                 string `json:"op"`
		Evidence           string `json:"evidence_case"`
		Reference          int64  `json:"reference_height"`
		DuplicateConsensus string `json:"duplicate_consensus_hex"`
	}
	if f.genesis == nil || f.height < 1 || llwrDecode(raw, &request) != nil || request.Op != "materialize_evidence" || request.Evidence != "duplicate_vote" || request.Reference < 1 || request.Reference > f.height {
		return nil, errors.New("S07_MATERIALIZE_SHAPE")
	}
	history := newEvidenceHistory(true)
	subset := checkKnownSubsetGenesis(f.genesis) == nil
	if err := runFromSelectedHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), f.height, nil, io.Discard, subset, s07FixtureKeyedCapability(f.genesis), history); err != nil {
		return nil, err
	}
	ref, ok := history.entries[request.Reference]
	if !ok || ref.header == nil || ref.header.Header == nil || ref.validators == nil || history.lastBlock.Time.After(ref.header.Time.Add(6*24*time.Hour)) {
		return nil, errors.New("S07_MATERIALIZE_REFERENCE_OR_TIME")
	}
	// The retained tip's exported certificate was authenticated by full replay;
	// earlier dependencies use the successor's exact canonical LastCommit.
	_, signed, err := s07ReadBlock(f, request.Reference)
	if err != nil || signed == nil || !bytes.Equal(signed.Hash(), ref.header.Hash()) || signed.ValidateBasic(f.genesis.ChainID) != nil || ref.validators.VerifyCommit(f.genesis.ChainID, signed.Commit.BlockID, request.Reference, signed.Commit) != nil {
		return nil, errors.New("S07_MATERIALIZE_SIGNED_REFERENCE")
	}
	proofs, err := s07EvidenceAt(f, s07BlockRequest{Height: f.height + 1, Evidence: request.Evidence, Reference: request.Reference, DuplicateConsensus: request.DuplicateConsensus})
	if err != nil || len(proofs) != 1 {
		return nil, errors.New("S07_MATERIALIZE_PROOF")
	}
	dv, ok := proofs[0].(*types.DuplicateVoteEvidence)
	if !ok || dv.ValidateBasic() != nil || !dv.Time().Equal(ref.header.Time) || engineevidence.VerifyDuplicateVote(dv, f.genesis.ChainID, ref.validators) != nil || history.committed[string(dv.Hash())] {
		return nil, errors.New("S07_MATERIALIZE_VERIFICATION")
	}
	record := s07RetainedEvidence{
		Op: "materialize_evidence", Raw: hex.EncodeToString(dv.Bytes()), Identity: digest(dv.Bytes()), NativeHash: hex.EncodeToString(dv.Hash()),
		MaterializedHeight: f.height, MaterializedHash: hex.EncodeToString(history.lastBlock.Hash()), Seconds: history.lastBlock.Time.Unix(), Nanos: history.lastBlock.Time.Nanosecond(),
		ReferenceHeight: dv.Height(), ReferenceSeconds: ref.header.Time.Unix(), ReferenceNanos: ref.header.Time.Nanosecond(), SignatureCount: 2, Params: s07NativeEvidenceParams(f),
	}
	encoded, err := json.Marshal(record)
	if err != nil || llwrWrite(filepath.Join(f.root, "retained-evidence-"+record.NativeHash+".json"), encoded) != nil {
		return nil, errors.New("S07_MATERIALIZE_RETAIN")
	}
	parent, err := os.Open(f.root)
	if err != nil {
		return nil, err
	}
	err = parent.Sync()
	closeErr := parent.Close()
	if err != nil || closeErr != nil {
		return nil, errors.New("S07_MATERIALIZE_DURABILITY")
	}
	return record, nil
}

func s07LoadRetainedEvidence(f *s03Fixture, nativeHash string) ([]types.Evidence, error) {
	if _, err := llwrHash(nativeHash); err != nil {
		return nil, errors.New("S07_RETAINED_EVIDENCE_HASH")
	}
	raw, err := llwrRead(filepath.Join(f.root, "retained-evidence-"+nativeHash+".json"), 64*1024)
	var record s07RetainedEvidence
	if err != nil || llwrDecode(raw, &record) != nil || record.Op != "materialize_evidence" || record.NativeHash != nativeHash || record.MaterializedHeight < 1 || record.MaterializedHeight > f.height || record.SignatureCount != 2 || record.Params != s07NativeEvidenceParams(f) {
		return nil, errors.New("S07_RETAINED_EVIDENCE_RECORD")
	}
	proof, err := llwrHex(record.Raw, 16*1024)
	if err != nil || digest(proof) != record.Identity {
		return nil, errors.New("S07_RETAINED_EVIDENCE_BYTES")
	}
	var pb cmtproto.DuplicateVoteEvidence
	if pb.Unmarshal(proof) != nil {
		return nil, errors.New("S07_RETAINED_EVIDENCE_PROTO")
	}
	dv, err := types.DuplicateVoteEvidenceFromProto(&pb)
	if err != nil || !bytes.Equal(dv.Bytes(), proof) || hex.EncodeToString(dv.Hash()) != nativeHash || dv.Height() != record.ReferenceHeight || !dv.Time().Equal(time.Unix(record.ReferenceSeconds, int64(record.ReferenceNanos))) {
		return nil, errors.New("S07_RETAINED_EVIDENCE_CANONICAL")
	}
	anchor, _, err := s07ReadBlock(f, record.MaterializedHeight)
	if err != nil || anchor.Block == nil || hex.EncodeToString(anchor.Block.Hash()) != record.MaterializedHash || !anchor.Block.Time.Equal(time.Unix(record.Seconds, int64(record.Nanos))) {
		return nil, errors.New("S07_RETAINED_EVIDENCE_ANCHOR")
	}
	// No new signature is made here. Full block verification below owns the
	// cryptographic/history check and the actual later inclusion disposition.
	return []types.Evidence{dv}, nil
}

// Expose the actual predicate inputs from the same complete checked history and
// result used above. This is diagnostic context, never an alternate verdict.
func s07NativeAgeContext(f *s03Fixture, history *evidenceHistory) []map[string]interface{} {
	contexts := make([]map[string]interface{}, 0, len(history.lastRows))
	for i, row := range history.lastRows {
		e := history.lastBlock.Evidence.Evidence[i]
		prior, ref := history.entries[history.lastBlock.Height-1], history.entries[e.Height()]
		contexts = append(contexts, map[string]interface{}{
			"identity_hex": row.Identity, "native_evidence_hash_hex": hex.EncodeToString(e.Hash()),
			"predecessor_height": history.lastBlock.Height - 1, "predecessor_seconds": prior.header.Time.Unix(), "predecessor_nanos": prior.header.Time.Nanosecond(),
			"reference_height": e.Height(), "reference_seconds": ref.header.Time.Unix(), "reference_nanos": ref.header.Time.Nanosecond(),
			"age_blocks": history.lastBlock.Height - 1 - e.Height(), "age_duration_nanos": int64(prior.header.Time.Sub(ref.header.Time)),
			"native_evidence_params": s07NativeEvidenceParams(f), "engine_expired": row.Verification.EngineExpired,
		})
	}
	return contexts
}

func s07SetForPowers(genesis *types.GenesisDoc, powers []uint64) (*types.ValidatorSet, error) {
	return setForPowersMode(genesis, powers, checkKnownSubsetGenesis(genesis) == nil)
}

func s07WriteValidators(f *s03Fixture, height int64, vals *types.ValidatorSet) error {
	raw, err := cmtjson.Marshal(rpctypes.ResultValidators{BlockHeight: height, Validators: vals.Validators, Count: len(vals.Validators), Total: len(vals.Validators)})
	if err != nil {
		return err
	}
	path := filepath.Join(f.root, "blocks", fmt.Sprintf("validators-%d.json", height))
	if old, err := os.ReadFile(path); err == nil {
		if !bytes.Equal(old, raw) {
			return errors.New("S07_CHANGED_PROMISED_ROSTER")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return llwrWrite(path, raw)
}

func s07Block(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.a6EnrollmentH21Checked != nil {
		return nil, errors.New("A6_ENROLLMENT_H21_NO_NEW_NATIVE_SIGNATURES")
	}
	if err := b10A6EnrollmentCheckPendingBlock(f, raw); err != nil {
		return nil, err
	}
	var request s07BlockRequest
	if err := b10NativeCheckInvocation(f, false); err != nil {
		return nil, err
	}
	if f.a1WorkExpires != 0 && time.Now().Unix() >= f.a1WorkExpires {
		return nil, errors.New("A1_SUPPLEMENT_WORK_EXPIRED")
	}
	if f.genesis == nil || llwrDecode(raw, &request) != nil || request.Height != f.height+1 || request.Height > b10A6WideHeightBound(f) || len(request.Entries) > 16 || request.Nanos < 0 || request.Nanos >= 1000000000 || request.Seconds == nil && request.Nanos != 0 {
		return nil, errors.New("S07_BLOCK_SHAPE")
	}
	if descriptor, err := readNativeDescriptorSelection(f.genesis); err == nil && ((descriptor.Schema == b10IntegratedSchema && descriptor.Staking.Profile == b10IntegratedProfile) || (descriptor.Schema == b10SupplyVestingLocalSchema && descriptor.Staking.Profile == b10SupplyVestingLocalProfile) || (descriptor.Schema == b10SupplyVestingF1LocalSchema && descriptor.Staking.Profile == b10SupplyVestingF1LocalProfile)) && request.Height > b10P3ResumeMaximumHeight {
		return nil, errors.New("B10_P3_NATIVE_HEIGHT_BOUND")
	}
	if descriptor, err := readNativeDescriptorSelection(f.genesis); err == nil && descriptor.Schema == b10LifetimeSchema && descriptor.Staking.Profile == b10LifetimeProfile {
		if request.Height > 32 {
			return nil, errors.New("B10_P7_AGGREGATE_HEIGHT_BOUND")
		}
		if request.Height > 16 && !f.lifetimeSelected {
			if err := b10P7CheckRetainedSelection(f); err != nil {
				return nil, err
			}
		}
	}
	if descriptor, err := readNativeDescriptorSelection(f.genesis); err == nil && descriptor.retainedNative() {
		// This is the finite A1/A2 producer invocation, not a protocol horizon.
		if request.Height > b10A6WideHeightBound(f) {
			return nil, errors.New("B10_A1_EXECUTION_HEIGHT_BOUND")
		}
		boundary := ((request.Height - 1) / b10A1SegmentBlocks) * b10A1SegmentBlocks
		if boundary > 0 && f.retainedBoundary < boundary {
			if err := b10A1CheckRetainedSelection(f, boundary); err != nil {
				return nil, err
			}
		}
	}
	if f.a1WorkExpires != 0 && (request.Evidence != "" && request.Evidence != "none" || request.RetainedEvidence != "" || request.Reference != 0 || request.Conflicting != 0 || request.DuplicateConsensus != "") {
		return nil, errors.New("A1_SUPPLEMENT_UNSELECTED_EVIDENCE")
	}
	appHash, err := llwrHash(request.Header)
	if err != nil || f.height == 0 && !bytes.Equal(appHash, f.genesis.AppHash) {
		return nil, errors.New("S07_HEADER_APP_HASH")
	}
	keyed := s07FixtureKeyedCapability(f.genesis)
	rotation := keyed != 0
	current := f.roster
	if rotation {
		if request.Current != nil || request.Next != nil || request.CurrentKeyed == nil || request.NextKeyed == nil || request.PreviousKeyed == nil {
			return nil, errors.New("S08_KEYED_AUTHORITY_REQUIRED")
		}
		current, err = setForKeyedSelected(request.CurrentKeyed, keyed)
		if err != nil || !bytes.Equal(current.Hash(), f.roster.Hash()) {
			return nil, errors.New("S08_CURRENT_AUTHORITY")
		}
	} else if request.CurrentKeyed != nil || request.NextKeyed != nil || request.PreviousKeyed != nil {
		return nil, errors.New("S08_KEYED_MODE_REQUIRED")
	}
	if request.Current != nil {
		current, err = s07SetForPowers(f.genesis, request.Current)
		if err != nil || !bytes.Equal(current.Hash(), f.roster.Hash()) {
			return nil, errors.New("S07_CURRENT_POWERS")
		}
	}
	next := current
	if request.Next != nil {
		next, err = s07SetForPowers(f.genesis, request.Next)
		if err != nil {
			return nil, err
		}
	}
	if rotation {
		next, err = setForKeyedSelected(request.NextKeyed, keyed)
		if err != nil {
			return nil, err
		}
		history, err := s08FixtureKeyHistory(f)
		if err != nil {
			return nil, err
		}
		if err := history.transition(current, next); err != nil {
			return nil, err
		}
		for _, set := range []*types.ValidatorSet{current, next} {
			for _, v := range set.Validators {
				if f.keys[string(v.Address)] == nil {
					return nil, errors.New("S08_SIGNER_MISSING")
				}
			}
		}
	}
	if checkKnownSubsetGenesis(f.genesis) == nil {
		if err := knownSubsetTransition(f.genesis, current, next); err != nil {
			return nil, err
		}
	}
	txs := make([]types.Tx, len(request.Entries))
	results := make([]*abci.ExecTxResult, len(txs))
	for i, encoded := range request.Entries {
		txs[i], err = llwrHex(encoded, 512*1024)
		if err != nil || len(txs[i]) == 0 {
			return nil, errors.New("S07_ENTRY_SHAPE")
		}
		results[i] = &abci.ExecTxResult{}
	}
	if rotation && request.Height == 1 {
		previous, err := setForKeyedSelected(request.PreviousKeyed, keyed)
		if err != nil || !bytes.Equal(previous.Hash(), current.Hash()) {
			return nil, errors.New("S08_INITIAL_PREVIOUS_AUTHORITY")
		}
	}
	last := f.previousCommit
	timestamp := f.genesis.GenesisTime
	if request.Height > 1 {
		previous, _, err := s07ReadBlock(f, request.Height-1)
		if err != nil {
			return nil, err
		}
		previousVals, err := s07RosterAt(f, request.Height-1)
		if err != nil {
			return nil, err
		}
		if rotation {
			expected, err := setForKeyedSelected(request.PreviousKeyed, keyed)
			if err != nil || !bytes.Equal(expected.Hash(), previousVals.Hash()) {
				return nil, errors.New("S08_PREVIOUS_AUTHORITY")
			}
		}
		if request.Seconds != nil {
			timestamp = time.Unix(*request.Seconds, int64(request.Nanos)).UTC()
			if !timestamp.After(previous.Block.Time) {
				return nil, errors.New("S07_NONMONOTONIC_TIME")
			}
			// Scripted signatures bind the selected semantic timestamp in the
			// canonical successor LastCommit. No engine signer state is used.
			if f.a1WorkExpires != 0 && time.Now().Unix() >= f.a1WorkExpires {
				return nil, errors.New("A1_SUPPLEMENT_WORK_EXPIRED")
			}
			last, err = b10NativeGuardedCommit(f, request.Height-1, f.previousID, previousVals, timestamp)
			if err != nil {
				return nil, err
			}
		} else {
			timestamp, err = state.MedianTime(last, previousVals)
			if err != nil {
				return nil, err
			}
		}
	} else if request.Seconds != nil && !timestamp.Equal(time.Unix(*request.Seconds, int64(request.Nanos))) {
		return nil, errors.New("S07_INITIAL_TIME")
	}
	var evidence []types.Evidence
	if request.RetainedEvidence != "" {
		if request.Evidence != "" && request.Evidence != "none" || request.Reference != 0 || request.Conflicting != 0 || request.DuplicateConsensus != "" {
			return nil, errors.New("S07_RETAINED_EVIDENCE_EXCLUSIVE")
		}
		evidence, err = s07LoadRetainedEvidence(f, request.RetainedEvidence)
	} else {
		evidence, err = s07EvidenceAt(f, request)
	}
	if err != nil {
		return nil, err
	}
	block := types.MakeBlock(request.Height, txs, last, evidence)
	block.ChainID, block.Version.App = f.genesis.ChainID, f.genesis.ConsensusParams.Version.App
	block.Time, block.LastBlockID, block.AppHash = timestamp, f.previousID, appHash
	block.ValidatorsHash, block.NextValidatorsHash = current.Hash(), next.Hash()
	block.ConsensusHash, block.LastResultsHash = f.genesis.ConsensusParams.Hash(), f.previousResults
	block.ProposerAddress = current.Validators[0].Address
	if block.ValidateBasic() != nil || int64(block.Size()) > f.genesis.ConsensusParams.Block.MaxBytes || block.Evidence.ByteSize() > f.genesis.ConsensusParams.Evidence.MaxBytes {
		return nil, errors.New("S07_BLOCK_BASIC")
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		return nil, err
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	if f.a1WorkExpires != 0 && time.Now().Unix() >= f.a1WorkExpires {
		return nil, errors.New("A1_SUPPLEMENT_WORK_EXPIRED")
	}
	commit, err := b10NativeGuardedCommit(f, request.Height, id, current, timestamp.Add(time.Second))
	if err != nil {
		return nil, err
	}
	if err := s07WriteValidators(f, request.Height, current); err != nil {
		return nil, err
	}
	if err := s07WriteValidators(f, request.Height+1, next); err != nil {
		return nil, err
	}
	for _, object := range []struct {
		name  string
		value interface{}
	}{
		{fmt.Sprintf("block-%d.json", request.Height), rpctypes.ResultBlock{BlockID: id, Block: block}},
		{fmt.Sprintf("commit-%d.json", request.Height), rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: true}},
	} {
		encoded, err := cmtjson.Marshal(object.value)
		if err != nil || llwrWrite(filepath.Join(f.root, "blocks", object.name), encoded) != nil {
			return nil, errors.New("S07_BLOCK_WRITE")
		}
	}
	f.height, f.previousID, f.previousCommit, f.previousResults, f.roster = request.Height, id, commit, types.NewResults(results).Hash(), next
	history := newEvidenceHistory(true)
	if err := runFromSelectedHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), f.height, nil, io.Discard, checkKnownSubsetGenesis(f.genesis) == nil, keyed, history); err != nil {
		return nil, err
	}
	return map[string]interface{}{"op": "block", "height": f.height, "block_hash_hex": hex.EncodeToString(id.Hash), "time_seconds": block.Time.Unix(), "time_nanos": block.Time.Nanosecond(), "evidence_hash_hex": digest(block.EvidenceHash), "native_evidence": history.lastRows, "native_age_context": s07NativeAgeContext(f, history)}, nil
}

// Finish uses the same selected original-key subset contract as S07 block
// generation. The swaps fixture remains fixed-four and is not this replay lane.
func s07Finish(t *testing.T, f *s03Fixture, raw []byte) (interface{}, error) {
	if err := b10NativeCheckInvocation(f, true); err != nil {
		return nil, err
	}
	if f.a1Expires != 0 && time.Now().Unix() >= f.a1Expires {
		return nil, errors.New("A1_SUPPLEMENT_CLEANUP_EXPIRED")
	}
	var request struct {
		Op string `json:"op"`
	}
	if llwrDecode(raw, &request) != nil || request.Op != "finish" || f.genesis == nil || f.height < 2 {
		return nil, errors.New("S07_FINISH_SHAPE")
	}
	subset := checkKnownSubsetGenesis(f.genesis) == nil
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	var full, suffix bytes.Buffer
	replay := func(prefix *nativePrefix, out io.Writer) error {
		return runFromSelectedHistory(genesis, f.genesisSHA, blocks, f.height, prefix, out, subset, s07FixtureKeyedCapability(f.genesis), newEvidenceHistory(prefix == nil))
	}
	if err := replay(nil, &full); err != nil {
		return nil, fmt.Errorf("S07_NATIVE_FULL_VERIFICATION height=%d subset=%t: %w", f.height, subset, err)
	}
	prefix := llwrSuffixPrefix(t, full.Bytes(), f.height-1)
	if err := replay(&prefix, &suffix); err != nil {
		return nil, fmt.Errorf("S07_NATIVE_SUFFIX_VERIFICATION prefix_height=%d height=%d subset=%t: %w", prefix.Height, f.height, subset, err)
	}
	last := llwrSuffixPrefix(t, full.Bytes(), f.height)
	if !reflect.DeepEqual(last, llwrSuffixPrefix(t, suffix.Bytes(), f.height)) {
		return nil, fmt.Errorf("S07_NATIVE_SUFFIX_MISMATCH prefix_height=%d height=%d subset=%t", prefix.Height, f.height, subset)
	}
	return map[string]interface{}{"op": "finish", "prefix": last}, nil
}

func s07RunFixture(t *testing.T, root string, input io.Reader, output io.Writer) error {
	if llwrCanonical(root, false) != nil {
		return errors.New("S07_ROOT")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("S07_ROOT_MODE")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return errors.New("S07_ROOT_READ")
	}
	f := s03Fixture{root: root}
	defer f.clearKeys()
	scanner := bufio.NewScanner(io.LimitReader(input, s03InputLimit+1))
	scanner.Buffer(make([]byte, 4096), s03InputLimit+1)
	total := 0
	for scanner.Scan() {
		raw := scanner.Bytes()
		total += len(raw) + 1
		if total > s03InputLimit {
			clear(raw)
			return errors.New("S07_INPUT_BOUND")
		}
		var op struct {
			Op string `json:"op"`
		}
		if json.Unmarshal(raw, &op) != nil {
			clear(raw)
			return errors.New("S07_REQUEST")
		}
		var response interface{}
		if f.a1Expires != 0 && op.Op != "block" && op.Op != "finish" {
			clear(raw)
			return errors.New("A1_SUPPLEMENT_OPERATION")
		}
		switch op.Op {
		case "init":
			if err := b10A6V6CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6V5CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6V4CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6V3CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6EnrollmentCheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6WideCheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6V2CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A6CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A5CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A4CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := w16w20s03CheckFreshInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10A2CheckInvocation(&f, false); err != nil {
				clear(raw)
				return err
			}
			if len(entries) != 0 {
				clear(raw)
				return errors.New("S07_ROOT_NOT_FRESH")
			}
			if err := b10A3CheckInit(&f, raw); err != nil {
				clear(raw)
				return err
			}
			if err := b10P6FixtureInitRoot(root, raw); err != nil {
				clear(raw)
				return err
			}
			response, err = s08FixtureInit(&f, raw)
			if err == nil {
				response.(map[string]interface{})["native_evidence_params"] = s07NativeEvidenceParams(&f)
			}
		case "resume_b05_f1_h2", "resume_b05_f1_timing_h6", "resume_b06_f1_h2", "resume_b06_f1_pre_enrollment_h2", "resume_b06_f1_pre_protection_h2", "resume_b06_f1_first_protection_h2", "resume_b06_f1_guarded_bootstrap_h2", "resume_b06_f1_before_prepare_h3", "resume_b06_f1_before_worker_completion_h5", "resume_b06_f1_after_history_collector_h6", "resume_b06_f1_before_submit_continuation_h8", "resume_b06_f1_before_submit_continuation_h9", "resume_b06_f1_effectful_tail_h11", "resume_b06_f1_completed_restore_h13":
			response, err = b05F1ResumeH2(&f, raw)
		case "resume_b08_original_first_block":
			response, err = b08ResumeOriginalFirstBlock(&f, raw)
		case "resume_b10_a6_enrollment_h21_signed22":
			response, err = b10A6ResumeEnrollmentH21(&f, raw)
		case "resume_b10_a6_enrollment_h20_pending21":
			response, err = b10A6ResumeEnrollmentH20(&f, raw)
		case "resume_b10_a6_wide_h72_signed73":
			response, err = b10A6ResumeWideH72(&f, raw)
		case "resume_b10_a6_wide_h65_published_adopt":
			response, err = b10A6ResumeWidePublishedH65(&f, raw)
		case "resume_b10_a6_wide_h65_signed66":
			response, err = b10A6ResumeWideH65(&f, raw)
		case "resume_b10_a6_wide_h20":
			response, err = b10A6ResumeWideH20(&f, raw)
		case "resume_b10_a6_v6_h19_signed20":
			response, err = b10A6ResumeH19(&f, raw)
		case "resume_b10_a6_v6_h18_signed19":
			response, err = b10A6ResumeH18(&f, raw)
		case "resume_b10_a6_v6_h17":
			response, err = b10A6ResumeH17(&f, raw)
		case "resume_w16_w20_s03_h3":
			response, err = w16w20s03ResumeH3(&f, raw)
		case "resume_b10_a1_exact_prefix":
			response, err = b10A1ResumeExactPrefix(&f, raw)
		case "resume_b10_a3_h18":
			response, err = b10A3ResumeH18(&f, raw)
		case "resume_b10_a3_h10_reconcile":
			response, err = b10A3ResumeH10Reconcile(&f, raw)
		case "resume_b10_a3_h10":
			response, err = b10A3ResumeH10(&f, raw)
		case "resume_b10_a2_h0":
			response, err = b10A2ResumeH0(&f, raw)
		case "resume_b10_a2_h22":
			response, err = b10A2ResumeH22(&f, raw)
		case "resume_b10_a2_h26":
			response, err = b10A2ResumeH26(&f, raw)
		case "resume_b10_a1_h22_tail":
			response, err = b10A1ResumeH22(&f, raw)
		case "resume_b10_a1_h10_pre_financial":
			response, err = b10A1ResumeH10(&f, raw)
		case "resume_b10_p7_exact_prefix":
			response, err = b10P7ResumeExactPrefix(&f, raw)
		case "resume_b10_p6_exact_prefix":
			response, err = b10P6ResumeExactPrefix(&f, raw)
		case "resume_b10_p5_exact_prefix":
			response, err = b10P5ResumeExactPrefix(&f, raw)
		case "resume_b10_p4_exact_prefix":
			response, err = b10P4ResumeExactPrefix(&f, raw)
		case "resume_b10_p3_f1_exact_prefix":
			response, err = b10P3F1ResumeExactPrefix(&f, raw)
		case "resume_b10_p3_exact_prefix":
			response, err = b10P3ResumeExactPrefix(&f, raw)
		case "resume_b04_exact_prefix":
			response, err = b04ResumeExactPrefix(&f, raw)
		case "resume_b04_surviving_prefix":
			response, err = b04ResumeSurvivingPrefix(&f, raw)
		case "resume_emergency_removal":
			response, err = s08ResumeEmergencyRemoval(&f, raw)
		case "materialize_evidence":
			response, err = s07MaterializeEvidence(&f, raw)
		case "block":
			if f.root == filepath.Join(w16w20s03Root, "native") {
				response, err = w16w20s03ContinueBlock(&f, raw)
			} else if err = w16w20s03CheckNext(&f, raw, false); err == nil {
				response, err = s07Block(&f, raw)
			}
		case "finish":
			if err = w16w20s03CheckNext(&f, raw, true); err == nil {
				response, err = s07Finish(t, &f, raw)
			}
		default:
			err = errors.New("S07_OPERATION")
		}
		clear(raw)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(response)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintf(output, "S07:%s\n", encoded); err != nil {
			return err
		}
		if op.Op == "finish" {
			return nil
		}
	}
	return errors.New("S07_INPUT_CLOSED")
}

// Sole diagnosed B08 first-block boundary. The retained incomplete request
// lacks PreviousKeyed, so s07Block returns before any llwrCommit. This restores
// height zero from the same original initialization without writing or signing.
func b08ResumeOriginalFirstBlock(f *s03Fixture, raw []byte) (interface{}, error) {
	const component = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b08/component-upgrade-01"
	if f.root != filepath.Join(component, "public") {
		return nil, errors.New("B08_FIRST_EXACT_ROOT")
	}
	return b08ReconcileOriginalFirstBlock(f, raw, component)
}

// The production-dispatched wrapper above owns the one original component.
// This helper permits a fresh isolated unit control without touching that root.
func b08ReconcileOriginalFirstBlock(f *s03Fixture, raw []byte, component string) (interface{}, error) {
	var request struct {
		Op      string `json:"op"`
		Purpose string `json:"purpose"`
		Genesis string `json:"genesis_sha256"`
		Refused string `json:"refused_request_sha256"`
	}
	if f.root != filepath.Join(component, "public") || f.genesis != nil || f.keys != nil || f.height != 0 || llwrDecode(raw, &request) != nil || request.Op != "resume_b08_original_first_block" || request.Purpose != "same-original-b08-first-block-before-signature" {
		return nil, errors.New("B08_FIRST_RESUME_SHAPE")
	}
	decisions := filepath.Join(component, "driver-decisions")
	for _, directory := range []string{component, f.root, decisions, filepath.Join(f.root, "blocks")} {
		if b05F1Private(directory, true) != nil {
			return nil, errors.New("B08_FIRST_PRIVATE_DIRECTORY")
		}
	}
	names, err := os.ReadDir(decisions)
	if err != nil || len(names) != 4 {
		return nil, errors.New("B08_FIRST_DECISIONS")
	}
	expected := map[string]bool{"0000-request.json": true, "0000-response.json": true, "0001-request.json": true, "0002-request.json": true}
	for _, name := range names {
		if !expected[name.Name()] || b05F1Private(filepath.Join(decisions, name.Name()), false) != nil {
			return nil, errors.New("B08_FIRST_DECISION_FILE")
		}
	}
	originalResume, err := b05F1Read(filepath.Join(decisions, "0002-request.json"))
	if err != nil || !bytes.Equal(bytes.TrimSpace(originalResume), bytes.TrimSpace(raw)) {
		return nil, errors.New("B08_FIRST_RESUME_INTENT")
	}
	publicNames, err := os.ReadDir(f.root)
	if err != nil || len(publicNames) != 3 {
		return nil, errors.New("B08_FIRST_PUBLIC_INVENTORY")
	}
	publicExpected := map[string]bool{"engine-genesis.json": true, "native-roster.json": true, "blocks": true}
	for _, name := range publicNames {
		if !publicExpected[name.Name()] {
			return nil, errors.New("B08_FIRST_PUBLIC_EXTRA")
		}
	}
	blockNames, err := os.ReadDir(filepath.Join(f.root, "blocks"))
	if err != nil || len(blockNames) != 0 {
		return nil, errors.New("B08_FIRST_SIGNED_OUTPUT")
	}
	genesisRaw, err := b04ReadPublic(filepath.Join(f.root, "engine-genesis.json"))
	if err != nil || digest(genesisRaw) != request.Genesis {
		return nil, errors.New("B08_FIRST_GENESIS_PIN")
	}
	genesis, roster, err := loadGenesis(genesisRaw)
	if err != nil {
		return nil, err
	}
	descriptor, err := readNativeDescriptorSelection(genesis)
	if err != nil || descriptor.Schema != b08LocalSchema || descriptor.Staking.Profile != b08LocalProfile || s07FixtureKeyedCapability(genesis) != b03AuthorityContinuityCapability {
		return nil, errors.New("B08_FIRST_PROFILE")
	}
	initRaw, err := b05F1Read(filepath.Join(decisions, "0000-request.json"))
	if err != nil {
		return nil, err
	}
	defer clear(initRaw)
	var init s03InitRequest
	if llwrDecode(initRaw, &init) != nil || init.Op != "init" || len(init.Validators) != 4 || init.InitialSeconds != nil || init.InitialNanos != 0 {
		return nil, errors.New("B08_FIRST_ORIGINAL_INIT")
	}
	app, err := llwrHex(init.AppStateHex, s03InputLimit/2)
	initial, hashErr := llwrHash(init.AppHashHex)
	params := types.DefaultConsensusParams()
	params.Block.MaxBytes = 32 * 1024 * 1024
	params.ABCI.VoteExtensionsEnableHeight = 0
	if err != nil || hashErr != nil || init.ChainID != genesis.ChainID || !bytes.Equal(app, genesis.AppState) || !bytes.Equal(initial, genesis.AppHash) || !genesis.GenesisTime.Equal(time.Unix(100, 123).UTC()) || genesis.InitialHeight != 1 || !reflect.DeepEqual(params, genesis.ConsensusParams) {
		return nil, errors.New("B08_FIRST_ORIGINAL_GENESIS")
	}
	resumed := s03Fixture{root: f.root, genesis: genesis, genesisSHA: request.Genesis, roster: roster, keys: make(map[string]ed25519.PrivKey, 4), previousRoster: roster, previousCommit: &types.Commit{}, previousResults: types.NewResults(nil).Hash()}
	accepted := false
	defer func() {
		if !accepted {
			resumed.clearKeys()
		}
	}()
	public := make([]string, 4)
	powers := make([]int64, 4)
	for i, v := range init.Validators {
		seed, e := llwrHex(v.SeedHex, 32)
		saved, readErr := b05F1Read(filepath.Join(component, fmt.Sprintf("native-%d.seed", i)))
		same := e == nil && readErr == nil && len(seed) == 32 && bytes.Equal(seed, saved)
		clear(saved)
		if !same {
			clear(seed)
			return nil, errors.New("B08_FIRST_ORIGINAL_KEY")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		init.Validators[i].SeedHex = ""
		address := string(key.PubKey().Address())
		bound := false
		for _, member := range genesis.Validators {
			if bytes.Equal(member.PubKey.Bytes(), key.PubKey().Bytes()) && member.Power == v.Power {
				bound = true
			}
		}
		if !bound || resumed.keys[address] != nil {
			clear(key)
			return nil, errors.New("B08_FIRST_KEY_BINDING")
		}
		resumed.keys[address] = key
		public[i], powers[i] = hex.EncodeToString(key.PubKey().Bytes()), v.Power
	}
	rosterRaw, err := json.Marshal(map[string]interface{}{"schema": "cec-swaps-s03-native-roster-v1", "public_keys_hex": public, "powers": powers, "fixture_only": true})
	savedRoster, readErr := b04ReadPublic(filepath.Join(f.root, "native-roster.json"))
	if err != nil || readErr != nil || !bytes.Equal(rosterRaw, savedRoster) {
		return nil, errors.New("B08_FIRST_ORIGINAL_ROSTER")
	}
	responseRaw, err := b05F1Read(filepath.Join(decisions, "0000-response.json"))
	var initialized struct {
		Op      string            `json:"op"`
		Genesis string            `json:"genesis_sha256"`
		Params  s07EvidenceParams `json:"native_evidence_params"`
	}
	if err != nil || llwrDecode(responseRaw, &initialized) != nil || initialized.Op != "init" || initialized.Genesis != request.Genesis || !reflect.DeepEqual(initialized.Params, s07NativeEvidenceParams(&resumed)) {
		return nil, errors.New("B08_FIRST_ORIGINAL_RESPONSE")
	}
	refused, err := b05F1Read(filepath.Join(decisions, "0001-request.json"))
	if err != nil || digest(refused) != request.Refused {
		return nil, errors.New("B08_FIRST_REFUSED_PIN")
	}
	var first s07BlockRequest
	if llwrDecode(refused, &first) != nil || first.Op != "block" || first.Height != 1 || first.PreviousKeyed != nil || first.CurrentKeyed == nil || first.NextKeyed == nil || first.Current != nil || first.Next != nil || first.Header != init.AppHashHex || len(first.Entries) != 1 || first.Seconds == nil || *first.Seconds != 100 || first.Nanos != 123 || first.Evidence != "none" {
		return nil, errors.New("B08_FIRST_ORIGINAL_REQUEST")
	}
	// The exact original is replayed only to its pre-signature guard. A
	// different error or any state advance is uncertainty, never retry authority.
	_, refusal := s07Block(&resumed, refused)
	if refusal == nil || refusal.Error() != "S08_KEYED_AUTHORITY_REQUIRED" || resumed.height != 0 || !resumed.previousID.IsZero() {
		return nil, errors.New("B08_FIRST_NOT_ZERO_SIGN_GUARD")
	}
	blockNames, err = os.ReadDir(filepath.Join(f.root, "blocks"))
	if err != nil || len(blockNames) != 0 {
		return nil, errors.New("B08_FIRST_POST_GUARD_OUTPUT")
	}
	*f = resumed
	accepted = true
	return map[string]interface{}{"op": request.Op, "genesis_sha256": request.Genesis, "height": 0, "new_signatures": 0, "refused_request_sha256": request.Refused}, nil
}

func TestB08OriginalFirstBlockContinuation(t *testing.T) {
	component := t.TempDir()
	if err := os.Chmod(component, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(component, "public")
	decisions := filepath.Join(component, "driver-decisions")
	for _, directory := range []string{root, decisions} {
		if err := os.Mkdir(directory, 0700); err != nil {
			t.Fatal(err)
		}
	}
	validators := make([]map[string]interface{}, 4)
	roster := make([]map[string]string, 4)
	for i := 0; i < 4; i++ {
		seed := bytes.Repeat([]byte{byte(171 + i)}, 32)
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		validators[i] = map[string]interface{}{"seed_hex": hex.EncodeToString(seed), "power": 10}
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(key.PubKey().Bytes())}
		clear(key)
		if err := llwrWrite(filepath.Join(component, fmt.Sprintf("native-%d.seed", i)), seed); err != nil {
			t.Fatal(err)
		}
		clear(seed)
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b08LocalSchema, "roster": roster, "staking": map[string]string{"local_profile_hex": b08LocalProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	initial := strings.Repeat("18", 32)
	initRaw, _ := json.Marshal(map[string]interface{}{"op": "init", "chain_id": "cec0-b08-first-block-unit", "app_state_hex": hex.EncodeToString(app), "app_hash_hex": initial, "validators": validators})
	producer := s03Fixture{root: root}
	defer producer.clearKeys()
	initialized, err := s08FixtureInit(&producer, initRaw)
	if err != nil {
		t.Fatal(err)
	}
	initialized.(map[string]interface{})["native_evidence_params"] = s07NativeEvidenceParams(&producer)
	response, _ := json.Marshal(initialized)
	seconds := int64(100)
	first := s07BlockRequest{Op: "block", Height: 1, Header: initial, Entries: []string{hex.EncodeToString([]byte("component-only-native-entry"))}, Evidence: "none", CurrentKeyed: evidenceSetWire(producer.roster), NextKeyed: evidenceSetWire(producer.roster), Seconds: &seconds, Nanos: 123}
	refused, _ := json.Marshal(first)
	if _, err = s07Block(&producer, refused); err == nil || err.Error() != "S08_KEYED_AUTHORITY_REQUIRED" || producer.height != 0 {
		t.Fatal("original was not the zero-sign guard")
	}
	resume, _ := json.Marshal(map[string]interface{}{"op": "resume_b08_original_first_block", "purpose": "same-original-b08-first-block-before-signature", "genesis_sha256": producer.genesisSHA, "refused_request_sha256": digest(refused)})
	for name, raw := range map[string][]byte{"0000-request.json": initRaw, "0000-response.json": response, "0001-request.json": refused, "0002-request.json": resume} {
		if err := llwrWrite(filepath.Join(decisions, name), raw); err != nil {
			t.Fatal(err)
		}
	}
	foreign := s03Fixture{root: root}
	if _, err = b08ResumeOriginalFirstBlock(&foreign, resume); err == nil {
		t.Fatal("production exact-root guard bypassed")
	}
	// Missing original custody must refuse without initialization or signing.
	saved := filepath.Join(component, "native-0.seed")
	held := filepath.Join(component, "held-native-0.seed")
	if err := os.Rename(saved, held); err != nil {
		t.Fatal(err)
	}
	if _, err = b08ReconcileOriginalFirstBlock(&foreign, resume, component); err == nil {
		t.Fatal("missing original key accepted")
	}
	if err := os.Rename(held, saved); err != nil {
		t.Fatal(err)
	}
	restored := s03Fixture{root: root}
	defer restored.clearKeys()
	result, err := b08ReconcileOriginalFirstBlock(&restored, resume, component)
	if err != nil {
		t.Fatal(err)
	}
	if result.(map[string]interface{})["new_signatures"] != 0 || restored.height != 0 {
		t.Fatal("resume changed signing position")
	}
	first.PreviousKeyed = evidenceSetWire(producer.roster)
	corrected, _ := json.Marshal(first)
	if _, err = s07Block(&restored, corrected); err != nil {
		t.Fatal(err)
	}
	if restored.height != 1 {
		t.Fatal("corrected original did not reach first block")
	}
	later := s03Fixture{root: root}
	if _, err = b08ReconcileOriginalFirstBlock(&later, resume, component); err == nil {
		t.Fatal("signed first block allowed another zero-sign continuation")
	}
}

func TestS07SignedEvidenceFixture(t *testing.T) {
	root := os.Getenv("CEC_S07_SIGNED_ROOT")
	if root == "" {
		t.Skip("explicit fresh public fixture required")
	}
	if err := s07RunFixture(t, root, os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}

func s07FreshFixture(t *testing.T) *s03Fixture {
	t.Helper()
	f := &s03Fixture{root: t.TempDir()}
	t.Cleanup(f.clearKeys)
	request := s03InitRequest{Op: "init", ChainID: "cec-s07-genuine-component", AppStateHex: hex.EncodeToString([]byte(`{}`)), AppHashHex: hex.EncodeToString(bytes.Repeat([]byte{1}, 32))}
	for i := 0; i < 4; i++ {
		key := ed25519.GenPrivKey()
		request.Validators = append(request.Validators, struct {
			SeedHex string `json:"seed_hex"`
			Power   int64  `json:"power"`
		}{hex.EncodeToString(key[:32]), 10})
		clear(key)
	}
	raw, _ := json.Marshal(request)
	if _, err := f.init(raw); err != nil {
		t.Fatal(err)
	}
	clear(raw)
	raw, _ = json.Marshal(map[string]interface{}{"op": "block", "height": 1, "header_app_hash_hex": request.AppHashHex, "entries_hex": []string{}, "evidence_case": "none"})
	if _, err := s07Block(f, raw); err != nil {
		t.Fatal(err)
	}
	return f
}

func s07Checked(t *testing.T, f *s03Fixture, kind string) (*types.Block, *evidenceHistory, []observedEvidence) {
	t.Helper()
	raw, _ := json.Marshal(map[string]interface{}{"op": "block", "height": 2, "header_app_hash_hex": hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), "entries_hex": []string{}, "evidence_case": kind})
	if _, err := s07Block(f, raw); err != nil {
		t.Fatal(err)
	}
	h := newEvidenceHistory(true)
	if err := runFromModeHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 2, nil, io.Discard, false, h); err != nil {
		t.Fatal(err)
	}
	delete(h.entries, 2)
	delete(h.committed, string(h.lastBlock.Evidence.Evidence[0].Hash()))
	if len(h.lastBlock.Evidence.Evidence) > 1 {
		delete(h.committed, string(h.lastBlock.Evidence.Evidence[1].Hash()))
	}
	return h.lastBlock, h, h.lastRows
}

func TestS07GenuineProofsRefusalsAndTime(t *testing.T) {
	f := s07FreshFixture(t)
	block, h, rows := s07Checked(t, f, "both")
	if len(rows) != 2 || rows[0].Verification.Category != 1 || rows[1].Verification.Category != 2 || len(rows[0].Verification.Offenders) != 1 || len(rows[1].Verification.Offenders) != 4 {
		t.Fatal("genuine attribution", rows)
	}
	for _, row := range rows {
		if row.Verification.Disposition != "verified_attributable_timely" {
			t.Fatal(row.Verification)
		}
	}
	// Both signed envelopes are checked, including invalid non-first signatures.
	dv := block.Evidence.Evidence[0].(*types.DuplicateVoteEvidence)
	attack := block.Evidence.Evidence[1].(*types.LightClientAttackEvidence)
	type mutation struct {
		name   string
		change func()
		undo   func()
	}
	origA, origB := *dv.VoteA, *dv.VoteB
	cases := []mutation{
		{"second signature", func() { dv.VoteB.Signature = append([]byte{}, dv.VoteB.Signature...); dv.VoteB.Signature[0] ^= 1 }, func() { *dv.VoteB = origB }},
		{"height", func() { dv.VoteB.Height++ }, func() { *dv.VoteB = origB }},
		{"round", func() { dv.VoteB.Round++ }, func() { *dv.VoteB = origB }},
		{"type", func() { dv.VoteB.Type = cmtproto.PrevoteType }, func() { *dv.VoteB = origB }},
		{"identical block", func() { dv.VoteB.BlockID = dv.VoteA.BlockID }, func() { *dv.VoteB = origB }},
		{"wrong key", func() { dv.VoteA.ValidatorAddress = bytes.Repeat([]byte{11}, 20) }, func() { *dv.VoteA = origA }},
		{"power", func() { dv.ValidatorPower++ }, func() { dv.ValidatorPower-- }},
		{"chain", func() { block.ChainID = "wrong-chain" }, func() { block.ChainID = f.genesis.ChainID }},
	}
	check := func() error {
		block.EvidenceHash = block.Evidence.Evidence.Hash()
		_, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
		return err
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.change()
			if check() == nil {
				t.Fatal("accepted mutated proof")
			}
			tc.undo()
		})
	}
	attack.ConflictingBlock.Commit.Signatures[3].Signature[0] ^= 1
	if check() == nil {
		t.Fatal("invalid non-first LCA signature")
	}
	attack.ConflictingBlock.Commit.Signatures[3].Signature[0] ^= 1
	oldPower := attack.ByzantineValidators[0].VotingPower
	attack.ByzantineValidators[0] = attack.ByzantineValidators[0].Copy()
	attack.ByzantineValidators[0].VotingPower++
	if check() == nil {
		t.Fatal("invented power")
	}
	attack.ByzantineValidators[0].VotingPower = oldPower
	oldKey := attack.ByzantineValidators[0].PubKey
	attack.ByzantineValidators[0].PubKey = ed25519.GenPrivKey().PubKey()
	if check() == nil {
		t.Fatal("invented key")
	}
	attack.ByzantineValidators[0].PubKey = oldKey
	block.EvidenceHash = block.Evidence.Evidence.Hash()
	block.EvidenceHash[0] ^= 1
	if _, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence); err == nil {
		t.Fatal("wrong evidence root")
	}
	block.EvidenceHash = block.Evidence.Evidence.Hash()
	ref := h.entries[1]
	delete(h.entries, 1)
	missing, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
	if err == nil || missing != nil {
		t.Fatal("missing history produced a finalized verdict", err)
	}
	h.entries[1] = ref
	for _, unavailable := range []*evidenceHistory{nil, newEvidenceHistory(false)} {
		if rows, err := evidenceForChecked(block, unavailable, f.genesis.ConsensusParams.Evidence); err == nil || rows != nil {
			t.Fatal("unavailable history produced a finalized verdict", err)
		}
	}
	for _, delta := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		block.Time = ref.header.Time.Add(6*24*time.Hour + delta)
		got, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
		want := "verified_attributable_timely"
		if delta > 0 {
			want = "verified_late"
		}
		if err != nil || got[0].Verification.Disposition != want {
			t.Fatal("cutoff", delta, err)
		}
	}
	params := f.genesis.ConsensusParams.Evidence
	params.MaxAgeDuration = time.Second
	params.MaxAgeNumBlocks = 10
	// Exercise the pinned independent engine predicate with explicit semantic time.
	if engineevidence.IsEvidenceExpired(2, ref.header.Time.Add(2*time.Second), 1, ref.header.Time, params) || engineevidence.IsEvidenceExpired(12, ref.header.Time, 1, ref.header.Time, params) || !engineevidence.IsEvidenceExpired(12, ref.header.Time.Add(2*time.Second), 1, ref.header.Time, params) {
		t.Fatal("engine expiry must exceed both")
	}
}

func TestS07NonAttributionClosureAndSharedHistory(t *testing.T) {
	f := s07FreshFixture(t)
	block, h, rows := s07Checked(t, f, "amnesia")
	if rows[0].Verification.Disposition != "verified_non_attributable" || len(rows[0].Verification.Offenders) != 0 {
		t.Fatal("amnesia blamed signers")
	}
	fetch := func(height int64) (*rpctypes.ResultBlock, error) {
		raw, err := os.ReadFile(filepath.Join(f.root, "blocks", fmt.Sprintf("block-%d.json", height)))
		if err != nil {
			return nil, err
		}
		var result rpctypes.ResultBlock
		err = cmtjson.Unmarshal(raw, &result)
		return &result, err
	}
	liveHistory, err := finalizedEvidenceHistory(block, f.genesis, fetch, func(int64) (*types.ValidatorSet, error) { return f.roster, nil }, f.roster, false)
	if err != nil {
		t.Fatal(err)
	}
	liveRows, err := evidenceForChecked(block, liveHistory, f.genesis.ConsensusParams.Evidence)
	if err != nil || !reflect.DeepEqual(rows, liveRows) {
		t.Fatal("live/replay checked core differs", err)
	}
	// Exercise the actual live ABCI adapter against the same retained public
	// bytes, not merely a second call to its core.
	missingHistory := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/block":
			if missingHistory && r.URL.Query().Get("height") == "1" {
				http.Error(w, "missing original history", 404)
				return
			}
			raw, err := os.ReadFile(filepath.Join(f.root, "blocks", "block-"+r.URL.Query().Get("height")+".json"))
			if err != nil {
				http.Error(w, "missing", 404)
				return
			}
			w.Write(raw)
		case "/validators":
			raw, _ := cmtjson.Marshal(rpctypes.ResultValidators{BlockHeight: 1, Validators: f.roster.Validators, Count: 4, Total: 4})
			w.Write(raw)
		default:
			http.Error(w, "unknown", 404)
		}
	}))
	defer server.Close()
	powers := powersFor(f.genesis, f.roster)
	authority, _ := json.Marshal(map[string]interface{}{"current_powers": powers, "next_powers": powers, "last_commit_powers": powers, "app_hash_hex": hex.EncodeToString(block.AppHash)})
	var live bytes.Buffer
	if err := inspectFinalizedBlock(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, server.URL, hex.EncodeToString(block.Hash()), block.Height, block.Time.Unix(), block.Time.Nanosecond(), bytes.NewReader(authority), &live); err != nil {
		t.Fatal("live finalized adapter", err)
	}
	frame := live.Bytes()
	length := binary.BigEndian.Uint32(frame[16:20])
	var result struct {
		Evidence []observedEvidence `json:"native_evidence"`
	}
	if err := json.Unmarshal(frame[20:20+length], &result); err != nil || !reflect.DeepEqual(rows, result.Evidence) {
		t.Fatal("live adapter/replay verdict bytes", err)
	}
	missingHistory = true
	var refused bytes.Buffer
	if err := inspectFinalizedBlock(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, server.URL, hex.EncodeToString(block.Hash()), block.Height, block.Time.Unix(), block.Time.Nanosecond(), bytes.NewReader(authority), &refused); err == nil || refused.Len() != 0 {
		t.Fatal("live missing history emitted a finalized verdict", err)
	}
	missingHistory = false
	if err := inspectFinalizedBlock(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, server.URL, hex.EncodeToString(bytes.Repeat([]byte{81}, 32)), block.Height, block.Time.Unix(), block.Time.Nanosecond(), bytes.NewReader(authority), &refused); err == nil || refused.Len() != 0 {
		t.Fatal("live wrong containing context emitted a finalized verdict", err)
	}
	// Exact duplicate retained separately from proof validity and non-attribution.
	h.committed[string(block.Evidence.Evidence[0].Hash())] = true
	duplicate, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
	if err != nil || duplicate[0].Verification.Disposition != "duplicate" {
		t.Fatal("duplicate collapse", err)
	}
	var out bytes.Buffer
	args := []string{"--verify-evidence", "--genesis", filepath.Join(f.root, "engine-genesis.json"), "--genesis-sha256", f.genesisSHA, "--blocks", filepath.Join(f.root, "blocks"), "--height", "2"}
	if observerCommand(args, bytes.NewReader(nil), &out) != nil || out.Len() == 0 {
		t.Fatal("complete public closure command")
	}
	copyRoot := t.TempDir()
	if err := os.Mkdir(filepath.Join(copyRoot, "blocks"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"engine-genesis.json", "blocks/block-1.json", "blocks/commit-1.json", "blocks/block-2.json", "blocks/commit-2.json"} {
		raw, err := os.ReadFile(filepath.Join(f.root, name))
		if err != nil || os.WriteFile(filepath.Join(copyRoot, name), raw, 0600) != nil {
			t.Fatal("public import copy", err)
		}
	}
	var imported bytes.Buffer
	if err := verifyEvidenceClosure(filepath.Join(copyRoot, "engine-genesis.json"), f.genesisSHA, filepath.Join(copyRoot, "blocks"), 2, &imported, false); err != nil || !bytes.Equal(out.Bytes(), imported.Bytes()) {
		t.Fatal("independent public closure import", err)
	}
	if err := os.Remove(filepath.Join(copyRoot, "blocks/commit-1.json")); err != nil {
		t.Fatal(err)
	}
	if verifyEvidenceClosure(filepath.Join(copyRoot, "engine-genesis.json"), f.genesisSHA, filepath.Join(copyRoot, "blocks"), 2, io.Discard, false) == nil {
		t.Fatal("missing closure used source fallback")
	}
	raw, _ := os.ReadFile(filepath.Join(f.root, "blocks/commit-1.json"))
	raw[len(raw)/2] ^= 1
	os.WriteFile(filepath.Join(copyRoot, "blocks/commit-1.json"), raw, 0600)
	if verifyEvidenceClosure(filepath.Join(copyRoot, "engine-genesis.json"), f.genesisSHA, filepath.Join(copyRoot, "blocks"), 2, io.Discard, false) == nil {
		t.Fatal("altered closure accepted")
	}
}

// Test-only unknown category delegates canonical cryptography to a genuine proof.
type s07UnsupportedEvidence struct{ types.Evidence }

func TestS07UnsupportedProtocolIsRefused(t *testing.T) {
	f := s07FreshFixture(t)
	block, h, _ := s07Checked(t, f, "duplicate_vote")
	block.Evidence.Evidence[0] = s07UnsupportedEvidence{block.Evidence.Evidence[0]}
	rows, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
	if err == nil || rows != nil {
		t.Fatal("unsupported category produced a finalized verdict", err)
	}
	if rows, err := evidenceFor(block); err == nil || rows != nil {
		t.Fatal("unsupported category admitted as native observation", err)
	}
}

func TestS07CanonicalSuccessorCertificateOwnsAttribution(t *testing.T) {
	f := s07FreshFixture(t)
	_, _, original := s07Checked(t, f, "both")
	path := filepath.Join(f.root, "blocks/commit-1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var signed rpctypes.ResultCommit
	if err := cmtjson.Unmarshal(raw, &signed); err != nil {
		t.Fatal(err)
	}
	// A valid alternate certificate for the exact same native block: the fourth
	// signer is absent and the other three still provide >2/3 voting power.
	signed.Commit.Signatures[3] = types.NewCommitSigAbsent()
	if err := f.roster.VerifyCommit(f.genesis.ChainID, signed.Commit.BlockID, 1, signed.Commit); err != nil {
		t.Fatal("alternate must be genuinely valid", err)
	}
	alternate, err := cmtjson.Marshal(signed)
	if err != nil || bytes.Equal(raw, alternate) {
		t.Fatal("alternate certificate", err)
	}
	if err := os.WriteFile(path, alternate, 0600); err != nil {
		t.Fatal(err)
	}
	h := newEvidenceHistory(true)
	if err := runFromModeHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 2, nil, io.Discard, false, h); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, h.lastRows) {
		t.Fatal("external valid certificate changed finalized evidence semantics")
	}
	// In particular attribution remains all four canonical same-round signers;
	// native successor LastCommit, rather than the interchangeable RPC proof,
	// owns both the history digest and all records consumed by the event reducer.
	if len(h.lastRows[1].Verification.Offenders) != 4 {
		t.Fatal("alternate certificate suppressed an offender")
	}
	// A tip header has no canonical historical certificate until its successor
	// exists, even though its external certificate was verified above.
	if h.entries[2].header.Commit != nil {
		t.Fatal("tip acquired canonical history authority without successor")
	}
	incomplete := h.lastBlock
	evidence, err := s07Evidence(f, "duplicate_vote")
	if err != nil {
		t.Fatal(err)
	}
	proof := evidence[0].(*types.DuplicateVoteEvidence)
	proof.VoteA.Height = 2
	proof.VoteB.Height = 2
	proof.Timestamp = incomplete.Time
	for _, vote := range []*types.Vote{proof.VoteA, proof.VoteB} {
		vote.Signature, err = f.keys[string(vote.ValidatorAddress)].Sign(types.VoteSignBytes(f.genesis.ChainID, vote.ToProto()))
		if err != nil {
			t.Fatal(err)
		}
	}
	incomplete.Evidence = types.EvidenceData{Evidence: types.EvidenceList{proof}}
	incomplete.EvidenceHash = incomplete.Evidence.Evidence.Hash()
	// Serialize and genuinely certify the containing tip with this unsupported
	// same-height dependency. Complete closure verification must refuse it.
	parts, err := incomplete.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		t.Fatal(err)
	}
	id := types.BlockID{Hash: incomplete.Hash(), PartSetHeader: parts.Header()}
	commit, err := llwrCommit(f.genesis.ChainID, 2, id, f.roster, f.keys, incomplete.Time.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	blockRaw, _ := cmtjson.Marshal(rpctypes.ResultBlock{BlockID: id, Block: incomplete})
	commitRaw, _ := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &incomplete.Header, Commit: commit}, CanonicalCommit: true})
	if os.WriteFile(filepath.Join(f.root, "blocks/block-2.json"), blockRaw, 0600) != nil || os.WriteFile(filepath.Join(f.root, "blocks/commit-2.json"), commitRaw, 0600) != nil {
		t.Fatal("incomplete dependency fixture")
	}
	if verifyEvidenceClosure(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 2, io.Discard, false) == nil {
		t.Fatal("missing canonical successor downgraded to unresolved")
	}
}

func TestS07ClosureCountsValidatorExportsAndGenesis(t *testing.T) {
	genesis, sha, blocks, _, _, _, _ := dynamicNativeFixture(t)
	// Reserve earlier consumed bytes to exercise the exact aggregate boundary
	// through the real loader without allocating a 64MiB padded JSON fixture.
	var total int64
	for _, path := range []string{genesis, filepath.Join(blocks, "block-1.json"), filepath.Join(blocks, "commit-1.json"), filepath.Join(blocks, "block-2.json"), filepath.Join(blocks, "commit-2.json"), filepath.Join(blocks, "validators-3.json")} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		total += info.Size()
	}
	for _, over := range []int64{0, 1} {
		h := newEvidenceHistory(true)
		h.boundedClosure = true
		h.closureBytes = maxFileBytes - total + over
		err := runFromModeHistory(genesis, sha, blocks, 2, nil, io.Discard, false, h)
		if (err == nil) != (over == 0) {
			t.Fatal("genesis/validator aggregate exact and one-over", over, err)
		}
		if err != nil && err.Error() != "evidence public closure exceeds byte bound" {
			t.Fatal("wrong aggregate refusal", err)
		}
	}
}

func TestS07ImmutableReuseMatchesUncachedControl(t *testing.T) {
	f := s07FreshFixture(t)
	block, h, _ := s07Checked(t, f, "both")
	cached, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	uncached, err := evidenceForCheckedReuse(block, h, f.genesis.ConsensusParams.Evidence, false)
	if err != nil || !reflect.DeepEqual(cached, uncached) {
		t.Fatal("immutable batch reuse changed semantic verdict bytes", err)
	}
	rawCached, _ := json.Marshal(cached)
	rawUncached, _ := json.Marshal(uncached)
	if !bytes.Equal(rawCached, rawUncached) {
		t.Fatal("immutable batch reuse changed encoded verdict bytes")
	}
	attack := block.Evidence.Evidence[1].(*types.LightClientAttackEvidence)
	attack.ConflictingBlock.Commit.Signatures[3].Signature[0] ^= 1
	block.EvidenceHash = block.Evidence.Evidence.Hash()
	_, cachedErr := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
	_, uncachedErr := evidenceForCheckedReuse(block, h, f.genesis.ConsensusParams.Evidence, false)
	if cachedErr == nil || uncachedErr == nil || cachedErr.Error() != uncachedErr.Error() {
		t.Fatal("immutable batch reuse changed refusal", cachedErr, uncachedErr)
	}
}

// The driver may advance semantic time without producing empty real-time days.
// Every jump is still owned by genuine LastCommit signatures and checked by the
// production history verifier. This remains closed COMPONENT DATA.
func TestS07P2DynamicPowersTimesAndAttribution(t *testing.T) {
	for _, kind := range []string{"duplicate_vote", "light_client_attack", "light_client_invalid_header"} {
		t.Run(kind, func(t *testing.T) {
			f := s07FreshFixture(t)
			before := powersFor(f.genesis, f.roster)
			after := append([]uint64(nil), before...)
			after[1] += 7
			call := func(height, seconds int64, current, next []uint64, evidence string) map[string]interface{} {
				t.Helper()
				request := s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(bytes.Repeat([]byte{byte(height)}, 32)), Current: current, Next: next, Seconds: &seconds, Nanos: 37, Evidence: evidence, Reference: 1, Conflicting: 3}
				if evidence == "duplicate_vote" {
					request.Reference, request.Conflicting = 2, 2
					request.DuplicateConsensus = hex.EncodeToString(genesisKeys(f.genesis)[1].PubKey.Bytes())
				}
				raw, err := json.Marshal(request)
				if err != nil {
					t.Fatal(err)
				}
				response, err := s07Block(f, raw)
				if err != nil {
					t.Fatal(height, err)
				}
				return response.(map[string]interface{})
			}
			call(2, 200, before, after, "none")
			call(3, 300, after, after, "none")
			call(4, 400, after, after, "none")
			response := call(5, 500, after, after, kind)
			rows := response["native_evidence"].([]observedEvidence)
			if len(rows) != 1 || rows[0].Verification.Disposition != "verified_attributable_timely" {
				t.Fatal("missing genuine attributable verdict", rows)
			}
			v := rows[0].Verification
			wantReference, wantTrusted, wantAttribution := int64(1), int64(3), int64(3)
			if kind == "duplicate_vote" {
				wantReference, wantTrusted, wantAttribution = 2, 2, 2
			} else if kind == "light_client_invalid_header" {
				wantAttribution = 1
			}
			if v.TrustedHeight != wantTrusted || rows[0].OffenseHeight != wantReference || len(v.Offenders) == 0 {
				t.Fatal("wrong reference/trusted mapping", v)
			}
			for _, offender := range v.Offenders {
				if offender.AttributionHeight != wantAttribution {
					t.Fatal("wrong sealed monetary attribution", offender)
				}
				keys := genesisKeys(f.genesis)
				for i, key := range keys {
					if offender.ConsensusKey == hex.EncodeToString(key.PubKey.Bytes()) {
						powers := before
						if wantAttribution == 3 {
							powers = after
						}
						if offender.Power != int64(powers[i]) {
							t.Fatal("attribution used another height's power", offender)
						}
					}
				}
			}
			// Mature the component clock after evidence inclusion. It does not
			// change the event's original timestamp or claim's original clock.
			call(6, 8*86400, after, after, "none")
			var imported bytes.Buffer
			if err := verifyEvidenceClosure(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 6, &imported, false); err != nil {
				t.Fatal("complete dynamic history", err)
			}
			// A missing exact-height export cannot be repaired from the genesis
			// powers after the economic change, even with source keys present.
			if err := os.Remove(filepath.Join(f.root, "blocks/validators-3.json")); err != nil {
				t.Fatal(err)
			}
			if verifyEvidenceClosure(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 6, io.Discard, false) == nil {
				t.Fatal("missing changed roster accepted")
			}
		})
	}
}

func TestS07P2BoundedHistoryAndInputRefusals(t *testing.T) {
	f := s07FreshFixture(t)
	powers := powersFor(f.genesis, f.roster)
	seconds := int64(200)
	request := s07BlockRequest{Op: "block", Height: 2, Header: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), Seconds: &seconds, Current: powers, Next: powers}
	refuse := func(request s07BlockRequest) {
		t.Helper()
		raw, _ := json.Marshal(request)
		if _, err := s07Block(f, raw); err == nil || f.height != 1 {
			t.Fatal("invalid request altered fixture", err)
		}
	}
	bad := request
	bad.Current = append([]uint64(nil), powers...)
	bad.Current[0]++
	refuse(bad)
	bad = request
	bad.Next = []uint64{0, 10, 10, 10}
	refuse(bad)
	bad = request
	before := int64(99)
	bad.Seconds = &before
	refuse(bad)
	bad = request
	bad.Nanos = 1000000000
	refuse(bad)
	for height := int64(2); height <= 64; height++ {
		request.Height = height
		seconds = 200 + height
		raw, _ := json.Marshal(request)
		if _, err := s07Block(f, raw); err != nil {
			t.Fatal("bounded short history", height, err)
		}
	}
	request.Height = 65
	raw, _ := json.Marshal(request)
	if _, err := s07Block(f, raw); err == nil || f.height != 64 {
		t.Fatal("fixture horizon escaped", err)
	}
}

// Exercise the actual complete-closure command with fresh signed containing
// blocks. A halt creates no intermediate headers; its resumed timestamp is not
// clamped and can cross both the six-day evidence deadline and stored maturity.
// Application maturity/ordering is checked by the staking integration, not here.
func TestS07FinalizedClockDeadlineAndHalt(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta time.Duration
		want  string
	}{
		{"before", 6*24*time.Hour - time.Nanosecond, "verified_attributable_timely"},
		{"inclusive", 6 * 24 * time.Hour, "verified_attributable_timely"},
		{"after", 6*24*time.Hour + time.Nanosecond, "verified_late"},
		{"resumed_after_maturity", 7*24*time.Hour + time.Second, "verified_late"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := s07FreshFixture(t)
			at := f.genesis.GenesisTime.Add(tc.delta)
			seconds := at.Unix()
			raw, _ := json.Marshal(s07BlockRequest{Op: "block", Height: 2, Header: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), Evidence: "duplicate_vote", Seconds: &seconds, Nanos: at.Nanosecond()})
			if _, err := s07Block(f, raw); err != nil {
				t.Fatal("signed resumed block", err)
			}
			var out bytes.Buffer
			if err := observerCommand([]string{"--verify-evidence", "--genesis", filepath.Join(f.root, "engine-genesis.json"), "--genesis-sha256", f.genesisSHA, "--blocks", filepath.Join(f.root, "blocks"), "--height", "2"}, bytes.NewReader(nil), &out); err != nil {
				t.Fatal("complete verifier interface", err)
			}
			frame := out.Bytes()
			// --verify-evidence writes one kind-1 metadata frame: the 16-byte
			// header owns its JSON length. Kind-2 block frames have a separate
			// length inside their payload, which is not this command's format.
			if len(frame) < 16 || !bytes.Equal(frame[:8], replayMagic[:]) || frame[8] != 1 || !bytes.Equal(frame[9:12], []byte{0, 0, 0}) {
				t.Fatal("invalid complete verifier metadata header")
			}
			length := binary.BigEndian.Uint32(frame[12:16])
			if length == 0 || length > maxReplayMetadata || uint64(length) != uint64(len(frame)-16) {
				t.Fatal("invalid complete verifier metadata length", length, len(frame))
			}
			var result struct {
				Seconds  int64              `json:"time_seconds"`
				Nanos    int                `json:"time_nanos"`
				Evidence []observedEvidence `json:"native_evidence"`
			}
			if err := json.Unmarshal(frame[16:], &result); err != nil || result.Seconds != seconds || result.Nanos != at.Nanosecond() || len(result.Evidence) != 1 || result.Evidence[0].Verification == nil || result.Evidence[0].Verification.Disposition != tc.want || result.Evidence[0].Verification.UnresolvedReason != "" {
				t.Fatal("finalized timestamp was clamped or misclassified", result, err)
			}
		})
	}
}

// Included commit and nil signatures authenticate different statements; absent
// slots authenticate none. Historical effective duty is mandatory. This is
// participation DATA, never independent proof of downtime or a jail trigger.
func TestS07CanonicalCommitNilAbsentAndHistoricalDuty(t *testing.T) {
	f := s07FreshFixture(t)
	block, _, err := s07ReadBlock(f, 1)
	if err != nil {
		t.Fatal(err)
	}
	commit, err := llwrCommit(f.genesis.ChainID, 1, block.BlockID, f.roster, f.keys, block.Block.Time.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	last := len(commit.Signatures) - 1
	validator := f.roster.Validators[last]
	nilVote := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: commit.Round, BlockID: types.BlockID{}, Timestamp: block.Block.Time.Add(time.Second), ValidatorAddress: validator.Address, ValidatorIndex: int32(last)}
	nilVote.Signature, err = f.keys[string(validator.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, nilVote.ToProto()))
	if err != nil {
		t.Fatal(err)
	}
	commit.Signatures[last] = nilVote.CommitSig()
	if commit.Signatures[0].BlockIDFlag != types.BlockIDFlagCommit || commit.Signatures[last].BlockIDFlag != types.BlockIDFlagNil {
		t.Fatal("commit/nil classifications collapsed")
	}
	if err := f.roster.VerifyCommit(f.genesis.ChainID, block.BlockID, 1, commit); err != nil {
		t.Fatal("genuine nil signature with remaining quorum", err)
	}
	commit.Signatures[last].Signature[0] ^= 1
	if f.roster.VerifyCommit(f.genesis.ChainID, block.BlockID, 1, commit) == nil {
		t.Fatal("invalid nil signature accepted after commit quorum")
	}
	commit.Signatures[last].Signature[0] ^= 1
	commit.Signatures[last] = types.NewCommitSigAbsent()
	if commit.Signatures[last].BlockIDFlag != types.BlockIDFlagAbsent || f.roster.VerifyCommit(f.genesis.ChainID, block.BlockID, 1, commit) != nil {
		t.Fatal("absent slot incorrectly became a signed nil vote")
	}
	if f.roster.VerifyCommit(f.genesis.ChainID, block.BlockID, 2, commit) == nil {
		t.Fatal("wrong-height duty accepted")
	}
	inactive := f.roster.Copy()
	inactive.Validators[last] = types.NewValidator(ed25519.GenPrivKey().PubKey(), validator.VotingPower)
	// The excluded key still supplies a genuine signature, but it is not the
	// signer assigned to this effective slot. No old key can manufacture duty.
	commit.Signatures[last] = nilVote.CommitSig()
	if inactive.VerifyCommit(f.genesis.ChainID, block.BlockID, 1, commit) == nil {
		t.Fatal("inactive signer counted toward current duty")
	}
}

// A canonical absent slot and a valid same-duty vote can coexist. This proves
// certificate omission is not proof of failure to sign; it says nothing about
// delivery time or a live proposer. Only fresh in-memory fixture keys are used.
func TestS07OmittedSignerAndCanonicalReplayDiscriminator(t *testing.T) {
	f := s07FreshFixture(t)
	s07SelectProfile(t, f)
	first, rpc, err := s07ReadBlock(f, 1)
	if err != nil {
		t.Fatal(err)
	}
	index := len(f.roster.Validators) - 1
	validator := f.roster.Validators[index]
	vote := rpc.Commit.GetVote(int32(index))
	if vote.ValidateBasic() != nil || vote.Verify(f.genesis.ChainID, validator.PubKey) != nil ||
		vote.Height != 1 || vote.Round != rpc.Commit.Round || vote.Type != cmtproto.PrecommitType || !vote.BlockID.Equals(first.BlockID) {
		t.Fatal("matching omitted vote does not authenticate its exact duty")
	}
	for _, mutate := range []func(*types.Vote){
		func(v *types.Vote) { v.Height++ },
		func(v *types.Vote) { v.Round++ },
		func(v *types.Vote) { v.Type = cmtproto.PrevoteType },
		func(v *types.Vote) { v.BlockID = types.BlockID{} },
	} {
		bad := *vote
		mutate(&bad)
		if bad.Verify(f.genesis.ChainID, validator.PubKey) == nil {
			t.Fatal("signature accepted a different duty")
		}
	}
	if vote.Verify("wrong-chain", validator.PubKey) == nil || vote.Verify(f.genesis.ChainID, ed25519.GenPrivKey().PubKey()) == nil {
		t.Fatal("signature accepted wrong chain/key")
	}
	// Keep the valid four-signature RPC certificate. Only the successor's
	// LastCommit selects the three-signature historical observation.
	f.previousCommit.Signatures[index] = types.NewCommitSigAbsent()
	if err := f.roster.VerifyCommit(f.genesis.ChainID, first.BlockID, 1, f.previousCommit); err != nil {
		t.Fatal("3/4 is a valid strict >2/3 quorum", err)
	}
	next := make([]uint64, len(f.genesis.Validators))
	for i, v := range genesisKeys(f.genesis) {
		if !bytes.Equal(v.Address, validator.Address) {
			next[i] = 10
		}
	}
	for height := int64(2); height <= 3; height++ {
		request := s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash)}
		if height == 2 {
			request.Next = next // scripted H1 update effective H3; no live policy
		}
		raw, _ := json.Marshal(request)
		if _, err := s07Block(f, raw); err != nil {
			t.Fatal(err)
		}
	}
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	history := newEvidenceHistory(true)
	var full bytes.Buffer
	if err := runFromModeHistory(genesis, f.genesisSHA, blocks, 3, nil, &full, true, history); err != nil {
		t.Fatal(err)
	}
	if history.entries[1].header.Commit.Signatures[index].BlockIDFlag != types.BlockIDFlagAbsent ||
		rpc.Commit.Signatures[index].BlockIDFlag != types.BlockIDFlagCommit ||
		!history.entries[1].validators.HasAddress(validator.Address) ||
		!history.entries[2].validators.HasAddress(validator.Address) ||
		history.entries[3].validators.HasAddress(validator.Address) {
		t.Fatal("canonical certificate or historical duty replaced by RPC/current authority")
	}
	// The H3 tip has a valid finality certificate, but no H4 canonical LastCommit.
	// It cannot supply an H3 participation observation. Full/suffix replay agree
	// on authority; suffix data alone is not a complete observation history.
	prefix := llwrSuffixPrefix(t, full.Bytes(), 2)
	var suffix bytes.Buffer
	if err := runFromMode(genesis, f.genesisSHA, blocks, 3, &prefix, &suffix, true); err != nil ||
		!reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), 3), llwrSuffixPrefix(t, suffix.Bytes(), 3)) {
		t.Fatal("historical roster transition replay", err)
	}
	// Every included slot is checked, including the last signature after quorum.
	badRPC := *rpc.Commit
	badRPC.Signatures = append([]types.CommitSig(nil), rpc.Commit.Signatures...)
	badRPC.Signatures[index].Signature = append([]byte(nil), badRPC.Signatures[index].Signature...)
	badRPC.Signatures[index].Signature[0] ^= 1
	if history.entries[1].validators.VerifyCommit(f.genesis.ChainID, first.BlockID, 1, &badRPC) == nil {
		t.Fatal("bad signature accepted after quorum")
	}
	// Missing retained inputs fail the owning replay boundary, never become Absent.
	path := filepath.Join(blocks, "block-2.json")
	raw, err := os.ReadFile(path)
	if err != nil || os.Remove(path) != nil {
		t.Fatal("fixture missing-history setup", err)
	}
	if runFromMode(genesis, f.genesisSHA, blocks, 3, nil, io.Discard, true) == nil {
		t.Fatal("missing canonical successor accepted")
	}
	if err := llwrWrite(path, raw); err != nil {
		t.Fatal(err)
	}
	t.Log("PASS: canonical 3/4 omission and separate valid same-duty vote; historical H1/H2 duty, H3 removal; no delivery/offline/censorship inference")
}

// This Go fixture checks the helper's exact original-four profile gate. It is
// public COMPONENT DATA; the Rust loader separately authenticates the complete
// descriptor, genesis and application roots before binding live authority.
func s07SelectProfile(t *testing.T, f *s03Fixture) {
	t.Helper()
	roster := make([]map[string]string, len(f.genesis.Validators))
	for i, v := range f.genesis.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes())}
	}
	descriptor, err := json.Marshal(map[string]interface{}{"schema_version": "cec-network-dpos-s07-core-v1", "roster": roster, "staking": map[string]string{"local_profile_hex": s07KnownSubsetProfile}})
	if err != nil {
		t.Fatal(err)
	}
	f.genesis.AppState, err = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), raw, 0600) != nil {
		t.Fatal("profile fixture genesis", err)
	}
	f.genesisSHA = digest(raw)
}

func TestS07LiveEvidenceCommandBeforeCurrentCommit(t *testing.T) {
	s07LiveEvidenceCommandBeforeCurrentCommit(t, false)
}

func TestB05LiveEvidenceCurrentCapability(t *testing.T) {
	s07LiveEvidenceCommandBeforeCurrentCommit(t, true)
}

func s07LiveEvidenceCommandBeforeCurrentCommit(t *testing.T, continuity bool) {
	f := s07FreshFixture(t)
	var block *types.Block
	var want []observedEvidence
	if continuity {
		f.genesis = s08RemovalProfile(t, f, b03AuthorityContinuitySchema, b03AuthorityContinuityProfile)
		raw, err := cmtjson.Marshal(f.genesis)
		if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), raw, 0600) != nil {
			t.Fatal("current fixture genesis")
		}
		f.genesisSHA = digest(raw)
		request, _ := json.Marshal(map[string]interface{}{"op": "block", "height": 2, "header_app_hash_hex": hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), "entries_hex": []string{}, "evidence_case": "both", "current_validators": evidenceSetWire(f.roster), "next_validators": evidenceSetWire(f.roster), "previous_validators": evidenceSetWire(f.roster)})
		if _, err := s07Block(f, request); err != nil {
			t.Fatal(err)
		}
		h := newEvidenceHistory(true)
		if err := runFromSelectedHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 2, nil, io.Discard, false, b03AuthorityContinuityCapability, h); err != nil {
			t.Fatal(err)
		}
		block, want = h.lastBlock, h.lastRows
	} else {
		s07SelectProfile(t, f)
		block, _, want = s07Checked(t, f, "both")
	}
	// FinalizeBlock's containing block is saved before its application commit.
	// Neither an exported current certificate nor its commit RPC is available.
	if err := os.Remove(filepath.Join(f.root, "blocks", "commit-2.json")); err != nil {
		t.Fatal(err)
	}
	missing := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := r.URL.Query().Get("height")
		if missing && at == "1" {
			http.Error(w, "unavailable original dependency", 404)
			return
		}
		name := ""
		switch r.URL.Path {
		case "/block":
			name = "block-" + at + ".json"
		case "/validators":
			name = "validators-" + at + ".json"
		default:
			http.Error(w, "current commit is unavailable", 404)
			return
		}
		raw, err := os.ReadFile(filepath.Join(f.root, "blocks", name))
		if err != nil {
			http.Error(w, "missing", 404)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	arguments := []string{"--verify-finalized-evidence", "--genesis", filepath.Join(f.root, "engine-genesis.json"), "--genesis-sha256", f.genesisSHA, "--rpc-url", server.URL, "--expected-block-hash", hex.EncodeToString(block.Hash()), "--height", "2", "--time-seconds", fmt.Sprint(block.Time.Unix()), "--time-nanos", fmt.Sprint(block.Time.Nanosecond())}
	if continuity {
		arguments = append(arguments, "--cec-dpos-b03-authority-continuity")
	}
	authority := map[string]interface{}{"current_validators": evidenceSetWire(f.roster), "next_validators": evidenceSetWire(f.roster), "app_hash_hex": hex.EncodeToString(block.AppHash)}
	if continuity {
		authority["last_commit_validators"] = evidenceSetWire(f.roster)
	}
	call := func() ([]byte, error) {
		input, err := json.Marshal(authority)
		if err != nil {
			return nil, err
		}
		var out bytes.Buffer
		err = observerCommand(arguments, bytes.NewReader(input), &out)
		return out.Bytes(), err
	}
	frame, err := call()
	if err != nil {
		t.Fatal("live command without current commit", err)
	}
	if len(frame) < 16 || !bytes.Equal(frame[:8], replayMagic[:]) || frame[8] != 1 || uint64(binary.BigEndian.Uint32(frame[12:16])) != uint64(len(frame)-16) {
		t.Fatal("live evidence frame")
	}
	var got struct {
		Schema   string              `json:"schema"`
		Evidence []observedEvidence  `json:"native_evidence"`
		Current  []evidenceValidator `json:"current_validators"`
		Next     []evidenceValidator `json:"next_validators"`
		AppHash  string              `json:"header_app_hash_hex"`
	}
	if err := json.Unmarshal(frame[16:], &got); err != nil || got.Schema != "cec-s07-evidence-v1" || !reflect.DeepEqual(got.Evidence, want) || !reflect.DeepEqual(got.Current, evidenceSetWire(f.roster)) || !reflect.DeepEqual(got.Next, evidenceSetWire(f.roster)) || got.AppHash != hex.EncodeToString(block.AppHash) {
		t.Fatal("live/retained checked bindings differ", err)
	}
	for _, failure := range []string{"parent", "power", "context", "history"} {
		t.Run(failure, func(t *testing.T) {
			oldParent := authority["app_hash_hex"]
			oldCurrent := authority["current_validators"]
			oldHash := arguments[8]
			switch failure {
			case "parent":
				authority["app_hash_hex"] = hex.EncodeToString(bytes.Repeat([]byte{86}, 32))
			case "power":
				rows := evidenceSetWire(f.roster)
				rows[0].Power++
				authority["current_validators"] = rows
			case "context":
				arguments[8] = hex.EncodeToString(bytes.Repeat([]byte{87}, 32))
			case "history":
				missing = true
			}
			frame, err := call()
			if err == nil || len(frame) != 0 {
				t.Fatal("unverified live evidence emitted", err)
			}
			authority["app_hash_hex"], authority["current_validators"], arguments[8], missing = oldParent, oldCurrent, oldHash, false
		})
	}
}

func TestS07DynamicSubsetFinishPreservesFullAndSuffix(t *testing.T) {
	f := s07FreshFixture(t)
	s07SelectProfile(t, f)
	before := powersFor(f.genesis, f.roster)
	after := append([]uint64(nil), before...)
	after[0] = 0
	for _, request := range []s07BlockRequest{
		{Op: "block", Height: 2, Header: hex.EncodeToString(bytes.Repeat([]byte{2}, 32)), Current: before, Next: after},
		{Op: "block", Height: 3, Header: hex.EncodeToString(bytes.Repeat([]byte{3}, 32)), Current: after, Next: after},
	} {
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s07Block(f, raw); err != nil {
			t.Fatal("signed subset block", request.Height, err)
		}
	}
	response, err := s07Finish(t, f, []byte(`{"op":"finish"}`))
	if err != nil {
		t.Fatal("signed four-to-three finish", err)
	}
	prefix := response.(map[string]interface{})["prefix"].(nativePrefix)
	if prefix.Height != 3 || !reflect.DeepEqual(prefix.CurrentPowers, after) || !reflect.DeepEqual(prefix.NextPowers, after) {
		t.Fatal("finish lost effective removal", prefix)
	}
	// Full verification still checks every present native signature; finish
	// cannot hide a bad tip certificate behind a valid retained prefix.
	_, signed, err := s07ReadBlock(f, 3)
	if err != nil {
		t.Fatal(err)
	}
	signed.Commit.Signatures[len(signed.Commit.Signatures)-1].Signature[0] ^= 1
	raw, err := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: *signed, CanonicalCommit: true})
	if err != nil || os.WriteFile(filepath.Join(f.root, "blocks", "commit-3.json"), raw, 0600) != nil {
		t.Fatal("changed public certificate", err)
	}
	if _, err := s07Finish(t, f, []byte(`{"op":"finish"}`)); err == nil {
		t.Fatal("finish accepted invalid tip signature")
	} else {
		t.Logf("expected finish refusal: %v", err)
	}
}

// The profile change is a fresh-state cutover, never permission to reinterpret
// an old signed history with PR01-H settlement and exposure semantics.
func TestS07PR01HProfileCutoverRefusesOldBinding(t *testing.T) {
	f := s07FreshFixture(t)
	s07SelectProfile(t, f)
	if err := checkKnownSubsetGenesis(f.genesis); err != nil {
		t.Fatal(err)
	}
	var wrapper map[string]string
	if err := json.Unmarshal(f.genesis.AppState, &wrapper); err != nil {
		t.Fatal(err)
	}
	descriptor, err := hex.DecodeString(wrapper["network_descriptor_hex"])
	if err != nil {
		t.Fatal(err)
	}
	old := "0a9eba0c778daede235681cb10439fbe4a9167146fd83c8444c5354fe5b6f2cb"
	if old == s07KnownSubsetProfile {
		t.Fatal("old binding retained")
	}
	descriptor = bytes.ReplaceAll(descriptor, []byte(s07KnownSubsetProfile), []byte(old))
	wrapper["network_descriptor_hex"] = hex.EncodeToString(descriptor)
	f.genesis.AppState, err = json.Marshal(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	if checkKnownSubsetGenesis(f.genesis) == nil {
		t.Fatal("old policy accepted")
	}
}

// Membership vectors are DATA; only the checked schema/profile chooses their
// count rule. Every mask retains the original four lexicographic key slots.
func TestS07P12AuthenticatedSubsetCountsAndRefusals(t *testing.T) {
	f := s07FreshFixture(t)
	s07SelectProfile(t, f)
	originalApp := append([]byte(nil), f.genesis.AppState...)
	withProfile := func(schema, profile string) *types.GenesisDoc {
		g := *f.genesis
		var wrapper map[string]string
		if json.Unmarshal(originalApp, &wrapper) != nil {
			t.Fatal("profile wrapper")
		}
		raw, _ := hex.DecodeString(wrapper["network_descriptor_hex"])
		var descriptor map[string]interface{}
		if json.Unmarshal(raw, &descriptor) != nil {
			t.Fatal("profile descriptor")
		}
		descriptor["schema_version"] = schema
		descriptor["staking"].(map[string]interface{})["local_profile_hex"] = profile
		raw, _ = json.Marshal(descriptor)
		wrapper["network_descriptor_hex"] = hex.EncodeToString(raw)
		g.AppState, _ = json.Marshal(wrapper)
		return &g
	}
	s07 := withProfile("cec-network-dpos-s07-core-v1", s07KnownSubsetProfile)
	s06 := withProfile("cec-network-dpos-s06-local-v3", s06KnownSubsetProfile)
	s08 := withProfile("cec-network-dpos-s08-retirement-core-v1", s08RetirementProfile)
	for _, mode := range []struct {
		name    string
		genesis *types.GenesisDoc
		subset  bool
		minimum int
	}{{"S08", s08, true, 1}, {"S07", s07, true, 1}, {"S06", s06, true, 3}, {"fixed", s07, false, 4}} {
		t.Run(mode.name, func(t *testing.T) {
			for mask := 0; mask < 16; mask++ {
				powers, count := make([]uint64, 4), 0
				for i := range powers {
					if mask&(1<<i) != 0 {
						powers[i], count = uint64(i+1), count+1
					}
				}
				set, err := setForPowersMode(mode.genesis, powers, mode.subset)
				want := count >= mode.minimum
				if (err == nil) != want {
					t.Fatalf("mask %04b count %d acceptance=%t want=%t: %v", mask, count, err == nil, want, err)
				}
				if !want {
					continue
				}
				if !reflect.DeepEqual(powersFor(mode.genesis, set), powers) {
					t.Fatal("compacted or reordered original slots")
				}
				if mode.subset && knownSubsetTransition(mode.genesis, f.roster, set) != nil {
					t.Fatal("valid original-key removal refused")
				}
				export := rpctypes.ResultValidators{BlockHeight: 8, Validators: set.Validators, Count: count, Total: count}
				raw, _ := cmtjson.Marshal(export)
				if os.WriteFile(filepath.Join(f.root, "blocks/validators-8.json"), raw, 0600) != nil {
					t.Fatal("write count export")
				}
				got, _, err := loadNextValidatorsMode(filepath.Join(f.root, "blocks"), 8, mode.genesis, set.Hash(), mode.subset)
				if err != nil || !bytes.Equal(got.Hash(), set.Hash()) {
					t.Fatal("valid exact-height export refused", mask, err)
				}
				if mode.name == "S07" && count < 3 {
					if _, _, err := loadNextValidatorsMode(filepath.Join(f.root, "blocks"), 8, s06, set.Hash(), true); err == nil {
						t.Fatal("S07 export widened S06")
					}
				}
			}
			for _, invalid := range [][]uint64{{1, 1, 1}, {1, 1, 1, 1, 1}, {uint64(types.MaxTotalVotingPower), 1, 0, 0}} {
				if _, err := setForPowersMode(mode.genesis, invalid, mode.subset); err == nil {
					t.Fatal("invalid width or total power accepted")
				}
			}
		})
	}
	for _, g := range []*types.GenesisDoc{
		withProfile("cec-network-dpos-s08-retirement-core-v1", s07KnownSubsetProfile),
		withProfile("cec-network-dpos-s07-core-v1", s08RetirementProfile),
		withProfile("cec-network-dpos-s07-core-v1", s06KnownSubsetProfile),
		withProfile("cec-network-dpos-s06-local-v3", s07KnownSubsetProfile),
		withProfile("cec-network-dpos-s07-core-v0", s07KnownSubsetProfile),
		withProfile("cec-network-dpos-s07-core-v1", strings.Repeat("0", 64)),
	} {
		if _, err := setForPowersMode(g, []uint64{1, 1, 1, 1}, true); err == nil {
			t.Fatal("untrusted schema/profile selected subset capability")
		}
	}
	for _, mutate := range []func(*types.GenesisDoc){
		func(g *types.GenesisDoc) { g.Validators = g.Validators[:3] },
		func(g *types.GenesisDoc) { g.Validators[0].Power = 0 },
		func(g *types.GenesisDoc) { g.Validators[1] = g.Validators[0] },
	} {
		g := *s07
		g.Validators = append([]types.GenesisValidator(nil), g.Validators...)
		mutate(&g)
		if checkKnownSubsetGenesis(&g) == nil {
			t.Fatal("incomplete original genesis accepted")
		}
	}
	one, _ := setForPowersMode(s07, []uint64{0, 0, 0, 10}, true)
	other, _ := setForPowersMode(s07, []uint64{0, 0, 10, 0}, true)
	two, _ := setForPowersMode(s07, []uint64{0, 0, 10, 10}, true)
	foreign := types.NewValidatorSet([]*types.Validator{types.NewValidator(ed25519.GenPrivKey().PubKey(), 10)})
	for _, transition := range [][2]*types.ValidatorSet{{one, other}, {one, two}, {foreign, one}, {one, foreign}} {
		if knownSubsetTransition(s07, transition[0], transition[1]) == nil {
			t.Fatal("reentry, replacement or foreign original key accepted")
		}
	}
	for _, name := range []string{"height", "count", "total", "hash", "foreign", "duplicate"} {
		export := rpctypes.ResultValidators{BlockHeight: 8, Validators: two.Copy().Validators, Count: 2, Total: 2}
		hash := two.Hash()
		switch name {
		case "height":
			export.BlockHeight++
		case "count":
			export.Count--
		case "total":
			export.Total++
		case "hash":
			hash = one.Hash()
		case "foreign":
			export.Validators[0] = foreign.Validators[0]
		case "duplicate":
			export.Validators[1] = export.Validators[0]
		}
		raw, _ := cmtjson.Marshal(export)
		if os.WriteFile(filepath.Join(f.root, "blocks/validators-8.json"), raw, 0600) != nil {
			t.Fatal("write refusal export")
		}
		if _, _, err := loadNextValidatorsMode(filepath.Join(f.root, "blocks"), 8, s07, hash, true); err == nil {
			t.Fatal("invalid S07 export accepted", name)
		}
	}
}

// One genuine signed COMPONENT history covers successive removals, singleton
// duty, complete evidence ancestry, every reader lane and strict small-set quorum.
// It carries no wallet action and makes no financial-continuation claim.
func TestS07P12SignedSingletonReaderPaths(t *testing.T) {
	f := s07FreshFixture(t)
	s07SelectProfile(t, f)
	for height, next := range [][]uint64{{0, 10, 10, 10}, {0, 0, 20, 10}, {0, 0, 0, 10}, {0, 0, 0, 10}, {0, 0, 0, 10}} {
		request := s07BlockRequest{Op: "block", Height: int64(height + 2), Header: hex.EncodeToString(f.genesis.AppHash), Next: next}
		if request.Height == 6 {
			request.Evidence, request.Reference = "duplicate_vote", 5
		}
		raw, _ := json.Marshal(request)
		if _, err := s07Block(f, raw); err != nil {
			t.Fatal("signed removal", request.Height, err)
		}
	}
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	response, err := s07Finish(t, f, []byte(`{"op":"finish"}`))
	if err != nil {
		t.Fatal("full/suffix singleton finish", err)
	}
	prefix := response.(map[string]interface{})["prefix"].(nativePrefix)
	if !reflect.DeepEqual(prefix.CurrentPowers, []uint64{0, 0, 0, 10}) || !reflect.DeepEqual(prefix.NextPowers, prefix.CurrentPowers) {
		t.Fatal("singleton slots lost", prefix)
	}
	var full bytes.Buffer
	if err := runFromMode(genesis, f.genesisSHA, blocks, 6, nil, &full, true); err != nil {
		t.Fatal(err)
	}
	for height := int64(2); height < 6; height++ {
		p := llwrSuffixPrefix(t, full.Bytes(), height)
		var suffix bytes.Buffer
		if err := runFromMode(genesis, f.genesisSHA, blocks, 6, &p, &suffix, true); err != nil || !reflect.DeepEqual(prefix, llwrSuffixPrefix(t, suffix.Bytes(), 6)) {
			t.Fatal("subset suffix differs", height, err)
		}
	}
	if runFromMode(genesis, f.genesisSHA, blocks, 6, nil, io.Discard, false) == nil {
		t.Fatal("fixed observer accepted exclusions")
	}
	for _, mutate := range []func(*nativePrefix){
		func(p *nativePrefix) { p.GenesisSHA = strings.Repeat("0", 64) },
		func(p *nativePrefix) { p.ChainID = "wrong-chain" },
		func(p *nativePrefix) { p.NextValidatorsHash = strings.Repeat("0", 64) },
		func(p *nativePrefix) { p.CurrentPowers = []uint64{10} },
		func(p *nativePrefix) { p.NextPowers = []uint64{0, 0, 10, 0} },
	} {
		p := llwrSuffixPrefix(t, full.Bytes(), 5)
		mutate(&p)
		if runFromMode(genesis, f.genesisSHA, blocks, 6, &p, io.Discard, true) == nil {
			t.Fatal("untrusted retained prefix accepted")
		}
	}
	var closure bytes.Buffer
	if err := verifyEvidenceClosure(genesis, f.genesisSHA, blocks, 6, &closure, true); err != nil {
		t.Fatal("singleton evidence closure", err)
	}
	var batch struct {
		Evidence []observedEvidence `json:"native_evidence"`
	}
	if len(closure.Bytes()) <= 16 || json.Unmarshal(closure.Bytes()[16:], &batch) != nil || len(batch.Evidence) != 1 || batch.Evidence[0].Verification == nil || batch.Evidence[0].Verification.Disposition != "verified_attributable_timely" {
		t.Fatal("singleton proof was not genuinely verified", batch)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := ""
		switch r.URL.Path {
		case "/block":
			name = "block-"
		case "/validators":
			name = "validators-"
		default:
			http.Error(w, "unavailable", 404)
			return
		}
		raw, err := os.ReadFile(filepath.Join(blocks, name+r.URL.Query().Get("height")+".json"))
		if err != nil {
			http.Error(w, "missing", 404)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	for _, height := range []int64{4, 5, 6} {
		result, _, err := s07ReadBlock(f, height)
		if err != nil {
			t.Fatal(err)
		}
		rosterAt := func(at int64) *types.ValidatorSet {
			set, err := s07RosterAt(f, at)
			if err != nil {
				t.Fatal("authenticated roster export", at, err)
			}
			return set
		}
		current, next, last := rosterAt(height), rosterAt(height+1), rosterAt(height-1)
		block := result.Block
		authority, _ := json.Marshal(map[string]interface{}{"current_powers": powersFor(f.genesis, current), "next_powers": powersFor(f.genesis, next), "last_commit_powers": powersFor(f.genesis, last), "app_hash_hex": hex.EncodeToString(block.AppHash)})
		if err := inspectFinalizedBlockMode(genesis, f.genesisSHA, server.URL, hex.EncodeToString(block.Hash()), height, block.Time.Unix(), block.Time.Nanosecond(), bytes.NewReader(authority), io.Discard, true); err != nil {
			t.Fatal("finalized distinct current/next/last", height, err)
		}
		authority, _ = json.Marshal(map[string]interface{}{"current_validators": evidenceSetWire(current), "next_validators": evidenceSetWire(next), "app_hash_hex": hex.EncodeToString(block.AppHash)})
		if err := inspectFinalizedBlockOutput(genesis, f.genesisSHA, server.URL, hex.EncodeToString(block.Hash()), height, block.Time.Unix(), block.Time.Nanosecond(), bytes.NewReader(authority), io.Discard, true, true); err != nil {
			t.Fatal("live singleton evidence", height, err)
		}
	}
	for _, tc := range []struct {
		height int64
		absent bool
	}{{4, true}, {6, false}, {6, true}} {
		path := filepath.Join(blocks, fmt.Sprintf("commit-%d.json", tc.height))
		original, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, signed, err := s07ReadBlock(f, tc.height)
		if err != nil {
			t.Fatal(err)
		}
		if tc.absent {
			// At H4 the larger signer alone has exactly 2/3 of total power.
			signed.Commit.Signatures[len(signed.Commit.Signatures)-1] = types.NewCommitSigAbsent()
		} else {
			signed.Commit.Signatures[0].Signature[0] ^= 1
		}
		raw, _ := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: *signed, CanonicalCommit: true})
		if os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("write refused certificate")
		}
		refused := runFromMode(genesis, f.genesisSHA, blocks, tc.height, nil, io.Discard, true) != nil
		if os.WriteFile(path, original, 0600) != nil {
			t.Fatal("restore certificate")
		}
		if !refused {
			t.Fatal("small-set signature/quorum refusal missing", tc)
		}
	}
}

// The fifth signer is retained only in memory and never enters initial genesis.
// Historical S07/swaps init shapes and capabilities remain unchanged.
func s08FixtureInit(f *s03Fixture, raw []byte) (interface{}, error) {
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &fields) != nil {
		return nil, errors.New("S08_INIT_SHAPE")
	}
	successorRaw, hasSuccessor := fields["successor_seed_hex"]
	if !hasSuccessor {
		return f.init(raw)
	}
	var successor string
	if json.Unmarshal(successorRaw, &successor) != nil {
		return nil, errors.New("S08_SUCCESSOR_SEED")
	}
	seed, err := llwrHex(successor, 32)
	successor = ""
	if err != nil || len(seed) != 32 {
		clear(seed)
		return nil, errors.New("S08_SUCCESSOR_SEED")
	}
	defer clear(seed)
	key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
	retained := false
	defer func() {
		if !retained {
			clear(key)
		}
	}()
	delete(fields, "successor_seed_hex")
	stripped, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	defer clear(stripped)
	result, err := f.init(stripped)
	if err != nil {
		return nil, err
	}
	if s07FixtureKeyedCapability(f.genesis) == 0 {
		return nil, errors.New("S08_SUCCESSOR_REQUIRES_ROTATION_PROFILE")
	}
	address := string(key.PubKey().Address())
	if _, exists := f.keys[address]; exists {
		return nil, errors.New("S08_SUCCESSOR_DUPLICATE")
	}
	f.keys[address] = key
	retained = true
	result.(map[string]interface{})["successor_public_key_hex"] = hex.EncodeToString(key.PubKey().Bytes())
	return result, nil
}
func s08FixtureKeyHistory(f *s03Fixture) (*rotationKeyHistory, error) {
	h := newRotationKeyHistory(f.genesis)
	initial := make([]*types.Validator, len(f.genesis.Validators))
	for i, v := range f.genesis.Validators {
		initial[i] = types.NewValidator(v.PubKey, v.Power)
	}
	previous := types.NewValidatorSet(initial)
	for height := int64(1); height <= f.height; height++ {
		next, err := s07RosterAt(f, height+1)
		if err != nil {
			return nil, err
		}
		if err := h.transition(previous, next); err != nil {
			return nil, err
		}
		previous = next
	}
	return h, nil
}

// This test-worker continuation is deliberately restricted to the retained P3 H5
// boundary. It opens no application or financial store and never rewrites or
// re-signs prior history. The caller pins the original genesis and signed tip.
func s08ResumeEmergencyRemoval(f *s03Fixture, raw []byte) (interface{}, error) {
	var request struct {
		Op         string   `json:"op"`
		GenesisSHA string   `json:"genesis_sha256"`
		TipHash    string   `json:"tip_block_hash_hex"`
		Seeds      []string `json:"native_key_seeds_hex"`
	}
	if f.genesis != nil || llwrDecode(raw, &request) != nil || request.Op != "resume_emergency_removal" || len(request.Seeds) != 4 {
		return nil, errors.New("S08_RESUME_SHAPE")
	}
	defer func() {
		for i := range request.Seeds {
			request.Seeds[i] = ""
		}
	}()
	if _, err := llwrHash(request.GenesisSHA); err != nil {
		return nil, errors.New("S08_RESUME_GENESIS_HASH")
	}
	if _, err := llwrHash(request.TipHash); err != nil {
		return nil, errors.New("S08_RESUME_TIP_HASH")
	}
	genesisPath, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	if llwrCanonical(f.root, false) != nil || llwrCanonical(genesisPath, false) != nil || llwrCanonical(blocks, false) != nil {
		return nil, errors.New("S08_RESUME_PATH")
	}
	info, err := os.Stat(f.root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("S08_RESUME_ROOT_MODE")
	}
	genesisRaw, err := readBounded(genesisPath)
	if err != nil || digest(genesisRaw) != request.GenesisSHA {
		return nil, errors.New("S08_RESUME_GENESIS")
	}
	genesis, _, err := loadGenesis(genesisRaw)
	if err != nil {
		return nil, errors.New("S08_RESUME_GENESIS")
	}
	capability, err := subsetCapabilityFor(genesis)
	if err != nil || capability != s08EmergencyRemovalCapability {
		return nil, errors.New("S08_RESUME_PROFILE")
	}
	// Exactly H1..H5 and their one already-promised H6 roster are retained.
	// Refuse higher, ambiguous, symlinked or unexpected files before loading keys.
	expected := make(map[string]bool)
	for h := 1; h <= 5; h++ {
		for _, kind := range []string{"block", "commit", "validators"} {
			expected[fmt.Sprintf("%s-%d.json", kind, h)] = true
		}
	}
	expected["validators-6.json"] = true
	entries, err := os.ReadDir(blocks)
	if err != nil || len(entries) != len(expected) {
		return nil, errors.New("S08_RESUME_HISTORY_FILES")
	}
	for _, entry := range entries {
		path := filepath.Join(blocks, entry.Name())
		info, err := entry.Info()
		if !expected[entry.Name()] || err != nil || !info.Mode().IsRegular() || llwrCanonical(path, false) != nil {
			return nil, errors.New("S08_RESUME_HISTORY_FILES")
		}
	}
	history := newEvidenceHistory(true)
	if err := runFromModeHistory(genesisPath, request.GenesisSHA, blocks, 5, nil, io.Discard, true, history); err != nil {
		return nil, fmt.Errorf("S08_RESUME_HISTORY: %w", err)
	}
	if history.lastBlock == nil || hex.EncodeToString(history.lastBlock.Hash()) != request.TipHash {
		return nil, errors.New("S08_RESUME_TIP")
	}
	resumed := s03Fixture{root: f.root, genesis: genesis, genesisSHA: request.GenesisSHA, height: 5, keys: make(map[string]ed25519.PrivKey, 4)}
	accepted := false
	defer func() {
		if !accepted {
			resumed.clearKeys()
		}
	}()
	original := make(map[string]bool)
	for _, member := range genesis.Validators {
		original[hex.EncodeToString(member.PubKey.Bytes())] = true
	}
	for _, seedHex := range request.Seeds {
		seed, err := llwrHex(seedHex, 32)
		if err != nil || len(seed) != 32 {
			clear(seed)
			return nil, errors.New("S08_RESUME_KEY")
		}
		key := ed25519.PrivKey(stded.NewKeyFromSeed(seed))
		clear(seed)
		address := string(key.PubKey().Address())
		if !original[hex.EncodeToString(key.PubKey().Bytes())] || resumed.keys[address] != nil {
			clear(key)
			return nil, errors.New("S08_RESUME_ORIGINAL_KEYS")
		}
		resumed.keys[address] = key
	}
	block, signed, err := s07ReadBlock(&resumed, 5)
	if err != nil {
		return nil, errors.New("S08_RESUME_TIP_READ")
	}
	resumed.previousID, resumed.previousCommit = block.BlockID, signed.Commit
	results := make([]*abci.ExecTxResult, len(block.Block.Txs))
	for i := range results {
		results[i] = &abci.ExecTxResult{}
	}
	resumed.previousResults = types.NewResults(results).Hash()
	resumed.roster = history.lastNext
	*f = resumed
	accepted = true
	return map[string]interface{}{"op": "resume_emergency_removal", "height": int64(5), "genesis_sha256": f.genesisSHA, "block_hash_hex": request.TipHash}, nil
}

func TestB10A6EnrollmentFiveNativeValidatorsUseSelectedCapability(t *testing.T) {
	f := s07FreshFixture(t)
	f.genesis = s08RemovalProfile(t, f, b10A6V2Schema, b10A6V2Profile)
	genesis, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), genesis, 0600) != nil {
		t.Fatal("selected fixture genesis", err)
	}
	f.genesisSHA = digest(genesis)
	key := ed25519.GenPrivKey()
	f.keys[string(key.PubKey().Address())] = key
	vals := append([]*types.Validator{}, f.roster.Validators...)
	vals = append(vals, types.NewValidator(key.PubKey(), 10))
	five := types.NewValidatorSet(vals)
	rows := evidenceSetWire(five)
	if _, err := setForKeyed(rows); err == nil {
		t.Fatal("historical default four-native limit widened")
	}
	if s07FixtureKeyedCapability(f.genesis) != b03AuthorityContinuityCapability {
		t.Fatal("genesis did not select continuity capability")
	}
	previous := f.roster
	current := f.roster
	for height := int64(2); height <= 4; height++ {
		seconds := int64(100 + 12*(height-1))
		request := s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash), Seconds: &seconds, Nanos: 123, Evidence: "none", CurrentKeyed: evidenceSetWire(current), NextKeyed: rows, PreviousKeyed: evidenceSetWire(previous)}
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s07Block(f, raw); err != nil {
			t.Fatal("actual selected native caller", height, err)
		}
		previous, current = current, five
	}
	if f.roster.Size() != 5 {
		t.Fatal("selected five-native inventory not retained")
	}
}
