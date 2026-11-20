package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

var errA8FirstPrecommit = errors.New("A8_EXPORT_FIRST_PRECOMMIT_REFUSED")

func (o s12Options) a8() bool {
	return o.A8AuthorizationSHA256 != ""
}

func a8StoppedDiagnostic(err error) string {
	if errors.Is(err, errA8FirstPrecommit) {
		return errA8FirstPrecommit.Error() + "\n"
	}
	return strings.Replace(a7StoppedDiagnostic(err), "A7_", "A8_", 1)
}

type a8StoppedFloor struct {
	Parent             operationalFloor `json:"parent"`
	PreviousSetHash    string           `json:"previous_validators_hash_hex,omitempty"`
	CurrentSetHash     string           `json:"current_validators_hash_hex"`
	NextPlusOneSetHash string           `json:"next_plus_one_validators_hash_hex"`
}

type a8StoppedReport struct {
	s12Report
	AuthorizationSHA256 string                               `json:"authorization_sha256"`
	SourceCommit        string                               `json:"source_commit"`
	Floor               a8StoppedFloor                       `json:"floor"`
	PublicDatabases     map[string]map[string]a8DatabaseFile `json:"public_native_databases"`
	FirstPrecommit      *a8PrecommitEvidence                 `json:"first_precommit,omitempty"`
}

type a8DatabaseFile struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Mode   uint32 `json:"mode"`
}

// The owning stopped reader already verified these public sources before and
// after replay under the same lease. Bind a transfer to that exact file set.
func a8PublicDatabases(c *s12CaptureStore) map[string]map[string]a8DatabaseFile {
	databases := make(map[string]map[string]a8DatabaseFile, len(c.directories))
	for i, directory := range c.directories {
		files := make(map[string]a8DatabaseFile, len(c.before[i])-1)
		for name, f := range c.before[i] {
			if name != "." {
				files[name] = a8DatabaseFile{f.SHA256, f.Bytes, f.Mode & 0o777}
			}
		}
		databases[filepath.Base(directory)] = files
	}
	return databases
}

type a8PrecommitEvidence struct {
	KeyHex         string           `json:"key_hex"`
	Height         int64            `json:"height"`
	Round          int32            `json:"round"`
	Step           uint8            `json:"step"`
	BlockHash      string           `json:"block_hash_hex"`
	PartSetTotal   uint32           `json:"part_set_total"`
	PartSetHash    string           `json:"part_set_hash_hex"`
	KeyPower       int64            `json:"key_power"`
	TotalPower     int64            `json:"total_power"`
	SignedPower    int64            `json:"signed_power"`
	AuthorityFloor operationalFloor `json:"authority_floor"`
}

type a8FirstPrecommit struct {
	target    *types.Vote
	commit    *types.Commit
	authority *operationalAuthorityRecord
}

func loadA8FirstPrecommit(c *s12CaptureStore, key string, height int64) (*a8FirstPrecommit, error) {
	next := c.blocks.LoadBlock(height + 1)
	if next == nil || next.Height != height+1 || next.LastCommit == nil || next.LastCommit.Height != height ||
		!next.LastBlockID.Equals(next.LastCommit.BlockID) {
		return nil, errA8FirstPrecommit
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != ed25519.PubKeySize {
		return nil, errA8FirstPrecommit
	}
	address := ed25519.PubKey(raw).Address()
	for index, sig := range next.LastCommit.Signatures {
		if sig.BlockIDFlag == types.BlockIDFlagCommit && bytes.Equal(sig.ValidatorAddress, address) {
			return &a8FirstPrecommit{target: next.LastCommit.GetVote(int32(index)), commit: next.LastCommit}, nil
		}
	}
	return nil, errA8FirstPrecommit
}

// Only a COMMIT accepted by the owning Guard reader can be compared against
// the public LastCommit. Do not retain or emit the signed private response.
func (f *a8FirstPrecommit) observe(state *guard) error {
	r := state.operationalRetry
	if r == nil || r.kind != "vote" || r.floor.Height != f.target.Height-1 {
		return nil
	}
	response, err := state.decodeRequest(r.kind, r.response)
	if err != nil {
		return errA8FirstPrecommit
	}
	if !f.matchesVote(response.(*cmtproto.Vote)) {
		return nil
	}
	authority := *state.authority
	f.authority = &authority
	return nil
}

func (f *a8FirstPrecommit) matchesVote(vote *cmtproto.Vote) bool {
	id, err := types.BlockIDFromProto(&vote.BlockID)
	return err == nil && vote.Type == cmtproto.PrecommitType && vote.Height == f.target.Height &&
		vote.Round == f.target.Round && vote.ValidatorIndex == f.target.ValidatorIndex &&
		vote.Timestamp.Equal(f.target.Timestamp) && bytes.Equal(vote.ValidatorAddress, f.target.ValidatorAddress) &&
		bytes.Equal(vote.Signature, f.target.Signature) && id.Equals(f.target.BlockID)
}

func (f *a8FirstPrecommit) checkJournal(state *guard) error {
	if f.authority == nil || state.operationalRetry == nil ||
		state.operationalRetry.firstHeight != f.target.Height ||
		f.authority.ValidatorIndex != f.target.ValidatorIndex ||
		f.authority.RequestIdentity != a8PossessionIdentity(state.genesisPopIntent, state.genesisPopResult) {
		return errA8FirstPrecommit
	}
	return nil
}

func (f *a8FirstPrecommit) evidence(c *s12CaptureStore, sets []*types.ValidatorSet, member *a8Member, key string) (*a8PrecommitEvidence, error) {
	if member == nil {
		return nil, errA8FirstPrecommit
	}
	height := f.target.Height
	previous, current, next := sets[height-1], sets[height], sets[height+1]
	block := c.blocks.LoadBlock(height)
	parent := c.blocks.LoadBlockMeta(height - 1)
	floor := f.authority.Floor
	if block == nil || parent == nil || floor.Height != height-1 || !floor.matchesID(block.LastBlockID) ||
		!parent.BlockID.Equals(block.LastBlockID) || floor.AppHashHex != hex.EncodeToString(block.AppHash) ||
		f.authority.PreviousAppHashHex != hex.EncodeToString(parent.Header.AppHash) ||
		f.authority.ParentSetHashHex != hex.EncodeToString(previous.Hash()) ||
		floor.NextValidatorsHashHex != hex.EncodeToString(current.Hash()) ||
		f.authority.FutureSetHashHex != hex.EncodeToString(next.Hash()) ||
		operationalVerifyCommit(block, current, f.target.BlockID, f.commit) != nil {
		return nil, errA8FirstPrecommit
	}
	_, old := previous.GetByAddress(f.target.ValidatorAddress)
	index, signer := current.GetByAddress(f.target.ValidatorAddress)
	if old != nil || signer == nil || index != f.target.ValidatorIndex || hex.EncodeToString(signer.PubKey.Bytes()) != key {
		return nil, errA8FirstPrecommit
	}
	if member.Predecessor != "" {
		raw, err := hex.DecodeString(member.Predecessor)
		if err != nil || len(raw) != ed25519.PubKeySize {
			return nil, errA8FirstPrecommit
		}
		address := ed25519.PubKey(raw).Address()
		_, before := previous.GetByAddress(address)
		_, after := current.GetByAddress(address)
		if before == nil || after != nil {
			return nil, errA8FirstPrecommit
		}
	}
	// VerifyCommit authenticated every non-absent signature. Count only votes
	// for this BlockID. Comet caps total voting power at MaxInt64 / 8.
	var signed int64
	for i, sig := range f.commit.Signatures {
		if sig.BlockIDFlag == types.BlockIDFlagCommit {
			signed += current.Validators[i].VotingPower
		}
	}
	total := current.TotalVotingPower()
	if 3*(total-signer.VotingPower) > 2*total || 3*signed <= 2*total {
		return nil, errA8FirstPrecommit
	}
	id := f.target.BlockID
	return &a8PrecommitEvidence{
		KeyHex: key, Height: height, Round: f.target.Round, Step: 3,
		BlockHash: hex.EncodeToString(id.Hash), PartSetTotal: id.PartSetHeader.Total,
		PartSetHash: hex.EncodeToString(id.PartSetHeader.Hash),
		KeyPower:    signer.VotingPower, TotalPower: total, SignedPower: signed, AuthorityFloor: floor,
	}, nil
}
