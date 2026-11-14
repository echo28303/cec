package main

// Fresh in-memory test keys and signed component data only. No node or signer
// state is opened. Canonical inclusion does not establish failure to sign.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func participationSelectB03(t *testing.T, f *s03Fixture) {
	t.Helper()
	roster := make([]map[string]string, len(f.genesis.Validators))
	for i, v := range f.genesis.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes())}
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b03AuthorityContinuitySchema, "roster": roster, "staking": map[string]string{"local_profile_hex": b03AuthorityContinuityProfile}})
	f.genesis.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), raw, 0600) != nil {
		t.Fatal("B03 genesis", err)
	}
	f.genesisSHA = digest(raw)
}

func participationArgs(f *s03Fixture, height int64) []string {
	return []string{"--stream-v2", "--cec-dpos-b03-authority-continuity", "--genesis", filepath.Join(f.root, "engine-genesis.json"), "--genesis-sha256", f.genesisSHA, "--blocks", filepath.Join(f.root, "blocks"), "--height", fmt.Sprint(height)}
}

func participationBlocks(t *testing.T, raw []byte) map[int64]*canonicalParticipation {
	t.Helper()
	decoder := newReplayTestDecoder(raw)
	result := make(map[int64]*canonicalParticipation)
	complete := false
	for {
		var row struct {
			Height    int64                   `json:"height"`
			Canonical *canonicalParticipation `json:"canonical_participation"`
		}
		err := decoder.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil || complete {
			t.Fatal("invalid participation frames", err)
		}
		if decoder.kind == 2 {
			result[row.Height] = row.Canonical
		}
		if decoder.kind == 3 {
			complete = true
		}
	}
	if !complete {
		t.Fatal("no successful terminal frame")
	}
	return result
}

func participationAddBlock(t *testing.T, f *s03Fixture, height int64, current, next, previous []evidenceValidator) {
	t.Helper()
	raw, _ := json.Marshal(s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash), CurrentKeyed: current, NextKeyed: next, PreviousKeyed: previous})
	if _, err := s07Block(f, raw); err != nil {
		t.Fatal("signed block", height, err)
	}
}

func TestParticipationCanonicalNilAbsentAndOptIn(t *testing.T) {
	for _, slot := range []string{"NIL", "ABSENT"} {
		t.Run(slot, func(t *testing.T) {
			f := s07FreshFixture(t)
			participationSelectB03(t, f)
			original := evidenceSetWire(f.roster)
			first, rpc, err := s07ReadBlock(f, 1)
			if err != nil {
				t.Fatal(err)
			}
			roster := f.roster
			index := len(roster.Validators) - 1
			// A different valid RPC round/signature set still certifies this header.
			// The signed successor selects this exact round and omitted/nil slot.
			canonical := &types.Commit{Height: 1, Round: 3, BlockID: first.BlockID, Signatures: make([]types.CommitSig, len(roster.Validators))}
			for i, validator := range roster.Validators {
				id := first.BlockID
				if i == index && slot == "ABSENT" {
					canonical.Signatures[i] = types.NewCommitSigAbsent()
					continue
				}
				if i == index {
					id = types.BlockID{}
				}
				vote := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: 3, BlockID: id, Timestamp: first.Block.Time.Add(time.Second), ValidatorAddress: validator.Address, ValidatorIndex: int32(i)}
				vote.Signature, err = f.keys[string(validator.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, vote.ToProto()))
				if err != nil {
					t.Fatal(err)
				}
				canonical.Signatures[i] = vote.CommitSig()
			}
			if err := roster.VerifyCommit(f.genesis.ChainID, first.BlockID, 1, canonical); err != nil {
				t.Fatal(err)
			}
			if rpc.Commit.Round == canonical.Round || rpc.Commit.Signatures[index].BlockIDFlag != types.BlockIDFlagCommit {
				t.Fatal("independent RPC certificate")
			}
			f.previousCommit = canonical
			participationAddBlock(t, f, 2, original, original, original)
			args := participationArgs(f, 2)
			var legacy, explicitFalse, opted, wrapped bytes.Buffer
			if err := observerCommand(args, bytes.NewReader(nil), &legacy); err != nil {
				t.Fatal(err)
			}
			if err := observerCommand(append(append([]string(nil), args...), "--participation-v1=false"), bytes.NewReader(nil), &explicitFalse); err != nil {
				t.Fatal(err)
			}
			if err := runFromSelectedHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), 2, nil, &wrapped, false, b03AuthorityContinuityCapability, newEvidenceHistory(true)); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(legacy.Bytes(), explicitFalse.Bytes()) || !bytes.Equal(legacy.Bytes(), wrapped.Bytes()) || bytes.Contains(legacy.Bytes(), []byte("canonical_participation")) {
				t.Fatal("default output changed")
			}
			if err := observerCommand(append(args, "--participation-v1"), bytes.NewReader(nil), &opted); err != nil {
				t.Fatal(err)
			}
			rows := participationBlocks(t, opted.Bytes())
			if rows[1] != nil || len(rows) != 2 {
				t.Fatal("H1 or tip manufactured a duty")
			}
			got := rows[2]
			if got == nil || got.Schema != "cec-native-canonical-participation-v1" || got.DutyHeight != 1 || got.Round != 3 || got.BlockHashHex != hex.EncodeToString(first.BlockID.Hash) || got.ValidatorsHashHex != hex.EncodeToString(roster.Hash()) || len(got.Slots) != len(roster.Validators) {
				t.Fatal("canonical duty binding", got)
			}
			byKey := make(map[string]canonicalParticipationSlot)
			for i, row := range got.Slots {
				if len(row.ConsensusHex) != 64 || row.ConsensusHex != strings.ToLower(row.ConsensusHex) || i > 0 && got.Slots[i-1].ConsensusHex >= row.ConsensusHex {
					t.Fatal("canonical key ordering")
				}
				byKey[row.ConsensusHex] = row
			}
			for i, val := range roster.Validators {
				want := "COMMIT"
				if i == index {
					want = slot
				}
				row, ok := byKey[hex.EncodeToString(val.PubKey.Bytes())]
				if !ok || row.Power != uint64(val.VotingPower) || row.Slot != want {
					t.Fatal("full previous roster slot", i, row)
				}
			}
			// Suffix uses its retained roster and does not reopen the earlier block.
			prefix := llwrSuffixPrefix(t, opted.Bytes(), 1)
			if os.Remove(filepath.Join(f.root, "blocks", "block-1.json")) != nil || os.Remove(filepath.Join(f.root, "blocks", "commit-1.json")) != nil {
				t.Fatal("remove disposable prefix files")
			}
			encoded, _ := json.Marshal(prefix)
			var suffix bytes.Buffer
			if err := observerCommand(append(participationArgs(f, 2), "--participation-v1", "--suffix"), bytes.NewReader(encoded), &suffix); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(participationBlocks(t, suffix.Bytes())[2], got) {
				t.Fatal("suffix canonical duty changed")
			}
		})
	}
}

func TestParticipationCurrentAuthorityHistoricalRotation(t *testing.T) {
	f := s07FreshFixture(t)
	participationSelectB03(t, f)
	original := evidenceSetWire(f.roster)
	key := ed25519.GenPrivKey()
	f.keys[string(key.PubKey().Address())] = key
	rotated := append([]evidenceValidator(nil), original...)
	oldKey := rotated[0].ConsensusKey
	rotated[0].ConsensusKey = hex.EncodeToString(key.PubKey().Bytes())
	newKey := rotated[0].ConsensusKey
	rotated = s08Sorted(rotated)
	participationAddBlock(t, f, 2, original, rotated, original)
	participationAddBlock(t, f, 3, rotated, rotated, original)
	participationAddBlock(t, f, 4, rotated, rotated, rotated)
	var out bytes.Buffer
	if err := observerCommand(append(participationArgs(f, 4), "--participation-v1"), bytes.NewReader(nil), &out); err != nil {
		t.Fatal(err)
	}
	rows := participationBlocks(t, out.Bytes())
	for height, old := range map[int64]bool{2: true, 3: true, 4: false} {
		keys := make(map[string]bool)
		for _, row := range rows[height].Slots {
			keys[row.ConsensusHex] = true
		}
		if keys[oldKey] != old || keys[newKey] == old {
			t.Fatal("used containing/current roster rather than historical duty roster", height)
		}
	}
}

func TestParticipationRejectsInvalidSignatureAfterQuorum(t *testing.T) {
	for _, nilSlot := range []bool{false, true} {
		t.Run(fmt.Sprint(nilSlot), func(t *testing.T) {
			f := s07FreshFixture(t)
			participationSelectB03(t, f)
			original := evidenceSetWire(f.roster)
			participationAddBlock(t, f, 2, original, original, original)
			block, _, err := s07ReadBlock(f, 2)
			if err != nil {
				t.Fatal(err)
			}
			index := len(f.roster.Validators) - 1
			if nilSlot {
				val := f.roster.Validators[index]
				vote := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: block.Block.LastCommit.Round, Timestamp: block.Block.Time, ValidatorAddress: val.Address, ValidatorIndex: int32(index)}
				vote.Signature, err = f.keys[string(val.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, vote.ToProto()))
				if err != nil {
					t.Fatal(err)
				}
				block.Block.LastCommit.Signatures[index] = vote.CommitSig()
			}
			block.Block.LastCommit.Signatures[index].Signature[0] ^= 1
			block.Block.LastCommitHash = block.Block.LastCommit.Hash()
			parts, err := block.Block.MakePartSet(types.BlockPartSizeBytes)
			if err != nil {
				t.Fatal(err)
			}
			block.BlockID = types.BlockID{Hash: block.Block.Hash(), PartSetHeader: parts.Header()}
			commit, err := llwrCommit(f.genesis.ChainID, 2, block.BlockID, f.roster, f.keys, block.Block.Time.Add(time.Second))
			if err != nil {
				t.Fatal(err)
			}
			for name, object := range map[string]interface{}{"block-2.json": block, "commit-2.json": &rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Block.Header, Commit: commit}, CanonicalCommit: true}} {
				raw, err := cmtjson.Marshal(object)
				if err != nil || os.WriteFile(filepath.Join(f.root, "blocks", name), raw, 0600) != nil {
					t.Fatal("bad signature fixture write", err)
				}
			}
			var out bytes.Buffer
			err = observerCommand(append(participationArgs(f, 2), "--participation-v1"), bytes.NewReader(nil), &out)
			if err == nil || !strings.Contains(err.Error(), "previous commit") || bytes.Contains(out.Bytes(), []byte("cec-native-observer-complete-v2")) || bytes.Contains(out.Bytes(), []byte("canonical_participation")) {
				t.Fatal("bad present signature published participation", err)
			}
		})
	}
}

func TestParticipationModeRefusals(t *testing.T) {
	for _, args := range [][]string{
		{"--participation-v1"}, {"--participation-v1=false", "--inspect-genesis"},
		{"--participation-v1", "--stream-v2", "--inspect-genesis"}, {"--participation-v1", "--stream-v2", "--inspect-prefix"},
		{"--participation-v1", "--stream-v2", "--inspect-finalized-block"}, {"--participation-v1", "--stream-v2", "--verify-evidence"},
		{"--participation-v1", "--stream-v2", "--verify-finalized-evidence"},
	} {
		var out bytes.Buffer
		if err := observerCommand(args, forbiddenPrefixRead{}, &out); err == nil || err.Error() != "participation-v1 requires stream-v2 replay" || out.Len() != 0 {
			t.Fatal("participation crossed mode", args, err)
		}
	}
}
