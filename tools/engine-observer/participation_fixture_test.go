package main

// B09-only interactive component producer. Fresh supplied seeds stay in memory;
// the caller durably retains each request before it permits any test signature.
// This is not a service, native signer, recovery path, or production authority.
import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	"github.com/cometbft/cometbft/types"
)

func b09ParticipationFixtureBlock(f *s03Fixture, raw []byte) (interface{}, error) {
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &fields) != nil {
		return nil, errors.New("B09_BLOCK_FIELDS")
	}
	slot := "COMMIT"
	_, slotSupplied := fields["previous_slot"]
	_, consensusSupplied := fields["slot_consensus_hex"]
	var consensus string
	if value, ok := fields["previous_slot"]; ok && json.Unmarshal(value, &slot) != nil {
		return nil, errors.New("B09_PREVIOUS_SLOT")
	}
	if value, ok := fields["slot_consensus_hex"]; ok && json.Unmarshal(value, &consensus) != nil {
		return nil, errors.New("B09_SLOT_CONSENSUS")
	}
	if slot != "COMMIT" && slot != "NIL" && slot != "ABSENT" {
		return nil, errors.New("B09_PREVIOUS_SLOT")
	}
	var seconds int64
	var nanos int32
	value, present := fields["time_seconds"]
	if !present || json.Unmarshal(value, &seconds) != nil || seconds < 0 || seconds > 253402300799 {
		return nil, errors.New("B09_TIME_SECONDS")
	}
	if value, ok := fields["time_nanos"]; ok && json.Unmarshal(value, &nanos) != nil || nanos < 0 || nanos >= 1000000000 {
		return nil, errors.New("B09_TIME_NANOS")
	}
	for _, field := range []string{"previous_slot", "slot_consensus_hex", "time_seconds", "time_nanos"} {
		delete(fields, field)
	}
	stripped, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	defer clear(stripped)
	var request s07BlockRequest
	if llwrDecode(stripped, &request) != nil || f.genesis == nil || request.Op != "block" || request.Height != f.height+1 || request.Height > 15 {
		return nil, errors.New("B09_BLOCK_SHAPE")
	}
	at := time.Unix(seconds, int64(nanos)).UTC()
	if !at.Equal(f.genesis.GenesisTime.Add(time.Duration(request.Height-1) * 12 * time.Second)) {
		return nil, errors.New("B09_TWELVE_SECOND_BLOCK_TIME")
	}
	if request.Height == 1 {
		if slotSupplied || consensusSupplied {
			return nil, errors.New("B09_INITIAL_PREVIOUS_SLOT")
		}
		return s07Block(f, stripped)
	}
	// Load only this new public fixture's predecessor; no old native/private
	// state is accepted. s07Block owns the existing complete history checks.
	previous, _, err := s07ReadBlock(f, request.Height-1)
	if err != nil || !previous.BlockID.Equals(f.previousID) {
		return nil, errors.New("B09_PREVIOUS_BLOCK")
	}
	roster, err := s07RosterAt(f, request.Height-1)
	if err != nil {
		return nil, err
	}
	index := -1
	if consensus != "" {
		key, err := hex.DecodeString(consensus)
		if err != nil || len(key) != 32 || hex.EncodeToString(key) != consensus {
			return nil, errors.New("B09_SLOT_CONSENSUS")
		}
		for i, validator := range roster.Validators {
			if hex.EncodeToString(validator.PubKey.Bytes()) == consensus {
				index = i
			}
		}
		if index < 0 {
			return nil, errors.New("B09_SLOT_NOT_HISTORICALLY_EFFECTIVE")
		}
	}
	if slot != "COMMIT" && (index < 0 || (roster.TotalVotingPower()-roster.Validators[index].VotingPower)*3 <= roster.TotalVotingPower()*2) {
		return nil, errors.New("B09_SLOT_MUST_LEAVE_COMMIT_QUORUM")
	}
	var commit *types.Commit
	if slot == "COMMIT" {
		commit, err = llwrCommit(f.genesis.ChainID, request.Height-1, f.previousID, roster, f.keys, at)
		if err != nil {
			return nil, err
		}
	} else {
		// commit-h.json retains the genuine round-0 full certificate. A fresh
		// round 1 binds the successor's NIL/ABSENT choice without signing a
		// conflicting same-round vote. All present round-1 votes are genuine.
		commit = &types.Commit{Height: request.Height - 1, Round: 1, BlockID: f.previousID, Signatures: make([]types.CommitSig, len(roster.Validators))}
		for i, validator := range roster.Validators {
			if i == index && slot == "ABSENT" {
				commit.Signatures[i] = types.NewCommitSigAbsent()
				continue
			}
			id := f.previousID
			if i == index {
				id = types.BlockID{}
			}
			vote := &types.Vote{Type: cmtproto.PrecommitType, Height: request.Height - 1, Round: 1,
				BlockID: id, Timestamp: at, ValidatorAddress: validator.Address, ValidatorIndex: int32(i)}
			key, exists := f.keys[string(validator.Address)]
			if !exists {
				return nil, errors.New("B09_FRESH_SIGNER_MISSING")
			}
			vote.Signature, err = key.Sign(types.VoteSignBytes(f.genesis.ChainID, vote.ToProto()))
			if err != nil {
				return nil, err
			}
			commit.Signatures[i] = vote.CommitSig()
		}
	}
	if err := roster.VerifyCommit(f.genesis.ChainID, f.previousID, request.Height-1, commit); err != nil {
		return nil, err
	}
	f.previousCommit = commit
	return s07Block(f, stripped)
}

func b09RunParticipationFixture(root string, input io.Reader, output io.Writer) error {
	if llwrCanonical(root, false) != nil {
		return errors.New("B09_ROOT")
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return errors.New("B09_ROOT_MODE")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		return errors.New("B09_ROOT_NOT_FRESH")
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
			return errors.New("B09_INPUT_BOUND")
		}
		var operation struct {
			Op string `json:"op"`
		}
		if json.Unmarshal(raw, &operation) != nil {
			clear(raw)
			return errors.New("B09_REQUEST")
		}
		var response interface{}
		switch operation.Op {
		case "init":
			response, err = s08FixtureInit(&f, raw)
			if err == nil {
				if _, err = selectNativeCapability(f.genesis, b03AuthorityContinuityCapability); err == nil {
					response.(map[string]interface{})["native_evidence_params"] = s07NativeEvidenceParams(&f)
				}
			}
		case "block":
			response, err = b09ParticipationFixtureBlock(&f, raw)
		case "finish":
			var finish struct {
				Op string `json:"op"`
			}
			if llwrDecode(raw, &finish) != nil || f.genesis == nil || f.height != 15 {
				err = errors.New("B09_FINISH_SHAPE")
			} else {
				// The parent validates the complete native/CEC observation once.
				response = map[string]interface{}{"op": "finish", "height": f.height}
			}
		default:
			err = errors.New("B09_OPERATION")
		}
		clear(raw)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(response)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(output, "S07:%s\n", encoded); err != nil {
			return err
		}
		if operation.Op == "finish" {
			return nil
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return errors.New("B09_INPUT_CLOSED")
}

func TestB09SignedParticipationFixture(t *testing.T) {
	root := os.Getenv("CEC_B09_SIGNED_ROOT")
	if root == "" {
		t.Skip("explicit fresh B09 signed public fixture only")
	}
	if err := b09RunParticipationFixture(root, os.Stdin, os.Stdout); err != nil {
		t.Fatal(err)
	}
}
