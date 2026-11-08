package main

// Genuine fresh-key, native-format COMPONENT DATA. This is not live consensus.
import (
	"bufio"
	"bytes"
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
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	engineevidence "github.com/cometbft/cometbft/evidence"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func s07Evidence(f *s03Fixture, kind string) ([]types.Evidence, error) {
	if kind == "" || kind == "none" {
		return nil, nil
	}
	raw, err := os.ReadFile(filepath.Join(f.root, "blocks/block-1.json"))
	if err != nil {
		return nil, err
	}
	var original rpctypes.ResultBlock
	if cmtjson.Unmarshal(raw, &original) != nil {
		return nil, errors.New("S07_REFERENCE_BLOCK")
	}
	raw, err = os.ReadFile(filepath.Join(f.root, "blocks/commit-1.json"))
	if err != nil {
		return nil, err
	}
	var signed rpctypes.ResultCommit
	if cmtjson.Unmarshal(raw, &signed) != nil {
		return nil, errors.New("S07_REFERENCE_COMMIT")
	}
	// Change only nondeterministic header data: this is same-round equivocation,
	// not a claim that all conflicting-header participants are always malicious.
	header := original.Block.Header
	header.DataHash = bytes.Repeat([]byte{73}, 32)
	id := types.BlockID{Hash: header.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{74}, 32)}}
	commit, err := llwrCommit(f.genesis.ChainID, 1, id, f.roster, f.keys, original.Block.Time.Add(time.Second))
	if err != nil {
		return nil, err
	}
	if kind == "amnesia" {
		commit.Round = 1
		for i, v := range f.roster.Validators {
			vote := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: 1, BlockID: id, Timestamp: original.Block.Time.Add(time.Second), ValidatorAddress: v.Address, ValidatorIndex: int32(i)}
			vote.Signature, err = f.keys[string(v.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, vote.ToProto()))
			if err != nil {
				return nil, err
			}
			commit.Signatures[i] = vote.CommitSig()
		}
	}
	attack := &types.LightClientAttackEvidence{ConflictingBlock: &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &header, Commit: commit}, ValidatorSet: f.roster}, CommonHeight: 1, TotalVotingPower: f.roster.TotalVotingPower(), Timestamp: original.Block.Time}
	attack.ByzantineValidators = attack.GetByzantineValidators(f.roster, &signed.SignedHeader)
	val := f.roster.Validators[0]
	a := &types.Vote{Type: cmtproto.PrecommitType, Height: 1, Round: 0, BlockID: original.BlockID, Timestamp: original.Block.Time.Add(time.Second), ValidatorAddress: val.Address, ValidatorIndex: 0}
	b := *a
	b.BlockID = id
	a.Signature, err = f.keys[string(val.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, a.ToProto()))
	if err != nil {
		return nil, err
	}
	b.Signature, err = f.keys[string(val.Address)].Sign(types.VoteSignBytes(f.genesis.ChainID, b.ToProto()))
	if err != nil {
		return nil, err
	}
	dv, err := types.NewDuplicateVoteEvidence(a, &b, original.Block.Time, f.roster)
	if err != nil {
		return nil, err
	}
	switch kind {
	case "duplicate_vote":
		return []types.Evidence{dv}, nil
	case "light_client_attack", "amnesia":
		return []types.Evidence{attack}, nil
	case "both":
		return []types.Evidence{dv, attack}, nil
	default:
		return nil, errors.New("S07_EVIDENCE_CASE")
	}
}

func s07Block(f *s03Fixture, raw []byte) (interface{}, error) {
	var request struct {
		Op       string   `json:"op"`
		Height   int64    `json:"height"`
		Header   string   `json:"header_app_hash_hex"`
		Entries  []string `json:"entries_hex"`
		Evidence string   `json:"evidence_case"`
	}
	if llwrDecode(raw, &request) != nil {
		return nil, errors.New("S07_BLOCK_SHAPE")
	}
	clean, _ := json.Marshal(s03BlockRequest{request.Op, request.Height, request.Header, request.Entries})
	if _, err := f.block(clean); err != nil {
		return nil, err
	}
	evidence, err := s07Evidence(f, request.Evidence)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(f.root, "blocks", fmt.Sprintf("block-%d.json", f.height))
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var result rpctypes.ResultBlock
	if cmtjson.Unmarshal(encoded, &result) != nil {
		return nil, errors.New("S07_BLOCK_DECODE")
	}
	block := result.Block
	block.Evidence.Evidence = evidence
	block.EvidenceHash = block.Evidence.Evidence.Hash()
	if block.ValidateBasic() != nil {
		return nil, errors.New("S07_BLOCK_BASIC")
	}
	parts, err := block.MakePartSet(types.BlockPartSizeBytes)
	if err != nil {
		return nil, err
	}
	id := types.BlockID{Hash: block.Hash(), PartSetHeader: parts.Header()}
	commit, err := llwrCommit(f.genesis.ChainID, f.height, id, f.roster, f.keys, block.Time.Add(time.Second))
	if err != nil {
		return nil, err
	}
	encoded, err = cmtjson.Marshal(rpctypes.ResultBlock{BlockID: id, Block: block})
	if err != nil {
		return nil, err
	}
	if os.WriteFile(path, encoded, 0600) != nil {
		return nil, errors.New("S07_BLOCK_WRITE")
	}
	encoded, err = cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: types.SignedHeader{Header: &block.Header, Commit: commit}, CanonicalCommit: true})
	if err != nil {
		return nil, err
	}
	if os.WriteFile(filepath.Join(f.root, "blocks", fmt.Sprintf("commit-%d.json", f.height)), encoded, 0600) != nil {
		return nil, errors.New("S07_COMMIT_WRITE")
	}
	f.previousID, f.previousCommit = id, commit
	history := newEvidenceHistory(true)
	if err := runFromModeHistory(filepath.Join(f.root, "engine-genesis.json"), f.genesisSHA, filepath.Join(f.root, "blocks"), f.height, nil, io.Discard, false, history); err != nil {
		return nil, err
	}
	return map[string]interface{}{"op": "block", "height": f.height, "block_hash_hex": hex.EncodeToString(id.Hash), "time_seconds": block.Time.Unix(), "time_nanos": block.Time.Nanosecond(), "evidence_hash_hex": digest(block.EvidenceHash), "native_evidence": history.lastRows}, nil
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
	if err != nil || len(entries) != 0 {
		return errors.New("S07_ROOT_NOT_FRESH")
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
		switch op.Op {
		case "init":
			response, err = f.init(raw)
		case "block":
			response, err = s07Block(&f, raw)
		case "finish":
			response, err = f.finish(t, raw)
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
	if err != nil || missing[0].Verification.Disposition != "unresolved" {
		t.Fatal("missing history cleared", err)
	}
	h.entries[1] = ref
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
	liveHistory, err := finalizedEvidenceHistory(block, f.genesis, fetch, func(int64) (*types.ValidatorSet, error) { return f.roster, nil })
	if err != nil {
		t.Fatal(err)
	}
	liveRows, err := evidenceForChecked(block, liveHistory, f.genesis.ConsensusParams.Evidence)
	if err != nil || !reflect.DeepEqual(rows, liveRows) {
		t.Fatal("live/replay checked core differs", err)
	}
	// Exercise the actual live ABCI adapter against the same retained public
	// bytes, not merely a second call to its core.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/block":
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

func TestS07UnsupportedRemainsUnresolved(t *testing.T) {
	f := s07FreshFixture(t)
	block, h, _ := s07Checked(t, f, "duplicate_vote")
	block.Evidence.Evidence[0] = s07UnsupportedEvidence{block.Evidence.Evidence[0]}
	rows, err := evidenceForChecked(block, h, f.genesis.ConsensusParams.Evidence)
	if err != nil || rows[0].Verification.Disposition != "unresolved" || rows[0].Verification.UnresolvedReason != "unsupported_evidence_type" {
		t.Fatal("unknown category cleared", err)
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
