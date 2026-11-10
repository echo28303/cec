package main

// Offline COMPONENT fixtures only. No native signer history or service is used.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	"github.com/cometbft/cometbft/types"
)

func s08SelectProfile(t *testing.T, f *s03Fixture) {
	t.Helper()
	roster := make([]map[string]string, len(f.genesis.Validators))
	for i, v := range f.genesis.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes())}
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": "cec-network-dpos-s08-rotation-core-v1", "roster": roster, "staking": map[string]string{"local_profile_hex": s08RotationProfile}})
	f.genesis.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), raw, 0600) != nil {
		t.Fatal("rotation fixture genesis", err)
	}
	f.genesisSHA = digest(raw)
}
func s08Sorted(rows []evidenceValidator) []evidenceValidator {
	copyRows := append([]evidenceValidator(nil), rows...)
	sort.Slice(copyRows, func(i, j int) bool { return copyRows[i].ConsensusKey < copyRows[j].ConsensusKey })
	return copyRows
}
func TestS08RotationProfileAndFiniteKeyHistory(t *testing.T) {
	f := s07FreshFixture(t)
	s08SelectProfile(t, f)
	if checkRotationGenesis(f.genesis) != nil || checkKnownSubsetGenesis(f.genesis) == nil {
		t.Fatal("rotation capability was crossed with historical mode")
	}
	initial := f.roster
	rows := evidenceSetWire(initial)
	successor := ed25519.GenPrivKey()
	defer clear(successor)
	nextRows := append([]evidenceValidator(nil), rows...)
	nextRows[0].ConsensusKey = hex.EncodeToString(successor.PubKey().Bytes())
	next, err := setForKeyed(s08Sorted(nextRows))
	if err != nil {
		t.Fatal(err)
	}
	h := newRotationKeyHistory(f.genesis)
	if err := h.transition(initial, next); err != nil {
		t.Fatal(err)
	}
	if len(h.keys()) != 5 || h.transition(next, initial) == nil {
		t.Fatal("retired original key returned")
	}
	another := ed25519.GenPrivKey()
	defer clear(another)
	nextRows[1].ConsensusKey = hex.EncodeToString(another.PubKey().Bytes())
	twice, _ := setForKeyed(s08Sorted(nextRows))
	if h.transition(next, twice) == nil {
		t.Fatal("second successor accepted")
	}
	// Keyed vectors are canonical and cannot relabel a duplicate or zero key.
	badRows := append([]evidenceValidator(nil), rows...)
	badRows[1] = badRows[0]
	if _, err := setForKeyed(badRows); err == nil {
		t.Fatal("duplicate keyed authority")
	}
	badRows = append([]evidenceValidator(nil), rows...)
	badRows[0].Power = 0
	if _, err := setForKeyed(badRows); err == nil {
		t.Fatal("zero keyed authority")
	}
	// Exact crossed schema/profile must refuse independently of key count.
	s07SelectProfile(t, f)
	if checkRotationGenesis(f.genesis) == nil {
		t.Fatal("old profile accepted")
	}
}
func TestS08RotationSignedHistoryLastCommitAndHistoricalEvidence(t *testing.T) {
	f := s07FreshFixture(t)
	s08SelectProfile(t, f)
	original := evidenceSetWire(f.roster)
	old := original[0].ConsensusKey
	successor := ed25519.GenPrivKey()
	f.keys[string(successor.PubKey().Address())] = successor
	rotated := append([]evidenceValidator(nil), original...)
	rotated[0].ConsensusKey = hex.EncodeToString(successor.PubKey().Bytes())
	rotated = s08Sorted(rotated)
	for height := int64(2); height <= 5; height++ {
		current, next, previous := original, original, original
		if height >= 2 {
			next = rotated
		}
		if height >= 3 {
			current = rotated
		}
		if height >= 4 {
			previous = rotated
		}
		request := s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash), CurrentKeyed: current, NextKeyed: next, PreviousKeyed: previous}
		if height == 5 {
			request.Evidence = "duplicate_vote"
			request.Reference = 1
			request.DuplicateConsensus = old
		}
		raw, _ := json.Marshal(request)
		if _, err := s07Block(f, raw); err != nil {
			t.Fatalf("height %d: %v", height, err)
		}
	}
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	var full, suffix bytes.Buffer
	if err := runFromCapabilityHistory(genesis, f.genesisSHA, blocks, 5, nil, &full, false, true, newEvidenceHistory(true)); err != nil {
		t.Fatal(err)
	}
	prefix := llwrSuffixPrefix(t, full.Bytes(), 2)
	if err := runFromCapabilityHistory(genesis, f.genesisSHA, blocks, 5, &prefix, &suffix, false, true, newEvidenceHistory(false)); err != nil {
		t.Fatal(err)
	}
	tip := llwrSuffixPrefix(t, full.Bytes(), 5)
	suffixTip := llwrSuffixPrefix(t, suffix.Bytes(), 5)
	a, _ := json.Marshal(tip)
	b, _ := json.Marshal(suffixTip)
	if !bytes.Equal(a, b) {
		t.Fatal("suffix differs from full key history")
	}
	atE := llwrSuffixPrefix(t, full.Bytes(), 3)
	previous, _ := setForKeyed(atE.PreviousValidators)
	current, _ := setForKeyed(atE.CurrentValidators)
	if bytes.Equal(previous.Hash(), current.Hash()) {
		t.Fatal("E lost previous old-key authority")
	}
	history := newEvidenceHistory(true)
	if err := runFromCapabilityHistory(genesis, f.genesisSHA, blocks, 5, nil, io.Discard, false, true, history); err != nil || len(history.lastRows) != 1 {
		t.Fatal("historical old-key evidence", err)
	}
	if runFromMode(genesis, f.genesisSHA, blocks, 5, nil, io.Discard, true) == nil {
		t.Fatal("old subset mode admitted successor")
	}
	for _, extra := range [][]string{{"--s06-known-subset"}, {"--inspect-finalized-block"}, {"--verify-finalized-evidence"}, {"--rpc-url=http://127.0.0.1:1"}} {
		args := []string{"--cec-dpos-s08-rotation", "--genesis", genesis, "--genesis-sha256", f.genesisSHA}
		args = append(args, extra...)
		if observerCommand(args, bytes.NewReader(nil), io.Discard) == nil {
			t.Fatal("rotation admitted crossed/live mode", extra)
		}
	}
	// The genuine-signature refusal below changes a structurally valid signature.
	_, signed, err := s07ReadBlock(f, 5)
	if err != nil {
		t.Fatal(err)
	}
	// A changed native key set still requires strict weighted quorum.
	quorum := *signed.Commit
	quorum.Signatures = append([]types.CommitSig(nil), signed.Commit.Signatures...)
	quorum.Signatures[0], quorum.Signatures[1] = types.NewCommitSigAbsent(), types.NewCommitSigAbsent()
	if history.lastCurrent.VerifyCommit(f.genesis.ChainID, quorum.BlockID, 5, &quorum) == nil {
		t.Fatal("half-power quorum accepted")
	}
	signed.Commit.Signatures[0].Signature[0] ^= 1
	if history.lastCurrent.VerifyCommit(f.genesis.ChainID, signed.Commit.BlockID, 5, signed.Commit) == nil {
		t.Fatal("bad signature accepted")
	}
}

func TestS08RotationFifthSignerInitialization(t *testing.T) {
	original := s07FreshFixture(t)
	s08SelectProfile(t, original)
	successor := ed25519.GenPrivKey()
	defer clear(successor)
	request := s03InitRequest{Op: "init", ChainID: "cec-s08-fifth-signer", AppStateHex: hex.EncodeToString(original.genesis.AppState), AppHashHex: hex.EncodeToString(original.genesis.AppHash)}
	for _, v := range original.genesis.Validators {
		key := original.keys[string(v.Address)]
		request.Validators = append(request.Validators, struct {
			SeedHex string `json:"seed_hex"`
			Power   int64  `json:"power"`
		}{hex.EncodeToString(key[:32]), v.Power})
	}
	raw, _ := json.Marshal(request)
	defer clear(raw)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["successor_seed_hex"], _ = json.Marshal(hex.EncodeToString(successor[:32]))
	encoded, _ := json.Marshal(fields)
	defer clear(encoded)
	f := &s03Fixture{root: t.TempDir()}
	t.Cleanup(f.clearKeys)
	if _, err := s08FixtureInit(f, encoded); err != nil {
		t.Fatal(err)
	}
	if len(f.keys) != 5 || len(f.genesis.Validators) != 4 || f.roster.HasAddress(successor.PubKey().Address()) {
		t.Fatal("successor became initial authority")
	}
	// Duplicate key possession does not create a fifth identity.
	fields["successor_seed_hex"], _ = json.Marshal(request.Validators[0].SeedHex)
	duplicate, _ := json.Marshal(fields)
	defer clear(duplicate)
	other := &s03Fixture{root: t.TempDir()}
	t.Cleanup(other.clearKeys)
	if _, err := s08FixtureInit(other, duplicate); err == nil {
		t.Fatal("duplicate successor allowed")
	}
}
