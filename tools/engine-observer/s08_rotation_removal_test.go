package main

// Genuine signed offline COMPONENT DATA. The application independently checks
// the two administrative receipts, their schedules and stable-pool identity.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func s08RotationRemovalGenesis(t *testing.T, f *s03Fixture, schema, profile string) *types.GenesisDoc {
	t.Helper()
	g := *f.genesis
	roster := make([]map[string]string, len(g.Validators))
	for i, v := range g.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(v.PubKey.Bytes())}
	}
	descriptor, err := json.Marshal(map[string]interface{}{"schema_version": schema, "roster": roster, "staking": map[string]string{"local_profile_hex": profile}})
	if err != nil {
		t.Fatal(err)
	}
	g.AppState, err = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	if err != nil {
		t.Fatal(err)
	}
	return &g
}

func s08SelectRotationRemoval(t *testing.T, f *s03Fixture) {
	t.Helper()
	f.genesis = s08RotationRemovalGenesis(t, f, "cec-network-dpos-s08-rotation-removal-core-v1", s08RotationRemovalProfile)
	raw, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), raw, 0600) != nil {
		t.Fatal("rotation/removal genesis", err)
	}
	f.genesisSHA = digest(raw)
}

func TestS08RotationRemovalProfileAndReservedKeyBudget(t *testing.T) {
	f := s07FreshFixture(t)
	s08SelectRotationRemoval(t, f)
	capability, err := nativeCapabilityFor(f.genesis, true)
	if err != nil || capability != s08RotationCapability || checkKnownSubsetGenesis(f.genesis) == nil {
		t.Fatal("combined profile did not select the existing keyed capability", err)
	}
	for _, legacy := range [][2]string{
		{"cec-network-dpos-s08-rotation-core-v1", s08RotationProfile},
		{"cec-network-dpos-s08-emergency-removal-core-v1", s08EmergencyRemovalProfile},
		{"cec-network-dpos-s08-retirement-core-v1", s08RetirementProfile},
		{"cec-network-dpos-s07-core-v1", s07KnownSubsetProfile},
		{"cec-network-dpos-s06-local-v3", s06KnownSubsetProfile},
	} {
		for _, pair := range [][2]string{{legacy[0], s08RotationRemovalProfile}, {"cec-network-dpos-s08-rotation-removal-core-v1", legacy[1]}} {
			g := s08RotationRemovalGenesis(t, f, pair[0], pair[1])
			if checkRotationGenesis(g) == nil || checkKnownSubsetGenesis(g) == nil {
				t.Fatal("crossed schema/profile accepted", pair)
			}
		}
	}

	// A successor reserved by the application but prevented from ever emitting
	// still consumes the fifth retained key. It cannot be replaced or reenter.
	initial := evidenceSetWire(f.roster)
	three, err := setForKeyed(initial[1:])
	if err != nil {
		t.Fatal(err)
	}
	reserved, second := ed25519.GenPrivKey(), ed25519.GenPrivKey()
	defer clear(reserved)
	defer clear(second)
	p := nativePrefix{CurrentValidators: initial, NextValidators: evidenceSetWire(three), PreviousValidators: initial,
		RotationUsedKeys: append(newRotationKeyHistory(f.genesis).keys(), hex.EncodeToString(reserved.PubKey().Bytes()))}
	sort.Strings(p.RotationUsedKeys)
	h, err := rotationHistoryFromPrefix(f.genesis, p, three)
	if err != nil || len(h.keys()) != 5 || h.transition(f.roster, three) != nil {
		t.Fatal("reserved never-active successor was lost", err)
	}
	for _, key := range []ed25519.PrivKey{reserved, second} {
		rows := evidenceSetWire(three)
		rows[0].ConsensusKey = hex.EncodeToString(key.PubKey().Bytes())
		candidate, err := setForKeyed(s08Sorted(rows))
		if err != nil || h.transition(three, candidate) == nil {
			t.Fatal("reserved successor return or second new key accepted", err)
		}
	}
	if h.transition(three, f.roster) == nil {
		t.Fatal("removed original returned")
	}
	two, err := setForKeyed(initial[2:])
	if err != nil || h.transition(three, two) != nil {
		t.Fatal("later genuine-security subset was suppressed", err)
	}
}

func TestS08RotationRemovalSignedHistoryLastCommitAndHistoricalEvidence(t *testing.T) {
	f := s07FreshFixture(t)
	s08SelectRotationRemoval(t, f)
	original := evidenceSetWire(f.roster)
	old := original[0].ConsensusKey
	successor := ed25519.GenPrivKey()
	f.keys[string(successor.PubKey().Address())] = successor
	successorHex := hex.EncodeToString(successor.PubKey().Bytes())
	rotated := append([]evidenceValidator(nil), original...)
	rotated[0].ConsensusKey = successorHex
	rotated = s08Sorted(rotated)
	removed := append([]evidenceValidator(nil), original[1:]...)
	// Later security may exclude another pool and leave two native members.
	two := append([]evidenceValidator(nil), original[2:]...)
	at := func(height int64) []evidenceValidator {
		switch {
		case height >= 13:
			return two
		case height >= 10:
			return removed
		case height >= 7:
			return rotated
		default:
			return original
		}
	}
	for height := int64(2); height <= 13; height++ {
		request := s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash),
			CurrentKeyed: at(height), NextKeyed: at(height + 1), PreviousKeyed: at(height - 1)}
		if height == 12 {
			request.Evidence, request.Reference, request.DuplicateConsensus = "duplicate_vote", 6, old
		}
		raw, _ := json.Marshal(request)
		response, err := s07Block(f, raw)
		if err != nil {
			t.Fatalf("height %d: %v", height, err)
		}
		if height == 12 {
			rows := response.(map[string]interface{})["native_evidence"].([]observedEvidence)
			if len(rows) != 1 || rows[0].OffenseHeight != 6 || rows[0].FinalizedHeight != 12 || rows[0].Verification == nil || rows[0].Verification.Disposition != "verified_attributable_timely" || len(rows[0].Verification.Offenders) != 1 || rows[0].Verification.Offenders[0].ConsensusKey != old || rows[0].Verification.Offenders[0].AttributionHeight != 6 || rows[0].Verification.Offenders[0].Power != 10 {
				t.Fatal("pre-rotation old-key liability was lost after removal", rows)
			}
		}
	}
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	verify := func(end int64, prefix *nativePrefix, out io.Writer) error {
		return runFromCapabilityHistory(genesis, f.genesisSHA, blocks, end, prefix, out, false, true, newEvidenceHistory(prefix == nil))
	}
	var full bytes.Buffer
	if err := verify(13, nil, &full); err != nil {
		t.Fatal(err)
	}
	for _, height := range []int64{6, 7, 8, 9, 10, 11, 12, 13} {
		p := llwrSuffixPrefix(t, full.Bytes(), height)
		if !reflect.DeepEqual(p.CurrentValidators, at(height)) || !reflect.DeepEqual(p.NextValidators, at(height+1)) || !reflect.DeepEqual(p.PreviousValidators, at(height-1)) || len(p.RotationUsedKeys) != 5 {
			t.Fatal("current/next/previous keyed authority or finite history changed", height, p)
		}
	}
	tip := llwrSuffixPrefix(t, full.Bytes(), 13)
	tipSet, err := setForKeyed(tip.NextValidators)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := rotationHistoryFromPrefix(f.genesis, tip, tipSet)
	if err != nil {
		t.Fatal(err)
	}
	reentry := append([]evidenceValidator(nil), tip.NextValidators...)
	reentry[0].ConsensusKey = successorHex
	reentrySet, err := setForKeyed(s08Sorted(reentry))
	if err != nil || retained.transition(tipSet, reentrySet) == nil {
		t.Fatal("removed effective successor reentered without expansion", err)
	}
	for _, height := range []int64{7, 8, 10, 11} {
		block, _, err := s07ReadBlock(f, height)
		last, lastErr := setForKeyed(at(height - 1))
		if err != nil || lastErr != nil || last.VerifyCommit(f.genesis.ChainID, block.Block.LastBlockID, height-1, block.Block.LastCommit) != nil || len(block.Block.LastCommit.Signatures) != len(at(height-1)) {
			t.Fatal("LastCommit lost lag across replacement/removal", height, err, lastErr)
		}
		if height == 7 || height == 10 {
			current, _ := setForKeyed(at(height))
			if current.VerifyCommit(f.genesis.ChainID, block.Block.LastBlockID, height-1, block.Block.LastCommit) == nil {
				t.Fatal("LastCommit accepted effective rather than previous authority", height)
			}
		}
		prefix := llwrSuffixPrefix(t, full.Bytes(), height)
		var suffix bytes.Buffer
		if err := verify(13, &prefix, &suffix); err != nil || !reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), 13), llwrSuffixPrefix(t, suffix.Bytes(), 13)) {
			t.Fatal("combined suffix differs from full keyed replay", height, err)
		}
	}
	if runFromMode(genesis, f.genesisSHA, blocks, 13, nil, io.Discard, false) == nil || runFromMode(genesis, f.genesisSHA, blocks, 13, nil, io.Discard, true) == nil {
		t.Fatal("fixed or original-key subset accepted combined profile")
	}
	for _, extra := range [][]string{{"--s06-known-subset"}, {"--inspect-finalized-block"}, {"--verify-finalized-evidence"}, {"--rpc-url=http://127.0.0.1:1"}} {
		args := []string{"--cec-dpos-s08-rotation", "--genesis", genesis, "--genesis-sha256", f.genesisSHA}
		if observerCommand(append(args, extra...), bytes.NewReader(nil), io.Discard) == nil {
			t.Fatal("combined keyed capability admitted crossed/live mode", extra)
		}
	}
	for _, evidenceOnly := range []bool{false, true} {
		if err := inspectFinalizedBlockOutput(genesis, f.genesisSHA, "http://127.0.0.1:1", strings.Repeat("0", 64), 13, 0, 0, bytes.NewReader(nil), io.Discard, false, evidenceOnly); err == nil || !strings.Contains(err.Error(), "offline-only") {
			t.Fatal("unflagged combined profile reached live admission", evidenceOnly, err)
		}
	}
	for _, tc := range []struct {
		height int64
		absent bool
	}{{7, true}, {10, true}, {10, false}} {
		path := filepath.Join(blocks, fmt.Sprintf("commit-%d.json", tc.height))
		originalBytes, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, signed, err := s07ReadBlock(f, tc.height)
		if err != nil {
			t.Fatal(err)
		}
		if tc.absent {
			// Four-member half power and three-member exact 2/3 both refuse.
			signed.Commit.Signatures[0] = types.NewCommitSigAbsent()
			if tc.height == 7 {
				signed.Commit.Signatures[1] = types.NewCommitSigAbsent()
			}
		} else {
			signed.Commit.Signatures[0].Signature[0] ^= 1
		}
		raw, err := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: *signed, CanonicalCommit: true})
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("write invalid native certificate", err)
		}
		refused := verify(tc.height, nil, io.Discard) != nil
		if os.WriteFile(path, originalBytes, 0600) != nil || !refused {
			t.Fatal("strict signature/quorum refusal missing", tc)
		}
	}
}
