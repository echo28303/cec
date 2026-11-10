package main

// Offline COMPONENT verification only. The scripted subset schedule is DATA;
// Rust independently checks the application's R+2 schedule and operator request.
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

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

func s08RemovalProfile(t *testing.T, f *s03Fixture, schema, profile string) *types.GenesisDoc {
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

func TestS08EmergencyRemovalProfileAndRefusals(t *testing.T) {
	f := s07FreshFixture(t)
	g := s08RemovalProfile(t, f, "cec-network-dpos-s08-emergency-removal-core-v1", s08EmergencyRemovalProfile)
	capability, err := subsetCapabilityFor(g)
	if err != nil || capability != s08EmergencyRemovalCapability || checkRotationGenesis(g) == nil {
		t.Fatal("removal did not select its matched original-key subset contract", err)
	}
	three, err := setForPowersMode(g, []uint64{0, 10, 10, 10}, true)
	if err != nil {
		t.Fatal(err)
	}
	two, err := setForPowersMode(g, []uint64{0, 0, 10, 10}, true)
	if err != nil || knownSubsetTransition(g, f.roster, three) != nil || knownSubsetTransition(g, three, two) != nil {
		t.Fatal("later security removal to two was suppressed", err)
	}
	foreign := types.NewValidatorSet([]*types.Validator{types.NewValidator(ed25519.GenPrivKey().PubKey(), 10)})
	for _, pair := range [][2]*types.ValidatorSet{{three, f.roster}, {two, three}, {three, foreign}, {foreign, two}} {
		if knownSubsetTransition(g, pair[0], pair[1]) == nil {
			t.Fatal("reentry or foreign key accepted")
		}
	}
	for _, pair := range [][2]string{
		{"cec-network-dpos-s08-emergency-removal-core-v1", s08RetirementProfile},
		{"cec-network-dpos-s08-emergency-removal-core-v1", s08RotationProfile},
		{"cec-network-dpos-s08-emergency-removal-core-v1", s07KnownSubsetProfile},
		{"cec-network-dpos-s08-retirement-core-v1", s08EmergencyRemovalProfile},
		{"cec-network-dpos-s08-rotation-core-v1", s08EmergencyRemovalProfile},
		{"cec-network-dpos-s07-core-v1", s08EmergencyRemovalProfile},
		{"cec-network-dpos-s06-local-v3", s08EmergencyRemovalProfile},
	} {
		crossed := s08RemovalProfile(t, f, pair[0], pair[1])
		if checkKnownSubsetGenesis(crossed) == nil || checkRotationGenesis(crossed) == nil {
			t.Fatal("crossed schema/profile accepted", pair)
		}
	}
	// The selected two-member rule does not change the historical S06 minimum.
	s06 := s08RemovalProfile(t, f, "cec-network-dpos-s06-local-v3", s06KnownSubsetProfile)
	if _, err := setForPowersMode(s06, []uint64{0, 0, 10, 10}, true); err == nil {
		t.Fatal("removal widened S06")
	}
}

func TestS08EmergencyRemovalSignedHistoryLastCommitAndEvidence(t *testing.T) {
	f := s07FreshFixture(t)
	f.genesis = s08RemovalProfile(t, f, "cec-network-dpos-s08-emergency-removal-core-v1", s08EmergencyRemovalProfile)
	raw, err := cmtjson.Marshal(f.genesis)
	genesis, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	if err != nil || os.WriteFile(genesis, raw, 0600) != nil {
		t.Fatal("removal genesis", err)
	}
	f.genesisSHA = digest(raw)
	original := []uint64{10, 10, 10, 10}
	three, two := []uint64{0, 10, 10, 10}, []uint64{0, 0, 10, 10}
	removed := hex.EncodeToString(genesisKeys(f.genesis)[0].PubKey.Bytes())
	for height := int64(2); height <= 7; height++ {
		next := original
		if height >= 4 {
			next = three // E5, retaining the original H4 authority.
		}
		if height >= 6 {
			next = two // A later security exclusion is allowed independently.
		}
		request := s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash), Next: next}
		if height == 6 {
			request.Evidence, request.Reference, request.DuplicateConsensus = "duplicate_vote", 4, removed
		}
		raw, _ := json.Marshal(request)
		response, err := s07Block(f, raw)
		if err != nil {
			t.Fatal("signed removal history", height, err)
		}
		if height == 6 {
			rows := response.(map[string]interface{})["native_evidence"].([]observedEvidence)
			if len(rows) != 1 || rows[0].OffenseHeight != 4 || rows[0].FinalizedHeight != 6 || rows[0].Verification == nil || rows[0].Verification.Disposition != "verified_attributable_timely" || len(rows[0].Verification.Offenders) != 1 || rows[0].Verification.Offenders[0].ConsensusKey != removed || rows[0].Verification.Offenders[0].AttributionHeight != 4 || rows[0].Verification.Offenders[0].Power != 10 {
				t.Fatal("removed original key escaped genuine historical evidence", rows)
			}
		}
	}
	var full bytes.Buffer
	if err := runFromMode(genesis, f.genesisSHA, blocks, 7, nil, &full, true); err != nil {
		t.Fatal(err)
	}
	for height, want := range map[int64][]uint64{4: original, 5: three, 6: three, 7: two} {
		if got := llwrSuffixPrefix(t, full.Bytes(), height).CurrentPowers; !reflect.DeepEqual(got, want) {
			t.Fatal("effective original slots", height, got, want)
		}
	}
	for _, height := range []int64{5, 6} {
		block, _, err := s07ReadBlock(f, height)
		last, lastErr := s07RosterAt(f, height-1)
		if err != nil || lastErr != nil || last.VerifyCommit(f.genesis.ChainID, block.Block.LastBlockID, height-1, block.Block.LastCommit) != nil || len(block.Block.LastCommit.Signatures) != int(9-height) {
			t.Fatal("LastCommit lost the one-block authority lag", height, err, lastErr)
		}
		prefix := llwrSuffixPrefix(t, full.Bytes(), height)
		var suffix bytes.Buffer
		if err := runFromMode(genesis, f.genesisSHA, blocks, 7, &prefix, &suffix, true); err != nil || !reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), 7), llwrSuffixPrefix(t, suffix.Bytes(), 7)) {
			t.Fatal("removal suffix differs from full replay", height, err)
		}
	}
	if runFromMode(genesis, f.genesisSHA, blocks, 7, nil, io.Discard, false) == nil || runFromCapabilityHistory(genesis, f.genesisSHA, blocks, 7, nil, io.Discard, false, true, newEvidenceHistory(true)) == nil {
		t.Fatal("fixed or rotation mode accepted removal history")
	}
	for _, evidenceOnly := range []bool{false, true} {
		if err := inspectFinalizedBlockOutput(genesis, f.genesisSHA, "http://127.0.0.1:1", strings.Repeat("0", 64), 7, 0, 0, bytes.NewReader(nil), io.Discard, true, evidenceOnly); err == nil || !strings.Contains(err.Error(), "offline-only") {
			t.Fatal("offline profile reached live admission", evidenceOnly, err)
		}
	}
	for _, tc := range []struct {
		height int64
		absent bool
	}{{5, true}, {7, true}, {7, false}} {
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
			// Two of three equal-power signatures are exactly 2/3, not >2/3.
			signed.Commit.Signatures[len(signed.Commit.Signatures)-1] = types.NewCommitSigAbsent()
		} else {
			signed.Commit.Signatures[0].Signature[0] ^= 1
		}
		raw, _ := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: *signed, CanonicalCommit: true})
		if os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("write invalid certificate")
		}
		refused := runFromMode(genesis, f.genesisSHA, blocks, tc.height, nil, io.Discard, true) != nil
		if os.WriteFile(path, original, 0600) != nil || !refused {
			t.Fatal("strict signature/quorum refusal missing", tc)
		}
	}
}

func TestS08EmergencyRemovalResumeOriginalHistory(t *testing.T) {
	f := s07FreshFixture(t)
	f.genesis = s08RemovalProfile(t, f, "cec-network-dpos-s08-emergency-removal-core-v1", s08EmergencyRemovalProfile)
	genesisPath, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	genesisRaw, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(genesisPath, genesisRaw, 0600) != nil {
		t.Fatal("resume fixture genesis", err)
	}
	f.genesisSHA = digest(genesisRaw)
	for height := int64(2); height <= 5; height++ {
		next := []uint64{10, 10, 10, 10}
		if height >= 4 {
			next[0] = 0
		}
		raw, _ := json.Marshal(s07BlockRequest{Op: "block", Height: height, Header: hex.EncodeToString(f.genesis.AppHash), Next: next})
		if _, err := s07Block(f, raw); err != nil {
			t.Fatal("original signed fixture", height, err)
		}
	}
	tip, _, err := s07ReadBlock(f, 5)
	if err != nil {
		t.Fatal(err)
	}
	seeds := make([]string, 0, 4)
	for _, key := range f.keys {
		seeds = append(seeds, hex.EncodeToString(key[:32]))
	}
	defer func() {
		for i := range seeds {
			seeds[i] = ""
		}
	}()
	request := map[string]interface{}{"op": "resume_emergency_removal", "genesis_sha256": f.genesisSHA, "tip_block_hash_hex": hex.EncodeToString(tip.Block.Hash()), "native_key_seeds_hex": seeds}
	encode := func() []byte {
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal("resume encoding")
		}
		return raw
	}
	refuse := func(name string) {
		t.Helper()
		candidate := s03Fixture{root: f.root}
		raw := encode()
		defer clear(raw)
		if _, err := s08ResumeEmergencyRemoval(&candidate, raw); err == nil || candidate.genesis != nil || candidate.keys != nil || candidate.height != 0 {
			candidate.clearKeys()
			t.Fatal("resume refusal was not atomic", name)
		}
	}
	for _, field := range []string{"genesis_sha256", "tip_block_hash_hex"} {
		original := request[field]
		request[field] = strings.Repeat("0", 64)
		refuse(field)
		request[field] = original
	}
	request["native_key_seeds_hex"] = seeds[:3]
	refuse("missing original key")
	badSeeds := append([]string(nil), seeds...)
	badSeeds[0] = badSeeds[1]
	request["native_key_seeds_hex"] = badSeeds
	refuse("duplicate original key")
	badSeeds[0] = strings.Repeat("0", 64)
	refuse("foreign original key")
	request["native_key_seeds_hex"] = seeds

	path := filepath.Join(blocks, "validators-4.json")
	saved, err := os.ReadFile(path)
	if err != nil || os.Remove(path) != nil {
		t.Fatal("missing history setup", err)
	}
	refuse("missing historical roster")
	if os.WriteFile(path, saved, 0600) != nil {
		t.Fatal("restore history")
	}
	path = filepath.Join(blocks, "block-6.json")
	if os.WriteFile(path, []byte(`{}`), 0600) != nil {
		t.Fatal("higher history setup")
	}
	refuse("higher history already exists")
	if os.Remove(path) != nil {
		t.Fatal("restore exact H5 boundary")
	}
	path = filepath.Join(blocks, "commit-5.json")
	saved, err = os.ReadFile(path)
	_, signed, readErr := s07ReadBlock(f, 5)
	if err != nil || readErr != nil {
		t.Fatal("signature setup", err, readErr)
	}
	signed.Commit.Signatures[0].Signature[0] ^= 1
	changed, _ := cmtjson.Marshal(rpctypes.ResultCommit{SignedHeader: *signed, CanonicalCommit: true})
	if os.WriteFile(path, changed, 0600) != nil {
		t.Fatal("changed history setup")
	}
	refuse("changed signature")
	if os.WriteFile(path, saved, 0600) != nil {
		t.Fatal("restore signature")
	}
	for _, pair := range [][2]string{
		{"cec-network-dpos-s08-retirement-core-v1", s08RetirementProfile},
		{"cec-network-dpos-s08-rotation-core-v1", s08RotationProfile},
		{"cec-network-dpos-s08-emergency-removal-core-v1", s08RetirementProfile},
	} {
		crossed := s08RemovalProfile(t, f, pair[0], pair[1])
		raw, _ := cmtjson.Marshal(crossed)
		if os.WriteFile(genesisPath, raw, 0600) != nil {
			t.Fatal("crossed profile setup")
		}
		request["genesis_sha256"] = digest(raw)
		refuse("old/crossed profile")
	}
	if os.WriteFile(genesisPath, genesisRaw, 0600) != nil {
		t.Fatal("restore original genesis")
	}
	request["genesis_sha256"] = f.genesisSHA

	before := map[string]string{genesisPath: digest(genesisRaw)}
	entries, err := os.ReadDir(blocks)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		path := filepath.Join(blocks, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path] = digest(raw)
	}
	// The worker accepts this operation on an existing root, while ordinary init
	// continues to refuse that root without overwriting its original genesis.
	raw := encode()
	defer clear(raw)
	if err := s07RunFixture(t, f.root, bytes.NewReader([]byte("{\"op\":\"init\"}\n")), io.Discard); err == nil {
		t.Fatal("ordinary init accepted retained history")
	}
	input := append(append([]byte(nil), raw...), []byte("\n{\"op\":\"finish\"}\n")...)
	defer clear(input)
	if err := s07RunFixture(t, f.root, bytes.NewReader(input), io.Discard); err != nil {
		t.Fatal("worker resume/finish", err)
	}
	resumed := s03Fixture{root: f.root}
	defer resumed.clearKeys()
	if _, err := s08ResumeEmergencyRemoval(&resumed, raw); err != nil {
		t.Fatal("resume original H5", err)
	}
	if resumed.height != 5 || resumed.genesisSHA != f.genesisSHA || !resumed.previousID.Equals(f.previousID) || !reflect.DeepEqual(resumed.previousCommit, f.previousCommit) || !bytes.Equal(resumed.previousResults, f.previousResults) || !bytes.Equal(resumed.roster.Hash(), f.roster.Hash()) || len(resumed.keys) != 4 {
		t.Fatal("resume did not restore exact original continuation")
	}
	if _, err := s08ResumeEmergencyRemoval(&resumed, raw); err == nil {
		t.Fatal("resume replaced an already loaded fixture")
	}
	blockRequest, _ := json.Marshal(s07BlockRequest{Op: "block", Height: 6, Header: hex.EncodeToString(f.genesis.AppHash), Next: []uint64{0, 10, 10, 10}})
	if _, err := s07Block(&resumed, blockRequest); err != nil {
		t.Fatal("original H6 continuation", err)
	}
	for path, want := range before {
		raw, err := os.ReadFile(path)
		if err != nil || digest(raw) != want {
			t.Fatal("resume rewrote retained public history", filepath.Base(path), err)
		}
	}
}
