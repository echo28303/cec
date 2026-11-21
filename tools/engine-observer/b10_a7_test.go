package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

const a7ObserverFlag = "--cec-dpos-b10-a7-live-local"

func a7ObserverGenesis(t *testing.T, f *s03Fixture, schema, profile string) {
	t.Helper()
	f.genesis = s08RotationRemovalGenesis(t, f, schema, profile)
	raw, err := cmtjson.Marshal(f.genesis)
	if err != nil || os.WriteFile(filepath.Join(f.root, "engine-genesis.json"), raw, 0600) != nil {
		t.Fatal("observer fixture genesis", err)
	}
	f.genesisSHA = digest(raw)
}

func TestB10A7NativeObserverFinalizedRPCAndRetainedReplay(t *testing.T) {
	testLiveNativeObserver(t, a7ObserverFlag, b10A7LiveSchema, b10A7LiveProfile, false)
}

const a8ObserverFlag = "--cec-dpos-b10-a8-live-membership"

func TestB10A8MembershipObserverEntryAndSuccession(t *testing.T) {
	testLiveNativeObserver(t, a8ObserverFlag, b10A8MembershipSchema, b10A8MembershipProfile, true)
}

const s01ObserverFlag = "--cec-dpos-s01-candidate"

func TestDposS01CandidateObserverEntryAndSuccession(t *testing.T) {
	testLiveNativeObserver(t, s01ObserverFlag, dposS01Schema, dposS01Profile, true)
}

func TestDposS01CandidateObserverContext(t *testing.T) {
	f := s07FreshFixture(t)
	for _, test := range []struct {
		schema, profile string
		selector        knownSubsetCapability
	}{
		{b10A8MembershipSchema, b10A8MembershipProfile, dposS01CandidateCapability},
		{b10A8MembershipSchema, dposS01Profile, dposS01CandidateCapability},
		{dposS01Schema, b10A8MembershipProfile, dposS01CandidateCapability},
		{dposS01Schema, dposS01Profile, b10A8MembershipCapability},
		{dposS01Schema, dposS01Profile, 0},
	} {
		doc := s08RotationRemovalGenesis(t, f, test.schema, test.profile)
		if _, err := selectNativeCapability(doc, test.selector); err == nil {
			t.Fatal("crossed S01 native observer selection", test)
		}
	}
}

const s02ObserverFlag = "--cec-dpos-s02-candidate"

func TestDposS02CandidateObserverEntryAndSuccession(t *testing.T) {
	testLiveNativeObserver(t, s02ObserverFlag, dposS02Schema, dposS02Profile, true)
}

func TestDposS02CandidateObserverContext(t *testing.T) {
	f := s07FreshFixture(t)
	for _, test := range []struct {
		schema, profile string
		selector        knownSubsetCapability
	}{
		{dposS01Schema, dposS01Profile, dposS02CandidateCapability},
		{dposS01Schema, dposS02Profile, dposS02CandidateCapability},
		{dposS02Schema, dposS01Profile, dposS02CandidateCapability},
		{dposS02Schema, dposS02Profile, dposS01CandidateCapability},
		{dposS02Schema, dposS02Profile, 0},
	} {
		doc := s08RotationRemovalGenesis(t, f, test.schema, test.profile)
		if _, err := selectNativeCapability(doc, test.selector); err == nil {
			t.Fatal("crossed S02 native observer selection", test)
		}
	}
	if err := observerCommand([]string{s01ObserverFlag, s02ObserverFlag}, strings.NewReader(""), io.Discard); err == nil || err.Error() != "crossed native capabilities" {
		t.Fatal("S01 and S02 flags must be mutually exclusive", err)
	}
}

func testLiveNativeObserver(t *testing.T, selector, schema, profile string, rotate bool) {
	t.Helper()
	f := s07FreshFixture(t)
	// The signed fixture producer uses the historical descriptor. Test the
	// selected observer envelope with the same four keys and native blocks.
	a7ObserverGenesis(t, f, b03AuthorityContinuitySchema, b03AuthorityContinuityProfile)
	original := evidenceSetWire(f.roster)
	newMember := ed25519.GenPrivKey()
	f.keys[string(newMember.PubKey().Address())] = newMember
	expanded := s08Sorted(append(append([]evidenceValidator{}, original...),
		evidenceValidator{hex.EncodeToString(newMember.PubKey().Bytes()), 10}))
	lastHeight := int64(8)
	heights := []int64{1, 6, 7, 8}
	var rotated []evidenceValidator
	if rotate {
		successor := ed25519.GenPrivKey()
		f.keys[string(successor.PubKey().Address())] = successor
		rotated = s08Sorted(append(append([]evidenceValidator{}, original...),
			evidenceValidator{hex.EncodeToString(successor.PubKey().Bytes()), 10}))
		lastHeight = 10
		heights = append(heights, 9, 10)
	}
	at := func(height int64) []evidenceValidator {
		if rotate && height >= 9 {
			return rotated
		}
		if height >= 7 {
			return expanded
		}
		return original
	}
	for height := int64(2); height <= lastHeight; height++ {
		request := s07BlockRequest{Op: "block", Height: height, Header: strings.Repeat(fmt.Sprintf("%02x", height), 32),
			CurrentKeyed: at(height), NextKeyed: at(height + 1), PreviousKeyed: at(height - 1)}
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s07Block(f, raw); err != nil {
			t.Fatalf("signed fixture height %d: %v", height, err)
		}
	}
	a7ObserverGenesis(t, f, schema, profile)

	directory := filepath.Join(f.root, "blocks")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/block" {
			http.Error(w, "only finalized block bytes are available", http.StatusNotFound)
			return
		}
		raw, err := os.ReadFile(filepath.Join(directory, "block-"+r.URL.Query().Get("height")+".json"))
		if err != nil {
			http.Error(w, "missing public fixture", http.StatusNotFound)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	base := []string{"--genesis", filepath.Join(f.root, "engine-genesis.json"), "--genesis-sha256", f.genesisSHA}
	for _, height := range heights {
		block, _, err := s07ReadBlock(f, height)
		if err != nil {
			t.Fatal(err)
		}
		args := append(append([]string{}, base...), "--height", fmt.Sprint(height),
			"--expected-block-hash", hex.EncodeToString(block.Block.Hash()), "--time-seconds", fmt.Sprint(block.Block.Time.Unix()),
			"--time-nanos", fmt.Sprint(block.Block.Time.Nanosecond()))
		last := at(height - 1)
		if height == 1 {
			last = []evidenceValidator{}
		}
		authority := map[string]interface{}{"current_validators": at(height), "next_validators": at(height + 1),
			"last_commit_validators": last, "app_hash_hex": hex.EncodeToString(block.Block.AppHash)}
		call := func(flags ...string) ([]byte, error) {
			t.Helper()
			raw, err := json.Marshal(authority)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = observerCommand(append(append([]string{}, args...), flags...), bytes.NewReader(raw), &out)
			return out.Bytes(), err
		}
		batch, err := call(selector, "--verify-finalized-evidence", "--rpc-url", server.URL)
		var result struct {
			Current []evidenceValidator `json:"current_validators"`
			Next    []evidenceValidator `json:"next_validators"`
		}
		if err != nil || len(batch) < 16 || batch[8] != 1 ||
			int(binary.BigEndian.Uint32(batch[12:16])) != len(batch)-16 ||
			json.Unmarshal(batch[16:], &result) != nil ||
			!reflect.DeepEqual(result.Current, at(height)) || !reflect.DeepEqual(result.Next, at(height+1)) {
			t.Fatalf("finalized RPC evidence batch height %d: %v", height, err)
		}
		if height == 7 || rotate && height == 9 {
			crossed := a8ObserverFlag
			if rotate {
				crossed = a7ObserverFlag
			}
			for _, legacy := range [][]string{{}, {crossed}, {"--cec-dpos-b03-authority-continuity"}, {selector, "--s06-known-subset"}, {s01ObserverFlag, a8ObserverFlag}} {
				if out, err := call(append(legacy, "--verify-finalized-evidence", "--rpc-url", server.URL)...); err == nil || len(out) != 0 {
					t.Fatal("crossed live selector produced output", legacy, err)
				}
			}
			if out, err := call(selector, "--inspect-finalized-block", "--blocks", directory); err != nil ||
				len(out) < 16 || out[8] != 2 {
				t.Fatal("stopped source verification", err)
			}
			authority["last_commit_validators"] = at(height)
			if out, err := call(selector, "--verify-finalized-evidence", "--rpc-url", server.URL); err == nil || len(out) != 0 {
				t.Fatal("target set impersonated previous commit authority")
			}
		}
	}
	replay := append(base, selector, "--stream-v2", "--height", fmt.Sprint(lastHeight), "--blocks", directory)
	var full, suffix bytes.Buffer
	if err := observerCommand(replay, bytes.NewReader(nil), &full); err != nil {
		t.Fatal("full signed replay", err)
	}
	continuation := llwrSuffixPrefix(t, full.Bytes(), 6)
	prefix, err := json.Marshal(continuation)
	if err != nil {
		t.Fatal(err)
	}
	if err := observerCommand(append(replay, "--suffix"), bytes.NewReader(prefix), &suffix); err != nil ||
		!reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), lastHeight), llwrSuffixPrefix(t, suffix.Bytes(), lastHeight)) {
		t.Fatal("suffix differs from full replay", err)
	}
}

func TestB10A7NativeObserverWidthAndContext(t *testing.T) {
	f := s07FreshFixture(t)
	a7ObserverGenesis(t, f, b10A7LiveSchema, b10A7LiveProfile)
	for _, pair := range [][2]string{
		{b10A6V2Schema, b10A6V2Profile}, {b10A7LiveSchema, b10A6V2Profile}, {b10A6V2Schema, b10A7LiveProfile},
	} {
		if _, err := selectNativeCapability(s08RotationRemovalGenesis(t, f, pair[0], pair[1]), b10A7LiveCapability); err == nil {
			t.Fatal("crossed descriptor selects A7 observer", pair)
		}
	}
	makeRows := func(group, width int) []evidenceValidator {
		rows := make([]evidenceValidator, width)
		for i := range rows {
			var public [32]byte
			public[0], public[1] = byte(group), byte(i)
			rows[i] = evidenceValidator{hex.EncodeToString(public[:]), 10}
		}
		return rows
	}
	current, err := setForKeyedSelected(makeRows(1, 32), b10A7LiveCapability)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setForKeyedSelected(makeRows(1, 33), b10A7LiveCapability); err == nil {
		t.Fatal("33-member live authority accepted")
	}
	history := newRotationKeyHistory(f.genesis)
	for group := 2; group <= 9; group++ {
		next, err := setForKeyedSelected(makeRows(group, 32), b10A7LiveCapability)
		if err != nil || history.transition(current, next) != nil {
			t.Fatal("A7 still bounds accumulated keys by the B03 lifetime map", group, err)
		}
		current = next
	}
	p := nativePrefix{CurrentValidators: makeRows(1, 32), NextValidators: makeRows(2, 32), PreviousValidators: makeRows(3, 32)}
	p.RotationUsedKeys = history.prefixKeys(f.genesis, p)
	if len(p.RotationUsedKeys) != 100 {
		t.Fatal("A7 window did not retain the four genesis keys and three disjoint 32-member sets")
	}
	if _, err := rotationHistoryFromPrefix(f.genesis, p, current); err != nil {
		t.Fatal("exact bounded prefix refused", err)
	}
	p.RotationUsedKeys = p.RotationUsedKeys[1:]
	if _, err := rotationHistoryFromPrefix(f.genesis, p, current); err == nil {
		t.Fatal("omitted window key accepted")
	}

	directory := t.TempDir()
	path := filepath.Join(directory, "validators-7.json")
	write := func(rows []evidenceValidator) *types.ValidatorSet {
		t.Helper()
		validators := make([]*types.Validator, len(rows))
		for i, row := range rows {
			public, err := hex.DecodeString(row.ConsensusKey)
			if err != nil {
				t.Fatal(err)
			}
			validators[i] = types.NewValidator(ed25519.PubKey(public), row.Power)
		}
		set := types.NewValidatorSet(validators)
		raw, err := cmtjson.Marshal(rpctypes.ResultValidators{BlockHeight: 7, Validators: set.Validators, Count: len(rows), Total: len(rows)})
		if err != nil || os.WriteFile(path, raw, 0600) != nil {
			t.Fatal("validator export fixture", err)
		}
		return set
	}
	for _, width := range []int{32, 33} {
		want := write(makeRows(1, width))
		actual, _, err := loadRotationValidatorsSelected(directory, 7, want.Hash(), nil, b10A7LiveCapability)
		if (err == nil) != (width == 32) || err == nil && !bytes.Equal(actual.Hash(), want.Hash()) {
			t.Fatalf("A7 stopped width %d: %v", width, err)
		}
	}
	// Failed selection must never reach block input.
	if err := observerCommand([]string{a7ObserverFlag, "--verify-evidence", "--genesis", filepath.Join(f.root, "engine-genesis.json"),
		"--genesis-sha256", strings.Repeat("0", 64), "--blocks", directory, "--height", "7"}, bytes.NewReader(nil), io.Discard); err == nil {
		t.Fatal("A7 observer accepted wrong pinned genesis")
	}
}

func TestB10A8MembershipObserverWidthAndContext(t *testing.T) {
	f := s07FreshFixture(t)
	for _, pair := range [][2]string{
		{b10A7LiveSchema, b10A7LiveProfile},
		{b10A8MembershipSchema, b10A7LiveProfile},
		{b10A7LiveSchema, b10A8MembershipProfile},
	} {
		if _, err := selectNativeCapability(s08RotationRemovalGenesis(t, f, pair[0], pair[1]), b10A8MembershipCapability); err == nil {
			t.Fatal("crossed descriptor selects A8 observer", pair)
		}
	}
	rows := evidenceSetWire(f.roster)
	for i := 0; i < 2; i++ {
		rows = append(rows, evidenceValidator{hex.EncodeToString(ed25519.GenPrivKey().PubKey().Bytes()), 10})
	}
	rows = s08Sorted(rows)
	if _, err := setForKeyedSelected(rows[:5], b10A8MembershipCapability); err != nil {
		t.Fatal("five active keys refused", err)
	}
	if _, err := setForKeyedSelected(rows, b10A8MembershipCapability); err == nil {
		t.Fatal("simultaneous entrant and successor admitted as six active keys")
	}
}
