package main

import (
	"bytes"
	stded "crypto/ed25519"
	"crypto/rand"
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

	cmted "github.com/cometbft/cometbft/crypto/ed25519"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	rpctypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"
)

// Genuine signed native-format component data, never a live consensus claim.
// The actual staking action and H+2 schedule remain the Rust ledger's boundary.
func TestSwapsS18FixedFourPowerTransition(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	f := s03Fixture{root: root, genesisTime: time.Unix(1700000000, 123).UTC(),
		blockInterval: 12 * time.Second, maximumHeight: 4, dynamicPowers: true}
	defer f.clearKeys()
	request := s03InitRequest{Op: "init", ChainID: "swaps-s18-observer-component", AppHashHex: strings.Repeat("01", 32)}
	roster := make([]map[string]string, 0, 4)
	for i := 0; i < 4; i++ {
		seed := make([]byte, 32)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		key := stded.NewKeyFromSeed(seed)
		roster = append(roster, map[string]string{"comet_public_key_hex": hex.EncodeToString(key[32:])})
		request.Validators = append(request.Validators, struct {
			SeedHex string `json:"seed_hex"`
			Power   int64  `json:"power"`
		}{hex.EncodeToString(seed), int64(10 + i)})
		clear(seed)
		clear(key)
	}
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": swapsS18Schema, "roster": roster, "staking": map[string]string{"local_profile_hex": swapsS18Profile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	request.AppStateHex = hex.EncodeToString(app)
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.init(raw); err != nil {
		t.Fatal(err)
	}
	clear(raw)
	old := powersFor(f.genesis, f.roster)
	changed := append([]uint64(nil), old...)
	changed[0] += 20 // Also reorder Comet's internal power-sorted validator array.
	for h := int64(1); h <= 4; h++ {
		current, next := old, old
		if h >= 2 {
			next = changed
		}
		if h >= 3 {
			current = changed
		}
		raw, err := json.Marshal(s03BlockRequest{Op: "block", Height: h, HeaderAppHashHex: strings.Repeat("01", 32), EntriesHex: []string{}, CurrentPowers: current, NextPowers: next})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.block(raw); err != nil {
			t.Fatalf("signed block %d: %v", h, err)
		}
	}
	genesis := filepath.Join(root, "engine-genesis.json")
	blocks := filepath.Join(root, "blocks")
	base := []string{"--genesis", genesis, "--genesis-sha256", f.genesisSHA}
	const selected = "--cec-swaps-s18"
	replay := append(append([]string{}, base...), "--stream-v2", "--blocks", blocks, "--height", "4")
	var full bytes.Buffer
	if err := observerCommand(append(append([]string{}, replay...), selected), bytes.NewReader(nil), &full); err != nil {
		t.Fatal(err)
	}
	before := llwrSuffixPrefix(t, full.Bytes(), 2)
	after := llwrSuffixPrefix(t, full.Bytes(), 4)
	if before.Schema != "cec-native-prefix-v2" || !reflect.DeepEqual(before.CurrentPowers, old) || !reflect.DeepEqual(before.NextPowers, changed) || !reflect.DeepEqual(after.CurrentPowers, changed) || !reflect.DeepEqual(after.NextPowers, changed) {
		t.Fatal("signed current/next powers lost")
	}
	input, _ := json.Marshal(before)
	var suffix bytes.Buffer
	if err := observerCommand(append(append([]string{}, replay...), selected, "--suffix"), bytes.NewReader(input), &suffix); err != nil || !reflect.DeepEqual(after, llwrSuffixPrefix(t, suffix.Bytes(), 4)) {
		t.Fatal("signed successor suffix differs", err)
	}
	var initial bytes.Buffer
	if err := observerCommand(append(append([]string{}, base...), selected, "--inspect-prefix"), bytes.NewReader(nil), &initial); err != nil {
		t.Fatal("initial prefix", err)
	}
	for _, flag := range []string{"", "--s06-known-subset", "--cec-dpos-s08-rotation", "--cec-dpos-s08-operational-entry", "--cec-dpos-b03-authority-continuity"} {
		args := append([]string{}, replay...)
		if flag != "" {
			args = append(args, flag)
		}
		if err := observerCommand(args, bytes.NewReader(nil), io.Discard); err == nil {
			t.Fatal("crossed selection", flag)
		}
		if flag != "" && observerCommand(append(args, selected), bytes.NewReader(nil), io.Discard) == nil {
			t.Fatal("combined selection", flag)
		}
	}
	for _, h := range []int64{2, 3, 4} {
		data, err := os.ReadFile(filepath.Join(blocks, fmt.Sprintf("block-%d.json", h)))
		if err != nil {
			t.Fatal(err)
		}
		var result rpctypes.ResultBlock
		if err := cmtjson.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		block := result.Block
		current, next, last := old, changed, old
		if h >= 3 {
			current = changed
		}
		if h >= 4 {
			last = changed
		}
		authority := map[string]interface{}{"current_powers": current, "next_powers": next, "last_commit_powers": last, "app_hash_hex": hex.EncodeToString(block.AppHash)}
		args := append(append([]string{}, base...), selected, "--inspect-finalized-block", "--blocks", blocks, "--expected-block-hash", hex.EncodeToString(block.Hash()), "--height", fmt.Sprint(h), "--time-seconds", fmt.Sprint(block.Time.Unix()), "--time-nanos", fmt.Sprint(block.Time.Nanosecond()))
		call := func() error {
			input, _ := json.Marshal(authority)
			return observerCommand(args, bytes.NewReader(input), io.Discard)
		}
		if err := call(); err != nil {
			t.Fatalf("normal finalized inspection %d: %v", h, err)
		}
		if h == 3 {
			authority["last_commit_powers"] = changed
			if call() == nil {
				t.Fatal("new powers accepted for old LastCommit")
			}
			authority["last_commit_powers"] = last
			authority["current_powers"] = old
			if call() == nil {
				t.Fatal("old current authority accepted")
			}
			authority["current_powers"] = current
		}
		authority["next_powers"] = []uint64{0, 1, 1, 1}
		if call() == nil {
			t.Fatal("removed validator accepted")
		}
	}
	crossed := *f.genesis
	var selection map[string]interface{}
	if err := json.Unmarshal(descriptor, &selection); err != nil {
		t.Fatal(err)
	}
	selection["schema_version"] = s08OperationalEntrySchema
	descriptor, _ = json.Marshal(selection)
	crossed.AppState, _ = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	if _, err := selectNativeCapability(&crossed, swapsS18Capability); err == nil {
		t.Fatal("crossed schema/profile accepted")
	}
	// The normal fixed-cohort decoder rejects even a fully valid foreign key.
	validators, err := setForPowers(f.genesis, changed)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := stded.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	validators.Validators[0] = types.NewValidator(cmted.PrivKey(private).PubKey(), 1)
	validators = types.NewValidatorSet(validators.Validators)
	encoded, err := cmtjson.Marshal(rpctypes.ResultValidators{BlockHeight: 5, Validators: validators.Validators, Count: 4, Total: 4})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocks, "validators-5.json"), encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadNextValidators(blocks, 5, f.genesis, validators.Hash()); err == nil {
		t.Fatal("foreign key accepted into fixed cohort")
	}
}
