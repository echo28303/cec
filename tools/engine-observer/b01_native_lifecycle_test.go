package main

import (
	"bytes"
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
)

const b01ObserverFlag = "--cec-dpos-b01-native-lifecycle"

func TestB01NativeLifecycleExactCapability(t *testing.T) {
	f := s07FreshFixture(t)
	g := s08RemovalProfile(t, f, b01NativeLifecycleSchema, b01NativeLifecycleProfile)
	capability, err := selectNativeCapability(g, b01NativeLifecycleCapability)
	if err != nil || capability != b01NativeLifecycleCapability {
		t.Fatal("exact B01 selector", err)
	}
	for _, keyed := range []knownSubsetCapability{0, s08RotationCapability, s08OperationalEntryCapability} {
		if _, err := selectNativeCapability(g, keyed); err == nil {
			t.Fatal("B01 admitted by another selector", keyed)
		}
	}
	for _, pair := range [][2]string{
		{s08OperationalEntrySchema, s08OperationalEntryProfile},
		{"cec-network-dpos-s08-retirement-core-v1", s08RetirementProfile},
		{"cec-network-dpos-s08-emergency-removal-core-v1", s08EmergencyRemovalProfile},
		{"cec-network-dpos-s08-rotation-core-v1", s08RotationProfile},
		{"cec-network-dpos-s08-rotation-removal-core-v1", s08RotationRemovalProfile},
		{b01NativeLifecycleSchema, s08OperationalEntryProfile},
		{s08OperationalEntrySchema, b01NativeLifecycleProfile},
		{b01NativeLifecycleSchema + "-other", b01NativeLifecycleProfile},
	} {
		if _, err := selectNativeCapability(s08RemovalProfile(t, f, pair[0], pair[1]), b01NativeLifecycleCapability); err == nil {
			t.Fatal("B01 admitted crossed/old descriptor", pair)
		}
	}
}

// Genuine native signatures over scripted component DATA, not executed native
// consensus or application receipts. Rust owns the checked action/timing join.
func TestB01NativeLifecycleSignedRemovalLiveAndReplay(t *testing.T) {
	for _, scenario := range []struct {
		name      string
		effective int64
		rotate    bool
	}{
		{"direct-R3-E5", 5, false},
		{"routine-H5-E7", 7, false},
		{"rotation-E7-removal-E8", 8, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := s07FreshFixture(t)
			f.genesis = s08RemovalProfile(t, f, b01NativeLifecycleSchema, b01NativeLifecycleProfile)
			raw, err := cmtjson.Marshal(f.genesis)
			genesisFile, blocks := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
			if err != nil || os.WriteFile(genesisFile, raw, 0600) != nil {
				t.Fatal("B01 genesis", err)
			}
			f.genesisSHA = digest(raw)
			original := evidenceSetWire(f.roster)
			rotated := append([]evidenceValidator(nil), original...)
			if scenario.rotate {
				successor := ed25519.GenPrivKey()
				f.keys[string(successor.PubKey().Address())] = successor
				rotated[0].ConsensusKey = hex.EncodeToString(successor.PubKey().Bytes())
				rotated = s08Sorted(rotated)
			}
			removed := original[0].ConsensusKey
			if scenario.rotate {
				for _, row := range rotated {
					found := false
					for _, old := range original {
						found = found || row.ConsensusKey == old.ConsensusKey
					}
					if !found {
						removed = row.ConsensusKey
					}
				}
			}
			three := []evidenceValidator{}
			for _, row := range rotated {
				if row.ConsensusKey != removed {
					three = append(three, row)
				}
			}
			at := func(h int64) []evidenceValidator {
				if h >= scenario.effective {
					return three
				}
				if scenario.rotate && h >= 7 {
					return rotated
				}
				return original
			}
			end := scenario.effective + 1
			for h := int64(2); h <= end; h++ {
				request := s07BlockRequest{Op: "block", Height: h, Header: strings.Repeat(fmt.Sprintf("%02x", h-1), 32),
					CurrentKeyed: at(h), NextKeyed: at(h + 1), PreviousKeyed: at(h - 1)}
				raw, _ := json.Marshal(request)
				if _, err := s07Block(f, raw); err != nil {
					t.Fatalf("signed DATA H%d: %v", h, err)
				}
			}
			base := []string{"--genesis", genesisFile, "--genesis-sha256", f.genesisSHA}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				prefix := map[string]string{"/block": "block-", "/validators": "validators-"}[r.URL.Path]
				if prefix == "" {
					http.Error(w, "unavailable", http.StatusNotFound)
					return
				}
				raw, err := os.ReadFile(filepath.Join(blocks, prefix+r.URL.Query().Get("height")+".json"))
				if err != nil {
					http.Error(w, "missing", http.StatusNotFound)
					return
				}
				_, _ = w.Write(raw)
			}))
			defer server.Close()
			for _, h := range []int64{scenario.effective - 1, scenario.effective, end} {
				row, _, err := s07ReadBlock(f, h)
				if err != nil {
					t.Fatal(err)
				}
				block := row.Block
				authority := map[string]interface{}{"current_validators": at(h), "next_validators": at(h + 1),
					"last_commit_validators": at(h - 1), "app_hash_hex": hex.EncodeToString(block.AppHash)}
				live := append(append([]string{}, base...), "--rpc-url", server.URL, "--expected-block-hash", hex.EncodeToString(block.Hash()),
					"--height", fmt.Sprint(h), "--time-seconds", fmt.Sprint(block.Time.Unix()), "--time-nanos", fmt.Sprint(block.Time.Nanosecond()))
				call := func(flag string) error {
					encoded, _ := json.Marshal(authority)
					args := append(append([]string{}, live...), "--inspect-finalized-block")
					if flag != "" {
						args = append(args, flag)
					}
					return observerCommand(args, bytes.NewReader(encoded), io.Discard)
				}
				if err := call(b01ObserverFlag); err != nil {
					t.Fatalf("live H%d: %v", h, err)
				}
				for _, wrong := range []string{"", "--s06-known-subset", "--cec-dpos-s08-rotation", "--cec-dpos-s08-operational-entry"} {
					if call(wrong) == nil {
						t.Fatal("crossed live selector", h, wrong)
					}
				}
				if h == scenario.effective {
					authority["last_commit_validators"] = three
					if call(b01ObserverFlag) == nil {
						t.Fatal("E used post-removal LastCommit authority")
					}
					authority["last_commit_validators"] = at(h - 1)
					authority["current_validators"] = at(h - 1)
					if call(b01ObserverFlag) == nil {
						t.Fatal("E retained removed key")
					}
				}
			}
			replay := append(append([]string{}, base...), b01ObserverFlag, "--stream-v2", "--height", fmt.Sprint(end), "--blocks", blocks)
			var full bytes.Buffer
			if err := observerCommand(replay, bytes.NewReader(nil), &full); err != nil {
				t.Fatal("strict replay", err)
			}
			atE := llwrSuffixPrefix(t, full.Bytes(), scenario.effective)
			if !reflect.DeepEqual(atE.CurrentValidators, three) || !reflect.DeepEqual(atE.PreviousValidators, at(scenario.effective-1)) {
				t.Fatal("named E lost current/historical authority", atE)
			}
			prefix, _ := json.Marshal(llwrSuffixPrefix(t, full.Bytes(), scenario.effective-1))
			var suffix bytes.Buffer
			if err := observerCommand(append(replay, "--suffix"), bytes.NewReader(prefix), &suffix); err != nil ||
				!reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), end), llwrSuffixPrefix(t, suffix.Bytes(), end)) {
				t.Fatal("retained suffix mismatch", err)
			}
			var evidence bytes.Buffer
			args := append(append([]string{}, base...), b01ObserverFlag, "--verify-evidence", "--height", fmt.Sprint(end), "--blocks", blocks)
			if err := observerCommand(args, bytes.NewReader(nil), &evidence); err != nil {
				t.Fatal("signed E+1 closure", err)
			}
			var got struct {
				Height  int64               `json:"height"`
				AppHash string              `json:"header_app_hash_hex"`
				Current []evidenceValidator `json:"current_validators"`
			}
			if evidence.Len() < 16 || json.Unmarshal(evidence.Bytes()[16:], &got) != nil || got.Height != end ||
				got.AppHash != strings.Repeat(fmt.Sprintf("%02x", scenario.effective), 32) || !reflect.DeepEqual(got.Current, three) {
				t.Fatal("E+1 did not authenticate named S(E) DATA", got)
			}
		})
	}
}
