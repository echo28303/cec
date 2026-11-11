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
)

// Signed component DATA. The fixture supplies deterministic authority vectors
// for the observer; the Rust application and real native provider are tested
// separately in the representative integration.
func TestS08OperationalEntryLiveAndRetainedKeyedAuthority(t *testing.T) {
	f := s07FreshFixture(t)
	s08SelectProfile(t, f)
	original := evidenceSetWire(f.roster)
	successor := ed25519.GenPrivKey()
	f.keys[string(successor.PubKey().Address())] = successor
	rotated := append([]evidenceValidator(nil), original...)
	rotated[0].ConsensusKey = hex.EncodeToString(successor.PubKey().Bytes())
	rotated = s08Sorted(rotated)
	at := func(height int64) []evidenceValidator {
		if height >= 7 {
			return rotated
		}
		return original
	}
	for h := int64(2); h <= 8; h++ {
		request := s07BlockRequest{Op: "block", Height: h, Header: strings.Repeat(fmt.Sprintf("%02x", h), 32),
			CurrentKeyed: at(h), NextKeyed: at(h + 1), PreviousKeyed: at(h - 1)}
		if h == 8 {
			request.Evidence, request.Reference, request.DuplicateConsensus = "duplicate_vote", 6, original[0].ConsensusKey
		}
		raw, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s07Block(f, raw); err != nil {
			t.Fatalf("signed component block %d: %v", h, err)
		}
	}

	// Select P6 for the observer after the shared test-only generator has
	// produced the public blocks. The genesis AppHash, roster, params and
	// chain ID stay the same. No production state or executable is repinned.
	roster := make([]map[string]string, len(f.genesis.Validators))
	for i, validator := range f.genesis.Validators {
		roster[i] = map[string]string{"comet_public_key_hex": hex.EncodeToString(validator.PubKey.Bytes())}
	}
	descriptor, err := json.Marshal(map[string]interface{}{"schema_version": s08OperationalEntrySchema,
		"roster": roster, "staking": map[string]string{"local_profile_hex": s08OperationalEntryProfile}})
	if err != nil {
		t.Fatal(err)
	}
	f.genesis.AppState, err = json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1",
		"network_descriptor_hex": hex.EncodeToString(descriptor)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cmtjson.Marshal(f.genesis)
	genesisFile, blockDirectory := filepath.Join(f.root, "engine-genesis.json"), filepath.Join(f.root, "blocks")
	if err != nil || os.WriteFile(genesisFile, raw, 0600) != nil {
		t.Fatal("operational entry genesis", err)
	}
	f.genesisSHA = digest(raw)

	// Live inspection has only the finalized block and its actual LastCommit.
	// In particular, E7 inspection never asks for a commit by the successor.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var name string
		switch r.URL.Path {
		case "/block":
			name = "block-"
		case "/validators":
			name = "validators-"
		default:
			http.Error(w, "not available during FinalizeBlock", http.StatusNotFound)
			return
		}
		raw, err := os.ReadFile(filepath.Join(blockDirectory, name+r.URL.Query().Get("height")+".json"))
		if err != nil {
			http.Error(w, "missing public fixture", http.StatusNotFound)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	base := []string{"--genesis", genesisFile, "--genesis-sha256", f.genesisSHA}
	const p6 = "--cec-dpos-s08-operational-entry"
	for _, h := range []int64{1, 6, 7, 8} {
		row, _, err := s07ReadBlock(f, h)
		if err != nil {
			t.Fatal(err)
		}
		block := row.Block
		live := append(append([]string{}, base...), "--rpc-url", server.URL, "--expected-block-hash", hex.EncodeToString(block.Hash()),
			"--height", fmt.Sprint(h), "--time-seconds", fmt.Sprint(block.Time.Unix()), "--time-nanos", fmt.Sprint(block.Time.Nanosecond()))
		last := at(h - 1)
		if h == 1 {
			last = []evidenceValidator{}
		}
		authority := map[string]interface{}{"current_validators": at(h), "next_validators": at(h + 1),
			"last_commit_validators": last, "app_hash_hex": hex.EncodeToString(block.AppHash)}
		call := func(flags ...string) ([]byte, error) {
			encoded, err := json.Marshal(authority)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = observerCommand(append(append([]string{}, live...), flags...), bytes.NewReader(encoded), &out)
			return out.Bytes(), err
		}
		out, err := call(p6, "--inspect-finalized-block")
		if err != nil || len(out) < 24 || !bytes.Equal(out[:8], replayMagic[:]) || out[8] != 2 {
			t.Fatalf("live finalized frame at %d: %v", h, err)
		}
		if _, err := call("--inspect-finalized-block"); err == nil {
			t.Fatal("unflagged live inspection accepted P6", h)
		}
		if h == 7 {
			authority["last_commit_validators"] = rotated
			if _, err := call(p6, "--inspect-finalized-block"); err == nil {
				t.Fatal("E7 accepted successor set as LastCommit authority")
			}
			authority["last_commit_validators"] = last
			authority["app_hash_hex"] = strings.Repeat("00", 32)
			if _, err := call(p6, "--inspect-finalized-block"); err == nil {
				t.Fatal("changed application hash accepted")
			}
		}
		if h == 8 {
			batch, err := call(p6, "--verify-finalized-evidence")
			var got struct {
				Rows []observedEvidence `json:"native_evidence"`
			}
			if err != nil || len(batch) < 16 || batch[8] != 1 ||
				int(binary.BigEndian.Uint32(batch[12:16])) != len(batch)-16 ||
				json.Unmarshal(batch[16:], &got) != nil || len(got.Rows) != 1 {
				t.Fatalf("post-rotation evidence batch: %v", err)
			}
			proof := got.Rows[0].Verification
			if proof == nil || len(proof.Offenders) != 1 || proof.Offenders[0].ConsensusKey != original[0].ConsensusKey || proof.Offenders[0].AttributionHeight != 6 {
				t.Fatal("old H6 key attribution lost across live E7", proof)
			}
		}
	}
	replay := append(append([]string{}, base...), "--stream-v2", "--height", "8", "--blocks", blockDirectory)
	var full bytes.Buffer
	if err := observerCommand(append(append([]string{}, replay...), p6), bytes.NewReader(nil), &full); err != nil {
		t.Fatal("strict signed replay", err)
	}
	for _, flag := range []string{"", "--s06-known-subset", "--cec-dpos-s08-rotation"} {
		args := append([]string{}, replay...)
		if flag != "" {
			args = append(args, flag)
		}
		if err := observerCommand(args, bytes.NewReader(nil), io.Discard); err == nil {
			t.Fatal("crossed replay admitted P6", flag)
		}
	}
	prefix := llwrSuffixPrefix(t, full.Bytes(), 6)
	input, err := json.Marshal(prefix)
	if err != nil {
		t.Fatal(err)
	}
	var suffix bytes.Buffer
	if err := observerCommand(append(replay, p6, "--suffix"), bytes.NewReader(input), &suffix); err != nil ||
		!reflect.DeepEqual(llwrSuffixPrefix(t, full.Bytes(), 8), llwrSuffixPrefix(t, suffix.Bytes(), 8)) {
		t.Fatal("retained H6 suffix differs from full keyed replay", err)
	}
}
