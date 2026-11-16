package main

// A2 has one distinct primary and five finite invocation records. No A1 permit
// or private file is consulted. The native descriptor/economics stay unchanged.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"
)

const b10A2Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a2/reserve-01"

type b10A2Invocation struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Source    string `json:"source_commit"`
	Sequence  uint64 `json:"sequence"`
	NotBefore int64  `json:"not_before_unix"`
	Work      int64  `json:"work_expires_unix"`
	Expires   int64  `json:"expires_unix"`
	Maximum   uint64 `json:"max_native_height"`
	Fresh     uint64 `json:"max_fresh_work"`
	Originals uint64 `json:"max_originals"`
	Markers   uint64 `json:"max_admission_markers"`
	Handovers uint64 `json:"max_handovers"`
}

func b10A2InvocationPath(path string) (uint64, error) {
	for n := uint64(1); n <= 5; n++ {
		if path == filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", n)) {
			return n, nil
		}
	}
	return 0, errors.New("B10_A2_INVOCATION_PATH")
}

func b10A2Hex(value string, size int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(value) == size && value == strings.ToLower(value) && !bytes.Equal(decoded, make([]byte, len(decoded)))
}

func b10A2ParseInvocation(raw []byte, path, expectedSHA, source string, now int64, cleanup bool) (b10A2Invocation, error) {
	var p b10A2Invocation
	sequence, err := b10A2InvocationPath(path)
	if err != nil {
		return p, err
	}
	if !b10A2Hex(expectedSHA, 64) || digest(raw) != expectedSHA || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil {
		return p, errors.New("B10_A2_INVOCATION_ENCODING")
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return p, errors.New("B10_A2_INVOCATION_ENCODING")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, raw) || p.Schema != "cec-dpos-b10-a2-invocation-v1" || p.Root != b10A2Root || p.Source != source || p.Sequence != sequence || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Work-p.NotBefore > 1500 || p.Expires <= p.Work || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A2_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A2_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A2ReadInvocation(path string) ([]byte, error) {
	if llwrCanonical(path, false) != nil {
		return nil, errors.New("B10_A2_INVOCATION_CANONICAL_PATH")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || info.Size() > 8192 {
		return nil, errors.New("B10_A2_INVOCATION_FILE")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(raw) > 8192 {
		return nil, errors.New("B10_A2_INVOCATION_BYTES")
	}
	return raw, nil
}

// The root owns this requirement even before INIT has populated a descriptor or
// deadlines. Neither absent fixture fields nor a different native schema can
// turn off A2's independently selected invocation/source/clock check.
func b10A2CheckInvocation(f *s03Fixture, cleanup bool) error {
	if f.root != filepath.Join(b10A2Root, "public") {
		return nil
	}
	path := os.Getenv("CEC_B10_A2_INVOCATION_PATH")
	if _, err := b10A2InvocationPath(path); err != nil {
		return err
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return err
	}
	p, err := b10A2ParseInvocation(raw, path, os.Getenv("CEC_B10_A2_INVOCATION_SHA256"), os.Getenv("CEC_B10_A2_SOURCE_COMMIT"), time.Now().Unix(), cleanup)
	if err != nil {
		return err
	}
	// The existing deadline signer checks Work immediately before every key.Sign;
	// cleanup only permits verification/export through Expires, never signing.
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return nil
}

func b10A2GuardedCommit(f *s03Fixture, height int64, id types.BlockID, roster *types.ValidatorSet, timestamp time.Time) (*types.Commit, error) {
	if err := b10A2CheckInvocation(f, false); err != nil {
		return nil, err
	}
	return b10A1DeadlineCommit(f, height, id, roster, timestamp)
}

func TestB10A2InvocationBinding(t *testing.T) {
	p := b10A2Invocation{Schema: "cec-dpos-b10-a2-invocation-v1", Root: b10A2Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	encode := func(p b10A2Invocation) []byte {
		raw, _ := json.Marshal(p)
		var value map[string]json.RawMessage
		_ = json.Unmarshal(raw, &value)
		raw, _ = json.Marshal(value)
		return raw
	}
	path := filepath.Join(b10A2Root, "invocations/01.json")
	raw := encode(p)
	if _, err := b10A2ParseInvocation(raw, path, digest(raw), p.Source, 1000, false); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*b10A2Invocation){
		"schema":    func(p *b10A2Invocation) { p.Schema = "cec-dpos-b10-a1-invocation-v1" },
		"root":      func(p *b10A2Invocation) { p.Root = b10A1Root },
		"source":    func(p *b10A2Invocation) { p.Source = strings.Repeat("b", 40) },
		"sequence":  func(p *b10A2Invocation) { p.Sequence = 2 },
		"height":    func(p *b10A2Invocation) { p.Maximum = 65 },
		"fresh":     func(p *b10A2Invocation) { p.Fresh = 3 },
		"originals": func(p *b10A2Invocation) { p.Originals = 13 },
		"markers":   func(p *b10A2Invocation) { p.Markers = 9 },
		"handovers": func(p *b10A2Invocation) { p.Handovers = 9 },
		"work":      func(p *b10A2Invocation) { p.Work++; p.Expires++ },
		"cleanup":   func(p *b10A2Invocation) { p.Expires++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			change(&bad)
			value := encode(bad)
			if _, err := b10A2ParseInvocation(value, path, digest(value), p.Source, 1000, false); err == nil {
				t.Fatal("crossed invocation accepted")
			}
		})
	}
	for _, test := range []struct {
		now               int64
		cleanup, accepted bool
	}{{999, false, false}, {2499, false, true}, {2500, false, false}, {2500, true, true}, {2799, true, true}, {2800, true, false}} {
		_, err := b10A2ParseInvocation(raw, path, digest(raw), p.Source, test.now, test.cleanup)
		if (err == nil) != test.accepted {
			t.Fatalf("window now=%d cleanup=%t: %v", test.now, test.cleanup, err)
		}
	}
	for _, bad := range [][]byte{append(append([]byte(nil), raw...), '\n'), bytes.Replace(raw, []byte(`"max_fresh_work":2`), []byte(`"max_fresh_work":2,"unexpected":1`), 1), bytes.Replace(raw, []byte(`"sequence":1`), []byte(`"sequence":1,"sequence":1`), 1)} {
		if _, err := b10A2ParseInvocation(bad, path, digest(bad), p.Source, 1000, false); err == nil {
			t.Fatal("noncanonical/unknown/duplicate field accepted")
		}
	}
	if _, err := b10A2ParseInvocation(raw, path, strings.Repeat("b", 64), p.Source, 1000, false); err == nil {
		t.Fatal("wrong hash accepted")
	}
	for n := 1; n <= 5; n++ {
		if _, err := b10A2InvocationPath(filepath.Join(b10A2Root, "invocations", fmt.Sprintf("%02d.json", n))); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"", "01.json", filepath.Join(b10A2Root, "invocations/00.json"), filepath.Join(b10A2Root, "invocations/06.json"), b10A2Root + "/invocations//01.json", b10A2Root + "/invocations/../invocations/01.json", filepath.Join(b10A1Root, "invocations/01.json")} {
		if _, err := b10A2InvocationPath(bad); err == nil {
			t.Fatal("unselected path accepted")
		}
	}
}

func TestB10A2InvocationFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "invocation.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(path); err == nil {
		t.Fatal("public mode accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked.json")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(path); err == nil {
		t.Fatal("hard link accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(link); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := b10A2ReadInvocation(root); err == nil {
		t.Fatal("directory accepted")
	}
	fifo := filepath.Join(root, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A2ReadInvocation(fifo); err == nil {
		t.Fatal("FIFO accepted")
	}
}

func TestB10A2MissingInvocationBeforeEffects(t *testing.T) {
	t.Setenv("CEC_B10_A2_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A2Root, "public")}
	if err := b10A2CheckInvocation(&f, false); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("INIT bypassed invocation: %v", err)
	}
	if _, err := s07Block(&f, []byte(`{}`)); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("block bypassed invocation: %v", err)
	}
	if _, err := b10A2GuardedCommit(&f, 1, types.BlockID{}, nil, time.Time{}); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("signature bypassed invocation: %v", err)
	}
	if _, err := s07Finish(t, &f, []byte(`{}`)); err == nil || err.Error() != "B10_A2_INVOCATION_PATH" {
		t.Fatalf("cleanup bypassed invocation: %v", err)
	}
}

func TestB10A2FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10RetainedSchema, "staking": map[string]string{"local_profile_hex": b10RetainedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if err := b10P6FixtureInitRoot(filepath.Join(b10A2Root, "public"), raw); err != nil {
		t.Fatal(err)
	}
	if err := b10P6FixtureInitRoot(filepath.Join(b10A1Root, "public"), raw); err != nil {
		t.Fatal("A1 admission changed:", err)
	}
	if err := b10P6FixtureInitRoot(t.TempDir(), raw); err == nil {
		t.Fatal("foreign retained root accepted")
	}
	if err := b10P6FixtureInitRoot(filepath.Join(b10A2Root, "public"), []byte(`{"app_state_hex":"7b7d"}`)); err == nil {
		t.Fatal("A2 accepted another descriptor")
	}
}
