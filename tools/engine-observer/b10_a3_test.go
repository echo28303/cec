package main

// A3 selects one new primary. A later clock record is never a resume route:
// only a separately reviewed diagnosed continuation may load retained custody.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"
)

const b10A3Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a3/partial-exit-01"

type b10A3Invocation struct {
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

type b10A3Execution struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Source    string `json:"source_commit"`
	Profile   string `json:"local_profile_hex"`
	AppState  string `json:"app_state_sha256"`
	Init      string `json:"init_request_sha256"`
	Maximum   uint64 `json:"max_native_height"`
	Fresh     uint64 `json:"max_fresh_work"`
	Originals uint64 `json:"max_originals"`
	Markers   uint64 `json:"max_admission_markers"`
	Handovers uint64 `json:"max_handovers"`
}

func b10A3InvocationPath(path string) (uint64, error) {
	for n := uint64(1); n <= 5; n++ {
		if path == filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n)) {
			return n, nil
		}
	}
	return 0, errors.New("B10_A3_INVOCATION_PATH")
}

func b10A3Canonical(raw []byte, fields int) bool {
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil || len(value) != fields {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, canonical)
}

func b10A3ParseInvocation(raw []byte, path, expected, source string, now int64, cleanup bool) (b10A3Invocation, error) {
	var p b10A3Invocation
	sequence, err := b10A3InvocationPath(path)
	if err != nil {
		return p, err
	}
	if !b10A2Hex(expected, 64) || digest(raw) != expected || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 12) {
		return p, errors.New("B10_A3_INVOCATION_ENCODING")
	}
	if p.Schema != "cec-dpos-b10-a3-invocation-v1" || p.Root != b10A3Root || p.Source != source || p.Sequence != sequence || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Work-p.NotBefore != 1500 || p.Expires <= p.Work || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A3_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A3_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A3ParseExecution(raw []byte, source string) (b10A3Execution, error) {
	var p b10A3Execution
	if !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 11) || p.Schema != "cec-dpos-b10-a3-execution-v1" || p.Root != b10A3Root || p.Source != source || p.Profile != b10RetainedProfile || !b10A2Hex(p.Init, 64) || !b10A2Hex(p.AppState, 64) || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New("B10_A3_ORIGINAL_EXECUTION")
	}
	return p, nil
}

// Reuse the strict no-follow, single-link, owner-only metadata reader. Its
// caller-supplied path is always A3's exact path; no A2 runtime path is opened.
func b10A3CheckInvocation(f *s03Fixture, cleanup bool) error {
	_, err := b10A3SelectExecution(f, cleanup)
	return err
}

func b10A3SelectExecution(f *s03Fixture, cleanup bool) (b10A3Execution, error) {
	var execution b10A3Execution
	if f.root != filepath.Join(b10A3Root, "public") {
		return execution, nil
	}
	path := os.Getenv("CEC_B10_A3_INVOCATION_PATH")
	if _, err := b10A3InvocationPath(path); err != nil {
		return execution, err
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return execution, err
	}
	source := os.Getenv("CEC_B10_A3_SOURCE_COMMIT")
	p, err := b10A3ParseInvocation(raw, path, os.Getenv("CEC_B10_A3_INVOCATION_SHA256"), source, time.Now().Unix(), cleanup)
	if err != nil {
		return execution, err
	}
	permit, err := b10A2ReadInvocation(filepath.Join(b10A3Root, "execution.json"))
	if err != nil {
		return execution, err
	}
	execution, err = b10A3ParseExecution(permit, source)
	if err != nil {
		return execution, err
	}
	// DeadlineCommit checks this work deadline immediately before each key.Sign.
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return execution, nil
}

func b10NativeCheckInvocation(f *s03Fixture, cleanup bool) error {
	if err := b10A3CheckInvocation(f, cleanup); err != nil {
		return err
	}
	return b10A2CheckInvocation(f, cleanup)
}

func b10NativeGuardedCommit(f *s03Fixture, height int64, id types.BlockID, roster *types.ValidatorSet, timestamp time.Time) (*types.Commit, error) {
	if err := b10A3CheckInvocation(f, false); err != nil {
		return nil, err
	}
	return b10A2GuardedCommit(f, height, id, roster, timestamp)
}

func b10A3CheckInit(f *s03Fixture, raw []byte) error {
	if f.root != filepath.Join(b10A3Root, "public") {
		return nil
	}
	if os.Getenv("CEC_B10_A3_INVOCATION_PATH") != filepath.Join(b10A3Root, "invocations/01.json") {
		return errors.New("B10_A3_INIT_INVOCATION")
	}
	p, err := b10A3SelectExecution(f, false)
	if err != nil {
		return err
	}
	return b10A3ValidateInit(p, raw)
}

func b10A3ValidateInit(p b10A3Execution, raw []byte) error {
	var init struct {
		AppState string `json:"app_state_hex"`
	}
	if json.Unmarshal(raw, &init) != nil {
		return errors.New("B10_A3_INIT_REQUEST")
	}
	app, decodeErr := hex.DecodeString(init.AppState)
	if decodeErr != nil || digest(app) != p.AppState || digest(raw) != p.Init {
		return errors.New("B10_A3_INIT_REQUEST")
	}
	return nil
}

func TestB10A3InvocationBinding(t *testing.T) {
	p := b10A3Invocation{Schema: "cec-dpos-b10-a3-invocation-v1", Root: b10A3Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(value interface{}) []byte {
		encoded, _ := json.Marshal(value)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &m)
		raw, _ := json.Marshal(m)
		return raw
	}
	path := filepath.Join(b10A3Root, "invocations/01.json")
	raw := canonical(p)
	check := func(raw []byte, now int64, cleanup bool) error {
		_, err := b10A3ParseInvocation(raw, path, digest(raw), p.Source, now, cleanup)
		return err
	}
	if err := check(raw, 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{999, 2500, 2800} {
		if check(raw, now, false) == nil {
			t.Fatal("work clock accepted", now)
		}
	}
	if check(raw, 2500, true) != nil || check(raw, 2800, true) == nil {
		t.Fatal("cleanup boundary")
	}
	for _, mutate := range []func(*b10A3Invocation){
		func(p *b10A3Invocation) { p.Root = b10A2Root }, func(p *b10A3Invocation) { p.Schema = "cec-dpos-b10-a2-invocation-v1" }, func(p *b10A3Invocation) { p.Sequence = 2 }, func(p *b10A3Invocation) { p.Source = strings.Repeat("c", 40) }, func(p *b10A3Invocation) { p.Work-- }, func(p *b10A3Invocation) { p.Expires++ }, func(p *b10A3Invocation) { p.Maximum++ }, func(p *b10A3Invocation) { p.Fresh++ }, func(p *b10A3Invocation) { p.Originals++ }, func(p *b10A3Invocation) { p.Markers++ }, func(p *b10A3Invocation) { p.Handovers++ },
	} {
		changed := p
		mutate(&changed)
		if check(canonical(changed), 1000, false) == nil {
			t.Fatal("crossed binding accepted")
		}
	}
	if check(append(raw, '\n'), 1000, false) == nil {
		t.Fatal("noncanonical input")
	}
	for n := uint64(1); n <= 5; n++ {
		if actual, err := b10A3InvocationPath(filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n))); err != nil || actual != n {
			t.Fatal(n, err)
		}
	}
	for _, path := range []string{filepath.Join(b10A2Root, "invocations/01.json"), filepath.Join(b10A3Root, "invocations/06.json"), filepath.Join(b10A3Root, "invocations/1.json")} {
		if _, err := b10A3InvocationPath(path); err == nil {
			t.Fatal("unselected path", path)
		}
	}
}

func TestB10A3MissingInvocationBeforeEffects(t *testing.T) {
	t.Setenv("CEC_B10_A3_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	for _, check := range []func() error{
		func() error { return b10A3CheckInvocation(&f, false) },
		func() error { _, err := s07Block(&f, []byte(`{}`)); return err },
		func() error { _, err := b10NativeGuardedCommit(&f, 1, types.BlockID{}, nil, time.Time{}); return err },
		func() error { _, err := s07Finish(t, &f, []byte(`{}`)); return err },
	} {
		if err := check(); err == nil || err.Error() != "B10_A3_INVOCATION_PATH" {
			t.Fatal("missing invocation reached effects", err)
		}
	}
}

func TestB10A3OriginalExecutionAndInit(t *testing.T) {
	app := []byte(`{"delegation":"authenticated by the owning production genesis consumer"}`)
	init, _ := json.Marshal(map[string]string{"op": "init", "app_state_hex": hex.EncodeToString(app)})
	p := b10A3Execution{Schema: "cec-dpos-b10-a3-execution-v1", Root: b10A3Root, Source: strings.Repeat("a", 40), Profile: b10RetainedProfile, Init: digest(init), AppState: digest(app), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(value interface{}) []byte {
		encoded, _ := json.Marshal(value)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &fields)
		raw, _ := json.Marshal(fields)
		return raw
	}
	if _, err := b10A3ParseExecution(canonical(p), p.Source); err != nil {
		t.Fatal(err)
	}
	if err := b10A3ValidateInit(p, init); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A3Execution){
		func(p *b10A3Execution) { p.Root = b10A1Root },
		func(p *b10A3Execution) { p.Source = strings.Repeat("b", 40) },
		func(p *b10A3Execution) { p.Profile = b10LifetimeProfile },
		func(p *b10A3Execution) { p.Schema += "-other" },
		func(p *b10A3Execution) { p.Init = "" },
		func(p *b10A3Execution) { p.AppState = "" },
		func(p *b10A3Execution) { p.Maximum++ },
		func(p *b10A3Execution) { p.Fresh++ },
		func(p *b10A3Execution) { p.Originals++ },
		func(p *b10A3Execution) { p.Markers++ },
		func(p *b10A3Execution) { p.Handovers++ },
	} {
		changed := p
		mutate(&changed)
		if _, err := b10A3ParseExecution(canonical(changed), p.Source); err == nil {
			t.Fatal("crossed original permit accepted")
		}
	}
	if b10A3ValidateInit(p, append(init, ' ')) == nil {
		t.Fatal("changed exact INIT accepted")
	}
	p.AppState = strings.Repeat("f", 64)
	if b10A3ValidateInit(p, init) == nil {
		t.Fatal("changed app state accepted")
	}
	// No fixture keys, native genesis, signature or runtime directory is made.
}

func TestB10A3FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10RetainedSchema, "staking": map[string]string{"local_profile_hex": b10RetainedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if err := b10P6FixtureInitRoot(filepath.Join(b10A3Root, "public"), raw); err != nil {
		t.Fatal(err)
	}
	if b10P6FixtureInitRoot(filepath.Join(b10A3Root, "public"), []byte(`{"app_state_hex":"7b7d"}`)) == nil {
		t.Fatal("A3 accepted another descriptor")
	}
	if b10P6FixtureInitRoot(t.TempDir(), raw) == nil {
		t.Fatal("foreign root accepted")
	}
	t.Setenv("CEC_B10_A3_INVOCATION_PATH", filepath.Join(b10A3Root, "invocations/02.json"))
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	if err := b10A3CheckInit(&f, raw); err == nil || err.Error() != "B10_A3_INIT_INVOCATION" {
		t.Fatal("continuation clock accepted new INIT", err)
	}
}
