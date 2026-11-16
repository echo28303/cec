package main

// A5 selects one fresh Move primary. Invocation records do not select a resume
// route; any continuation needs a separately reviewed exact original selection.
import (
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

const b10A5Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a5/move-descendants-01"

const b10A5FailedInvocation01 = "42dac39c664dc999850d863e6fd72f8a53377e84b89a1452608bba851723f0ec"
const b10A5FailedTerminal01 = "25786951e8685e7ca04d2875f1fd5f1ea239abc855a2d09d0559f83ab6c81f69"
const b10A5ZeroEffect02 = "8a934ca778b347642d4db3fd81818f814080327c6ce0d2aff47e54cf2e614660"

func b10A5ZeroEffectSelection() bool {
	return os.Getenv("CEC_B10_A5_ZERO_EFFECT_02") == b10A5ZeroEffect02
}
func b10A5CheckZeroEffect() error {
	original, err := b10A2ReadInvocation(filepath.Join(b10A5Root, "invocations/01.json"))
	if err != nil || digest(original) != b10A5FailedInvocation01 {
		return errors.New("B10_A5_ZERO_EFFECT_ORIGINAL")
	}
	terminal, err := b10A2ReadInvocation(filepath.Join(filepath.Dir(b10A5Root), "control/native01-end.json"))
	if err != nil || digest(terminal) != b10A5FailedTerminal01 {
		return errors.New("B10_A5_ZERO_EFFECT_TERMINAL")
	}
	return nil
}

type b10A5Invocation struct {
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

type b10A5Execution struct {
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

func b10A5InvocationPath(path string) (uint64, error) {
	for n := uint64(1); n <= 5; n++ {
		if path == filepath.Join(b10A5Root, "invocations", fmt.Sprintf("%02d.json", n)) {
			return n, nil
		}
	}
	return 0, errors.New("B10_A5_INVOCATION_PATH")
}

func b10A5ParseInvocation(raw []byte, path, expected, source string, now int64, cleanup bool) (b10A5Invocation, error) {
	var p b10A5Invocation
	sequence, err := b10A5InvocationPath(path)
	if err != nil {
		return p, err
	}
	if !b10A2Hex(expected, 64) || digest(raw) != expected || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 12) {
		return p, errors.New("B10_A5_INVOCATION_ENCODING")
	}
	if p.Schema != "cec-dpos-b10-a5-invocation-v1" || p.Root != b10A5Root || p.Source != source || p.Sequence != sequence || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Work-p.NotBefore != 1500 || p.Expires <= p.Work || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A5_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A5_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A5ParseExecution(raw []byte, source string) (b10A5Execution, error) {
	var p b10A5Execution
	if !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 11) || p.Schema != "cec-dpos-b10-a5-execution-v1" || p.Root != b10A5Root || p.Source != source || p.Profile != b10RetainedProfile || !b10A2Hex(p.Init, 64) || !b10A2Hex(p.AppState, 64) || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New("B10_A5_ORIGINAL_EXECUTION")
	}
	return p, nil
}

// The strict no-follow, single-link, owner-only reader opens only A5 paths.
// Semantic profile identity remains distinct from this operational permit.
func b10A5CheckInvocation(f *s03Fixture, cleanup bool) error {
	_, err := b10A5SelectExecution(f, cleanup)
	return err
}

func b10A5SelectExecution(f *s03Fixture, cleanup bool) (b10A5Execution, error) {
	var execution b10A5Execution
	if f.root != filepath.Join(b10A5Root, "public") {
		return execution, nil
	}
	path := os.Getenv("CEC_B10_A5_INVOCATION_PATH")
	if _, err := b10A5InvocationPath(path); err != nil {
		return execution, err
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return execution, err
	}
	source := os.Getenv("CEC_B10_A5_SOURCE_COMMIT")
	p, err := b10A5ParseInvocation(raw, path, os.Getenv("CEC_B10_A5_INVOCATION_SHA256"), source, time.Now().Unix(), cleanup)
	if err != nil {
		return execution, err
	}
	if p.Sequence != 1 && !(p.Sequence == 2 && b10A5ZeroEffectSelection()) {
		return execution, errors.New("B10_A5_CONTINUATION_NOT_SELECTED")
	}
	if p.Sequence == 2 {
		if err := b10A5CheckZeroEffect(); err != nil {
			return execution, err
		}
	}
	permit, err := b10A2ReadInvocation(filepath.Join(b10A5Root, "execution.json"))
	if err != nil {
		return execution, err
	}
	execution, err = b10A5ParseExecution(permit, source)
	if err != nil {
		return execution, err
	}
	if f.genesis != nil && digest(f.genesis.AppState) != execution.AppState {
		return execution, errors.New("B10_A5_ORIGINAL_APP_STATE")
	}
	// DeadlineCommit checks Work immediately before every key.Sign. Cleanup
	// permits only verification/export through Expires, never more signing.
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return execution, nil
}

func b10A5CheckInit(f *s03Fixture, raw []byte) error {
	if f.root != filepath.Join(b10A5Root, "public") {
		return nil
	}
	if os.Getenv("CEC_B10_A5_INVOCATION_PATH") != filepath.Join(b10A5Root, "invocations/01.json") && !(os.Getenv("CEC_B10_A5_INVOCATION_PATH") == filepath.Join(b10A5Root, "invocations/02.json") && b10A5ZeroEffectSelection()) {
		return errors.New("B10_A5_INIT_INVOCATION")
	}
	p, err := b10A5SelectExecution(f, false)
	if err != nil {
		return err
	}
	return b10A5ValidateInit(p, raw)
}

func b10A5ValidateInit(p b10A5Execution, raw []byte) error {
	var init struct {
		AppState string `json:"app_state_hex"`
	}
	if json.Unmarshal(raw, &init) != nil {
		return errors.New("B10_A5_INIT_REQUEST")
	}
	app, decodeErr := hex.DecodeString(init.AppState)
	if decodeErr != nil || digest(app) != p.AppState || digest(raw) != p.Init {
		return errors.New("B10_A5_INIT_REQUEST")
	}
	return nil
}

func b10A5CanonicalTest(t *testing.T, value interface{}) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	encoded, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestB10A5InvocationBinding(t *testing.T) {
	p := b10A5Invocation{Schema: "cec-dpos-b10-a5-invocation-v1", Root: b10A5Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	path := filepath.Join(b10A5Root, "invocations/01.json")
	raw := b10A5CanonicalTest(t, p)
	check := func(raw []byte, now int64, cleanup bool) error {
		_, err := b10A5ParseInvocation(raw, path, digest(raw), p.Source, now, cleanup)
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
	for _, mutate := range []func(*b10A5Invocation){
		func(p *b10A5Invocation) { p.Root = b10A3Root },
		func(p *b10A5Invocation) { p.Schema = "cec-dpos-b10-a3-invocation-v1" },
		func(p *b10A5Invocation) { p.Sequence = 2 },
		func(p *b10A5Invocation) { p.Source = strings.Repeat("b", 40) },
		func(p *b10A5Invocation) { p.Work-- },
		func(p *b10A5Invocation) { p.Expires++ },
		func(p *b10A5Invocation) { p.Maximum++ },
		func(p *b10A5Invocation) { p.Fresh++ },
		func(p *b10A5Invocation) { p.Originals++ },
		func(p *b10A5Invocation) { p.Markers++ },
		func(p *b10A5Invocation) { p.Handovers++ },
	} {
		changed := p
		mutate(&changed)
		if check(b10A5CanonicalTest(t, changed), 1000, false) == nil {
			t.Fatal("crossed binding accepted")
		}
	}
	if check(append(raw, '\n'), 1000, false) == nil {
		t.Fatal("noncanonical input")
	}
	if _, err := b10A5ParseInvocation(raw, path, strings.Repeat("0", 64), p.Source, 1000, false); err == nil {
		t.Fatal("wrong invocation digest accepted")
	}
	if _, err := b10A5ParseInvocation(raw, path, digest(raw), strings.Repeat("b", 40), 1000, false); err == nil {
		t.Fatal("wrong current source accepted")
	}
	for n := uint64(1); n <= 5; n++ {
		changed := p
		changed.Sequence = n
		selected := filepath.Join(b10A5Root, "invocations", fmt.Sprintf("%02d.json", n))
		raw := b10A5CanonicalTest(t, changed)
		if actual, err := b10A5InvocationPath(selected); err != nil || actual != n {
			t.Fatal(n, err)
		}
		if _, err := b10A5ParseInvocation(raw, selected, digest(raw), p.Source, 1000, false); err != nil {
			t.Fatal(n, err)
		}
	}
	for _, path := range []string{filepath.Join(b10A3Root, "invocations/01.json"), filepath.Join(b10A5Root, "invocations/06.json"), filepath.Join(b10A5Root, "invocations/1.json")} {
		if _, err := b10A5InvocationPath(path); err == nil {
			t.Fatal("unselected path", path)
		}
	}
}

func TestB10A5MissingInvocationBeforeEffects(t *testing.T) {
	t.Setenv("CEC_B10_A5_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A5Root, "public")}
	for _, check := range []func() error{
		func() error { return b10A5CheckInvocation(&f, false) },
		func() error { _, err := s07Block(&f, []byte(`{}`)); return err },
		func() error { _, err := b10NativeGuardedCommit(&f, 1, types.BlockID{}, nil, time.Time{}); return err },
		func() error { _, err := s07Finish(t, &f, []byte(`{}`)); return err },
	} {
		if err := check(); err == nil || err.Error() != "B10_A5_INVOCATION_PATH" {
			t.Fatal("missing invocation reached effects", err)
		}
	}
}

func TestB10A5OriginalExecutionAndInit(t *testing.T) {
	app := []byte(`{"delegation":"authenticated by the owning production genesis consumer"}`)
	init, _ := json.Marshal(map[string]string{"op": "init", "app_state_hex": hex.EncodeToString(app)})
	p := b10A5Execution{Schema: "cec-dpos-b10-a5-execution-v1", Root: b10A5Root, Source: strings.Repeat("a", 40), Profile: b10RetainedProfile, Init: digest(init), AppState: digest(app), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	raw := b10A5CanonicalTest(t, p)
	if _, err := b10A5ParseExecution(raw, p.Source); err != nil {
		t.Fatal(err)
	}
	if err := b10A5ValidateInit(p, init); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A5Execution){
		func(p *b10A5Execution) { p.Root = b10A3Root },
		func(p *b10A5Execution) { p.Source = strings.Repeat("b", 40) },
		func(p *b10A5Execution) { p.Profile = b10LifetimeProfile },
		func(p *b10A5Execution) { p.Schema += "-other" },
		func(p *b10A5Execution) { p.Init = "" },
		func(p *b10A5Execution) { p.AppState = "" },
		func(p *b10A5Execution) { p.Maximum++ },
		func(p *b10A5Execution) { p.Fresh++ },
		func(p *b10A5Execution) { p.Originals++ },
		func(p *b10A5Execution) { p.Markers++ },
		func(p *b10A5Execution) { p.Handovers++ },
	} {
		changed := p
		mutate(&changed)
		if _, err := b10A5ParseExecution(b10A5CanonicalTest(t, changed), p.Source); err == nil {
			t.Fatal("crossed original permit accepted")
		}
	}
	if b10A5ValidateInit(p, append(init, ' ')) == nil {
		t.Fatal("changed exact INIT accepted")
	}
	p.AppState = strings.Repeat("f", 64)
	if b10A5ValidateInit(p, init) == nil {
		t.Fatal("changed app state accepted")
	}
	// No fixture keys, native genesis, signature or runtime directory is made.
}

func TestB10A5FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10RetainedSchema, "staking": map[string]string{"local_profile_hex": b10RetainedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if err := b10P6FixtureInitRoot(filepath.Join(b10A5Root, "public"), raw); err != nil {
		t.Fatal(err)
	}
	if b10P6FixtureInitRoot(filepath.Join(b10A5Root, "public"), []byte(`{"app_state_hex":"7b7d"}`)) == nil {
		t.Fatal("A5 accepted another descriptor")
	}
	if b10P6FixtureInitRoot(t.TempDir(), raw) == nil {
		t.Fatal("foreign root accepted")
	}
	for n := 2; n <= 5; n++ {
		t.Setenv("CEC_B10_A5_INVOCATION_PATH", filepath.Join(b10A5Root, "invocations", fmt.Sprintf("%02d.json", n)))
		f := s03Fixture{root: filepath.Join(b10A5Root, "public")}
		if err := b10A5CheckInit(&f, raw); err == nil || err.Error() != "B10_A5_INIT_INVOCATION" {
			t.Fatal("continuation clock accepted new INIT", n, err)
		}
	}
}
