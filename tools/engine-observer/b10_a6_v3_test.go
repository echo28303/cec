package main

// Fresh current-authority caller uses its own root and invocation. Used V1
// and V2 roots/readers/signatures remain unchanged.
import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"
)

const b10A6V3Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-03"
const b10A6V3InvocationSchema = "cec-dpos-b10-a6-current-authority-invocation-v3"
const b10A6V3ExecutionSchema = "cec-dpos-b10-a6-current-authority-execution-v3"

func b10A6V3ParseInvocation(raw []byte, path, expected, source string, now int64, cleanup bool) (b10A6Invocation, error) {
	var p b10A6Invocation
	if path != filepath.Join(b10A6V3Root, "invocations/01.json") {
		return p, errors.New("B10_A6_V3_INVOCATION_PATH")
	}
	if !b10A2Hex(expected, 64) || digest(raw) != expected || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 12) {
		return p, errors.New("B10_A6_V3_INVOCATION_ENCODING")
	}
	if p.Schema != b10A6V3InvocationSchema || p.Root != b10A6V3Root || p.Source != source || p.Sequence != 1 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Expires <= p.Work || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A6_V3_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A6_V3_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A6V3ParseExecution(raw []byte, source string) (b10A6Execution, error) {
	var p b10A6Execution
	if !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 11) || p.Schema != b10A6V3ExecutionSchema || p.Root != b10A6V3Root || p.Source != source || p.Profile != b10A6V2Profile || !b10A2Hex(p.Init, 64) || !b10A2Hex(p.AppState, 64) || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New("B10_A6_V3_ORIGINAL_EXECUTION")
	}
	return p, nil
}

func b10A6V3SelectExecution(f *s03Fixture, cleanup bool) (b10A6Execution, error) {
	var execution b10A6Execution
	if f.root != filepath.Join(b10A6V3Root, "public") {
		return execution, nil
	}
	path := os.Getenv("CEC_B10_A6_V3_INVOCATION_PATH")
	if path != filepath.Join(b10A6V3Root, "invocations/01.json") {
		return execution, errors.New("B10_A6_V3_INVOCATION_PATH")
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return execution, err
	}
	source := os.Getenv("CEC_B10_A6_V3_SOURCE_COMMIT")
	p, err := b10A6V3ParseInvocation(raw, path, os.Getenv("CEC_B10_A6_V3_INVOCATION_SHA256"), source, time.Now().Unix(), cleanup)
	if err != nil {
		return execution, err
	}
	permit, err := b10A2ReadInvocation(filepath.Join(b10A6V3Root, "execution.json"))
	if err != nil {
		return execution, err
	}
	execution, err = b10A6V3ParseExecution(permit, source)
	if err != nil {
		return execution, err
	}
	if f.genesis != nil && digest(f.genesis.AppState) != execution.AppState {
		return execution, errors.New("B10_A6_V3_ORIGINAL_APP_STATE")
	}
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return execution, nil
}
func b10A6V3CheckInvocation(f *s03Fixture, cleanup bool) error {
	_, err := b10A6V3SelectExecution(f, cleanup)
	return err
}
func b10A6V3CheckInit(f *s03Fixture, raw []byte) error {
	if f.root != filepath.Join(b10A6V3Root, "public") {
		return nil
	}
	p, err := b10A6V3SelectExecution(f, false)
	if err != nil {
		return err
	}
	return b10A6ValidateInit(p, raw)
}

func TestB10A6V3FreshSelectionRejectsV1AndExpiredClocks(t *testing.T) {
	p := b10A6Invocation{Schema: b10A6V3InvocationSchema, Root: b10A6V3Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(p b10A6Invocation) []byte { return b10A6CanonicalTest(t, p) }
	path := filepath.Join(b10A6V3Root, "invocations/01.json")
	check := func(p b10A6Invocation, path string, now int64, cleanup bool) error {
		raw := canonical(p)
		_, err := b10A6V3ParseInvocation(raw, path, digest(raw), strings.Repeat("a", 40), now, cleanup)
		return err
	}
	if check(p, path, 1000, false) != nil || check(p, path, 2500, true) != nil {
		t.Fatal("fresh/cleanup selection refused")
	}
	for _, now := range []int64{999, 2500, 2800} {
		if check(p, path, now, false) == nil {
			t.Fatal("work clock accepted", now)
		}
	}
	if check(p, path, 2800, true) == nil {
		t.Fatal("expired cleanup")
	}
	for _, mutate := range []func(*b10A6Invocation){
		func(p *b10A6Invocation) { p.Root = b10A6Root }, func(p *b10A6Invocation) { p.Root = b10A6V2Root }, func(p *b10A6Invocation) { p.Schema = "cec-dpos-b10-a6-invocation-v1" },
		func(p *b10A6Invocation) { p.Sequence++ }, func(p *b10A6Invocation) { p.Source = strings.Repeat("b", 40) },
		func(p *b10A6Invocation) { p.Maximum++ }, func(p *b10A6Invocation) { p.Fresh++ }, func(p *b10A6Invocation) { p.Originals++ },
		func(p *b10A6Invocation) { p.Markers++ }, func(p *b10A6Invocation) { p.Handovers++ }, func(p *b10A6Invocation) { p.Work-- }, func(p *b10A6Invocation) { p.Expires++ },
	} {
		crossed := p
		mutate(&crossed)
		if check(crossed, path, 1000, false) == nil {
			t.Fatal("crossed fresh v2 selection")
		}
	}
	for _, path := range []string{filepath.Join(b10A6Root, "invocations/01.json"), filepath.Join(b10A6V3Root, "invocations/02.json")} {
		if check(p, path, 1000, false) == nil {
			t.Fatal("unselected path")
		}
	}
	// Exact app/init binding reuses the same production check, not V1 custody.
	app := []byte(`{"owner_frontier":"fresh isolated format"}`)
	init, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	e := b10A6Execution{Schema: b10A6V3ExecutionSchema, Root: b10A6V3Root, Source: p.Source, Profile: b10A6V2Profile, Init: digest(init), AppState: digest(app), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	if _, err := b10A6V3ParseExecution(b10A6CanonicalTest(t, e), e.Source); err != nil {
		t.Fatal(err)
	}
	if b10A6ValidateInit(e, init) != nil {
		t.Fatal("exact v2 init")
	}
	e.Root = b10A6Root
	if _, err := b10A6V3ParseExecution(b10A6CanonicalTest(t, e), e.Source); err == nil {
		t.Fatal("used v1 execution root")
	}
}

func TestB10A6V3ExactDescriptorRootAndProfile(t *testing.T) {
	init := func(schema, profile string) []byte {
		descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "staking": map[string]string{"local_profile_hex": profile}})
		app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
		raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
		return raw
	}
	if b10P6FixtureInitRoot(filepath.Join(b10A6V3Root, "public"), init(b10A6V2Schema, b10A6V2Profile)) != nil {
		t.Fatal("fresh v2 root refused")
	}
	for _, pair := range [][2]string{{b10RetainedSchema, b10RetainedProfile}, {b10A6V2Schema, b10RetainedProfile}, {b10RetainedSchema, b10A6V2Profile}} {
		if b10P6FixtureInitRoot(filepath.Join(b10A6V3Root, "public"), init(pair[0], pair[1])) == nil {
			t.Fatal("crossed descriptor/profile")
		}
	}
	if b10P6FixtureInitRoot(filepath.Join(b10A6Root, "public"), init(b10A6V2Schema, b10A6V2Profile)) == nil {
		t.Fatal("used v1 root cannot be reinterpreted")
	}
}

func TestB10A6V3MissingClockRefusesBeforeEffects(t *testing.T) {
	t.Setenv("CEC_B10_A6_V3_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A6V3Root, "public")}
	for _, check := range []func() error{
		func() error { return b10A6V3CheckInvocation(&f, false) },
		func() error { _, err := s07Block(&f, []byte(`{}`)); return err },
		func() error { _, err := b10NativeGuardedCommit(&f, 1, types.BlockID{}, nil, time.Time{}); return err },
		func() error { _, err := s07Finish(t, &f, []byte(`{}`)); return err },
	} {
		if err := check(); err == nil || err.Error() != "B10_A6_V3_INVOCATION_PATH" {
			t.Fatal("missing v2 clock reached effects", err)
		}
	}
}
