package main

import (
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

const b10A6V6Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-06"
const b10A6V6InvocationSchema = "cec-dpos-b10-a6-current-owner-history-invocation-v6"
const b10A6V6ExecutionSchema = "cec-dpos-b10-a6-current-owner-history-execution-v6"

func b10A6V6CheckInvocation(f *s03Fixture, cleanup bool) error {
	return b10A6CurrentCheckInvocation(b10A6V6Selection(), f, cleanup)
}
func b10A6V6CheckInit(f *s03Fixture, raw []byte) error {
	return b10A6CurrentCheckInit(b10A6V6Selection(), f, raw)
}
func TestB10A6V6ClosedSelectionPreservesUsedReaders(t *testing.T) {
	p := b10A6Invocation{Schema: b10A6V6InvocationSchema, Root: b10A6V6Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	path := filepath.Join(b10A6V6Root, "invocations/01.json")
	check := func(p b10A6Invocation, now int64) error {
		raw := b10A6CanonicalTest(t, p)
		_, err := b10A6CurrentParseInvocation(b10A6V6Selection(), raw, path, digest(raw), strings.Repeat("a", 40), now, false)
		return err
	}
	if check(p, 1000) != nil {
		t.Fatal("valid bounded selection")
	}
	for _, now := range []int64{999, 2500, 2800} {
		if check(p, now) == nil {
			t.Fatal("expired/unstarted work")
		}
	}
	for _, mutate := range []func(*b10A6Invocation){func(p *b10A6Invocation) { p.Root = b10A6Root }, func(p *b10A6Invocation) { p.Root = b10A6V2Root }, func(p *b10A6Invocation) { p.Root = b10A6V3Root }, func(p *b10A6Invocation) { p.Root = b10A6V4Root }, func(p *b10A6Invocation) { p.Root = b10A6V5Root }, func(p *b10A6Invocation) { p.Schema = b10A6V5InvocationSchema }, func(p *b10A6Invocation) { p.Maximum = 65 }, func(p *b10A6Invocation) { p.Fresh = 3 }, func(p *b10A6Invocation) { p.Handovers = 9 }, func(p *b10A6Invocation) { p.Work++ }} {
		wrong := p
		mutate(&wrong)
		if check(wrong, 1000) == nil {
			t.Fatal("crossed operational selection")
		}
	}
	raw := b10A6CanonicalTest(t, p)
	if _, err := b10A6CurrentParseInvocation(b10A6V5Selection(), raw, filepath.Join(b10A6V5Root, "invocations/01.json"), digest(raw), p.Source, 1000, false); err == nil {
		t.Fatal("used V5 reader relabelled")
	}
	e := b10A6Execution{Schema: b10A6V6ExecutionSchema, Root: p.Root, Source: p.Source, Profile: b10A6V2Profile, Init: strings.Repeat("b", 64), AppState: strings.Repeat("c", 64), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	if _, err := b10A6CurrentParseExecution(b10A6V6Selection(), b10A6CanonicalTest(t, e), e.Source); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CEC_B10_A6_V6_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A6V6Root, "public")}
	if err := b10NativeCheckInvocation(&f, false); err == nil || err.Error() != "B10_A6_V6_INVOCATION_PATH" {
		t.Fatal("missing work clock reached effects", err)
	}
}
func TestB10A6V6ExactDescriptorAndProfile(t *testing.T) {
	init := func(schema, profile string) []byte {
		descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "staking": map[string]string{"local_profile_hex": profile}})
		app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
		raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
		return raw
	}
	root := filepath.Join(b10A6V6Root, "public")
	if b10P6FixtureInitRoot(root, init(b10A6V2Schema, b10A6V2Profile)) != nil {
		t.Fatal("exact V6 descriptor selection")
	}
	if b10P6FixtureInitRoot(root, init(b10RetainedSchema, b10RetainedProfile)) == nil {
		t.Fatal("old profile cannot select fresh V6")
	}
}
