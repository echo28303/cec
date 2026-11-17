package main

import (
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

const b10A6V4Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/target-04"
const b10A6V4InvocationSchema = "cec-dpos-b10-a6-current-history-invocation-v4"
const b10A6V4ExecutionSchema = "cec-dpos-b10-a6-current-history-execution-v4"

func b10A6V4CheckInvocation(f *s03Fixture, cleanup bool) error {
	return b10A6CurrentCheckInvocation(b10A6V4Selection(), f, cleanup)
}
func b10A6V4CheckInit(f *s03Fixture, raw []byte) error {
	return b10A6CurrentCheckInit(b10A6V4Selection(), f, raw)
}
func TestB10A6V4CurrentSelectionRejectsUsedRootsAndMixedInvocation(t *testing.T) {
	p := b10A6Invocation{Schema: b10A6V4InvocationSchema, Root: b10A6V4Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	path := filepath.Join(b10A6V4Root, "invocations/01.json")
	check := func(p b10A6Invocation, now int64, cleanup bool) error {
		raw := b10A6CanonicalTest(t, p)
		_, err := b10A6CurrentParseInvocation(b10A6V4Selection(), raw, path, digest(raw), strings.Repeat("a", 40), now, cleanup)
		return err
	}
	if check(p, 1000, false) != nil || check(p, 2500, true) != nil {
		t.Fatal("selected finite invocation")
	}
	for _, now := range []int64{999, 2500, 2800} {
		if check(p, now, false) == nil {
			t.Fatal("work clock", now)
		}
	}
	for _, mutate := range []func(*b10A6Invocation){func(p *b10A6Invocation) { p.Root = b10A6Root }, func(p *b10A6Invocation) { p.Root = b10A6V2Root }, func(p *b10A6Invocation) { p.Root = b10A6V3Root }, func(p *b10A6Invocation) { p.Schema = b10A6V3InvocationSchema }, func(p *b10A6Invocation) { p.Maximum = 65 }, func(p *b10A6Invocation) { p.Fresh = 3 }, func(p *b10A6Invocation) { p.Handovers = 9 }, func(p *b10A6Invocation) { p.Work++ }} {
		wrong := p
		mutate(&wrong)
		if check(wrong, 1000, false) == nil {
			t.Fatal("crossed operational selection")
		}
	}
	raw := b10A6CanonicalTest(t, p)
	if _, err := b10A6V3ParseInvocation(raw, filepath.Join(b10A6V3Root, "invocations/01.json"), digest(raw), p.Source, 1000, false); err == nil {
		t.Fatal("used V3 reader cannot relabel V4")
	}
	e := b10A6Execution{Schema: b10A6V4ExecutionSchema, Root: p.Root, Source: p.Source, Profile: b10A6V2Profile, Init: strings.Repeat("b", 64), AppState: strings.Repeat("c", 64), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	if _, err := b10A6CurrentParseExecution(b10A6V4Selection(), b10A6CanonicalTest(t, e), e.Source); err != nil {
		t.Fatal(err)
	}
	e.Root = b10A6V3Root
	if _, err := b10A6CurrentParseExecution(b10A6V4Selection(), b10A6CanonicalTest(t, e), e.Source); err == nil {
		t.Fatal("used execution root")
	}
	t.Setenv("CEC_B10_A6_V4_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A6V4Root, "public")}
	if err := b10NativeCheckInvocation(&f, false); err == nil || err.Error() != "B10_A6_V4_INVOCATION_PATH" {
		t.Fatal("missing clock reached effects", err)
	}
}

func TestB10A6V4ExactDescriptorRootAndProfile(t *testing.T) {
	init := func(schema, profile string) []byte {
		descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": schema, "staking": map[string]string{"local_profile_hex": profile}})
		app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
		raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
		return raw
	}
	root := filepath.Join(b10A6V4Root, "public")
	if b10P6FixtureInitRoot(root, init(b10A6V2Schema, b10A6V2Profile)) != nil {
		t.Fatal("exact V4 descriptor selection")
	}
	for _, pair := range [][2]string{{b10RetainedSchema, b10RetainedProfile}, {b10A6V2Schema, b10RetainedProfile}, {b10RetainedSchema, b10A6V2Profile}} {
		if b10P6FixtureInitRoot(root, init(pair[0], pair[1])) == nil {
			t.Fatal("crossed descriptor/profile")
		}
	}
}
