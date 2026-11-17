package main

// Independent finite enrollment trace; canonical V2 semantics unchanged.
import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const b10A6EnrollmentRoot = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a6/enrollment-01"
const b10A6EnrollmentInvocationSchema = "cec-dpos-b10-a6-enrollment-invocation-v1"
const b10A6EnrollmentExecutionSchema = "cec-dpos-b10-a6-enrollment-execution-v1"

func b10A6EnrollmentParseInvocation(raw []byte, path, expected, source string, now int64, cleanup bool) (b10A6Invocation, error) {
	var p b10A6Invocation
	if path != filepath.Join(b10A6EnrollmentRoot, "invocations/01.json") {
		return p, errors.New("B10_A6_ENROLLMENT_INVOCATION_PATH")
	}
	if !b10A2Hex(expected, 64) || digest(raw) != expected || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 12) {
		return p, errors.New("B10_A6_ENROLLMENT_INVOCATION_ENCODING")
	}
	if p.Schema != b10A6EnrollmentInvocationSchema || p.Root != b10A6EnrollmentRoot || p.Source != source || p.Sequence != 1 || p.Maximum != 64 || p.Fresh != 3 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Expires <= p.Work || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A6_ENROLLMENT_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A6_ENROLLMENT_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A6EnrollmentParseExecution(raw []byte, source string) (b10A6Execution, error) {
	var p b10A6Execution
	if !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 11) || p.Schema != b10A6EnrollmentExecutionSchema || p.Root != b10A6EnrollmentRoot || p.Source != source || p.Profile != b10A6V2Profile || !b10A2Hex(p.Init, 64) || !b10A2Hex(p.AppState, 64) || p.Maximum != 64 || p.Fresh != 3 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New("B10_A6_ENROLLMENT_ORIGINAL_EXECUTION")
	}
	return p, nil
}

func b10A6EnrollmentSelectExecution(f *s03Fixture, cleanup bool) (b10A6Execution, error) {
	var execution b10A6Execution
	if f.root != filepath.Join(b10A6EnrollmentRoot, "public") {
		return execution, nil
	}
	if f.a6EnrollmentH21Checked != nil {
		p, original, err := f.a6EnrollmentH21Checked.current(f, cleanup)
		if err != nil {
			return execution, err
		}
		f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
		return original, nil
	}
	if f.a6EnrollmentH20Checked != nil {
		p, original, err := f.a6EnrollmentH20Checked.current(f, cleanup)
		if err != nil {
			return execution, err
		}
		f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
		return original, nil
	}
	path := os.Getenv("CEC_B10_A6_ENROLLMENT_INVOCATION_PATH")
	if path != filepath.Join(b10A6EnrollmentRoot, "invocations/01.json") {
		return execution, errors.New("B10_A6_ENROLLMENT_INVOCATION_PATH")
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return execution, err
	}
	source := os.Getenv("CEC_B10_A6_ENROLLMENT_SOURCE_COMMIT")
	p, err := b10A6EnrollmentParseInvocation(raw, path, os.Getenv("CEC_B10_A6_ENROLLMENT_INVOCATION_SHA256"), source, time.Now().Unix(), cleanup)
	if err != nil {
		return execution, err
	}
	permit, err := b10A2ReadInvocation(filepath.Join(b10A6EnrollmentRoot, "execution.json"))
	if err != nil {
		return execution, err
	}
	execution, err = b10A6EnrollmentParseExecution(permit, source)
	if err != nil {
		return execution, err
	}
	if f.genesis != nil && digest(f.genesis.AppState) != execution.AppState {
		return execution, errors.New("B10_A6_ENROLLMENT_ORIGINAL_APP_STATE")
	}
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return execution, nil
}
func b10A6EnrollmentCheckInvocation(f *s03Fixture, cleanup bool) error {
	_, err := b10A6EnrollmentSelectExecution(f, cleanup)
	return err
}
func b10A6EnrollmentCheckInit(f *s03Fixture, raw []byte) error {
	if f.root != filepath.Join(b10A6EnrollmentRoot, "public") {
		return nil
	}
	p, err := b10A6EnrollmentSelectExecution(f, false)
	if err != nil {
		return err
	}
	return b10A6ValidateInit(p, raw)
}

func TestB10A6EnrollmentFiniteInvocationAndExecutionBindings(t *testing.T) {
	p := b10A6Invocation{Schema: b10A6EnrollmentInvocationSchema, Root: b10A6EnrollmentRoot, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 3, Originals: 12, Markers: 8, Handovers: 8}
	path := filepath.Join(b10A6EnrollmentRoot, "invocations/01.json")
	check := func(p b10A6Invocation, now int64, cleanup bool) error {
		raw := b10A6CanonicalTest(t, p)
		_, err := b10A6EnrollmentParseInvocation(raw, path, digest(raw), strings.Repeat("a", 40), now, cleanup)
		return err
	}
	if check(p, 1000, false) != nil || check(p, 2500, true) != nil {
		t.Fatal("finite selection")
	}
	for _, now := range []int64{999, 2500, 2800} {
		if check(p, now, false) == nil {
			t.Fatal("work clock", now)
		}
	}
	for _, mutate := range []func(*b10A6Invocation){func(p *b10A6Invocation) { p.Root = b10A6V2Root }, func(p *b10A6Invocation) { p.Maximum = 65 }, func(p *b10A6Invocation) { p.Handovers = 9 }, func(p *b10A6Invocation) { p.Schema = b10A6V2InvocationSchema }, func(p *b10A6Invocation) { p.Fresh = 2 }, func(p *b10A6Invocation) { p.Work++ }} {
		crossed := p
		mutate(&crossed)
		if check(crossed, 1000, false) == nil {
			t.Fatal("crossed finite selection")
		}
	}
	e := b10A6Execution{Schema: b10A6EnrollmentExecutionSchema, Root: p.Root, Source: p.Source, Profile: b10A6V2Profile, Init: strings.Repeat("b", 64), AppState: strings.Repeat("c", 64), Maximum: 64, Fresh: 3, Originals: 12, Markers: 8, Handovers: 8}
	if _, err := b10A6EnrollmentParseExecution(b10A6CanonicalTest(t, e), e.Source); err != nil {
		t.Fatal(err)
	}
	e.Profile = b10RetainedProfile
	if _, err := b10A6EnrollmentParseExecution(b10A6CanonicalTest(t, e), e.Source); err == nil {
		t.Fatal("legacy profile")
	}
	t.Setenv("CEC_B10_A6_ENROLLMENT_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A6EnrollmentRoot, "public")}
	if err := b10NativeCheckInvocation(&f, false); err == nil || err.Error() != "B10_A6_ENROLLMENT_INVOCATION_PATH" {
		t.Fatal("missing clock reached effects", err)
	}
}
