package main

// Exact original enrollment01/H21/signed22 only. Private history restores authority; public
// replay supplies corroboration and cannot replace a missing original duty.
import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cometbft/cometbft/types"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

var b10A6EnrollmentH21Prefix = b10P3PrefixSelection{b10A6EnrollmentRoot, "resume_b10_a6_enrollment_h21_signed22", "same-enrollment01-h21-completed21-exact-signed22", b10A6V2Schema, b10A6V2Profile}

type b10A6EnrollmentH21Permit = b10A6H18Permit

func b10A6ParseEnrollmentH21(raw []byte, now int64, cleanup bool) (b10A6EnrollmentH21Permit, error) {
	var p b10A6EnrollmentH21Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 24) || p.Schema != "cec-dpos-b10-a6-enrollment-h21-signed22-continuation-v1" || p.Root != b10A6EnrollmentRoot || p.Profile != b10A6V2Profile || p.Height != 21 || p.SignedHeight != 22 || p.Known != 3 || p.Used != 3 || p.Maximum != 64 || p.Fresh != 3 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_ENROLLMENT_H21_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_ENROLLMENT_H21_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_ENROLLMENT_H21_SOURCE")
	}
	for _, v := range []string{p.Prior, p.SignedTip, p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_ENROLLMENT_H21_ID")
		}
	}
	return p, nil
}
func b10A6EnrollmentH21Selected(now int64, cleanup bool) (b10A6EnrollmentH21Permit, b10A6Execution, error) {
	var empty b10A6EnrollmentH21Permit
	var execution b10A6Execution
	path := filepath.Join(b10A6EnrollmentRoot, "continuation-h21-signed22-03.json")
	raw, err := a1ReadSupplement(path)
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_ENROLLMENT_H21_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_ENROLLMENT_H21_PIN")
	}
	p, err := b10A6ParseEnrollmentH21(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_ENROLLMENT_H21_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_ENROLLMENT_H21_EXECUTED_SOURCE")
	}
	prior, err := b10A6EnrollmentH21PriorPermit(p.Prior)
	if err != nil {
		return p, execution, err
	}
	if prior.Original != p.Original || prior.Invocation != p.Invocation || prior.Authorization != p.Authorization || prior.Genesis != p.Genesis || prior.Profile != p.Profile || prior.Known != p.Known || prior.Used != p.Used {
		return p, execution, errors.New("A6_ENROLLMENT_H21_ORIGINAL_TERMS")
	}
	for _, binding := range []struct{ name, sha string }{{"execution.json", p.Original}, {"invocations/01.json", p.Invocation}, {"authorization.json", p.Authorization}, {"engine/config/genesis.json", p.Genesis}} {
		var b []byte
		if binding.name == "engine/config/genesis.json" {
			b, err = b04ReadPublic(filepath.Join(p.Root, binding.name))
		} else {
			b, err = b05F1Read(filepath.Join(p.Root, binding.name))
		}
		if err != nil || digest(b) != binding.sha {
			clear(b)
			return p, execution, errors.New("A6_ENROLLMENT_H21_ORIGINAL_IDENTITY")
		}
		clear(b)
	}
	original, err := b05F1Read(filepath.Join(p.Root, "execution.json"))
	if err != nil {
		return p, execution, err
	}
	var old b10A6Execution
	if llwrDecode(original, &old) != nil {
		return p, execution, errors.New("A6_ENROLLMENT_H21_ORIGINAL_EXECUTION")
	}
	execution, err = b10A6EnrollmentParseExecution(original, old.Source)
	clear(original)
	if err != nil {
		return p, execution, err
	}
	// The old work window is retained DATA, never silently rewritten or renewed.
	invocation, err := b05F1Read(filepath.Join(p.Root, "invocations/01.json"))
	if err != nil {
		return p, execution, err
	}
	var initial b10A6Invocation
	if llwrDecode(invocation, &initial) != nil {
		return p, execution, errors.New("A6_ENROLLMENT_H21_ORIGINAL_INVOCATION")
	}
	_, err = b10A6EnrollmentParseInvocation(invocation, filepath.Join(p.Root, "invocations/01.json"), p.Invocation, old.Source, initial.NotBefore, false)
	clear(invocation)
	return p, execution, err
}

// The successful private audit owns these immutable bindings. Block clock
// checks sample fresh time and file identity without re-reading their contents.
type b10A6EnrollmentH21Checked struct {
	permit    b10A6EnrollmentH21Permit
	execution b10A6Execution
	permitSHA string
	genesis   *types.GenesisDoc
	files     []b10A6H17Identity
}

func b10A6EnrollmentH21Identities() ([]b10A6H17Identity, error) {
	files := []b10A6H17Identity{}
	for _, name := range []string{"continuation-h20-pending21-01.json", "continuation-h21-signed22-03.json", "controls/enrollment-h20-pending21-signing-attempt.json", "execution.json", "invocations/01.json", "authorization.json", "engine/config/genesis.json", "driver-decisions/0000-request.json"} {
		path := filepath.Join(b10A6EnrollmentRoot, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("A6_ENROLLMENT_H21_IMMUTABLE_PATH")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return nil, errors.New("A6_ENROLLMENT_H21_IMMUTABLE_OWNER")
		}
		files = append(files, b10A6H17Identity{path, info})
	}
	return files, nil
}
func (c *b10A6EnrollmentH21Checked) current(f *s03Fixture, cleanup bool) (b10A6EnrollmentH21Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_ENROLLMENT_H21_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_ENROLLMENT_H21_SOURCE_COMMIT") {
		return b10A6EnrollmentH21Permit{}, b10A6Execution{}, errors.New("A6_ENROLLMENT_H21_CHECKED_SELECTION")
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_ENROLLMENT_H21_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_ENROLLMENT_H21_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6EnrollmentH21DecisionSequence(names []string) (int, error) {
	if len(names) != 46 {
		return 0, errors.New("A6_ENROLLMENT_H21_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{}
	for n := 0; n < 23; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_ENROLLMENT_H21_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_ENROLLMENT_H21_MISSING_ORIGINAL_DECISION")
	}
	return 23, nil
}
func b10A6ResumeEnrollmentH21(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A6EnrollmentRoot, "public") {
		return nil, errors.New("A6_ENROLLMENT_H21_ROOT")
	}
	identities, err := b10A6EnrollmentH21Identities()
	if err != nil {
		return nil, err
	}
	p, execution, err := b10A6EnrollmentH21Selected(time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || request.PermitSHA != os.Getenv("CEC_B10_A6_ENROLLMENT_H21_PERMIT_SHA256") || request.SourceCommit != p.Source || request.GenesisSHA != p.Genesis || request.TipHash != p.SignedTip || request.Height != 22 {
		return nil, errors.New("A6_ENROLLMENT_H21_REQUEST_BINDING")
	}
	initRaw, err := b05F1Read(filepath.Join(b10A6EnrollmentRoot, "driver-decisions/0000-request.json"))
	if err != nil || digest(bytes.TrimSpace(initRaw)) != execution.Init {
		clear(initRaw)
		return nil, errors.New("A6_ENROLLMENT_H21_ORIGINAL_INIT_ID")
	}
	clear(initRaw)
	prior, err := b10A6EnrollmentH21PriorPermit(p.Prior)
	if err != nil {
		return nil, err
	}
	pending, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0021-request.json"))
	if err != nil || digest(pending) != prior.Pending {
		clear(pending)
		return nil, errors.New("A6_ENROLLMENT_H21_COMPLETED_PENDING_PIN")
	}
	clear(pending)
	marker, err := b05F1Read(b10A6EnrollmentAttemptPath())
	if err != nil {
		return nil, err
	}
	expectedMarker, err := json.Marshal(map[string]interface{}{"schema": "cec-dpos-b10-a6-enrollment-pending21-signing-attempt-v1", "run_root": prior.Root, "permit_sha256": p.Prior, "source_commit": prior.Source, "engine_genesis_sha256": prior.Genesis, "pending_request_sha256": prior.Pending})
	if err != nil || !bytes.Equal(marker, expectedMarker) {
		return nil, errors.New("A6_ENROLLMENT_H21_SIGNING_ATTEMPT_BINDING")
	}
	var candidate = s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A6EnrollmentH21Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if digest(candidate.genesis.AppState) != execution.AppState || time.Now().Unix() >= p.Work {
		candidate.clearKeys()
		return nil, errors.New("A6_ENROLLMENT_H21_RESTORED_BINDING")
	}
	cachedRequest, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0022-request.json"))
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	cachedResponse, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0022-response.json"))
	if err != nil {
		clear(cachedRequest)
		candidate.clearKeys()
		return nil, err
	}
	result.(map[string]interface{})["committed_height"] = 21
	result.(map[string]interface{})["new_native_signatures_required"] = 0
	result.(map[string]interface{})["cached_request_sha256"] = digest(cachedRequest)
	result.(map[string]interface{})["cached_response_sha256"] = digest(cachedResponse)
	clear(cachedRequest)
	clear(cachedResponse)
	candidate.a6EnrollmentH21Checked = &b10A6EnrollmentH21Checked{p, execution, request.PermitSHA, candidate.genesis, identities}
	if _, _, err := candidate.a6EnrollmentH21Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	// This checked selection is installed only after the complete private
	// original-key/genesis/native-prefix audit; it never comes from raw bytes.
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}

func b10A6EnrollmentH21PriorPermit(pin string) (b10A6EnrollmentH20Permit, error) {
	raw, err := a1ReadSupplement(filepath.Join(b10A6EnrollmentRoot, "continuation-h20-pending21-01.json"))
	if err != nil {
		return b10A6EnrollmentH20Permit{}, err
	}
	if digest(raw) != pin {
		return b10A6EnrollmentH20Permit{}, errors.New("A6_ENROLLMENT_H21_PRIOR_PIN")
	}
	var prior b10A6EnrollmentH20Permit
	if llwrDecode(raw, &prior) != nil {
		return prior, errors.New("A6_ENROLLMENT_H21_PRIOR_ENCODING")
	}
	return b10A6ParseEnrollmentH20(raw, prior.NotBefore, false)
}

func TestB10A6EnrollmentH21FiniteContinuationBinding(t *testing.T) {
	p := b10A6EnrollmentH21Permit{b10A6H17Permit: b10A6H17Permit{Schema: "cec-dpos-b10-a6-enrollment-h21-signed22-continuation-v1", Root: b10A6EnrollmentRoot, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 21, Known: 3, Used: 3, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 3, Originals: 12, Markers: 8, Handovers: 8}, Prior: strings.Repeat("8", 64), SignedHeight: 22, SignedTip: strings.Repeat("9", 64)}
	canonical := func(p b10A6EnrollmentH21Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseEnrollmentH21(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6EnrollmentH21Permit){func(p *b10A6EnrollmentH21Permit) { p.Height = 20 }, func(p *b10A6EnrollmentH21Permit) { p.SignedHeight = 21 }, func(p *b10A6EnrollmentH21Permit) { p.Known = 2 }, func(p *b10A6EnrollmentH21Permit) { p.Used = 2 }, func(p *b10A6EnrollmentH21Permit) { p.Maximum = 65 }, func(p *b10A6EnrollmentH21Permit) { p.Fresh = 4 }, func(p *b10A6EnrollmentH21Permit) { p.Work++ }, func(p *b10A6EnrollmentH21Permit) { p.Prior = "" }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseEnrollmentH21(canonical(bad), 1000, false); err == nil {
			t.Fatal("changed scope/clock/original accounting admitted")
		}
	}
	if _, err := b10A6ParseEnrollmentH21(canonical(p), 2500, false); err == nil {
		t.Fatal("expired work admitted")
	}
	if _, err := b10A6ParseEnrollmentH21(canonical(p), 2500, true); err != nil {
		t.Fatal("cleanup", err)
	}
}
func TestB10A6EnrollmentH21CompletePrivatePrefixOnly(t *testing.T) {
	names := []string{}
	for n := 0; n < 23; n++ {
		for _, kind := range []string{"request", "response"} {
			names = append(names, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	if n, err := b10A6EnrollmentH21DecisionSequence(names); err != nil || n != 23 {
		t.Fatal(n, err)
	}
	for _, bad := range [][]string{names[:len(names)-1], append(append([]string{}, names...), "0023-request.json")} {
		if _, err := b10A6EnrollmentH21DecisionSequence(bad); err == nil {
			t.Fatal("missing or unresolved native history admitted")
		}
	}
}

func TestB10A6EnrollmentH21RecoveryCannotSignAnotherNativeBlock(t *testing.T) {
	f := s03Fixture{a6EnrollmentH21Checked: &b10A6EnrollmentH21Checked{}}
	if _, err := s07Block(&f, []byte(`{"op":"block","height":23}`)); err == nil || err.Error() != "A6_ENROLLMENT_H21_NO_NEW_NATIVE_SIGNATURES" {
		t.Fatal("block scope", err)
	}
	if _, err := b10NativeGuardedCommit(&f, 22, types.BlockID{}, nil, time.Time{}); err == nil || err.Error() != "A6_ENROLLMENT_H21_NO_NEW_NATIVE_SIGNATURES" {
		t.Fatal("direct signing scope", err)
	}
}
