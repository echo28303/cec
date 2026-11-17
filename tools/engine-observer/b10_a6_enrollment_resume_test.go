package main

// Exact original enrollment01/H20/pending21 only. Private history restores authority; public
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

var b10A6EnrollmentH20Prefix = b10P3PrefixSelection{b10A6EnrollmentRoot, "resume_b10_a6_enrollment_h20_pending21", "same-enrollment01-h20-exact-pending21", b10A6V2Schema, b10A6V2Profile}

type b10A6EnrollmentH20Permit struct {
	b10A6H17Permit
	Pending string `json:"pending_request_sha256"`
}

func b10A6ParseEnrollmentH20(raw []byte, now int64, cleanup bool) (b10A6EnrollmentH20Permit, error) {
	var p b10A6EnrollmentH20Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 22) || p.Schema != "cec-dpos-b10-a6-enrollment-h20-pending21-continuation-v1" || p.Root != b10A6EnrollmentRoot || p.Profile != b10A6V2Profile || p.Height != 20 || p.Known != 3 || p.Used != 3 || p.Maximum != 64 || p.Fresh != 3 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_ENROLLMENT_H20_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_ENROLLMENT_H20_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_ENROLLMENT_H20_SOURCE")
	}
	for _, v := range []string{p.Pending, p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_ENROLLMENT_H20_ID")
		}
	}
	return p, nil
}
func b10A6EnrollmentH20Selected(now int64, cleanup bool) (b10A6EnrollmentH20Permit, b10A6Execution, error) {
	var empty b10A6EnrollmentH20Permit
	var execution b10A6Execution
	path := filepath.Join(b10A6EnrollmentRoot, "continuation-h20-pending21-01.json")
	raw, err := a1ReadSupplement(path)
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_ENROLLMENT_H20_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_ENROLLMENT_H20_PIN")
	}
	p, err := b10A6ParseEnrollmentH20(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_ENROLLMENT_H20_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_ENROLLMENT_H20_EXECUTED_SOURCE")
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
			return p, execution, errors.New("A6_ENROLLMENT_H20_ORIGINAL_IDENTITY")
		}
		clear(b)
	}
	original, err := b05F1Read(filepath.Join(p.Root, "execution.json"))
	if err != nil {
		return p, execution, err
	}
	var old b10A6Execution
	if llwrDecode(original, &old) != nil {
		return p, execution, errors.New("A6_ENROLLMENT_H20_ORIGINAL_EXECUTION")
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
		return p, execution, errors.New("A6_ENROLLMENT_H20_ORIGINAL_INVOCATION")
	}
	_, err = b10A6EnrollmentParseInvocation(invocation, filepath.Join(p.Root, "invocations/01.json"), p.Invocation, old.Source, initial.NotBefore, false)
	clear(invocation)
	return p, execution, err
}

// The successful private audit owns these immutable bindings. Block clock
// checks sample fresh time and file identity without re-reading their contents.
type b10A6EnrollmentH20Checked struct {
	permit         b10A6EnrollmentH20Permit
	execution      b10A6Execution
	permitSHA      string
	genesis        *types.GenesisDoc
	files          []b10A6H17Identity
	pending        []byte
	requestChecked bool
	attemptOwned   bool
}

func b10A6EnrollmentH20Identities() ([]b10A6H17Identity, error) {
	files := []b10A6H17Identity{}
	for _, name := range []string{"continuation-h20-pending21-01.json", "execution.json", "invocations/01.json", "authorization.json", "engine/config/genesis.json", "driver-decisions/0000-request.json", "driver-decisions/0021-request.json"} {
		path := filepath.Join(b10A6EnrollmentRoot, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("A6_ENROLLMENT_H20_IMMUTABLE_PATH")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return nil, errors.New("A6_ENROLLMENT_H20_IMMUTABLE_OWNER")
		}
		files = append(files, b10A6H17Identity{path, info})
	}
	return files, nil
}
func (c *b10A6EnrollmentH20Checked) current(f *s03Fixture, cleanup bool) (b10A6EnrollmentH20Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_ENROLLMENT_H20_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_ENROLLMENT_H20_SOURCE_COMMIT") {
		return b10A6EnrollmentH20Permit{}, b10A6Execution{}, errors.New("A6_ENROLLMENT_H20_CHECKED_SELECTION")
	}
	if _, err := os.Lstat(b10A6EnrollmentAttemptPath()); err == nil && !c.attemptOwned {
		return c.permit, c.execution, errors.New("A6_ENROLLMENT_H20_ATTEMPT_NOT_OWNED")
	} else if err != nil && !os.IsNotExist(err) {
		return c.permit, c.execution, err
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_ENROLLMENT_H20_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_ENROLLMENT_H20_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6EnrollmentH20DecisionSequence(names []string) (int, error) {
	if len(names) != 43 {
		return 0, errors.New("A6_ENROLLMENT_H20_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{"0021-request.json": true}
	for n := 0; n < 21; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_ENROLLMENT_H20_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_ENROLLMENT_H20_MISSING_ORIGINAL_DECISION")
	}
	return 21, nil
}
func b10A6ResumeEnrollmentH20(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A6EnrollmentRoot, "public") {
		return nil, errors.New("A6_ENROLLMENT_H20_ROOT")
	}
	if _, err := os.Lstat(b10A6EnrollmentAttemptPath()); !os.IsNotExist(err) {
		return nil, errors.New("A6_ENROLLMENT_H20_UNRESOLVED_SIGNING_ATTEMPT")
	}
	identities, err := b10A6EnrollmentH20Identities()
	if err != nil {
		return nil, err
	}
	p, execution, err := b10A6EnrollmentH20Selected(time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || request.PermitSHA != os.Getenv("CEC_B10_A6_ENROLLMENT_H20_PERMIT_SHA256") || request.SourceCommit != p.Source || request.GenesisSHA != p.Genesis || request.TipHash != p.Tip || request.Height != 20 {
		return nil, errors.New("A6_ENROLLMENT_H20_REQUEST_BINDING")
	}
	initRaw, err := b05F1Read(filepath.Join(b10A6EnrollmentRoot, "driver-decisions/0000-request.json"))
	if err != nil || digest(bytes.TrimSpace(initRaw)) != execution.Init {
		clear(initRaw)
		return nil, errors.New("A6_ENROLLMENT_H20_ORIGINAL_INIT_ID")
	}
	clear(initRaw)
	var candidate = s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A6EnrollmentH20Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if digest(candidate.genesis.AppState) != execution.AppState || time.Now().Unix() >= p.Work {
		candidate.clearKeys()
		return nil, errors.New("A6_ENROLLMENT_H20_RESTORED_BINDING")
	}
	pending, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0021-request.json"))
	if err != nil || digest(pending) != p.Pending {
		clear(pending)
		candidate.clearKeys()
		return nil, errors.New("A6_ENROLLMENT_H20_PENDING_PIN")
	}
	if err := b10A6EnrollmentPendingPreSignRefusal(&candidate, pending, p.State); err != nil {
		clear(pending)
		candidate.clearKeys()
		return nil, err
	}
	result.(map[string]interface{})["pending_request_sha256"] = p.Pending
	result.(map[string]interface{})["first_new_native_signature"] = 21
	candidate.a6EnrollmentH20Checked = &b10A6EnrollmentH20Checked{p, execution, request.PermitSHA, candidate.genesis, identities, pending, false, false}
	if _, _, err := candidate.a6EnrollmentH20Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	// This checked selection is installed only after the complete private
	// original-key/genesis/native-prefix audit; it never comes from raw bytes.
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}

func b10A6EnrollmentPendingPreSignRefusal(f *s03Fixture, raw []byte, state string) error {
	var r s07BlockRequest
	if llwrDecode(raw, &r) != nil || r.Op != "block" || r.Height != 21 || r.Header != state || r.Seconds == nil || *r.Seconds != 340 || r.Nanos != 123 || len(r.Entries) != 0 || r.Evidence != "none" || r.RetainedEvidence != "" || r.Reference != 0 || r.Conflicting != 0 || r.DuplicateConsensus != "" || r.Current != nil || r.Next != nil {
		return errors.New("A6_ENROLLMENT_H20_PENDING_SHAPE")
	}
	if s07FixtureKeyedCapability(f.genesis) != b03AuthorityContinuityCapability {
		return errors.New("A6_ENROLLMENT_H20_PENDING_CAPABILITY")
	}
	current, err := setForKeyedSelected(r.CurrentKeyed, b03AuthorityContinuityCapability)
	if err != nil || current.Size() != 4 || !bytes.Equal(current.Hash(), f.roster.Hash()) {
		return errors.New("A6_ENROLLMENT_H20_PENDING_CURRENT")
	}
	previous, err := setForKeyedSelected(r.PreviousKeyed, b03AuthorityContinuityCapability)
	expected, readErr := s07RosterAt(f, 20)
	if err != nil || readErr != nil || !bytes.Equal(previous.Hash(), expected.Hash()) {
		return errors.New("A6_ENROLLMENT_H20_PENDING_PREVIOUS")
	}
	next, err := setForKeyedSelected(r.NextKeyed, b03AuthorityContinuityCapability)
	if err != nil || next.Size() != 5 {
		return errors.New("A6_ENROLLMENT_H20_PENDING_NEXT")
	}
	if _, err := setForKeyed(r.NextKeyed); err == nil {
		return errors.New("A6_ENROLLMENT_H20_NOT_OLD_PRE_SIGN_REFUSAL")
	}
	history, err := s08FixtureKeyHistory(f)
	if err != nil {
		return err
	}
	if err := history.transition(current, next); err != nil {
		return err
	}
	for _, v := range next.Validators {
		if f.keys[string(v.Address)] == nil {
			return errors.New("A6_ENROLLMENT_H20_PENDING_KEY")
		}
	}
	return nil
}
func b10A6EnrollmentAttemptPath() string {
	return filepath.Join(b10A6EnrollmentRoot, "controls/enrollment-h20-pending21-signing-attempt.json")
}
func b10A6EnrollmentCheckPendingBlock(f *s03Fixture, raw []byte) error {
	c := f.a6EnrollmentH20Checked
	if c == nil {
		return nil
	}
	if _, _, err := c.current(f, false); err != nil {
		return err
	}
	if f.height == 20 {
		if !bytes.Equal(bytes.TrimSpace(raw), bytes.TrimSpace(c.pending)) {
			return errors.New("A6_ENROLLMENT_H20_PENDING_REQUEST_CHANGED")
		}
		c.requestChecked = true
	}
	return nil
}

// The marker is durable BEFORE the first signature, including the scripted
// successor LastCommit for20. An unresolved later reopen cannot replay21 again.
func b10A6EnrollmentBeforeGuardedCommit(f *s03Fixture) error {
	c := f.a6EnrollmentH20Checked
	if c == nil {
		return nil
	}
	if _, _, err := c.current(f, false); err != nil {
		return err
	}
	if f.height != 20 || c.attemptOwned {
		return nil
	}
	if !c.requestChecked {
		return errors.New("A6_ENROLLMENT_H20_PENDING_NOT_CHECKED")
	}
	raw, err := json.Marshal(map[string]interface{}{"schema": "cec-dpos-b10-a6-enrollment-pending21-signing-attempt-v1", "run_root": c.permit.Root, "permit_sha256": c.permitSHA, "source_commit": c.permit.Source, "engine_genesis_sha256": c.permit.Genesis, "pending_request_sha256": c.permit.Pending})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(b10A6EnrollmentAttemptPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dir, err := os.Open(filepath.Dir(b10A6EnrollmentAttemptPath()))
	if err != nil {
		return err
	}
	err = dir.Sync()
	dir.Close()
	if err != nil {
		return err
	}
	c.attemptOwned = true
	return nil
}
func TestB10A6EnrollmentH20FiniteContinuationBinding(t *testing.T) {
	p := b10A6EnrollmentH20Permit{b10A6H17Permit: b10A6H17Permit{Schema: "cec-dpos-b10-a6-enrollment-h20-pending21-continuation-v1", Root: b10A6EnrollmentRoot, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 20, Known: 3, Used: 3, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 3, Originals: 12, Markers: 8, Handovers: 8}, Pending: strings.Repeat("8", 64)}
	canonical := func(p b10A6EnrollmentH20Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseEnrollmentH20(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6EnrollmentH20Permit){func(p *b10A6EnrollmentH20Permit) { p.Height = 19 }, func(p *b10A6EnrollmentH20Permit) { p.Root = b10A6V5Root }, func(p *b10A6EnrollmentH20Permit) { p.Known = 2 }, func(p *b10A6EnrollmentH20Permit) { p.Used = 2 }, func(p *b10A6EnrollmentH20Permit) { p.Fresh = 4 }, func(p *b10A6EnrollmentH20Permit) { p.Maximum = 65 }, func(p *b10A6EnrollmentH20Permit) { p.Work++ }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseEnrollmentH20(canonical(bad), 1000, false); err == nil {
			t.Fatal("changed original accounting accepted")
		}
	}
	if _, err := b10A6ParseEnrollmentH20(canonical(p), 2500, false); err == nil {
		t.Fatal("work expiry")
	}
	if _, err := b10A6ParseEnrollmentH20(canonical(p), 2500, true); err != nil {
		t.Fatal("cleanup", err)
	}
	if _, err := b10A6ParseEnrollmentH20(canonical(p), 2800, true); err == nil {
		t.Fatal("cleanup expiry")
	}
}

func TestB10A6EnrollmentH20ExactPendingOrdinal(t *testing.T) {
	base := []string{}
	for n := 0; n < 21; n++ {
		for _, kind := range []string{"request", "response"} {
			base = append(base, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	pending := append(append([]string{}, base...), "0021-request.json")
	if n, err := b10A6EnrollmentH20DecisionSequence(pending); err != nil || n != 21 {
		t.Fatal(n, err)
	}
	bad := append([]string{}, pending...)
	bad[0] = "0022-request.json"
	for _, names := range [][]string{base, bad, append(append([]string{}, pending...), "0021-response.json")} {
		if _, err := b10A6EnrollmentH20DecisionSequence(names); err == nil {
			t.Fatal("crossed/incomplete/advanced private boundary admitted")
		}
	}
}
