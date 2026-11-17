package main

// Exact original target06/H17 only. Private history restores authority; public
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

var b10A6H17Prefix = b10P3PrefixSelection{b10A6V6Root, "resume_b10_a6_v6_h17", "same-target06-h17-three-original-plans", b10A6V2Schema, b10A6V2Profile}

type b10A6H17Permit struct {
	Schema        string `json:"schema"`
	Root          string `json:"run_root"`
	Source        string `json:"source_commit"`
	Original      string `json:"original_execution_sha256"`
	Invocation    string `json:"original_invocation_sha256"`
	Authorization string `json:"authorization_sha256"`
	Genesis       string `json:"engine_genesis_sha256"`
	Tip           string `json:"tip_block_hash_hex"`
	State         string `json:"state_hash_hex"`
	Profile       string `json:"local_profile_hex"`
	Height        uint64 `json:"height"`
	Known         uint64 `json:"known_originals"`
	Used          uint64 `json:"original_fresh_work_used"`
	NotBefore     int64  `json:"not_before_unix"`
	Work          int64  `json:"work_expires_unix"`
	Expires       int64  `json:"expires_unix"`
	Maximum       uint64 `json:"max_native_height"`
	Fresh         uint64 `json:"max_fresh_work"`
	Originals     uint64 `json:"max_originals"`
	Markers       uint64 `json:"max_admission_markers"`
	Handovers     uint64 `json:"max_handovers"`
}

func b10A6ParseH17(raw []byte, now int64, cleanup bool) (b10A6H17Permit, error) {
	var p b10A6H17Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 21) || p.Schema != "cec-dpos-b10-a6-target06-h17-continuation-v1" || p.Root != b10A6V6Root || p.Profile != b10A6V2Profile || p.Height != 17 || p.Known != 1 || p.Used != 1 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_H17_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_H17_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_H17_SOURCE")
	}
	for _, v := range []string{p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_H17_ID")
		}
	}
	return p, nil
}
func b10A6H17Selected(now int64, cleanup bool) (b10A6H17Permit, b10A6Execution, error) {
	var empty b10A6H17Permit
	var execution b10A6Execution
	path := filepath.Join(b10A6V6Root, "continuation-h17-01.json")
	raw, err := a1ReadSupplement(path)
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_V6_H17_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_H17_PIN")
	}
	p, err := b10A6ParseH17(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_V6_H17_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_H17_EXECUTED_SOURCE")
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
			return p, execution, errors.New("A6_H17_ORIGINAL_IDENTITY")
		}
		clear(b)
	}
	original, err := b05F1Read(filepath.Join(p.Root, "execution.json"))
	if err != nil {
		return p, execution, err
	}
	var old b10A6Execution
	if llwrDecode(original, &old) != nil {
		return p, execution, errors.New("A6_H17_ORIGINAL_EXECUTION")
	}
	execution, err = b10A6CurrentParseExecution(b10A6V6Selection(), original, old.Source)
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
		return p, execution, errors.New("A6_H17_ORIGINAL_INVOCATION")
	}
	_, err = b10A6CurrentParseInvocation(b10A6V6Selection(), invocation, filepath.Join(p.Root, "invocations/01.json"), p.Invocation, old.Source, initial.NotBefore, false)
	clear(invocation)
	return p, execution, err
}

// The successful private audit owns these immutable bindings. Block clock
// checks sample fresh time and file identity without re-reading their contents.
type b10A6H17Identity struct {
	path string
	info os.FileInfo
}
type b10A6H17Checked struct {
	permit    b10A6H17Permit
	execution b10A6Execution
	permitSHA string
	genesis   *types.GenesisDoc
	files     []b10A6H17Identity
}

func b10A6H17Identities() ([]b10A6H17Identity, error) {
	files := []b10A6H17Identity{}
	for _, name := range []string{"continuation-h17-01.json", "execution.json", "invocations/01.json", "authorization.json", "engine/config/genesis.json", "driver-decisions/0000-request.json"} {
		path := filepath.Join(b10A6V6Root, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("A6_H17_IMMUTABLE_PATH")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return nil, errors.New("A6_H17_IMMUTABLE_OWNER")
		}
		files = append(files, b10A6H17Identity{path, info})
	}
	return files, nil
}
func b10A6H17SameIdentity(saved b10A6H17Identity) bool {
	current, err := os.Lstat(saved.path)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(saved.info, current) {
		return false
	}
	a, aok := saved.info.Sys().(*syscall.Stat_t)
	b, bok := current.Sys().(*syscall.Stat_t)
	return aok && bok && a.Dev == b.Dev && a.Ino == b.Ino && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim && a.Nlink == b.Nlink && a.Mode == b.Mode && a.Uid == b.Uid
}
func (c *b10A6H17Checked) current(f *s03Fixture, cleanup bool) (b10A6H17Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_V6_H17_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_V6_H17_SOURCE_COMMIT") {
		return b10A6H17Permit{}, b10A6Execution{}, errors.New("A6_H17_CHECKED_SELECTION")
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_H17_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_H17_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6H17DecisionSequence(names []string) (int, error) {
	if len(names) != 37 && len(names) != 38 {
		return 0, errors.New("A6_H17_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{"0018-request.json": true}
	for n := 0; n < 18; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	if len(names) == 38 {
		expected["0018-response.json"] = true
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_H17_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_H17_MISSING_ORIGINAL_DECISION")
	}
	return 18, nil
}
func b10A6ResumeH17(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A6V6Root, "public") {
		return nil, errors.New("A6_H17_ROOT")
	}
	identities, err := b10A6H17Identities()
	if err != nil {
		return nil, err
	}
	p, execution, err := b10A6H17Selected(time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || request.PermitSHA != os.Getenv("CEC_B10_A6_V6_H17_PERMIT_SHA256") || request.SourceCommit != p.Source || request.GenesisSHA != p.Genesis || request.TipHash != p.Tip || request.Height != 17 {
		return nil, errors.New("A6_H17_REQUEST_BINDING")
	}
	initRaw, err := b05F1Read(filepath.Join(b10A6V6Root, "driver-decisions/0000-request.json"))
	if err != nil || digest(bytes.TrimSpace(initRaw)) != execution.Init {
		clear(initRaw)
		return nil, errors.New("A6_H17_ORIGINAL_INIT_ID")
	}
	clear(initRaw)
	var candidate = s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A6H17Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if digest(candidate.genesis.AppState) != execution.AppState || time.Now().Unix() >= p.Work {
		candidate.clearKeys()
		return nil, errors.New("A6_H17_RESTORED_BINDING")
	}
	responsePath := filepath.Join(p.Root, "driver-decisions/0018-response.json")
	if _, statErr := os.Lstat(responsePath); statErr == nil {
		saved, readErr := b05F1Read(responsePath)
		if readErr != nil {
			candidate.clearKeys()
			return nil, readErr
		}
		encoded, encodeErr := json.Marshal(result)
		same := encodeErr == nil && bytes.Equal(bytes.TrimSpace(saved), encoded)
		clear(saved)
		if !same {
			candidate.clearKeys()
			return nil, errors.New("A6_H17_RETAINED_AUDIT_RESPONSE")
		}
	} else if !os.IsNotExist(statErr) {
		candidate.clearKeys()
		return nil, statErr
	}
	candidate.a6H17Checked = &b10A6H17Checked{p, execution, request.PermitSHA, candidate.genesis, identities}
	if _, _, err := candidate.a6H17Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	// No signing occurs in the reader. This flag is installed only after complete
	// original-key/genesis/native-prefix checks; it never comes from raw bytes.
	candidate.a6H17Continuation = true
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}
func TestB10A6H17FiniteContinuationBinding(t *testing.T) {
	p := b10A6H17Permit{Schema: "cec-dpos-b10-a6-target06-h17-continuation-v1", Root: b10A6V6Root, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 17, Known: 1, Used: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(p b10A6H17Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseH17(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6H17Permit){func(p *b10A6H17Permit) { p.Height = 18 }, func(p *b10A6H17Permit) { p.Root = b10A6V5Root }, func(p *b10A6H17Permit) { p.Known = 0 }, func(p *b10A6H17Permit) { p.Used = 0 }, func(p *b10A6H17Permit) { p.Fresh = 3 }, func(p *b10A6H17Permit) { p.Maximum = 65 }, func(p *b10A6H17Permit) { p.Work++ }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseH17(canonical(bad), 1000, false); err == nil {
			t.Fatal("changed original accounting accepted")
		}
	}
	if _, err := b10A6ParseH17(canonical(p), 2500, false); err == nil {
		t.Fatal("work expiry")
	}
	if _, err := b10A6ParseH17(canonical(p), 2500, true); err != nil {
		t.Fatal("cleanup", err)
	}
	if _, err := b10A6ParseH17(canonical(p), 2800, true); err == nil {
		t.Fatal("cleanup expiry")
	}
}

func TestB10A6H17FixedAuditOrdinal(t *testing.T) {
	base := []string{}
	for n := 0; n < 18; n++ {
		for _, kind := range []string{"request", "response"} {
			base = append(base, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	pending := append(append([]string{}, base...), "0018-request.json")
	complete := append(append([]string{}, pending...), "0018-response.json")
	for _, names := range [][]string{pending, complete} {
		if n, err := b10A6H17DecisionSequence(names); err != nil || n != 18 {
			t.Fatal("fixed no-sign ordinal", n, err)
		}
	}
	missing := append([]string{}, pending...)
	missing[0] = "0019-request.json"
	for _, names := range [][]string{base, missing, append(append([]string{}, complete...), "0019-request.json"), append(append([]string{}, complete...), "0019-request.json", "0019-response.json")} {
		if _, err := b10A6H17DecisionSequence(names); err == nil {
			t.Fatal("unpaired or extra signing history accepted")
		}
	}
}
func TestB10A6H17ImmutableIdentityRefusesReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "binding")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	saved := b10A6H17Identity{path, info}
	if !b10A6H17SameIdentity(saved) {
		t.Fatal("unchanged binding")
	}
	if err := os.Rename(path, path+".retained"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if b10A6H17SameIdentity(saved) {
		t.Fatal("replacement inode accepted")
	}
}
