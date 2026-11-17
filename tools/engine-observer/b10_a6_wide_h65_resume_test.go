package main

// Exact original wide01/H65/signed66 only. Private history restores authority; public
// replay supplies corroboration and cannot replace a missing original duty.
import (
	"bytes"
	"encoding/hex"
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

var b10A6WideH65Prefix = b10P3PrefixSelection{b10A6WideRoot, "resume_b10_a6_wide_h65_signed66", "same-wide01-h65-exact-signed-empty66", b10A6V2Schema, b10A6V2Profile}

type b10A6WideH65Permit = b10A6H18Permit

func b10A6ParseWideH65(raw []byte, now int64, cleanup bool) (b10A6WideH65Permit, error) {
	var p b10A6WideH65Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 24) || p.Schema != "cec-dpos-b10-a6-wide-h65-signed66-continuation-v1" || p.Root != b10A6WideRoot || p.Profile != b10A6V2Profile || p.Height != 65 || p.SignedHeight != 66 || p.Known != 0 || p.Used != 0 || p.Maximum != 96 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 16 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_WIDE_H65_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_WIDE_H65_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_WIDE_H65_SOURCE")
	}
	for _, v := range []string{p.Prior, p.SignedTip, p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_WIDE_H65_ID")
		}
	}
	return p, nil
}
func b10A6WideH65Selected(now int64, cleanup bool) (b10A6WideH65Permit, b10A6Execution, error) {
	var empty b10A6WideH65Permit
	var execution b10A6Execution
	path := filepath.Join(b10A6WideRoot, "continuation-h65-signed66-02.json")
	raw, err := a1ReadSupplement(path)
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_WIDE_H65_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_WIDE_H65_PIN")
	}
	p, err := b10A6ParseWideH65(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_WIDE_H65_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_WIDE_H65_EXECUTED_SOURCE")
	}
	prior, err := b10A6WideH65PriorPermit(p.Prior)
	if err != nil {
		return p, execution, err
	}
	if prior.Original != p.Original || prior.Invocation != p.Invocation || prior.Authorization != p.Authorization || prior.Genesis != p.Genesis || prior.Profile != p.Profile || prior.Known != p.Known || prior.Used != p.Used {
		return p, execution, errors.New("A6_WIDE_H65_ORIGINAL_TERMS")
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
			return p, execution, errors.New("A6_WIDE_H65_ORIGINAL_IDENTITY")
		}
		clear(b)
	}
	original, err := b05F1Read(filepath.Join(p.Root, "execution.json"))
	if err != nil {
		return p, execution, err
	}
	var old b10A6Execution
	if llwrDecode(original, &old) != nil {
		return p, execution, errors.New("A6_WIDE_H65_ORIGINAL_EXECUTION")
	}
	execution, err = b10A6WideParseExecution(original, old.Source)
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
		return p, execution, errors.New("A6_WIDE_H65_ORIGINAL_INVOCATION")
	}
	_, err = b10A6WideParseInvocation(invocation, filepath.Join(p.Root, "invocations/01.json"), p.Invocation, old.Source, initial.NotBefore, false)
	clear(invocation)
	return p, execution, err
}

// The successful private audit owns these immutable bindings. Block clock
// checks sample fresh time and file identity without re-reading their contents.
type b10A6WideH65Checked struct {
	permit    b10A6WideH65Permit
	execution b10A6Execution
	permitSHA string
	genesis   *types.GenesisDoc
	files     []b10A6H17Identity
}

func b10A6WideH65Identities() ([]b10A6H17Identity, error) {
	files := []b10A6H17Identity{}
	for _, name := range []string{"continuation-h20-01.json", "continuation-h65-signed66-02.json", "execution.json", "invocations/01.json", "authorization.json", "engine/config/genesis.json", "driver-decisions/0000-request.json"} {
		path := filepath.Join(b10A6WideRoot, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("A6_WIDE_H65_IMMUTABLE_PATH")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return nil, errors.New("A6_WIDE_H65_IMMUTABLE_OWNER")
		}
		files = append(files, b10A6H17Identity{path, info})
	}
	return files, nil
}
func (c *b10A6WideH65Checked) current(f *s03Fixture, cleanup bool) (b10A6WideH65Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_WIDE_H65_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_WIDE_H65_SOURCE_COMMIT") {
		return b10A6WideH65Permit{}, b10A6Execution{}, errors.New("A6_WIDE_H65_CHECKED_SELECTION")
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_WIDE_H65_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_WIDE_H65_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6WideH65DecisionSequence(names []string) (int, error) {
	if len(names) != 137 && len(names) != 138 {
		return 0, errors.New("A6_WIDE_H65_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{"0068-request.json": true}
	for n := 0; n < 68; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	if len(names) == 138 {
		expected["0068-response.json"] = true
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_WIDE_H65_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_WIDE_H65_MISSING_ORIGINAL_DECISION")
	}
	return 68, nil
}
func b10A6ResumeWideH65(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A6WideRoot, "public") {
		return nil, errors.New("A6_WIDE_H65_ROOT")
	}
	identities, err := b10A6WideH65Identities()
	if err != nil {
		return nil, err
	}
	p, execution, err := b10A6WideH65Selected(time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || request.PermitSHA != os.Getenv("CEC_B10_A6_WIDE_H65_PERMIT_SHA256") || request.SourceCommit != p.Source || request.GenesisSHA != p.Genesis || request.TipHash != p.SignedTip || request.Height != 66 {
		return nil, errors.New("A6_WIDE_H65_REQUEST_BINDING")
	}
	initRaw, err := b05F1Read(filepath.Join(b10A6WideRoot, "driver-decisions/0000-request.json"))
	if err != nil || digest(bytes.TrimSpace(initRaw)) != execution.Init {
		clear(initRaw)
		return nil, errors.New("A6_WIDE_H65_ORIGINAL_INIT_ID")
	}
	clear(initRaw)
	var candidate = s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A6WideH65Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if digest(candidate.genesis.AppState) != execution.AppState || time.Now().Unix() >= p.Work {
		candidate.clearKeys()
		return nil, errors.New("A6_WIDE_H65_RESTORED_BINDING")
	}
	cachedRequest, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0067-request.json"))
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	cachedResponse, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0067-response.json"))
	if err != nil {
		clear(cachedRequest)
		candidate.clearKeys()
		return nil, err
	}
	result.(map[string]interface{})["committed_height"] = 65
	result.(map[string]interface{})["first_new_native_signature"] = 67
	result.(map[string]interface{})["cached_request_sha256"] = digest(cachedRequest)
	result.(map[string]interface{})["cached_response_sha256"] = digest(cachedResponse)
	clear(cachedRequest)
	clear(cachedResponse)
	responsePath := filepath.Join(p.Root, "driver-decisions/0068-response.json")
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
			return nil, errors.New("A6_WIDE_H65_RETAINED_AUDIT_RESPONSE")
		}
	} else if !os.IsNotExist(statErr) {
		candidate.clearKeys()
		return nil, statErr
	}
	candidate.a6WideH65Checked = &b10A6WideH65Checked{p, execution, request.PermitSHA, candidate.genesis, identities}
	if _, _, err := candidate.a6WideH65Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	// This checked selection is installed only after the complete private
	// original-key/genesis/native-prefix audit; it never comes from raw bytes.
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}

func b10A6WideH65PriorPermit(pin string) (b10A6WideH20Permit, error) {
	raw, err := a1ReadSupplement(filepath.Join(b10A6WideRoot, "continuation-h20-01.json"))
	if err != nil {
		return b10A6WideH20Permit{}, err
	}
	if digest(raw) != pin {
		return b10A6WideH20Permit{}, errors.New("A6_WIDE_H65_PRIOR_PIN")
	}
	var prior b10A6WideH20Permit
	if llwrDecode(raw, &prior) != nil {
		return prior, errors.New("A6_WIDE_H65_PRIOR_ENCODING")
	}
	return b10A6ParseWideH20(raw, prior.NotBefore, false)
}
func b10A6WideH65PriorAudit(raw, response []byte, f *s03Fixture) error {
	currentRaw, err := a1ReadSupplement(filepath.Join(b10A6WideRoot, "continuation-h65-signed66-02.json"))
	if err != nil || digest(currentRaw) != os.Getenv("CEC_B10_A6_WIDE_H65_PERMIT_SHA256") {
		return errors.New("A6_WIDE_H65_PRIOR_CURRENT_PIN")
	}
	current, err := b10A6ParseWideH65(currentRaw, time.Now().Unix(), false)
	if err != nil {
		return err
	}
	prior, err := b10A6WideH65PriorPermit(current.Prior)
	if err != nil {
		return err
	}
	var request b04ResumeRequest
	expected := b04ResumeRequest{Op: b10A6WideH20Prefix.operation, Purpose: b10A6WideH20Prefix.purpose, Height: 20, GenesisSHA: prior.Genesis, TipHash: prior.Tip, PermitSHA: current.Prior, SourceCommit: prior.Source}
	if f.height != 20 || hex.EncodeToString(f.previousID.Hash) != prior.Tip || llwrDecode(raw, &request) != nil || request != expected {
		return errors.New("A6_WIDE_H65_PRIOR_AUDIT_REQUEST")
	}
	encoded, err := json.Marshal(map[string]interface{}{"op": request.Op, "height": 20, "genesis_sha256": request.GenesisSHA, "block_hash_hex": request.TipHash, "new_signatures": 0})
	if err != nil || !bytes.Equal(bytes.TrimSpace(response), encoded) {
		return errors.New("A6_WIDE_H65_PRIOR_AUDIT_RESPONSE")
	}
	return nil
}
func TestB10A6WideH65FiniteContinuationBinding(t *testing.T) {
	p := b10A6WideH65Permit{b10A6H17Permit: b10A6H17Permit{Schema: "cec-dpos-b10-a6-wide-h65-signed66-continuation-v1", Root: b10A6WideRoot, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 65, Known: 0, Used: 0, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 96, Fresh: 2, Originals: 12, Markers: 8, Handovers: 16}, Prior: strings.Repeat("8", 64), SignedHeight: 66, SignedTip: strings.Repeat("9", 64)}
	canonical := func(p b10A6WideH65Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseWideH65(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6WideH65Permit){func(p *b10A6WideH65Permit) { p.Height = 64 }, func(p *b10A6WideH65Permit) { p.Root = b10A6V5Root }, func(p *b10A6WideH65Permit) { p.Known = 1 }, func(p *b10A6WideH65Permit) { p.Used = 1 }, func(p *b10A6WideH65Permit) { p.Fresh = 3 }, func(p *b10A6WideH65Permit) { p.Maximum = 97 }, func(p *b10A6WideH65Permit) { p.Work++ }, func(p *b10A6WideH65Permit) { p.SignedHeight = 65 }, func(p *b10A6WideH65Permit) { p.Prior = "" }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseWideH65(canonical(bad), 1000, false); err == nil {
			t.Fatal("changed original accounting accepted")
		}
	}
	if _, err := b10A6ParseWideH65(canonical(p), 2500, false); err == nil {
		t.Fatal("work expiry")
	}
	if _, err := b10A6ParseWideH65(canonical(p), 2500, true); err != nil {
		t.Fatal("cleanup", err)
	}
	if _, err := b10A6ParseWideH65(canonical(p), 2800, true); err == nil {
		t.Fatal("cleanup expiry")
	}
}

func TestB10A6WideH65FixedAuditOrdinal(t *testing.T) {
	base := []string{}
	for n := 0; n < 68; n++ {
		for _, kind := range []string{"request", "response"} {
			base = append(base, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	pending := append(append([]string{}, base...), "0068-request.json")
	complete := append(append([]string{}, pending...), "0068-response.json")
	for _, names := range [][]string{pending, complete} {
		if n, err := b10A6WideH65DecisionSequence(names); err != nil || n != 68 {
			t.Fatal("fixed no-sign ordinal", n, err)
		}
	}
	missing := append([]string{}, pending...)
	missing[0] = "0069-request.json"
	for _, names := range [][]string{base, missing, append(append([]string{}, complete...), "0069-request.json"), append(append([]string{}, complete...), "0069-request.json", "0019-response.json")} {
		if _, err := b10A6WideH65DecisionSequence(names); err == nil {
			t.Fatal("unpaired or extra signing history accepted")
		}
	}
}
