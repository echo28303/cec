package main

// Exact original wide01/H72/signed73 only. Private history restores authority; public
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

var b10A6WideH72Prefix = b10P3PrefixSelection{b10A6WideRoot, "resume_b10_a6_wide_h72_signed73", "same-wide01-h72-two-applied-originals-exact-empty73", b10A6V2Schema, b10A6V2Profile}

type b10A6WideH72Permit = b10A6H18Permit

func b10A6ParseWideH72(raw []byte, now int64, cleanup bool) (b10A6WideH72Permit, error) {
	var p b10A6WideH72Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 24) || p.Schema != "cec-dpos-b10-a6-wide-h72-signed73-continuation-v1" || p.Root != b10A6WideRoot || p.Profile != b10A6V2Profile || p.Height != 72 || p.SignedHeight != 73 || p.Known != 2 || p.Used != 1 || p.Maximum != 96 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 16 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_WIDE_H72_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_WIDE_H72_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_WIDE_H72_SOURCE")
	}
	for _, v := range []string{p.Prior, p.SignedTip, p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_WIDE_H72_ID")
		}
	}
	return p, nil
}
func b10A6WideH72Selected(now int64, cleanup bool) (b10A6WideH72Permit, b10A6Execution, error) {
	var empty b10A6WideH72Permit
	var execution b10A6Execution
	path := filepath.Join(b10A6WideRoot, "continuation-h72-signed73-04.json")
	raw, err := a1ReadSupplement(path)
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_WIDE_H72_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_WIDE_H72_PIN")
	}
	p, err := b10A6ParseWideH72(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_WIDE_H72_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_WIDE_H72_EXECUTED_SOURCE")
	}
	prior, err := b10A6WideH72PriorPermit(p.Prior)
	if err != nil {
		return p, execution, err
	}
	if prior.Original != p.Original || prior.Invocation != p.Invocation || prior.Authorization != p.Authorization || prior.Genesis != p.Genesis || prior.Profile != p.Profile || prior.Known != 1 || prior.Used != 1 {
		return p, execution, errors.New("A6_WIDE_H72_ORIGINAL_TERMS")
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
			return p, execution, errors.New("A6_WIDE_H72_ORIGINAL_IDENTITY")
		}
		clear(b)
	}
	original, err := b05F1Read(filepath.Join(p.Root, "execution.json"))
	if err != nil {
		return p, execution, err
	}
	var old b10A6Execution
	if llwrDecode(original, &old) != nil {
		return p, execution, errors.New("A6_WIDE_H72_ORIGINAL_EXECUTION")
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
		return p, execution, errors.New("A6_WIDE_H72_ORIGINAL_INVOCATION")
	}
	_, err = b10A6WideParseInvocation(invocation, filepath.Join(p.Root, "invocations/01.json"), p.Invocation, old.Source, initial.NotBefore, false)
	clear(invocation)
	return p, execution, err
}

// The successful private audit owns these immutable bindings. Block clock
// checks sample fresh time and file identity without re-reading their contents.
type b10A6WideH72Checked struct {
	permit    b10A6WideH72Permit
	execution b10A6Execution
	permitSHA string
	genesis   *types.GenesisDoc
	files     []b10A6H17Identity
}

func b10A6WideH72Identities() ([]b10A6H17Identity, error) {
	files := []b10A6H17Identity{}
	for _, name := range []string{"continuation-h20-01.json", "continuation-h65-signed66-02.json", "continuation-h65-published-adopt-03.json", "continuation-h72-signed73-04.json", "execution.json", "invocations/01.json", "authorization.json", "engine/config/genesis.json", "driver-decisions/0000-request.json"} {
		path := filepath.Join(b10A6WideRoot, name)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("A6_WIDE_H72_IMMUTABLE_PATH")
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
			return nil, errors.New("A6_WIDE_H72_IMMUTABLE_OWNER")
		}
		files = append(files, b10A6H17Identity{path, info})
	}
	return files, nil
}
func (c *b10A6WideH72Checked) current(f *s03Fixture, cleanup bool) (b10A6WideH72Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_WIDE_H72_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_WIDE_H72_SOURCE_COMMIT") {
		return b10A6WideH72Permit{}, b10A6Execution{}, errors.New("A6_WIDE_H72_CHECKED_SELECTION")
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_WIDE_H72_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_WIDE_H72_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6WideH72DecisionSequence(names []string) (int, error) {
	if len(names) != 155 && len(names) != 156 {
		return 0, errors.New("A6_WIDE_H72_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{"0077-request.json": true}
	for n := 0; n < 77; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	if len(names) == 156 {
		expected["0077-response.json"] = true
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_WIDE_H72_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_WIDE_H72_MISSING_ORIGINAL_DECISION")
	}
	return 77, nil
}
func b10A6ResumeWideH72(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A6WideRoot, "public") {
		return nil, errors.New("A6_WIDE_H72_ROOT")
	}
	identities, err := b10A6WideH72Identities()
	if err != nil {
		return nil, err
	}
	p, execution, err := b10A6WideH72Selected(time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || request.PermitSHA != os.Getenv("CEC_B10_A6_WIDE_H72_PERMIT_SHA256") || request.SourceCommit != p.Source || request.GenesisSHA != p.Genesis || request.TipHash != p.SignedTip || request.Height != 73 {
		return nil, errors.New("A6_WIDE_H72_REQUEST_BINDING")
	}
	initRaw, err := b05F1Read(filepath.Join(b10A6WideRoot, "driver-decisions/0000-request.json"))
	if err != nil || digest(bytes.TrimSpace(initRaw)) != execution.Init {
		clear(initRaw)
		return nil, errors.New("A6_WIDE_H72_ORIGINAL_INIT_ID")
	}
	clear(initRaw)
	var candidate = s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A6WideH72Prefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if digest(candidate.genesis.AppState) != execution.AppState || time.Now().Unix() >= p.Work {
		candidate.clearKeys()
		return nil, errors.New("A6_WIDE_H72_RESTORED_BINDING")
	}
	cachedRequest, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0076-request.json"))
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	cachedResponse, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0076-response.json"))
	if err != nil {
		clear(cachedRequest)
		candidate.clearKeys()
		return nil, err
	}
	result.(map[string]interface{})["committed_height"] = 72
	result.(map[string]interface{})["first_new_native_signature"] = 74
	result.(map[string]interface{})["cached_request_sha256"] = digest(cachedRequest)
	result.(map[string]interface{})["cached_response_sha256"] = digest(cachedResponse)
	clear(cachedRequest)
	clear(cachedResponse)
	responsePath := filepath.Join(p.Root, "driver-decisions/0077-response.json")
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
			return nil, errors.New("A6_WIDE_H72_RETAINED_AUDIT_RESPONSE")
		}
	} else if !os.IsNotExist(statErr) {
		candidate.clearKeys()
		return nil, statErr
	}
	candidate.a6WideH72Checked = &b10A6WideH72Checked{p, execution, request.PermitSHA, candidate.genesis, identities}
	if _, _, err := candidate.a6WideH72Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	// This checked selection is installed only after the complete private
	// original-key/genesis/native-prefix audit; it never comes from raw bytes.
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}

func b10A6WideH72PriorPermit(pin string) (b10A6WidePublishedH65Permit, error) {
	raw, err := a1ReadSupplement(filepath.Join(b10A6WideRoot, "continuation-h65-published-adopt-03.json"))
	if err != nil {
		return b10A6WidePublishedH65Permit{}, err
	}
	if digest(raw) != pin {
		return b10A6WidePublishedH65Permit{}, errors.New("A6_WIDE_H72_PRIOR_PIN")
	}
	var prior b10A6WidePublishedH65Permit
	if llwrDecode(raw, &prior) != nil {
		return prior, errors.New("A6_WIDE_H72_PRIOR_ENCODING")
	}
	return b10A6ParseWidePublishedH65(raw, prior.NotBefore, false)
}

// All three historical no-sign audits remain DATA with their exact old source
// and windows. Only the new independently pinned record4 grants current work.
func b10A6WideH72PriorAudit(raw, response []byte, f *s03Fixture) error {
	currentRaw, err := a1ReadSupplement(filepath.Join(b10A6WideRoot, "continuation-h72-signed73-04.json"))
	if err != nil || digest(currentRaw) != os.Getenv("CEC_B10_A6_WIDE_H72_PERMIT_SHA256") {
		return errors.New("A6_WIDE_H72_PRIOR_CURRENT_PIN")
	}
	current, err := b10A6ParseWideH72(currentRaw, time.Now().Unix(), false)
	if err != nil {
		return err
	}
	p3, err := b10A6WideH72PriorPermit(current.Prior)
	if err != nil {
		return err
	}
	p2, err := b10A6WidePublishedH65PriorPermit(p3.Prior)
	if err != nil {
		return err
	}
	p1, err := b10A6WideH65PriorPermit(p2.Prior)
	if err != nil {
		return err
	}
	for _, prior := range []b10A6H17Permit{p1, p2.b10A6H17Permit, p3.b10A6H17Permit} {
		if prior.Original != current.Original || prior.Invocation != current.Invocation || prior.Authorization != current.Authorization || prior.Genesis != current.Genesis || prior.Profile != current.Profile {
			return errors.New("A6_WIDE_H72_PRIOR_TERMS")
		}
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil {
		return errors.New("A6_WIDE_H72_PRIOR_AUDIT_ENCODING")
	}
	var expected b04ResumeRequest
	switch request.Op {
	case b10A6WideH20Prefix.operation:
		expected = b04ResumeRequest{Op: b10A6WideH20Prefix.operation, Purpose: b10A6WideH20Prefix.purpose, Height: 20, GenesisSHA: p1.Genesis, TipHash: p1.Tip, PermitSHA: p2.Prior, SourceCommit: p1.Source}
	case b10A6WideH65Prefix.operation:
		expected = b04ResumeRequest{Op: b10A6WideH65Prefix.operation, Purpose: b10A6WideH65Prefix.purpose, Height: 66, GenesisSHA: p2.Genesis, TipHash: p2.SignedTip, PermitSHA: p3.Prior, SourceCommit: p2.Source}
	case b10A6WidePublishedH65Prefix.operation:
		expected = b04ResumeRequest{Op: b10A6WidePublishedH65Prefix.operation, Purpose: b10A6WidePublishedH65Prefix.purpose, Height: 66, GenesisSHA: p3.Genesis, TipHash: p3.SignedTip, PermitSHA: current.Prior, SourceCommit: p3.Source}
	default:
		return errors.New("A6_WIDE_H72_PRIOR_AUDIT_OPCODE")
	}
	if f.height != expected.Height || hex.EncodeToString(f.previousID.Hash) != expected.TipHash || request != expected {
		return errors.New("A6_WIDE_H72_PRIOR_AUDIT_REQUEST")
	}
	result := map[string]interface{}{"op": request.Op, "height": request.Height, "genesis_sha256": request.GenesisSHA, "block_hash_hex": request.TipHash, "new_signatures": 0}
	if expected.Height == 66 {
		cachedRequest, err := b05F1Read(filepath.Join(current.Root, "driver-decisions/0067-request.json"))
		if err != nil {
			return err
		}
		cachedResponse, err := b05F1Read(filepath.Join(current.Root, "driver-decisions/0067-response.json"))
		if err != nil {
			clear(cachedRequest)
			return err
		}
		result["committed_height"] = 65
		result["first_new_native_signature"] = 67
		result["cached_request_sha256"] = digest(cachedRequest)
		result["cached_response_sha256"] = digest(cachedResponse)
		clear(cachedRequest)
		clear(cachedResponse)
	}
	encoded, err := json.Marshal(result)
	if err != nil || !bytes.Equal(bytes.TrimSpace(response), encoded) {
		return errors.New("A6_WIDE_H72_PRIOR_AUDIT_RESPONSE")
	}
	return nil
}
func TestB10A6WideH72FiniteContinuationBinding(t *testing.T) {
	p := b10A6WideH72Permit{b10A6H17Permit: b10A6H17Permit{Schema: "cec-dpos-b10-a6-wide-h72-signed73-continuation-v1", Root: b10A6WideRoot, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 72, Known: 2, Used: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 96, Fresh: 2, Originals: 12, Markers: 8, Handovers: 16}, Prior: strings.Repeat("8", 64), SignedHeight: 73, SignedTip: strings.Repeat("9", 64)}
	canonical := func(p b10A6WideH72Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseWideH72(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6WideH72Permit){func(p *b10A6WideH72Permit) { p.Height = 71 }, func(p *b10A6WideH72Permit) { p.Root = b10A6V5Root }, func(p *b10A6WideH72Permit) { p.Known = 1 }, func(p *b10A6WideH72Permit) { p.Used = 0 }, func(p *b10A6WideH72Permit) { p.Fresh = 3 }, func(p *b10A6WideH72Permit) { p.Maximum = 97 }, func(p *b10A6WideH72Permit) { p.Work++ }, func(p *b10A6WideH72Permit) { p.SignedHeight = 72 }, func(p *b10A6WideH72Permit) { p.Prior = "" }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseWideH72(canonical(bad), 1000, false); err == nil {
			t.Fatal("changed original accounting accepted")
		}
	}
	if _, err := b10A6ParseWideH72(canonical(p), 2500, false); err == nil {
		t.Fatal("work expiry")
	}
	if _, err := b10A6ParseWideH72(canonical(p), 2500, true); err != nil {
		t.Fatal("cleanup", err)
	}
	if _, err := b10A6ParseWideH72(canonical(p), 2800, true); err == nil {
		t.Fatal("cleanup expiry")
	}
}

func TestB10A6WideH72FixedAuditOrdinal(t *testing.T) {
	base := []string{}
	for n := 0; n < 77; n++ {
		for _, kind := range []string{"request", "response"} {
			base = append(base, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	pending := append(append([]string{}, base...), "0077-request.json")
	complete := append(append([]string{}, pending...), "0077-response.json")
	for _, names := range [][]string{pending, complete} {
		if n, err := b10A6WideH72DecisionSequence(names); err != nil || n != 77 {
			t.Fatal("fixed no-sign ordinal", n, err)
		}
	}
	missing := append([]string{}, pending...)
	missing[0] = "0078-request.json"
	for _, names := range [][]string{base, missing, append(append([]string{}, complete...), "0078-request.json"), append(append([]string{}, complete...), "0078-request.json", "0019-response.json")} {
		if _, err := b10A6WideH72DecisionSequence(names); err == nil {
			t.Fatal("unpaired or extra signing history accepted")
		}
	}
}
