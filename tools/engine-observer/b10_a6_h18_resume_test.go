package main

// Closed H18/signed19 reader. Existing selector19 is restored exactly; the
// first new native signing decision is20, after owning current authorization.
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
	"testing"
	"time"
)

var b10A6H18Prefix = b10P3PrefixSelection{b10A6V6Root, "resume_b10_a6_v6_h18_signed19", "same-target06-h18-exact-signed-selector19", b10A6V2Schema, b10A6V2Profile}

type b10A6H18Permit struct {
	b10A6H17Permit
	Prior        string `json:"prior_continuation_sha256"`
	SignedHeight uint64 `json:"signed_height"`
	SignedTip    string `json:"signed_tip_block_hash_hex"`
}

func b10A6ParseH18(raw []byte, now int64, cleanup bool) (b10A6H18Permit, error) {
	var p b10A6H18Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 24) || p.Schema != "cec-dpos-b10-a6-target06-h18-signed19-continuation-v1" || p.Root != b10A6V6Root || p.Profile != b10A6V2Profile || p.Height != 18 || p.SignedHeight != 19 || p.Known != 1 || p.Used != 1 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_H18_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_H18_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_H18_SOURCE")
	}
	for _, v := range []string{p.Prior, p.SignedTip, p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_H18_ID")
		}
	}
	return p, nil
}
func b10A6H18PriorPermit(expected string) (b10A6H17Permit, error) {
	raw, err := a1ReadSupplement(filepath.Join(b10A6V6Root, "continuation-h17-01.json"))
	if err != nil {
		return b10A6H17Permit{}, err
	}
	if digest(raw) != expected {
		return b10A6H17Permit{}, errors.New("A6_H18_PRIOR_RECORD")
	}
	var prior b10A6H17Permit
	if llwrDecode(raw, &prior) != nil {
		return prior, errors.New("A6_H18_PRIOR_ENCODING")
	}
	// The old operational window is retained DATA, not current work authority.
	return b10A6ParseH17(raw, prior.NotBefore, false)
}
func b10A6H18Selected(now int64, cleanup bool) (b10A6H18Permit, b10A6Execution, error) {
	var empty b10A6H18Permit
	var execution b10A6Execution
	raw, err := a1ReadSupplement(filepath.Join(b10A6V6Root, "continuation-h18-signed19-02.json"))
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_V6_H18_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_H18_PIN")
	}
	p, err := b10A6ParseH18(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_V6_H18_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_H18_EXECUTED_SOURCE")
	}
	prior, err := b10A6H18PriorPermit(p.Prior)
	if err != nil {
		return p, execution, err
	}
	if prior.Original != p.Original || prior.Invocation != p.Invocation || prior.Authorization != p.Authorization || prior.Genesis != p.Genesis || prior.Profile != p.Profile || prior.Known != p.Known || prior.Used != p.Used {
		return p, execution, errors.New("A6_H18_ORIGINAL_TERMS")
	}
	execution, err = b10A6OriginalExecution(p.b10A6H17Permit)
	return p, execution, err
}

// Both closed retained cuts bind the identical original execution objects.
func b10A6OriginalExecution(p b10A6H17Permit) (b10A6Execution, error) {
	var execution b10A6Execution
	var err error
	for _, binding := range []struct{ name, sha string }{{"execution.json", p.Original}, {"invocations/01.json", p.Invocation}, {"authorization.json", p.Authorization}, {"engine/config/genesis.json", p.Genesis}} {
		var value []byte
		if binding.name == "engine/config/genesis.json" {
			value, err = b04ReadPublic(filepath.Join(p.Root, binding.name))
		} else {
			value, err = b05F1Read(filepath.Join(p.Root, binding.name))
		}
		same := err == nil && digest(value) == binding.sha
		clear(value)
		if !same {
			return execution, errors.New("A6_H18_ORIGINAL_IDENTITY")
		}
	}
	original, err := b05F1Read(filepath.Join(p.Root, "execution.json"))
	if err != nil {
		return execution, err
	}
	var old b10A6Execution
	if llwrDecode(original, &old) != nil {
		clear(original)
		return execution, errors.New("A6_H18_ORIGINAL_EXECUTION")
	}
	execution, err = b10A6CurrentParseExecution(b10A6V6Selection(), original, old.Source)
	clear(original)
	if err != nil {
		return execution, err
	}
	invocation, err := b05F1Read(filepath.Join(p.Root, "invocations/01.json"))
	if err != nil {
		return execution, err
	}
	var initial b10A6Invocation
	if llwrDecode(invocation, &initial) != nil {
		clear(invocation)
		return execution, errors.New("A6_H18_ORIGINAL_INVOCATION")
	}
	_, err = b10A6CurrentParseInvocation(b10A6V6Selection(), invocation, filepath.Join(p.Root, "invocations/01.json"), p.Invocation, old.Source, initial.NotBefore, false)
	clear(invocation)
	return execution, err
}
func b10A6H18PriorAudit(raw, response []byte, f *s03Fixture) error {
	current, _, err := b10A6H18Selected(time.Now().Unix(), false)
	if err != nil {
		return err
	}
	return b10A6VerifyH17Audit(raw, response, f, current.Prior)
}
func b10A6VerifyH17Audit(raw, response []byte, f *s03Fixture, priorSHA string) error {
	prior, err := b10A6H18PriorPermit(priorSHA)
	if err != nil {
		return err
	}
	var request b04ResumeRequest
	expected := b04ResumeRequest{Op: b10A6H17Prefix.operation, Purpose: b10A6H17Prefix.purpose, Height: 17, GenesisSHA: prior.Genesis, TipHash: prior.Tip, PermitSHA: priorSHA, SourceCommit: prior.Source}
	if f.height != 17 || hex.EncodeToString(f.previousID.Hash) != prior.Tip || llwrDecode(raw, &request) != nil || request != expected {
		return errors.New("A6_H18_PRIOR_AUDIT_REQUEST")
	}
	var decision struct {
		Op         string `json:"op"`
		Height     int64  `json:"height"`
		Genesis    string `json:"genesis_sha256"`
		Tip        string `json:"block_hash_hex"`
		Signatures *int   `json:"new_signatures"`
	}
	if llwrDecode(response, &decision) != nil || decision.Op != request.Op || decision.Height != 17 || decision.Genesis != request.GenesisSHA || decision.Tip != request.TipHash || decision.Signatures == nil || *decision.Signatures != 0 {
		return errors.New("A6_H18_PRIOR_AUDIT_RESPONSE")
	}
	return nil
}
func b10A6H18DecisionSequence(names []string) (int, error) {
	if len(names) != 43 && len(names) != 44 {
		return 0, errors.New("A6_H18_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{"0021-request.json": true}
	for n := 0; n < 21; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	if len(names) == 44 {
		expected["0021-response.json"] = true
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_H18_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_H18_MISSING_ORIGINAL_DECISION")
	}
	return 21, nil
}

// Returns checked original fixture and exact public-only cached19 digests.
// The caller must install a real current checker and reconstruct the full exact
// request match before any later native commit or financial effect.
func b10A6ReadH18(f *s03Fixture, raw []byte) (s03Fixture, interface{}, error) {
	empty := s03Fixture{}
	if f.root != filepath.Join(b10A6V6Root, "public") {
		return empty, nil, errors.New("A6_H18_ROOT")
	}
	p, execution, err := b10A6H18Selected(time.Now().Unix(), false)
	if err != nil {
		return empty, nil, err
	}
	return b10A6ReadSignedCut(f, raw, p, execution, b10A6H18Prefix, 21, os.Getenv("CEC_B10_A6_V6_H18_PERMIT_SHA256"))
}
func b10A6ReadSignedCut(f *s03Fixture, raw []byte, p b10A6H18Permit, execution b10A6Execution, prefix b10P3PrefixSelection, ordinal int, permitSHA string) (s03Fixture, interface{}, error) {
	empty := s03Fixture{}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || request.PermitSHA != permitSHA || request.SourceCommit != p.Source || request.GenesisSHA != p.Genesis || request.TipHash != p.SignedTip || request.Height != int64(p.SignedHeight) {
		return empty, nil, errors.New("A6_H18_REQUEST_BINDING")
	}
	initRaw, err := b05F1Read(filepath.Join(p.Root, "driver-decisions/0000-request.json"))
	same := err == nil && digest(bytes.TrimSpace(initRaw)) == execution.Init
	clear(initRaw)
	if !same {
		return empty, nil, errors.New("A6_H18_ORIGINAL_INIT_ID")
	}
	candidate := s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, prefix)
	if err != nil {
		candidate.clearKeys()
		return empty, nil, err
	}
	if candidate.height != int64(p.SignedHeight) || digest(candidate.genesis.AppState) != execution.AppState {
		candidate.clearKeys()
		return empty, nil, errors.New("A6_H18_RESTORED_BINDING")
	}
	cachedRequest, err := b05F1Read(filepath.Join(p.Root, fmt.Sprintf("driver-decisions/%04d-request.json", ordinal-1)))
	if err != nil {
		candidate.clearKeys()
		return empty, nil, err
	}
	cachedResponse, err := b05F1Read(filepath.Join(p.Root, fmt.Sprintf("driver-decisions/%04d-response.json", ordinal-1)))
	if err != nil {
		clear(cachedRequest)
		candidate.clearKeys()
		return empty, nil, err
	}
	var cached s07BlockRequest
	if llwrDecode(cachedRequest, &cached) != nil || cached.Op != "block" || cached.Height != int64(p.SignedHeight) || cached.Header != p.State {
		clear(cachedRequest)
		clear(cachedResponse)
		candidate.clearKeys()
		return empty, nil, errors.New("A6_H18_CACHED_COMMITTED_STATE")
	}
	result.(map[string]interface{})["committed_height"] = p.Height
	result.(map[string]interface{})["first_new_native_signature"] = p.SignedHeight + 1
	result.(map[string]interface{})["cached_request_sha256"] = digest(cachedRequest)
	result.(map[string]interface{})["cached_response_sha256"] = digest(cachedResponse)
	clear(cachedRequest)
	clear(cachedResponse)
	responsePath := filepath.Join(p.Root, fmt.Sprintf("driver-decisions/%04d-response.json", ordinal))
	if _, statErr := os.Lstat(responsePath); statErr == nil {
		saved, readErr := b05F1Read(responsePath)
		if readErr != nil {
			candidate.clearKeys()
			return empty, nil, readErr
		}
		encoded, encodeErr := json.Marshal(result)
		same := encodeErr == nil && bytes.Equal(bytes.TrimSpace(saved), encoded)
		clear(saved)
		if !same {
			candidate.clearKeys()
			return empty, nil, errors.New("A6_H18_RETAINED_AUDIT_RESPONSE")
		}
	} else if !os.IsNotExist(statErr) {
		candidate.clearKeys()
		return empty, nil, statErr
	}
	if time.Now().Unix() >= p.Work {
		candidate.clearKeys()
		return empty, nil, errors.New("A6_H18_EXPIRED_DURING_RESTORE")
	}
	return candidate, result, nil
}
func TestB10A6H18FixedAuditOrdinal(t *testing.T) {
	base := []string{}
	for n := 0; n < 21; n++ {
		for _, kind := range []string{"request", "response"} {
			base = append(base, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	pending := append(append([]string{}, base...), "0021-request.json")
	complete := append(append([]string{}, pending...), "0021-response.json")
	for _, names := range [][]string{pending, complete} {
		if n, err := b10A6H18DecisionSequence(names); err != nil || n != 21 {
			t.Fatal("exact signed19 prefix", n, err)
		}
	}
	for _, names := range [][]string{base, append(append([]string{}, complete...), "0022-request.json")} {
		if _, err := b10A6H18DecisionSequence(names); err == nil {
			t.Fatal("unpaired signing history accepted")
		}
	}
}

// Installed only after complete original private/native restoration.
type b10A6H18Checked struct {
	permit    b10A6H18Permit
	execution b10A6Execution
	permitSHA string
	genesis   *types.GenesisDoc
	files     []b10A6H17Identity
}

func (c *b10A6H18Checked) current(f *s03Fixture, cleanup bool) (b10A6H18Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_V6_H18_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_V6_H18_SOURCE_COMMIT") {
		return b10A6H18Permit{}, b10A6Execution{}, errors.New("A6_H18_CHECKED_SELECTION")
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_H18_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_H18_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6ResumeH18(f *s03Fixture, raw []byte) (interface{}, error) {
	files, err := b10A6H17Identities()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(b10A6V6Root, "continuation-h18-signed19-02.json")
	if err := b05F1Private(path, false); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	files = append(files, b10A6H17Identity{path, info})
	candidate, result, err := b10A6ReadH18(f, raw)
	if err != nil {
		return nil, err
	}
	p, execution, err := b10A6H18Selected(time.Now().Unix(), false)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	candidate.a6H18Checked = &b10A6H18Checked{p, execution, os.Getenv("CEC_B10_A6_V6_H18_PERMIT_SHA256"), candidate.genesis, files}
	if _, _, err := candidate.a6H18Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}
func TestB10A6H18FiniteContinuationBinding(t *testing.T) {
	p := b10A6H18Permit{b10A6H17Permit: b10A6H17Permit{Schema: "cec-dpos-b10-a6-target06-h18-signed19-continuation-v1", Root: b10A6V6Root, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 18, Known: 1, Used: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}, Prior: strings.Repeat("8", 64), SignedHeight: 19, SignedTip: strings.Repeat("9", 64)}
	canonical := func(p b10A6H18Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseH18(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6H18Permit){func(p *b10A6H18Permit) { p.Height = 17 }, func(p *b10A6H18Permit) { p.SignedHeight = 18 }, func(p *b10A6H18Permit) { p.Root = b10A6V5Root }, func(p *b10A6H18Permit) { p.Known = 0 }, func(p *b10A6H18Permit) { p.Used = 0 }, func(p *b10A6H18Permit) { p.Fresh = 3 }, func(p *b10A6H18Permit) { p.Work++ }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseH18(canonical(bad), 1000, false); err == nil {
			t.Fatal("changed originals or signed height accepted")
		}
	}
	if _, err := b10A6ParseH18(canonical(p), 2500, false); err == nil {
		t.Fatal("expired signing")
	}
}
