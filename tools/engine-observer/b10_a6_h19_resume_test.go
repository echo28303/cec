package main

// Same published Target, committed selector19 and exact signed Target20.
// Historical audit rows remain DATA; only record03 supplies current work time.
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

var b10A6H19Prefix = b10P3PrefixSelection{b10A6V6Root, "resume_b10_a6_v6_h19_signed20", "same-target06-h19-exact-published-target20", b10A6V2Schema, b10A6V2Profile}

// The retained record has the same closed fields, with the next exact cut.
type b10A6H19Permit = b10A6H18Permit

func b10A6ParseH19(raw []byte, now int64, cleanup bool) (b10A6H19Permit, error) {
	var p b10A6H19Permit
	if llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 24) || p.Schema != "cec-dpos-b10-a6-target06-h19-signed20-continuation-v1" || p.Root != b10A6V6Root || p.Profile != b10A6V2Profile || p.Height != 19 || p.SignedHeight != 20 || p.Known != 2 || p.Used != 2 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work-p.NotBefore != 1500 || p.Expires-p.Work != 300 || now < p.NotBefore {
		return p, errors.New("A6_H19_PERMIT_BINDING")
	}
	end := p.Work
	if cleanup {
		end = p.Expires
	}
	if now >= end {
		return p, errors.New("A6_H19_EXPIRED")
	}
	if !b10A2Hex(p.Source, 40) || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A6_H19_SOURCE")
	}
	for _, v := range []string{p.Prior, p.SignedTip, p.Original, p.Invocation, p.Authorization, p.Genesis, p.Tip, p.State, p.Profile} {
		if !b10A2Hex(v, 64) || strings.Trim(v, "0") == "" {
			return p, errors.New("A6_H19_ID")
		}
	}
	return p, nil
}
func b10A6H19PriorPermit(expected string) (b10A6H18Permit, error) {
	raw, err := a1ReadSupplement(filepath.Join(b10A6V6Root, "continuation-h18-signed19-02.json"))
	if err != nil {
		return b10A6H18Permit{}, err
	}
	if digest(raw) != expected {
		return b10A6H18Permit{}, errors.New("A6_H19_PRIOR_RECORD")
	}
	var p b10A6H18Permit
	if llwrDecode(raw, &p) != nil {
		return p, errors.New("A6_H19_PRIOR_ENCODING")
	}
	return b10A6ParseH18(raw, p.NotBefore, false)
}
func b10A6H19Selected(now int64, cleanup bool) (b10A6H19Permit, b10A6Execution, error) {
	var empty b10A6H19Permit
	var execution b10A6Execution
	raw, err := a1ReadSupplement(filepath.Join(b10A6V6Root, "continuation-h19-signed20-03.json"))
	if err != nil {
		return empty, execution, err
	}
	if digest(raw) != os.Getenv("CEC_B10_A6_V6_H19_PERMIT_SHA256") {
		return empty, execution, errors.New("A6_H19_PIN")
	}
	p, err := b10A6ParseH19(raw, now, cleanup)
	if err != nil {
		return p, execution, err
	}
	if p.Source != os.Getenv("CEC_B10_A6_V6_H19_SOURCE_COMMIT") {
		return p, execution, errors.New("A6_H19_SOURCE")
	}
	prior, err := b10A6H19PriorPermit(p.Prior)
	if err != nil {
		return p, execution, err
	}
	if prior.Original != p.Original || prior.Invocation != p.Invocation || prior.Authorization != p.Authorization || prior.Genesis != p.Genesis || prior.Profile != p.Profile || prior.SignedTip != p.Tip || prior.Known != 1 || prior.Used != 1 {
		return p, execution, errors.New("A6_H19_ORIGINAL_CHAIN")
	}
	execution, err = b10A6OriginalExecution(p.b10A6H17Permit)
	return p, execution, err
}
func b10A6H19PriorH17Audit(raw, response []byte, f *s03Fixture) error {
	current, _, err := b10A6H19Selected(time.Now().Unix(), false)
	if err != nil {
		return err
	}
	prior, err := b10A6H19PriorPermit(current.Prior)
	if err != nil {
		return err
	}
	return b10A6VerifyH17Audit(raw, response, f, prior.Prior)
}
func b10A6H19PriorH18Audit(raw, response []byte, f *s03Fixture) error {
	current, _, err := b10A6H19Selected(time.Now().Unix(), false)
	if err != nil {
		return err
	}
	prior, err := b10A6H19PriorPermit(current.Prior)
	if err != nil {
		return err
	}
	var request b04ResumeRequest
	expected := b04ResumeRequest{Op: b10A6H18Prefix.operation, Purpose: b10A6H18Prefix.purpose, Height: 19, GenesisSHA: prior.Genesis, TipHash: prior.SignedTip, PermitSHA: current.Prior, SourceCommit: prior.Source}
	if f.height != 19 || hex.EncodeToString(f.previousID.Hash) != prior.SignedTip || llwrDecode(raw, &request) != nil || request != expected {
		return errors.New("A6_H19_PRIOR_AUDIT_REQUEST")
	}
	cachedRequest, err := b05F1Read(filepath.Join(current.Root, "driver-decisions/0020-request.json"))
	if err != nil {
		return err
	}
	cachedResponse, err := b05F1Read(filepath.Join(current.Root, "driver-decisions/0020-response.json"))
	if err != nil {
		clear(cachedRequest)
		return err
	}
	encoded, err := json.Marshal(map[string]interface{}{"op": request.Op, "height": 19, "genesis_sha256": request.GenesisSHA, "block_hash_hex": request.TipHash, "new_signatures": 0, "committed_height": 18, "first_new_native_signature": 20, "cached_request_sha256": digest(cachedRequest), "cached_response_sha256": digest(cachedResponse)})
	clear(cachedRequest)
	clear(cachedResponse)
	if err != nil || !bytes.Equal(bytes.TrimSpace(response), encoded) {
		return errors.New("A6_H19_PRIOR_AUDIT_RESPONSE")
	}
	return nil
}
func b10A6H19DecisionSequence(names []string) (int, error) {
	if len(names) != 47 && len(names) != 48 {
		return 0, errors.New("A6_H19_EXACT_DECISION_COUNT")
	}
	expected := map[string]bool{"0023-request.json": true}
	for n := 0; n < 23; n++ {
		for _, kind := range []string{"request", "response"} {
			expected[fmt.Sprintf("%04d-%s.json", n, kind)] = true
		}
	}
	if len(names) == 48 {
		expected["0023-response.json"] = true
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A6_H19_EXACT_DECISION_NAMES")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A6_H19_MISSING_ORIGINAL")
	}
	return 23, nil
}

type b10A6H19Checked struct {
	permit    b10A6H19Permit
	execution b10A6Execution
	permitSHA string
	genesis   *types.GenesisDoc
	files     []b10A6H17Identity
}

func (c *b10A6H19Checked) current(f *s03Fixture, cleanup bool) (b10A6H19Permit, b10A6Execution, error) {
	if c == nil || f.genesis != c.genesis || c.permitSHA != os.Getenv("CEC_B10_A6_V6_H19_PERMIT_SHA256") || c.permit.Source != os.Getenv("CEC_B10_A6_V6_H19_SOURCE_COMMIT") {
		return b10A6H19Permit{}, b10A6Execution{}, errors.New("A6_H19_CHECKED_SELECTION")
	}
	for _, file := range c.files {
		if !b10A6H17SameIdentity(file) {
			return c.permit, c.execution, errors.New("A6_H19_IMMUTABLE_CHANGED")
		}
	}
	end := c.permit.Work
	if cleanup {
		end = c.permit.Expires
	}
	now := time.Now().Unix()
	if now < c.permit.NotBefore || now >= end {
		return c.permit, c.execution, errors.New("A6_H19_EXPIRED")
	}
	return c.permit, c.execution, nil
}
func b10A6ResumeH19(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A6V6Root, "public") {
		return nil, errors.New("A6_H19_ROOT")
	}
	files, err := b10A6H17Identities()
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"continuation-h18-signed19-02.json", "continuation-h19-signed20-03.json"} {
		path := filepath.Join(b10A6V6Root, name)
		if err := b05F1Private(path, false); err != nil {
			return nil, err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		files = append(files, b10A6H17Identity{path, info})
	}
	p, execution, err := b10A6H19Selected(time.Now().Unix(), false)
	if err != nil {
		return nil, err
	}
	candidate, result, err := b10A6ReadSignedCut(f, raw, p, execution, b10A6H19Prefix, 23, os.Getenv("CEC_B10_A6_V6_H19_PERMIT_SHA256"))
	if err != nil {
		return nil, err
	}
	candidate.a6H19Checked = &b10A6H19Checked{p, execution, os.Getenv("CEC_B10_A6_V6_H19_PERMIT_SHA256"), candidate.genesis, files}
	if _, _, err := candidate.a6H19Checked.current(&candidate, false); err != nil {
		candidate.clearKeys()
		return nil, err
	}
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	return result, nil
}
func TestB10A6H19FixedAuditOrdinal(t *testing.T) {
	base := []string{}
	for n := 0; n < 23; n++ {
		for _, kind := range []string{"request", "response"} {
			base = append(base, fmt.Sprintf("%04d-%s.json", n, kind))
		}
	}
	pending := append(append([]string{}, base...), "0023-request.json")
	complete := append(append([]string{}, pending...), "0023-response.json")
	for _, names := range [][]string{pending, complete} {
		if n, err := b10A6H19DecisionSequence(names); err != nil || n != 23 {
			t.Fatal("exact signed20 prefix", n, err)
		}
	}
	for _, names := range [][]string{base, append(append([]string{}, complete...), "0024-request.json")} {
		if _, err := b10A6H19DecisionSequence(names); err == nil {
			t.Fatal("new signing record admitted")
		}
	}
}

func TestB10A6H19FiniteContinuationBinding(t *testing.T) {
	p := b10A6H19Permit{b10A6H17Permit: b10A6H17Permit{Schema: "cec-dpos-b10-a6-target06-h19-signed20-continuation-v1", Root: b10A6V6Root, Source: strings.Repeat("1", 40), Original: strings.Repeat("2", 64), Invocation: strings.Repeat("3", 64), Authorization: strings.Repeat("4", 64), Genesis: strings.Repeat("5", 64), Tip: strings.Repeat("6", 64), State: strings.Repeat("7", 64), Profile: b10A6V2Profile, Height: 19, Known: 2, Used: 2, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}, Prior: strings.Repeat("8", 64), SignedHeight: 20, SignedTip: strings.Repeat("9", 64)}
	canonical := func(p b10A6H19Permit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	if _, err := b10A6ParseH19(canonical(p), 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A6H19Permit){func(p *b10A6H19Permit) { p.Height = 18 }, func(p *b10A6H19Permit) { p.SignedHeight = 19 }, func(p *b10A6H19Permit) { p.Known = 1 }, func(p *b10A6H19Permit) { p.Used = 1 }, func(p *b10A6H19Permit) { p.Fresh = 3 }, func(p *b10A6H19Permit) { p.Work++ }} {
		bad := p
		mutate(&bad)
		if _, err := b10A6ParseH19(canonical(bad), 1000, false); err == nil {
			t.Fatal("published Target accounting changed")
		}
	}
	if _, err := b10A6ParseH19(canonical(p), 2500, false); err == nil {
		t.Fatal("expired signing")
	}
}
