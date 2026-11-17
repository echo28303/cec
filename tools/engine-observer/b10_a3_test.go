package main

// A3 selects one new primary. A later clock record is never a resume route:
// only a separately reviewed diagnosed continuation may load retained custody.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"
)

const b10A3OriginalSource = "c107566dacd25081bd31d6fcc14b95e8628b3593"

const b10A3H10RestoredSource = "3dff0d3e6eb5ebbbbd3aa42d02803442d94da7d7"
const b10A3H10RestoredPermit = "8a51123221926d428261a86968b6916d2c836992717b28bf07f083638ddddf07"

var b10A3H18Prefix = b10P3PrefixSelection{b10A3Root, "resume_b10_a3_h18", "same-a3-partial-exit-01-h18-original-partial-request", b10RetainedSchema, b10RetainedProfile}

const b10A3H10FailedSource = "5ddb18d32195871a0c78bbde922981389571ffd8"
const b10A3H10FailedPermit = "d040baab09db3f84d3ce9c0e395d5330e4fe90a0650a2869ab75038a94b83442"

var b10A3H10ReconcilePrefix = b10P3PrefixSelection{b10A3Root, "resume_b10_a3_h10_reconcile", "same-a3-partial-exit-01-h10-pending-restore", b10RetainedSchema, b10RetainedProfile}

var b10A3H10Prefix = b10P3PrefixSelection{b10A3Root, "resume_b10_a3_h10", "same-a3-partial-exit-01-h10-original-owner", b10RetainedSchema, b10RetainedProfile}

const b10A3Root = "/media/echo/WD4TB1/privacy_coin/cec_subagents/nam-dpos-main-integration-source/.local/dpos-b10-p7-a3/partial-exit-01"

type b10A3Invocation struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Source    string `json:"source_commit"`
	Sequence  uint64 `json:"sequence"`
	NotBefore int64  `json:"not_before_unix"`
	Work      int64  `json:"work_expires_unix"`
	Expires   int64  `json:"expires_unix"`
	Maximum   uint64 `json:"max_native_height"`
	Fresh     uint64 `json:"max_fresh_work"`
	Originals uint64 `json:"max_originals"`
	Markers   uint64 `json:"max_admission_markers"`
	Handovers uint64 `json:"max_handovers"`
}

type b10A3Execution struct {
	Schema    string `json:"schema"`
	Root      string `json:"run_root"`
	Source    string `json:"source_commit"`
	Profile   string `json:"local_profile_hex"`
	AppState  string `json:"app_state_sha256"`
	Init      string `json:"init_request_sha256"`
	Maximum   uint64 `json:"max_native_height"`
	Fresh     uint64 `json:"max_fresh_work"`
	Originals uint64 `json:"max_originals"`
	Markers   uint64 `json:"max_admission_markers"`
	Handovers uint64 `json:"max_handovers"`
}

func b10A3InvocationPath(path string) (uint64, error) {
	for n := uint64(1); n <= 5; n++ {
		if path == filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n)) {
			return n, nil
		}
	}
	return 0, errors.New("B10_A3_INVOCATION_PATH")
}

func b10A3Canonical(raw []byte, fields int) bool {
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil || len(value) != fields {
		return false
	}
	canonical, err := json.Marshal(value)
	return err == nil && bytes.Equal(raw, canonical)
}

func b10A3ParseInvocation(raw []byte, path, expected, source string, now int64, cleanup bool) (b10A3Invocation, error) {
	var p b10A3Invocation
	sequence, err := b10A3InvocationPath(path)
	if err != nil {
		return p, err
	}
	if !b10A2Hex(expected, 64) || digest(raw) != expected || !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 12) {
		return p, errors.New("B10_A3_INVOCATION_ENCODING")
	}
	if p.Schema != "cec-dpos-b10-a3-invocation-v1" || p.Root != b10A3Root || p.Source != source || p.Sequence != sequence || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore <= 0 || p.Work <= p.NotBefore || p.Work-p.NotBefore != 1500 || p.Expires <= p.Work || p.Expires-p.Work != 300 {
		return p, errors.New("B10_A3_INVOCATION_BINDING")
	}
	deadline := p.Work
	if cleanup {
		deadline = p.Expires
	}
	if now < p.NotBefore || now >= deadline {
		return p, errors.New("B10_A3_INVOCATION_EXPIRED")
	}
	return p, nil
}

func b10A3ParseExecution(raw []byte, source string) (b10A3Execution, error) {
	var p b10A3Execution
	if !b10A2Hex(source, 40) || llwrDecode(raw, &p) != nil || !b10A3Canonical(raw, 11) || p.Schema != "cec-dpos-b10-a3-execution-v1" || p.Root != b10A3Root || p.Source != source || p.Profile != b10RetainedProfile || !b10A2Hex(p.Init, 64) || !b10A2Hex(p.AppState, 64) || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 {
		return p, errors.New("B10_A3_ORIGINAL_EXECUTION")
	}
	return p, nil
}

// Reuse the strict no-follow, single-link, owner-only metadata reader. Its
// caller-supplied path is always A3's exact path; no A2 runtime path is opened.
func b10A3CheckInvocation(f *s03Fixture, cleanup bool) error {
	_, err := b10A3SelectExecution(f, cleanup)
	return err
}

func b10A3SelectExecution(f *s03Fixture, cleanup bool) (b10A3Execution, error) {
	var execution b10A3Execution
	if f.root != filepath.Join(b10A3Root, "public") {
		return execution, nil
	}
	path := os.Getenv("CEC_B10_A3_INVOCATION_PATH")
	if _, err := b10A3InvocationPath(path); err != nil {
		return execution, err
	}
	raw, err := b10A2ReadInvocation(path)
	if err != nil {
		return execution, err
	}
	source := os.Getenv("CEC_B10_A3_SOURCE_COMMIT")
	p, err := b10A3ParseInvocation(raw, path, os.Getenv("CEC_B10_A3_INVOCATION_SHA256"), source, time.Now().Unix(), cleanup)
	if err != nil {
		return execution, err
	}
	permit, err := b10A2ReadInvocation(filepath.Join(b10A3Root, "execution.json"))
	if err != nil {
		return execution, err
	}
	originalSource := source
	if p.Sequence != 1 {
		originalSource = b10A3OriginalSource
	}
	execution, err = b10A3ParseExecution(permit, originalSource)
	if err != nil {
		return execution, err
	}
	if f.genesis != nil && digest(f.genesis.AppState) != execution.AppState {
		return execution, errors.New("B10_A3_ORIGINAL_APP_STATE")
	}
	// DeadlineCommit checks this work deadline immediately before each key.Sign.
	f.a1WorkExpires, f.a1Expires = p.Work, p.Expires
	return execution, nil
}

func b10NativeCheckInvocation(f *s03Fixture, cleanup bool) error {
	if err := b10A6V6CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6V5CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6V4CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6V3CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6EnrollmentCheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6WideCheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6V2CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A6CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A5CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A4CheckInvocation(f, cleanup); err != nil {
		return err
	}
	if err := b10A3CheckInvocation(f, cleanup); err != nil {
		return err
	}
	return b10A2CheckInvocation(f, cleanup)
}

func b10NativeGuardedCommit(f *s03Fixture, height int64, id types.BlockID, roster *types.ValidatorSet, timestamp time.Time) (*types.Commit, error) {
	if f.a6EnrollmentH21Checked != nil {
		return nil, errors.New("A6_ENROLLMENT_H21_NO_NEW_NATIVE_SIGNATURES")
	}
	if err := b10A6EnrollmentBeforeGuardedCommit(f); err != nil {
		return nil, err
	}
	if err := b10A6V6CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6V5CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6V4CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6V3CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6EnrollmentCheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6WideCheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6V2CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A6CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A5CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A4CheckInvocation(f, false); err != nil {
		return nil, err
	}
	if err := b10A3CheckInvocation(f, false); err != nil {
		return nil, err
	}
	return b10A2GuardedCommit(f, height, id, roster, timestamp)
}

func b10A3CheckInit(f *s03Fixture, raw []byte) error {
	if f.root != filepath.Join(b10A3Root, "public") {
		return nil
	}
	if os.Getenv("CEC_B10_A3_INVOCATION_PATH") != filepath.Join(b10A3Root, "invocations/01.json") {
		return errors.New("B10_A3_INIT_INVOCATION")
	}
	p, err := b10A3SelectExecution(f, false)
	if err != nil {
		return err
	}
	return b10A3ValidateInit(p, raw)
}

func b10A3ValidateInit(p b10A3Execution, raw []byte) error {
	var init struct {
		AppState string `json:"app_state_hex"`
	}
	if json.Unmarshal(raw, &init) != nil {
		return errors.New("B10_A3_INIT_REQUEST")
	}
	app, decodeErr := hex.DecodeString(init.AppState)
	if decodeErr != nil || digest(app) != p.AppState || digest(raw) != p.Init {
		return errors.New("B10_A3_INIT_REQUEST")
	}
	return nil
}

func b10A3ParseH10Request(raw []byte, permit, source string) (b04ResumeRequest, error) {
	return b10A3ParseH10RequestSelected(raw, permit, source, b10A3H10Prefix)
}

func b10A3ParseH10RequestSelected(raw []byte, permit, source string, selection b10P3PrefixSelection) (b04ResumeRequest, error) {
	height := int64(10)
	if selection.operation == b10A3H18Prefix.operation {
		height = 18
	}
	var request b04ResumeRequest
	var fields map[string]json.RawMessage
	if llwrDecode(raw, &request) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 || request.Op != selection.operation || request.Purpose != selection.purpose || request.Height != height || !b10A2Hex(source, 40) || request.SourceCommit != source || !b10A2Hex(permit, 64) || request.PermitSHA != permit || !b10A2Hex(request.GenesisSHA, 64) || !b10A2Hex(request.TipHash, 64) {
		return request, errors.New("B10_A3_H10_REQUEST")
	}
	return request, nil
}

// Driver retention adds exactly one record LF; the live scanner removes it.
// This decoder is only for saved originals and never widens fresh INIT input.
func b10A3SavedJSONBody(raw []byte) ([]byte, error) {
	if len(raw) < 3 || raw[len(raw)-1] != '\n' {
		return nil, errors.New("B10_A3_SAVED_JSON_FRAME")
	}
	body := raw[:len(raw)-1]
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil || len(fields) == 0 {
		return nil, errors.New("B10_A3_SAVED_JSON_FRAME")
	}
	canonical, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(canonical, body) {
		return nil, errors.New("B10_A3_SAVED_JSON_FRAME")
	}
	return body, nil
}

func b10A3ParsePendingH10(raw []byte, genesis, tip string) error {
	body, err := b10A3SavedJSONBody(raw)
	if err != nil {
		return err
	}
	request, err := b10A3ParseH10Request(body, b10A3H10FailedPermit, b10A3H10FailedSource)
	if err != nil || request.GenesisSHA != genesis || request.TipHash != tip {
		return errors.New("B10_A3_PENDING_H10_ORIGINAL")
	}
	return nil
}

func b10A3CheckPendingH10(raw []byte, f *s03Fixture) error {
	if err := b10A3ParsePendingH10(raw, f.genesisSHA, hex.EncodeToString(f.previousID.Hash)); err != nil {
		return err
	}
	path := filepath.Join(b10A3Root, "invocations/02.json")
	invocation, err := b10A2ReadInvocation(path)
	if err != nil {
		return err
	}
	var historical b10A3Invocation
	if llwrDecode(invocation, &historical) != nil {
		return errors.New("B10_A3_PENDING_INVOCATION")
	}
	_, err = b10A3ParseInvocation(invocation, path, b10A3H10FailedPermit, b10A3H10FailedSource, historical.NotBefore, false)
	return err
}

func b10A3ParseH10Restored(raw, response []byte, genesis, tip string) error {
	body, err := b10A3SavedJSONBody(raw)
	if err != nil {
		return err
	}
	request, err := b10A3ParseH10RequestSelected(body, b10A3H10RestoredPermit, b10A3H10RestoredSource, b10A3H10ReconcilePrefix)
	if err != nil || request.GenesisSHA != genesis || request.TipHash != tip {
		return errors.New("B10_A3_H10_RESTORED_REQUEST")
	}
	var result struct {
		Op         string `json:"op"`
		Height     *int64 `json:"height"`
		Genesis    string `json:"genesis_sha256"`
		Tip        string `json:"block_hash_hex"`
		Signatures *int   `json:"new_signatures"`
		Permit     string `json:"permit_sha256"`
	}
	var fields map[string]json.RawMessage
	if llwrDecode(response, &result) != nil || json.Unmarshal(response, &fields) != nil || len(fields) != 6 || result.Op != request.Op || result.Height == nil || *result.Height != 10 || result.Genesis != genesis || result.Tip != tip || result.Signatures == nil || *result.Signatures != 0 || result.Permit != b10A3H10RestoredPermit {
		return errors.New("B10_A3_H10_RESTORED_RESPONSE")
	}
	return nil
}

func b10A3CheckH10Restored(raw, response []byte, f *s03Fixture) error {
	if err := b10A3ParseH10Restored(raw, response, f.genesisSHA, hex.EncodeToString(f.previousID.Hash)); err != nil {
		return err
	}
	path := filepath.Join(b10A3Root, "invocations/03.json")
	invocation, err := b10A2ReadInvocation(path)
	if err != nil {
		return err
	}
	var historical b10A3Invocation
	if llwrDecode(invocation, &historical) != nil {
		return errors.New("B10_A3_H10_RESTORED_INVOCATION")
	}
	_, err = b10A3ParseInvocation(invocation, path, b10A3H10RestoredPermit, b10A3H10RestoredSource, historical.NotBefore, false)
	return err
}

func TestB10A3H18ExactPrefixAndHistoricalRestore(t *testing.T) {
	p := b04ResumeRequest{Op: b10A3H10ReconcilePrefix.operation, Purpose: b10A3H10ReconcilePrefix.purpose, Height: 10, SourceCommit: b10A3H10RestoredSource, PermitSHA: b10A3H10RestoredPermit, GenesisSHA: strings.Repeat("c", 64), TipHash: strings.Repeat("d", 64)}
	encode := func(value interface{}) []byte {
		raw, _ := json.Marshal(value)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		raw, _ = json.Marshal(fields)
		return append(raw, '\n')
	}
	raw := encode(p)
	response := map[string]interface{}{"op": p.Op, "height": 10, "genesis_sha256": p.GenesisSHA, "block_hash_hex": p.TipHash, "new_signatures": 0, "permit_sha256": p.PermitSHA}
	if err := b10A3ParseH10Restored(raw, encode(response), p.GenesisSHA, p.TipHash); err != nil {
		t.Fatal(err)
	}
	for key, wrong := range map[string]interface{}{"height": 11, "op": b10A3H10Prefix.operation, "genesis_sha256": strings.Repeat("e", 64), "block_hash_hex": strings.Repeat("e", 64), "new_signatures": 1, "permit_sha256": b10A3H10FailedPermit} {
		changed := map[string]interface{}{}
		for k, v := range response {
			changed[k] = v
		}
		changed[key] = wrong
		if b10A3ParseH10Restored(raw, encode(changed), p.GenesisSHA, p.TipHash) == nil {
			t.Fatal("changed prior response accepted", key)
		}
	}
	delete(response, "new_signatures")
	if b10A3ParseH10Restored(raw, encode(response), p.GenesisSHA, p.TipHash) == nil {
		t.Fatal("missing explicit zero signatures accepted")
	}
	response["new_signatures"] = 0
	wrong := p
	wrong.SourceCommit = b10A3H10FailedSource
	if b10A3ParseH10Restored(encode(wrong), encode(response), p.GenesisSHA, p.TipHash) == nil {
		t.Fatal("changed historical source accepted")
	}
	current := p
	current.Op = b10A3H18Prefix.operation
	current.Purpose = b10A3H18Prefix.purpose
	current.Height = 18
	current.SourceCommit = strings.Repeat("a", 40)
	current.PermitSHA = strings.Repeat("b", 64)
	live := encode(current)
	live = live[:len(live)-1]
	if _, err := b10A3ParseH10RequestSelected(live, current.PermitSHA, current.SourceCommit, b10A3H18Prefix); err != nil {
		t.Fatal(err)
	}
	for _, height := range []int64{10, 17, 19} {
		wrong := current
		wrong.Height = height
		bad := encode(wrong)
		if _, err := b10A3ParseH10RequestSelected(bad, current.PermitSHA, current.SourceCommit, b10A3H18Prefix); err == nil {
			t.Fatal("arbitrary prefix accepted", height)
		}
	}
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	for _, n := range []int{1, 2, 3, 5} {
		t.Setenv("CEC_B10_A3_INVOCATION_PATH", filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n)))
		if _, err := b10A3ResumeH18(&f, live); err == nil || err.Error() != "B10_A3_H10_INVOCATION" {
			t.Fatal("unselected H18 invocation", n, err)
		}
	}
}

func TestB10A3SavedInitFramingAndPendingH10(t *testing.T) {
	app := []byte(`{}`)
	live, _ := json.Marshal(map[string]string{"op": "init", "app_state_hex": hex.EncodeToString(app)})
	execution := b10A3Execution{Init: digest(live), AppState: digest(app)}
	saved := append(append([]byte(nil), live...), '\n')
	if b10A3ValidateInit(execution, saved) == nil {
		t.Fatal("fresh INIT accepted retained LF")
	}
	body, err := b10A3SavedJSONBody(saved)
	if err != nil || b10A3ValidateInit(execution, body) != nil {
		t.Fatal("exact persisted Rust INIT frame refused", err)
	}
	for _, bad := range [][]byte{live, append(append([]byte(nil), saved...), '\n'), append([]byte(" "), saved...), append(append([]byte(nil), live...), ' ', '\n'), []byte("{\"op\":\"init\",\"op\":\"init\"}\n")} {
		if _, err := b10A3SavedJSONBody(bad); err == nil {
			t.Fatal("non-exact saved frame accepted")
		}
	}
	p := b04ResumeRequest{Op: b10A3H10Prefix.operation, Purpose: b10A3H10Prefix.purpose, Height: 10, SourceCommit: b10A3H10FailedSource, PermitSHA: b10A3H10FailedPermit, GenesisSHA: strings.Repeat("c", 64), TipHash: strings.Repeat("d", 64)}
	encode := func(p b04ResumeRequest) []byte {
		raw, _ := json.Marshal(p)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw, &fields)
		raw, _ = json.Marshal(fields)
		return append(raw, '\n')
	}
	if err := b10A3ParsePendingH10(encode(p), p.GenesisSHA, p.TipHash); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b04ResumeRequest){func(p *b04ResumeRequest) { p.Height = 11 }, func(p *b04ResumeRequest) { p.Op = b10A3H10ReconcilePrefix.operation }, func(p *b04ResumeRequest) { p.SourceCommit = b10A3OriginalSource }, func(p *b04ResumeRequest) { p.PermitSHA = strings.Repeat("e", 64) }, func(p *b04ResumeRequest) { p.GenesisSHA = strings.Repeat("f", 64) }, func(p *b04ResumeRequest) { p.TipHash = strings.Repeat("f", 64) }} {
		changed := p
		mutate(&changed)
		if b10A3ParsePendingH10(encode(changed), p.GenesisSHA, p.TipHash) == nil {
			t.Fatal("crossed pending original accepted")
		}
	}
	current := p
	current.Op = b10A3H10ReconcilePrefix.operation
	current.Purpose = b10A3H10ReconcilePrefix.purpose
	current.SourceCommit = strings.Repeat("a", 40)
	current.PermitSHA = strings.Repeat("b", 64)
	raw := encode(current)
	raw = raw[:len(raw)-1]
	if _, err := b10A3ParseH10RequestSelected(raw, current.PermitSHA, current.SourceCommit, b10A3H10ReconcilePrefix); err != nil {
		t.Fatal(err)
	}
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	for _, n := range []int{1, 2, 4, 5} {
		t.Setenv("CEC_B10_A3_INVOCATION_PATH", filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n)))
		if _, err := b10A3ResumeH10Reconcile(&f, raw); err == nil || err.Error() != "B10_A3_H10_INVOCATION" {
			t.Fatal("unselected reconcile invocation", n, err)
		}
	}
}

// Original clocks are retained DATA, checked at their own historical start.
// Only the separately selected current invocation supplies execution authority.
func b10A3CheckOriginalInit(raw []byte) error {
	permit, err := b10A2ReadInvocation(filepath.Join(b10A3Root, "execution.json"))
	if err != nil {
		return err
	}
	execution, err := b10A3ParseExecution(permit, b10A3OriginalSource)
	if err != nil {
		return err
	}
	body, err := b10A3SavedJSONBody(raw)
	if err != nil {
		return err
	}
	if err := b10A3ValidateInit(execution, body); err != nil {
		return err
	}
	path := filepath.Join(b10A3Root, "invocations/01.json")
	invocation, err := b10A2ReadInvocation(path)
	if err != nil {
		return err
	}
	var original b10A3Invocation
	if llwrDecode(invocation, &original) != nil {
		return errors.New("B10_A3_ORIGINAL_INVOCATION")
	}
	_, err = b10A3ParseInvocation(invocation, path, digest(invocation), b10A3OriginalSource, original.NotBefore, false)
	return err
}

// One exact H10 restoration after the diagnosed first owner-caller failure.
// Normal Rust owner/Guard reopening precedes this native reader. This handler
// authenticates all original duties, restores original keys and signs nothing.
func b10A3ResumeH10(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10A3ResumeH10Selected(f, raw, b10A3H10Prefix, 2)
}
func b10A3ResumeH10Reconcile(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10A3ResumeH10Selected(f, raw, b10A3H10ReconcilePrefix, 3)
}
func b10A3ResumeH18(f *s03Fixture, raw []byte) (interface{}, error) {
	return b10A3ResumeH10Selected(f, raw, b10A3H18Prefix, 4)
}
func b10A3ResumeH10Selected(f *s03Fixture, raw []byte, selection b10P3PrefixSelection, invocation uint64) (interface{}, error) {
	if f.root != filepath.Join(b10A3Root, "public") || f.genesis != nil || f.keys != nil || f.height != 0 {
		return nil, errors.New("B10_A3_H10_ROOT")
	}
	if sequence, err := b10A3InvocationPath(os.Getenv("CEC_B10_A3_INVOCATION_PATH")); err != nil || sequence != invocation {
		return nil, errors.New("B10_A3_H10_INVOCATION")
	}
	request, err := b10A3ParseH10RequestSelected(raw, os.Getenv("CEC_B10_A3_INVOCATION_SHA256"), os.Getenv("CEC_B10_A3_SOURCE_COMMIT"), selection)
	if err != nil {
		return nil, err
	}
	candidate := s03Fixture{root: f.root}
	if err := b10A3CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	accepted := false
	defer func() {
		if !accepted {
			candidate.clearKeys()
		}
	}()
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, selection)
	if err != nil {
		return nil, err
	}
	if err := b10A3CheckInvocation(&candidate, false); err != nil {
		return nil, err
	}
	*f = candidate
	accepted = true
	result.(map[string]interface{})["permit_sha256"] = request.PermitSHA
	return result, nil
}

func TestB10A3H10ExactSelectionAndOriginalSource(t *testing.T) {
	source, permit := strings.Repeat("a", 40), strings.Repeat("b", 64)
	p := b04ResumeRequest{Op: b10A3H10Prefix.operation, Purpose: b10A3H10Prefix.purpose, Height: 10, SourceCommit: source, PermitSHA: permit, GenesisSHA: strings.Repeat("c", 64), TipHash: strings.Repeat("d", 64)}
	raw, _ := json.Marshal(p)
	if _, err := b10A3ParseH10Request(raw, permit, source); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b04ResumeRequest){
		func(p *b04ResumeRequest) { p.Height = 9 }, func(p *b04ResumeRequest) { p.Height = 11 }, func(p *b04ResumeRequest) { p.Op = "resume_b10_a2_h22" }, func(p *b04ResumeRequest) { p.Purpose += "-other" }, func(p *b04ResumeRequest) { p.PermitSHA = strings.Repeat("e", 64) }, func(p *b04ResumeRequest) { p.SourceCommit = b10A3OriginalSource }, func(p *b04ResumeRequest) { p.GenesisSHA = "" }, func(p *b04ResumeRequest) { p.TipHash = "" },
	} {
		changed := p
		mutate(&changed)
		encoded, _ := json.Marshal(changed)
		if _, err := b10A3ParseH10Request(encoded, permit, source); err == nil {
			t.Fatal("crossed H10 selection accepted")
		}
	}
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	for _, n := range []int{1, 3, 4, 5} {
		t.Setenv("CEC_B10_A3_INVOCATION_PATH", filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n)))
		if _, err := b10A3ResumeH10(&f, raw); err == nil || err.Error() != "B10_A3_H10_INVOCATION" {
			t.Fatal("unselected invocation", n, err)
		}
	}
	// The original INIT remains C107 DATA even when invocation02's source is a
	// corrected descendant. A new source cannot relabel the original execution.
	e := b10A3Execution{Schema: "cec-dpos-b10-a3-execution-v1", Root: b10A3Root, Source: b10A3OriginalSource, Profile: b10RetainedProfile, Init: strings.Repeat("e", 64), AppState: strings.Repeat("f", 64), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	encoded, _ := json.Marshal(e)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(encoded, &fields)
	encoded, _ = json.Marshal(fields)
	if _, err := b10A3ParseExecution(encoded, b10A3OriginalSource); err != nil {
		t.Fatal(err)
	}
	if _, err := b10A3ParseExecution(encoded, source); err == nil {
		t.Fatal("new source relabeled original")
	}
}

func TestB10A3InvocationBinding(t *testing.T) {
	p := b10A3Invocation{Schema: "cec-dpos-b10-a3-invocation-v1", Root: b10A3Root, Source: strings.Repeat("a", 40), Sequence: 1, NotBefore: 1000, Work: 2500, Expires: 2800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(value interface{}) []byte {
		encoded, _ := json.Marshal(value)
		var m map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &m)
		raw, _ := json.Marshal(m)
		return raw
	}
	path := filepath.Join(b10A3Root, "invocations/01.json")
	raw := canonical(p)
	check := func(raw []byte, now int64, cleanup bool) error {
		_, err := b10A3ParseInvocation(raw, path, digest(raw), p.Source, now, cleanup)
		return err
	}
	if err := check(raw, 1000, false); err != nil {
		t.Fatal(err)
	}
	for _, now := range []int64{999, 2500, 2800} {
		if check(raw, now, false) == nil {
			t.Fatal("work clock accepted", now)
		}
	}
	if check(raw, 2500, true) != nil || check(raw, 2800, true) == nil {
		t.Fatal("cleanup boundary")
	}
	for _, mutate := range []func(*b10A3Invocation){
		func(p *b10A3Invocation) { p.Root = b10A2Root }, func(p *b10A3Invocation) { p.Schema = "cec-dpos-b10-a2-invocation-v1" }, func(p *b10A3Invocation) { p.Sequence = 2 }, func(p *b10A3Invocation) { p.Source = strings.Repeat("c", 40) }, func(p *b10A3Invocation) { p.Work-- }, func(p *b10A3Invocation) { p.Expires++ }, func(p *b10A3Invocation) { p.Maximum++ }, func(p *b10A3Invocation) { p.Fresh++ }, func(p *b10A3Invocation) { p.Originals++ }, func(p *b10A3Invocation) { p.Markers++ }, func(p *b10A3Invocation) { p.Handovers++ },
	} {
		changed := p
		mutate(&changed)
		if check(canonical(changed), 1000, false) == nil {
			t.Fatal("crossed binding accepted")
		}
	}
	if check(append(raw, '\n'), 1000, false) == nil {
		t.Fatal("noncanonical input")
	}
	for n := uint64(1); n <= 5; n++ {
		if actual, err := b10A3InvocationPath(filepath.Join(b10A3Root, "invocations", fmt.Sprintf("%02d.json", n))); err != nil || actual != n {
			t.Fatal(n, err)
		}
	}
	for _, path := range []string{filepath.Join(b10A2Root, "invocations/01.json"), filepath.Join(b10A3Root, "invocations/06.json"), filepath.Join(b10A3Root, "invocations/1.json")} {
		if _, err := b10A3InvocationPath(path); err == nil {
			t.Fatal("unselected path", path)
		}
	}
}

func TestB10A3MissingInvocationBeforeEffects(t *testing.T) {
	t.Setenv("CEC_B10_A3_INVOCATION_PATH", "")
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	for _, check := range []func() error{
		func() error { return b10A3CheckInvocation(&f, false) },
		func() error { _, err := s07Block(&f, []byte(`{}`)); return err },
		func() error { _, err := b10NativeGuardedCommit(&f, 1, types.BlockID{}, nil, time.Time{}); return err },
		func() error { _, err := s07Finish(t, &f, []byte(`{}`)); return err },
	} {
		if err := check(); err == nil || err.Error() != "B10_A3_INVOCATION_PATH" {
			t.Fatal("missing invocation reached effects", err)
		}
	}
}

func TestB10A3OriginalExecutionAndInit(t *testing.T) {
	app := []byte(`{"delegation":"authenticated by the owning production genesis consumer"}`)
	init, _ := json.Marshal(map[string]string{"op": "init", "app_state_hex": hex.EncodeToString(app)})
	p := b10A3Execution{Schema: "cec-dpos-b10-a3-execution-v1", Root: b10A3Root, Source: strings.Repeat("a", 40), Profile: b10RetainedProfile, Init: digest(init), AppState: digest(app), Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	canonical := func(value interface{}) []byte {
		encoded, _ := json.Marshal(value)
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &fields)
		raw, _ := json.Marshal(fields)
		return raw
	}
	if _, err := b10A3ParseExecution(canonical(p), p.Source); err != nil {
		t.Fatal(err)
	}
	if err := b10A3ValidateInit(p, init); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*b10A3Execution){
		func(p *b10A3Execution) { p.Root = b10A1Root },
		func(p *b10A3Execution) { p.Source = strings.Repeat("b", 40) },
		func(p *b10A3Execution) { p.Profile = b10LifetimeProfile },
		func(p *b10A3Execution) { p.Schema += "-other" },
		func(p *b10A3Execution) { p.Init = "" },
		func(p *b10A3Execution) { p.AppState = "" },
		func(p *b10A3Execution) { p.Maximum++ },
		func(p *b10A3Execution) { p.Fresh++ },
		func(p *b10A3Execution) { p.Originals++ },
		func(p *b10A3Execution) { p.Markers++ },
		func(p *b10A3Execution) { p.Handovers++ },
	} {
		changed := p
		mutate(&changed)
		if _, err := b10A3ParseExecution(canonical(changed), p.Source); err == nil {
			t.Fatal("crossed original permit accepted")
		}
	}
	if b10A3ValidateInit(p, append(init, ' ')) == nil {
		t.Fatal("changed exact INIT accepted")
	}
	p.AppState = strings.Repeat("f", 64)
	if b10A3ValidateInit(p, init) == nil {
		t.Fatal("changed app state accepted")
	}
	// No fixture keys, native genesis, signature or runtime directory is made.
}

func TestB10A3FixtureInitExactRoot(t *testing.T) {
	descriptor, _ := json.Marshal(map[string]interface{}{"schema_version": b10RetainedSchema, "staking": map[string]string{"local_profile_hex": b10RetainedProfile}})
	app, _ := json.Marshal(map[string]string{"schema_version": "cec-engine-app-state-nam-v1", "network_descriptor_hex": hex.EncodeToString(descriptor)})
	raw, _ := json.Marshal(map[string]string{"app_state_hex": hex.EncodeToString(app)})
	if err := b10P6FixtureInitRoot(filepath.Join(b10A3Root, "public"), raw); err != nil {
		t.Fatal(err)
	}
	if b10P6FixtureInitRoot(filepath.Join(b10A3Root, "public"), []byte(`{"app_state_hex":"7b7d"}`)) == nil {
		t.Fatal("A3 accepted another descriptor")
	}
	if b10P6FixtureInitRoot(t.TempDir(), raw) == nil {
		t.Fatal("foreign root accepted")
	}
	t.Setenv("CEC_B10_A3_INVOCATION_PATH", filepath.Join(b10A3Root, "invocations/02.json"))
	f := s03Fixture{root: filepath.Join(b10A3Root, "public")}
	if err := b10A3CheckInit(&f, raw); err == nil || err.Error() != "B10_A3_INIT_INVOCATION" {
		t.Fatal("continuation clock accepted new INIT", err)
	}
}
