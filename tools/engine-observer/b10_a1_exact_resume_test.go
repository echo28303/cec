package main

// One complete-prefix A1 restoration path. A fresh independently pinned owner
// authority selects a finite window; expired historical permits are data only.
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
)

var b10A1ExactPrefix = b10P3PrefixSelection{b10A1Root, "resume_b10_a1_exact_prefix", "same-a1-retained-01-complete-prefix", b10RetainedSchema, b10RetainedProfile}

type a1ExactPermit struct {
	Schema         string   `json:"schema"`
	Root           string   `json:"run_root"`
	Source         string   `json:"source_commit"`
	Genesis        string   `json:"engine_genesis_sha256"`
	Authorization  string   `json:"authorization_sha256"`
	Original       string   `json:"original_execution_sha256"`
	Owner          string   `json:"owner_authority_sha256"`
	Tip            string   `json:"tip_block_hash_hex"`
	State          string   `json:"state_hash_hex"`
	Profile        string   `json:"local_profile_hex"`
	Height         uint64   `json:"height"`
	Known          uint64   `json:"known_originals"`
	KnownPerWriter []uint64 `json:"known_originals_per_writer"`
	NotBefore      int64    `json:"not_before_unix"`
	Work           int64    `json:"work_expires_unix"`
	Expires        int64    `json:"expires_unix"`
	Maximum        uint64   `json:"max_native_height"`
	Fresh          uint64   `json:"max_fresh_work"`
	Originals      uint64   `json:"max_originals"`
	Markers        uint64   `json:"max_admission_markers"`
	Handovers      uint64   `json:"max_handovers"`
}

func a1ParseExactPermit(raw []byte, now int64) (a1ExactPermit, error) {
	var p a1ExactPermit
	var v map[string]interface{}
	if llwrDecode(raw, &p) != nil || json.Unmarshal(raw, &v) != nil {
		return p, errors.New("A1_EXACT_PERMIT_ENCODING")
	}
	canonical, _ := json.Marshal(v)
	if !bytes.Equal(canonical, raw) || p.Schema != "cec-dpos-b10-a1-exact-prefix-continuation-v1" || p.Root != b10A1Root || p.Profile != b10RetainedProfile || p.Height < 1 || p.Height > 63 || p.Known > 12 || p.Maximum != 64 || p.Fresh != 2 || p.Originals != 12 || p.Markers != 8 || p.Handovers != 8 || p.NotBefore < 1794790133 || p.Work <= p.NotBefore || p.Work-p.NotBefore > 1500 || p.Expires <= p.Work || p.Expires-p.Work != 300 || now < p.NotBefore || now >= p.Work {
		return p, errors.New("A1_EXACT_PERMIT_BINDING")
	}
	if len(p.KnownPerWriter) != 4 {
		return p, errors.New("A1_EXACT_WRITER_COUNTS")
	}
	maximumObserved := false
	for _, known := range p.KnownPerWriter {
		if known > p.Known {
			return p, errors.New("A1_EXACT_WRITER_COUNTS")
		}
		maximumObserved = maximumObserved || known == p.Known
	}
	if !maximumObserved {
		return p, errors.New("A1_EXACT_WRITER_COUNTS")
	}
	for _, v := range []string{p.Genesis, p.Authorization, p.Original, p.Owner, p.Tip, p.State, p.Profile} {
		if len(v) != 64 || strings.Trim(v, "0") == "" {
			return p, errors.New("A1_EXACT_PERMIT_ID")
		}
		for _, c := range v {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return p, errors.New("A1_EXACT_PERMIT_ID")
			}
		}
	}
	if len(p.Source) != 40 || strings.Trim(p.Source, "0") == "" {
		return p, errors.New("A1_EXACT_SOURCE")
	}
	for _, c := range p.Source {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return p, errors.New("A1_EXACT_SOURCE")
		}
	}
	return p, nil
}
func a1CheckExactAuthority(raw []byte, p a1ExactPermit) error {
	var g struct {
		Schema        string `json:"schema"`
		Root          string `json:"run_root"`
		Genesis       string `json:"engine_genesis_sha256"`
		Authorization string `json:"authorization_sha256"`
		Original      string `json:"original_execution_sha256"`
		NotBefore     int64  `json:"not_before_unix"`
		Work          int64  `json:"work_expires_unix"`
		Expires       int64  `json:"expires_unix"`
		Maximum       uint64 `json:"max_native_height"`
		Fresh         uint64 `json:"max_fresh_work"`
		Originals     uint64 `json:"max_originals"`
		Markers       uint64 `json:"max_admission_markers"`
		Handovers     uint64 `json:"max_handovers"`
		NewPrimary    *bool  `json:"new_primary_authorized"`
	}
	// Descriptive owner_statement/recorded_utc are retained by the file digest;
	// only the explicit context, limits and window fields supply authority.
	if json.Unmarshal(raw, &g) != nil || digest(raw) != p.Owner || g.Schema != "cec-dpos-b10-a1-exact-prefix-execution-authority-v1" || g.Root != p.Root || g.Genesis != p.Genesis || g.Authorization != p.Authorization || g.Original != p.Original || g.NotBefore != p.NotBefore || g.Work != p.Work || g.Expires != p.Expires || g.Maximum != 64 || g.Fresh != 2 || g.Originals != 12 || g.Markers != 8 || g.Handovers != 8 || g.NewPrimary == nil || *g.NewPrimary {
		return errors.New("A1_EXACT_OWNER_AUTHORITY")
	}
	return nil
}
func b10A1PriorH22Restore(raw, response []byte, f *s03Fixture) error {
	permit, err := a1ReadSupplement(filepath.Join(b10A1Root, "continuation-h22-01.json"))
	if err != nil {
		return err
	}
	return a1CheckPriorH22Restore(raw, response, permit, f)
}
func a1CheckPriorH22Restore(raw, response, permit []byte, f *s03Fixture) error {
	var v a1H22Permit
	if json.Unmarshal(permit, &v) != nil {
		return errors.New("A1_EXACT_PRIOR_H22_ENCODING")
	}
	p, err := a1ParseH22Permit(permit, v.NotBefore)
	if err != nil {
		return err
	}
	if p.Height != uint64(f.height) || p.Genesis != f.genesisSHA || p.Tip != hex.EncodeToString(f.previousID.Hash) {
		return errors.New("A1_EXACT_PRIOR_H22_CONTEXT")
	}
	return a1CheckPriorZeroRestore(raw, response, b10A1H22Prefix, p.Source, digest(permit), f)
}
func a1CheckPriorZeroRestore(raw, response []byte, selection b10P3PrefixSelection, source, permitSHA string, f *s03Fixture) error {
	var request b04ResumeRequest
	var result struct {
		Op         string `json:"op"`
		Height     int64  `json:"height"`
		Genesis    string `json:"genesis_sha256"`
		Tip        string `json:"block_hash_hex"`
		Signatures *int   `json:"new_signatures"`
		Permit     string `json:"permit_sha256"`
	}
	if llwrDecode(raw, &request) != nil || llwrDecode(response, &result) != nil || request.Op != selection.operation || request.Purpose != selection.purpose || request.Height != f.height || request.GenesisSHA != f.genesisSHA || request.TipHash != hex.EncodeToString(f.previousID.Hash) || request.SourceCommit != source || request.PermitSHA != permitSHA || result.Op != request.Op || result.Height != request.Height || result.Genesis != request.GenesisSHA || result.Tip != request.TipHash || result.Permit != request.PermitSHA || result.Signatures == nil || *result.Signatures != 0 {
		return errors.New("A1_EXACT_PRIOR_ZERO_RESTORE")
	}
	return nil
}

// Selection is explicit and confined to immutable numbered records in the
// original A1 root. The matching authority shares the exact selected number.
func a1ExactSelectedPaths(selected string) (string, string, error) {
	if !filepath.IsAbs(selected) || filepath.Clean(selected) != selected || filepath.Dir(selected) != b10A1Root {
		return "", "", errors.New("A1_EXACT_PERMIT_PATH")
	}
	for n := 1; n <= 16; n++ {
		permit := filepath.Join(b10A1Root, fmt.Sprintf("continuation-exact-prefix-%02d.json", n))
		if selected == permit {
			return permit, filepath.Join(b10A1Root, fmt.Sprintf("continuation-exact-prefix-authority-%02d.json", n)), nil
		}
	}
	return "", "", errors.New("A1_EXACT_PERMIT_PATH")
}
func a1CheckHistoricalExactPermit(permit []byte, expectedSHA string, f *s03Fixture) (a1ExactPermit, error) {
	var v a1ExactPermit
	if len(expectedSHA) != 64 || digest(permit) != expectedSHA || json.Unmarshal(permit, &v) != nil {
		return v, errors.New("A1_EXACT_PRIOR_ENCODING")
	}
	p, err := a1ParseExactPermit(permit, v.NotBefore)
	if err != nil {
		return p, err
	}
	if p.Height != uint64(f.height) || p.Genesis != f.genesisSHA || p.Tip != hex.EncodeToString(f.previousID.Hash) {
		return p, errors.New("A1_EXACT_PRIOR_CONTEXT")
	}
	return p, nil
}
func b10A1PriorExactRestore(raw, response []byte, f *s03Fixture) error {
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil || len(request.PermitSHA) != 64 {
		return errors.New("A1_EXACT_PRIOR_REQUEST")
	}
	var selected []byte
	var authorityPath string
	for n := 1; n <= 16; n++ {
		path := filepath.Join(b10A1Root, fmt.Sprintf("continuation-exact-prefix-%02d.json", n))
		permit, err := a1ReadSupplement(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if digest(permit) != request.PermitSHA {
			continue
		}
		if selected != nil {
			return errors.New("A1_EXACT_AMBIGUOUS_PRIOR_PERMIT")
		}
		selected = permit
		authorityPath = filepath.Join(b10A1Root, fmt.Sprintf("continuation-exact-prefix-authority-%02d.json", n))
	}
	if selected == nil {
		return errors.New("A1_EXACT_MISSING_PRIOR_PERMIT")
	}
	p, err := a1CheckHistoricalExactPermit(selected, request.PermitSHA, f)
	if err != nil {
		return err
	}
	authority, err := a1ReadSupplement(authorityPath)
	if err != nil {
		return err
	}
	if err := a1CheckExactAuthority(authority, p); err != nil {
		return err
	}
	return a1CheckPriorZeroRestore(raw, response, b10A1ExactPrefix, p.Source, request.PermitSHA, f)
}

// Validate only the already-listed names; native contents are authenticated
// once by the normal owning reader below. No partial duty is discarded.
func a1CompleteDecisionNames(names []string) (int, error) {
	if len(names) < 4 || len(names) > 1024 || len(names)%2 != 0 {
		return 0, errors.New("A1_EXACT_INCOMPLETE_DECISIONS")
	}
	pairs := len(names) / 2
	expected := make(map[string]bool, len(names))
	for i := 0; i < pairs; i++ {
		expected[fmt.Sprintf("%04d-request.json", i)] = true
		expected[fmt.Sprintf("%04d-response.json", i)] = true
	}
	for _, name := range names {
		if !expected[name] {
			return 0, errors.New("A1_EXACT_UNSELECTED_DECISION")
		}
		delete(expected, name)
	}
	if len(expected) != 0 {
		return 0, errors.New("A1_EXACT_MISSING_DECISION")
	}
	return pairs, nil
}
func b10A1ResumeExactPrefix(f *s03Fixture, raw []byte) (interface{}, error) {
	if f.root != filepath.Join(b10A1Root, "public") {
		return nil, errors.New("A1_EXACT_ROOT")
	}
	var request b04ResumeRequest
	if llwrDecode(raw, &request) != nil {
		return nil, errors.New("A1_EXACT_REQUEST")
	}
	permitPath, authorityPath, err := a1ExactSelectedPaths(os.Getenv("CEC_B10_A1_EXACT_PERMIT_PATH"))
	if err != nil {
		return nil, err
	}
	permit, err := a1ReadSupplement(permitPath)
	if err != nil {
		return nil, err
	}
	p, err := a1ParseExactPermit(permit, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	if digest(permit) != request.PermitSHA || request.PermitSHA != os.Getenv("CEC_B10_A1_EXACT_PERMIT_SHA256") || p.Source != request.SourceCommit || p.Source != os.Getenv("CEC_B10_A1_CONTINUATION_SOURCE_COMMIT") || p.Genesis != request.GenesisSHA || p.Tip != request.TipHash || p.Height != uint64(request.Height) {
		return nil, errors.New("A1_EXACT_SELECTION")
	}
	authority, err := a1ReadSupplement(authorityPath)
	if err != nil {
		return nil, err
	}
	if err := a1CheckExactAuthority(authority, p); err != nil {
		return nil, err
	}
	for _, binding := range []struct{ name, sha string }{{"authorization.json", p.Authorization}, {"EXECUTION-STARTED.json", p.Original}} {
		value, err := a1ReadSupplement(filepath.Join(b10A1Root, binding.name))
		if err != nil || digest(value) != binding.sha {
			return nil, fmt.Errorf("A1_EXACT_ORIGINAL_BINDING %s", binding.name)
		}
	}
	candidate := s03Fixture{root: f.root}
	result, err := b10P3ResumeSelectedExactPrefix(&candidate, raw, b10A1ExactPrefix)
	if err != nil {
		candidate.clearKeys()
		return nil, err
	}
	if time.Now().Unix() >= p.Expires {
		candidate.clearKeys()
		return nil, errors.New("A1_EXACT_EXPIRED_DURING_RESTORE")
	}
	for boundary := b10A1SegmentBlocks; boundary <= candidate.height; boundary += b10A1SegmentBlocks {
		if err := b10A1CheckRetainedSelection(&candidate, boundary); err != nil {
			candidate.clearKeys()
			return nil, err
		}
	}
	candidate.a1WorkExpires, candidate.a1Expires = p.Work, p.Expires
	*f = candidate
	result.(map[string]interface{})["permit_sha256"] = request.PermitSHA
	return result, nil
}

func TestB10A1ExactPermitAndCompleteH24Pure(t *testing.T) {
	p := a1ExactPermit{Schema: "cec-dpos-b10-a1-exact-prefix-continuation-v1", Root: b10A1Root, Source: strings.Repeat("1", 40), Genesis: strings.Repeat("2", 64), Authorization: strings.Repeat("3", 64), Original: strings.Repeat("4", 64), Tip: strings.Repeat("5", 64), State: strings.Repeat("6", 64), Profile: b10RetainedProfile, Height: 24, Known: 2, KnownPerWriter: []uint64{2, 2, 2, 1}, NotBefore: 1794791000, Work: 1794792500, Expires: 1794792800, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	grant := map[string]interface{}{"schema": "cec-dpos-b10-a1-exact-prefix-execution-authority-v1", "run_root": p.Root, "engine_genesis_sha256": p.Genesis, "authorization_sha256": p.Authorization, "original_execution_sha256": p.Original, "not_before_unix": p.NotBefore, "work_expires_unix": p.Work, "expires_unix": p.Expires, "max_native_height": 64, "max_fresh_work": 2, "max_originals": 12, "max_admission_markers": 8, "max_handovers": 8, "new_primary_authorized": false, "owner_statement": "future explicit authority is required", "recorded_utc": "fixture metadata only"}
	authority, _ := json.MarshalIndent(grant, "", " ")
	p.Owner = digest(authority)
	canonical := func(p a1ExactPermit) []byte {
		b, _ := json.Marshal(p)
		var v map[string]interface{}
		_ = json.Unmarshal(b, &v)
		b, _ = json.Marshal(v)
		return b
	}
	raw := canonical(p)
	if _, err := a1ParseExactPermit(raw, p.NotBefore+1); err != nil {
		t.Fatal(err)
	}
	if err := a1CheckExactAuthority(authority, p); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*a1ExactPermit){func(p *a1ExactPermit) { p.Height = 0 }, func(p *a1ExactPermit) { p.Height = 64 }, func(p *a1ExactPermit) { p.Root += "-other" }, func(p *a1ExactPermit) { p.Known = 13 }, func(p *a1ExactPermit) { p.Work++ }, func(p *a1ExactPermit) { p.Expires++ }, func(p *a1ExactPermit) { p.Fresh++ }, func(p *a1ExactPermit) { p.Schema = "cec-dpos-b10-a1-h22-continuation-v1" }} {
		bad := p
		mutate(&bad)
		if _, err := a1ParseExactPermit(canonical(bad), p.NotBefore+1); err == nil {
			t.Fatal("unselected generic permit accepted")
		}
	}
	for _, counts := range [][]uint64{nil, {}, {2, 2, 2}, {2, 2, 2, 1, 1}, {2, 2, 2, 3}, {1, 1, 1, 1}} {
		bad := p
		bad.KnownPerWriter = counts
		if _, err := a1ParseExactPermit(canonical(bad), p.NotBefore+1); err == nil {
			t.Fatal("invalid private writer-count vector accepted", counts)
		}
	}
	for _, n := range []int{1, 2, 16} {
		selected := filepath.Join(b10A1Root, fmt.Sprintf("continuation-exact-prefix-%02d.json", n))
		permitPath, authorityPath, err := a1ExactSelectedPaths(selected)
		if err != nil || permitPath != selected || authorityPath != filepath.Join(b10A1Root, fmt.Sprintf("continuation-exact-prefix-authority-%02d.json", n)) {
			t.Fatal("numbered permit/authority selection refused", err)
		}
	}
	for _, selected := range []string{"", "continuation-exact-prefix-02.json", filepath.Join(b10A1Root, "continuation-exact-prefix-00.json"), filepath.Join(b10A1Root, "continuation-exact-prefix-17.json"), filepath.Join(b10A1Root, "continuation-exact-prefix-2.json"), b10A1Root + "/../retained-01/continuation-exact-prefix-02.json", b10A1Root + "//continuation-exact-prefix-02.json", filepath.Join(b10A1Root, "nested/continuation-exact-prefix-02.json")} {
		if _, _, err := a1ExactSelectedPaths(selected); err == nil {
			t.Fatal("noncanonical or foreign selected permit accepted", selected)
		}
	}
	currentFixture := s03Fixture{height: 24, genesisSHA: p.Genesis}
	currentFixture.previousID.Hash, _ = hex.DecodeString(p.Tip)
	if _, err := a1CheckHistoricalExactPermit(raw, digest(raw), &currentFixture); err != nil {
		t.Fatal("exact historical selected vector refused", err)
	}
	tampered := p
	tampered.KnownPerWriter = []uint64{2, 2, 1, 1}
	if _, err := a1ParseExactPermit(canonical(tampered), p.NotBefore+1); err != nil {
		t.Fatal("valid asymmetric vector shape refused", err)
	}
	if _, err := a1CheckHistoricalExactPermit(canonical(tampered), digest(raw), &currentFixture); err == nil {
		t.Fatal("writer vector tampering escaped immutable permit digest")
	}
	for _, now := range []int64{p.NotBefore - 1, p.Work, p.Expires} {
		if _, err := a1ParseExactPermit(raw, now); err == nil {
			t.Fatal("closed generic window accepted")
		}
	}
	for _, key := range []string{"new_primary_authorized", "max_originals", "work_expires_unix", "engine_genesis_sha256"} {
		var bad map[string]interface{}
		b, _ := json.Marshal(grant)
		_ = json.Unmarshal(b, &bad)
		switch key {
		case "new_primary_authorized":
			bad[key] = true
		case "max_originals":
			bad[key] = 13
		case "work_expires_unix":
			bad[key] = p.Work + 1
		default:
			bad[key] = strings.Repeat("f", 64)
		}
		b, _ = json.Marshal(bad)
		selected := p
		selected.Owner = digest(b)
		if err := a1CheckExactAuthority(b, selected); err == nil {
			t.Fatal("owner authority context/limits changed", key)
		}
	}
	missing := p
	missing.Owner = strings.Repeat("0", 64)
	if err := a1CheckExactAuthority(authority, missing); err == nil {
		t.Fatal("unbound owner grant accepted")
	}
	names := []string{}
	for i := 0; i < 27; i++ {
		names = append(names, fmt.Sprintf("%04d-request.json", i), fmt.Sprintf("%04d-response.json", i))
	}
	if n, err := a1CompleteDecisionNames(names); err != nil || n != 27 {
		t.Fatal("complete H24 54-file shape refused", err)
	}
	if _, err := a1CompleteDecisionNames(append(append([]string{}, names...), "0027-request.json")); err == nil {
		t.Fatal("pending native intent accepted")
	}
	bad := append([]string{}, names...)
	bad[1] = "9999-response.json"
	if _, err := a1CompleteDecisionNames(bad); err == nil {
		t.Fatal("missing original response accepted")
	}
	bad = append([]string{}, names...)
	bad[1] = bad[0]
	if _, err := a1CompleteDecisionNames(bad); err == nil {
		t.Fatal("duplicate name accepted")
	}
	// The complete H24 transcript includes the historical H22 zero-sign
	// restore at sequence24. Its old window is checked as data, never renewed.
	h22 := a1H22Permit{Schema: "cec-dpos-b10-a1-h22-continuation-v1", Root: b10A1Root, Source: p.Source, Original: strings.Repeat("a", 64), Reset: strings.Repeat("b", 64), Genesis: p.Genesis, Tip: p.Tip, State: p.State, Profile: p.Profile, Target: strings.Repeat("c", 64), Receipt: strings.Repeat("d", 64), Height: 22, NotBefore: 1794788633, Work: 1794790133, Expires: 1794790433, Maximum: 64, Fresh: 2, Originals: 12, Markers: 8, Handovers: 8}
	historical, _ := json.Marshal(h22)
	var hv map[string]interface{}
	_ = json.Unmarshal(historical, &hv)
	historical, _ = json.Marshal(hv)
	tip, _ := hex.DecodeString(p.Tip)
	priorFixture := s03Fixture{height: 22, genesisSHA: p.Genesis}
	priorFixture.previousID.Hash = tip
	prior := b04ResumeRequest{Op: b10A1H22Prefix.operation, Purpose: b10A1H22Prefix.purpose, Height: 22, GenesisSHA: p.Genesis, TipHash: p.Tip, PermitSHA: digest(historical), SourceCommit: p.Source}
	priorRaw, _ := json.Marshal(prior)
	priorResponse, _ := json.Marshal(map[string]interface{}{"op": prior.Op, "height": 22, "genesis_sha256": p.Genesis, "block_hash_hex": p.Tip, "new_signatures": 0, "permit_sha256": prior.PermitSHA})
	if err := a1CheckPriorH22Restore(priorRaw, priorResponse, historical, &priorFixture); err != nil {
		t.Fatal("complete historical H22 zero-sign frame refused", err)
	}
	prior.PermitSHA = strings.Repeat("f", 64)
	priorRaw, _ = json.Marshal(prior)
	if err := a1CheckPriorH22Restore(priorRaw, priorResponse, historical, &priorFixture); err == nil {
		t.Fatal("changed historical H22 permit accepted")
	}
	f := s03Fixture{root: filepath.Join(t.TempDir(), "public")}
	if _, err := b10A1ResumeExactPrefix(&f, []byte(`{}`)); err == nil || f.keys != nil {
		t.Fatal("foreign root admitted")
	}
}
